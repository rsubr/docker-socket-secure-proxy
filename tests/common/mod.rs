//! Shared test harness: a fake Docker daemon on a unix socket, the proxy on a
//! random TCP port and a tiny HTTP client.
#![allow(dead_code)]

use std::collections::HashMap;
use std::convert::Infallible;
use std::io::Write;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http::{HeaderMap, Request, Response, StatusCode};
use http_body::{Body, Frame};
use http_body_util::{BodyExt, Empty, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use tokio::net::{TcpStream, UnixListener};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use dssp::config;
use dssp::logger::{Logger, INFO};
use dssp::proxy::Handler;

pub type BoxBody = http_body_util::combinators::BoxBody<Bytes, std::io::Error>;

pub struct ChanBody(pub mpsc::Receiver<Bytes>);

impl Body for ChanBody {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, std::io::Error>>> {
        self.0.poll_recv(cx).map(|o| o.map(|b| Ok(Frame::data(b))))
    }
}

pub fn full(b: impl Into<Bytes>) -> BoxBody {
    Full::new(b.into()).map_err(|never| match never {}).boxed()
}

/// The fake daemon (port of the Go test's `fake`).
#[derive(Clone)]
pub struct Fake {
    /// events to stream on /events (taken by the first /events request)
    pub events: Arc<Mutex<Option<mpsc::Receiver<Bytes>>>>,
    /// request lines/headers seen, for assertions
    pub seen: Arc<Mutex<Vec<(String, HeaderMap)>>>,
}

pub fn gzip(data: &[u8]) -> Vec<u8> {
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    e.write_all(data).unwrap();
    e.finish().unwrap()
}

impl Fake {
    pub fn new() -> (Fake, mpsc::Sender<Bytes>) {
        let (tx, rx) = mpsc::channel(16);
        (
            Fake {
                events: Arc::new(Mutex::new(Some(rx))),
                seen: Arc::default(),
            },
            tx,
        )
    }

    fn respond(&self, req: Request<Incoming>) -> Response<BoxBody> {
        let uri = req.uri().to_string();
        self.seen
            .lock()
            .unwrap()
            .push((uri.clone(), req.headers().clone()));
        let path = req.uri().path().to_string();
        let mut r = Response::builder();
        let ends = |s: &str| path.ends_with(s);
        if ends("/_ping") {
            return r
                .header("Content-Type", "text/plain; charset=utf-8")
                .header("Api-Version", "1.47")
                .header("Server", "Docker/fake")
                .body(full("OK"))
                .unwrap();
        }
        if ends("/containers/abc/json") {
            let body = r#"{"Id":"abc","Config":{"Env":["OPENAPI_KEY=supersecret123"],"Labels":{"traefik.enable":"true"}},"Big":18446744073709551615}"#.to_string() + "\n";
            return r
                .header("Content-Type", "application/json")
                .body(full(body))
                .unwrap();
        }
        if ends("/networks") {
            return r
                .header("Content-Type", "application/json")
                .header("Content-Encoding", "gzip")
                .body(full(gzip(br#"{"Env":["A=secret"]}"#)))
                .unwrap();
        }
        if ends("/events") {
            let rx = self
                .events
                .lock()
                .unwrap()
                .take()
                .expect("one /events request per fake");
            return r
                .header("Content-Type", "application/json")
                .body(ChanBody(rx).map_err(|e| e).boxed())
                .unwrap();
        }
        if ends("/images/json") {
            return r
                .header("Content-Type", "application/json")
                .body(full(r#"{"broken":"#))
                .unwrap();
        }
        if ends("/info") {
            return r
                .header("Content-Type", "application/x-tar")
                .body(full("tardata supersecret123"))
                .unwrap();
        }
        if ends("/version") {
            return r.status(404).body(full("page not found\n")).unwrap();
        }
        if ends("/volumes") {
            // echo: request target and headers as JSON
            let mut hs: Vec<String> = req
                .headers()
                .iter()
                .map(|(k, v)| format!("{:?}:{:?}", k.as_str(), v.to_str().unwrap_or("?")))
                .collect();
            hs.sort();
            let body = format!(
                "{{\"Uri\":{:?},\"Method\":{:?},\"Headers\":{{{}}}}}\n",
                uri,
                req.method().as_str(),
                hs.join(",")
            );
            return r
                .header("Content-Type", "application/json")
                .body(full(body))
                .unwrap();
        }
        if ends("/tasks") {
            // JSON served as a custom content type with characters that need escaping in error text
            return r
                .header("Content-Type", "application/x&y")
                .body(full("{}"))
                .unwrap();
        }
        r = r.status(StatusCode::INTERNAL_SERVER_ERROR);
        r.body(full("")).unwrap()
    }
}

pub struct Env {
    pub proxy: std::net::SocketAddr,
    pub fake: Fake,
    pub events: Option<mpsc::Sender<Bytes>>,
    pub sock: PathBuf,
    pub log: Arc<Mutex<Vec<u8>>>,
    pub shutdown: CancellationToken,
    _dir: tempfile::TempDir,
}

impl Env {
    pub fn logs(&self) -> String {
        String::from_utf8_lossy(&self.log.lock().unwrap()).into_owned()
    }
}

/// Starts the fake daemon and the proxy with extra env pairs.
pub async fn setup(env: &[(&str, &str)]) -> Env {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("d.sock");
    let listener = UnixListener::bind(&sock).unwrap();
    let (fake, tx) = Fake::new();
    let f2 = fake.clone();
    tokio::spawn(async move {
        loop {
            let Ok((s, _)) = listener.accept().await else {
                return;
            };
            let f = f2.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req| {
                    let f = f.clone();
                    async move { Ok::<_, Infallible>(f.respond(req)) }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .max_headers(1000)
                    .serve_connection(TokioIo::new(s), svc)
                    .await;
            });
        }
    });
    let m: HashMap<String, String> = env
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    let sock_s = sock.to_string_lossy().into_owned();
    let cfg = config::load(&|k| {
        if k == "DOCKER_SOCKET" {
            sock_s.clone()
        } else {
            m.get(k).cloned().unwrap_or_default()
        }
    })
    .unwrap();
    let (log, buf) = Logger::buffer(INFO);
    let shutdown = CancellationToken::new();
    let handler = Handler::new(Arc::new(cfg), log.clone(), shutdown.clone());
    let ln = dssp::server::listen("127.0.0.1:0").unwrap();
    let addr = ln.local_addr().unwrap();
    let sd = shutdown.clone();
    tokio::spawn(async move {
        let _ = dssp::server::serve(ln, handler, sd, &log).await;
    });
    Env {
        proxy: addr,
        fake,
        events: Some(tx),
        sock,
        log: buf,
        shutdown,
        _dir: dir,
    }
}

pub struct Resp {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Vec<u8>,
}

impl Resp {
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    pub fn header(&self, k: &str) -> Option<String> {
        self.headers.get(k).map(|v| v.to_str().unwrap().to_string())
    }
}

/// Opens an HTTP/1 client connection to the proxy.
pub async fn connect(
    addr: std::net::SocketAddr,
) -> hyper::client::conn::http1::SendRequest<Empty<Bytes>> {
    let s = TcpStream::connect(addr).await.unwrap();
    let (sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(s))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    sender
}

/// Sends a request and returns the response with the unread body.
pub async fn send(
    addr: std::net::SocketAddr,
    method: &str,
    target: &str,
    headers: &[(&str, &str)],
) -> (http::response::Parts, Incoming) {
    let mut sender = connect(addr).await;
    let mut b = Request::builder()
        .method(method)
        .uri(target)
        .header("host", "proxy.test");
    for (k, v) in headers {
        b = b.header(*k, *v);
    }
    let resp = sender
        .send_request(b.body(Empty::new()).unwrap())
        .await
        .unwrap();
    // keep the connection alive for as long as the body is read
    tokio::spawn({
        let _s = sender;
        async move {
            tokio::time::sleep(Duration::from_secs(60)).await;
            drop(_s);
        }
    });
    resp.into_parts()
}

pub async fn request(addr: std::net::SocketAddr, method: &str, target: &str) -> Resp {
    request_h(addr, method, target, &[]).await
}

pub async fn request_h(
    addr: std::net::SocketAddr,
    method: &str,
    target: &str,
    headers: &[(&str, &str)],
) -> Resp {
    let (parts, body) = send(addr, method, target, headers).await;
    let body = tokio::time::timeout(Duration::from_secs(10), body.collect())
        .await
        .expect("body timeout")
        .map(|c| c.to_bytes().to_vec())
        .unwrap_or_default();
    Resp {
        status: parts.status,
        headers: parts.headers,
        body,
    }
}

/// Raw request on a fresh socket; returns everything the server sent until close.
pub async fn raw(addr: std::net::SocketAddr, data: &[u8]) -> Vec<u8> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(data).await.unwrap();
    let mut out = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut out)).await;
    out
}
