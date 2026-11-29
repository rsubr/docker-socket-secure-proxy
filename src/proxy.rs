//! The read-only, redacting reverse proxy (port of internal/proxy/proxy.go).
#![allow(clippy::if_same_then_else)]

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Instant;

use bytes::Bytes;
use http::header::{
    HeaderName, HeaderValue, ACCEPT_ENCODING, CONNECTION, CONTENT_ENCODING, CONTENT_LENGTH,
    CONTENT_TYPE, HOST, TRANSFER_ENCODING,
};
use http::{HeaderMap, Method, Request, Response, StatusCode};
use http_body::{Body, Frame, SizeHint};
use http_body_util::Empty;
use hyper::body::Incoming;
use hyper::client::conn::http1::SendRequest;
use hyper_util::rt::TokioIo;
use tokio::net::UnixStream;
use tokio::sync::{mpsc, OwnedSemaphorePermit, Semaphore};
use tokio::time::{sleep_until, Instant as TokioInstant, Sleep};
use tokio_util::sync::{CancellationToken, DropGuard, WaitForCancellationFutureOwned};

use crate::config::Config;
use crate::goutil::{self, duration_string, json_message, media_type, os_error_text};
use crate::logger::{Logger, V};
use crate::policy::{Decision, Policy, Request as PolicyRequest};
use crate::redact::{Options as RedactOptions, Redactor};

// ---------------------------------------------------------------------------
// request context (deadline + cancellation), like Go's context.Context
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct ReqCtx {
    deadline: TokioInstant,
    timeout: std::time::Duration,
    cancel: CancellationToken,
}

#[derive(Clone, Copy, Debug)]
enum CtxErr {
    Deadline,
    Canceled,
}

impl CtxErr {
    fn msg(self) -> String {
        match self {
            CtxErr::Deadline => "context deadline exceeded".into(),
            CtxErr::Canceled => "context canceled".into(),
        }
    }
}

impl ReqCtx {
    async fn run<F: Future>(&self, f: F) -> Result<F::Output, CtxErr> {
        tokio::select! {
            biased;
            _ = self.cancel.cancelled() => Err(CtxErr::Canceled),
            r = tokio::time::timeout_at(self.deadline, f) => r.map_err(|_| CtxErr::Deadline),
        }
    }
}

// ---------------------------------------------------------------------------
// response body
// ---------------------------------------------------------------------------

type ChanRx = mpsc::Receiver<Result<Bytes, io::Error>>;

struct UpBody {
    body: Incoming,
    deadline: Pin<Box<Sleep>>,
    cancelled: Pin<Box<WaitForCancellationFutureOwned>>,
    _sender: SendRequest<Empty<Bytes>>,
}

enum Inner {
    Empty,
    Full(Option<Bytes>),
    Chan(ChanRx),
    Up(Box<UpBody>),
}

/// Bookkeeping that lives as long as the response body: it holds the
/// concurrency slot, cancels in-flight work when the client goes away and
/// writes the `proxied` log line once the body has been fully delivered.
struct Guard {
    _permit: Option<OwnedSemaphorePermit>,
    _cancel: DropGuard,
    log: Logger,
    method: String,
    path: Vec<u8>,
    status: u16,
    start: Instant,
    completed: bool,
    failed: bool,
}

impl Drop for Guard {
    fn drop(&mut self) {
        if self.completed {
            let dur = duration_string(goutil::round_ms(self.start.elapsed()));
            self.log.info(
                "proxied",
                &[
                    ("method", V::S(&self.method)),
                    ("path", V::B(&self.path)),
                    ("status", V::I(i64::from(self.status))),
                    ("dur", V::Raw(&dur)),
                ],
            );
        }
    }
}

/// The body type of every response the proxy produces.
pub struct ProxyBody {
    inner: Inner,
    guard: Option<Guard>,
    token: Option<crate::server::ConnToken>,
}

impl ProxyBody {
    fn new(inner: Inner, mut guard: Option<Guard>) -> Self {
        let mut b = ProxyBody {
            inner,
            guard: None,
            token: None,
        };
        if let Some(g) = guard.as_mut() {
            g.completed = b.inner_is_end();
        }
        b.guard = guard;
        b
    }

    /// Ties the connection's idle bookkeeping to the lifetime of this body.
    pub fn attach(&mut self, token: crate::server::ConnToken) {
        self.token = Some(token);
    }

    fn inner_is_end(&self) -> bool {
        match &self.inner {
            Inner::Empty => true,
            Inner::Full(b) => b.as_ref().is_none_or(|b| b.is_empty()),
            Inner::Chan(_) => false,
            Inner::Up(u) => u.body.is_end_stream(),
        }
    }
}

impl Drop for ProxyBody {
    fn drop(&mut self) {
        // hyper stops polling a length-delimited body once all bytes are out,
        // so a finished channel is never seen as "ended": detect it here.
        if let (Inner::Chan(rx), Some(g)) = (&mut self.inner, self.guard.as_mut()) {
            if !g.failed && matches!(rx.try_recv(), Err(mpsc::error::TryRecvError::Disconnected)) {
                g.completed = true;
            }
        }
    }
}

impl Body for ProxyBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
        let this = &mut *self;
        let r = match &mut this.inner {
            Inner::Empty => Poll::Ready(None),
            Inner::Full(b) => Poll::Ready(
                b.take()
                    .filter(|b| !b.is_empty())
                    .map(|b| Ok(Frame::data(b))),
            ),
            Inner::Chan(rx) => match rx.poll_recv(cx) {
                Poll::Ready(Some(Ok(b))) => Poll::Ready(Some(Ok(Frame::data(b)))),
                Poll::Ready(Some(Err(e))) => Poll::Ready(Some(Err(e))),
                Poll::Ready(None) => Poll::Ready(None),
                Poll::Pending => Poll::Pending,
            },
            Inner::Up(u) => loop {
                if u.cancelled.as_mut().poll(cx).is_ready() {
                    break Poll::Ready(Some(Err(io::Error::other("context canceled"))));
                }
                if u.deadline.as_mut().poll(cx).is_ready() {
                    break Poll::Ready(Some(Err(io::Error::other("context deadline exceeded"))));
                }
                match Pin::new(&mut u.body).poll_frame(cx) {
                    Poll::Ready(Some(Ok(f))) => {
                        if f.is_trailers() {
                            continue;
                        }
                        break Poll::Ready(Some(Ok(f)));
                    }
                    Poll::Ready(Some(Err(e))) => {
                        break Poll::Ready(Some(Err(io::Error::other(upstream_err(&e)))))
                    }
                    Poll::Ready(None) => break Poll::Ready(None),
                    Poll::Pending => break Poll::Pending,
                }
            },
        };
        if let Some(g) = this.guard.as_mut() {
            match &r {
                Poll::Ready(None) => g.completed = true,
                Poll::Ready(Some(Ok(_))) => {
                    let end = match &this.inner {
                        Inner::Empty => true,
                        Inner::Full(b) => b.as_ref().is_none_or(|b| b.is_empty()),
                        Inner::Up(u) => u.body.is_end_stream(),
                        Inner::Chan(_) => false,
                    };
                    if end {
                        g.completed = true;
                    }
                }
                Poll::Ready(Some(Err(_))) => {
                    g.completed = false;
                    g.failed = true;
                }
                Poll::Pending => {}
            }
        }
        r
    }

    fn is_end_stream(&self) -> bool {
        self.inner_is_end()
    }

    fn size_hint(&self) -> SizeHint {
        match &self.inner {
            Inner::Empty => SizeHint::with_exact(0),
            Inner::Full(b) => SizeHint::with_exact(b.as_ref().map_or(0, |b| b.len() as u64)),
            Inner::Chan(_) => SizeHint::default(),
            Inner::Up(u) => u.body.size_hint(),
        }
    }
}

pub type ProxyResponse = Response<ProxyBody>;

fn upstream_err(e: &hyper::Error) -> String {
    if e.is_incomplete_message() {
        return "unexpected EOF".into();
    }
    use std::error::Error as _;
    let mut cause: Option<&(dyn std::error::Error + 'static)> = e.source();
    while let Some(c) = cause {
        if let Some(ioe) = c.downcast_ref::<io::Error>() {
            if ioe.kind() == io::ErrorKind::UnexpectedEof {
                return "unexpected EOF".into();
            }
            return os_error_text(ioe);
        }
        cause = c.source();
    }
    e.to_string()
}

/// `writeError`: JSON error body with the Go `json.Marshal` escaping.
pub fn error_response(status: u16, msg: &str) -> ProxyResponse {
    let mut b = json_message(msg);
    b.push(b'\n');
    let mut r = Response::new(ProxyBody::new(
        Inner::Full(Some(Bytes::from(b.clone()))),
        None,
    ));
    *r.status_mut() = StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    r.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    r.headers_mut()
        .insert(CONTENT_LENGTH, HeaderValue::from(b.len()));
    r
}

fn status_only(status: u16) -> ProxyResponse {
    let mut r = Response::new(ProxyBody::new(Inner::Empty, None));
    *r.status_mut() = StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    r
}

fn with_guard(mut r: ProxyResponse, guard: Guard) -> ProxyResponse {
    let mut g = guard;
    g.status = r.status().as_u16();
    let inner = std::mem::replace(&mut r.body_mut().inner, Inner::Empty);
    *r.body_mut() = ProxyBody::new(inner, Some(g));
    r
}

// ---------------------------------------------------------------------------
// handler
// ---------------------------------------------------------------------------

/// The proxy: one instance serves every connection.
pub struct Handler {
    cfg: Arc<Config>,
    pol: Policy,
    red: Arc<Redactor>,
    log: Logger,
    sem: Arc<Semaphore>,
    shutdown: CancellationToken,
}

const HOP_HEADERS: [&str; 9] = [
    "connection",
    "proxy-connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

/// Go's `removeHopByHopHeaders`.
fn remove_hop_by_hop(h: &mut HeaderMap) {
    let named: Vec<String> = h
        .get_all(CONNECTION)
        .iter()
        .flat_map(|v| v.as_bytes().split(|&b| b == b','))
        .map(|t| String::from_utf8_lossy(t).trim().to_string())
        .filter(|t| !t.is_empty())
        .collect();
    for n in named {
        if let Ok(name) = HeaderName::from_bytes(n.as_bytes()) {
            h.remove(name);
        }
    }
    for n in HOP_HEADERS {
        h.remove(n);
    }
}

fn first_str(h: &HeaderMap, name: impl http::header::AsHeaderName) -> String {
    h.get(name)
        .map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned())
        .unwrap_or_default()
}

/// Approximate size of the request head on the wire.
fn head_size(p: &http::request::Parts) -> usize {
    let line = p.method.as_str().len() + p.uri.to_string().len() + " HTTP/1.1\r\n".len();
    p.headers.iter().fold(line + 2, |n, (k, v)| {
        n + k.as_str().len() + 2 + v.as_bytes().len() + 2
    })
}

fn remote_string(a: &SocketAddr) -> String {
    match a {
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => SocketAddr::new(v4.into(), v6.port()).to_string(),
            None => a.to_string(),
        },
        _ => a.to_string(),
    }
}

impl Handler {
    /// Builds a handler that talks to the unix socket in `cfg`. In-flight
    /// requests are cancelled when `shutdown` fires.
    pub fn new(cfg: Arc<Config>, log: Logger, shutdown: CancellationToken) -> Arc<Handler> {
        let red = Redactor::new(RedactOptions {
            redact_labels: cfg.redact_labels,
            redact_label_keys: cfg.redact_label_keys.clone(),
            patterns: cfg.redact_patterns.clone(),
        });
        Arc::new(Handler {
            pol: Policy::from_config(&cfg),
            red: Arc::new(red),
            sem: Arc::new(Semaphore::new(cfg.max_concurrent.max(1))),
            cfg,
            log,
            shutdown,
        })
    }

    /// Serves one request.
    pub async fn handle(
        self: &Arc<Self>,
        req: Request<Incoming>,
        remote: SocketAddr,
    ) -> ProxyResponse {
        let start = Instant::now();
        let (parts, body) = req.into_parts();
        drop(body);
        let method = parts.method.as_str().to_string();
        if head_size(&parts) > crate::server::MAX_HEADER_BYTES + 4096 {
            // net/http: MaxHeaderBytes (+4096 slack) exceeded
            let mut r = Response::new(ProxyBody::new(
                Inner::Full(Some(Bytes::from_static(
                    b"431 Request Header Fields Too Large",
                ))),
                None,
            ));
            *r.status_mut() = StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE;
            r.headers_mut().insert(
                CONTENT_TYPE,
                HeaderValue::from_static("text/plain; charset=utf-8"),
            );
            r.headers_mut()
                .insert(CONNECTION, HeaderValue::from_static("close"));
            return r;
        }
        if parts.method == Method::OPTIONS && parts.uri.path() == "*" {
            // net/http answers `OPTIONS *` itself
            let mut r = status_only(200);
            r.headers_mut()
                .insert(CONTENT_LENGTH, HeaderValue::from_static("0"));
            return r;
        }
        if parts.version == http::Version::HTTP_11 && parts.method != Method::CONNECT {
            let hosts = parts.headers.get_all(HOST).iter().count();
            if hosts != 1 {
                let why = if hosts == 0 {
                    "missing required Host header"
                } else {
                    "too many Host headers"
                };
                let mut r = Response::new(ProxyBody::new(
                    Inner::Full(Some(Bytes::from(format!("400 Bad Request: {why}")))),
                    None,
                ));
                *r.status_mut() = StatusCode::BAD_REQUEST;
                r.headers_mut().insert(
                    CONTENT_TYPE,
                    HeaderValue::from_static("text/plain; charset=utf-8"),
                );
                r.headers_mut()
                    .insert(CONNECTION, HeaderValue::from_static("close"));
                if let Ok(rp) =
                    hyper::ext::ReasonPhrase::try_from(format!("Bad Request: {why}").into_bytes())
                {
                    r.extensions_mut().insert(rp);
                }
                return r;
            }
        }
        // Go keeps a `#fragment` as part of the path/query; http::Uri drops it,
        // so rebuild both from the raw request-target seen on the wire.
        let raw_target = match parts.extensions.get::<crate::reqline::Raw>() {
            Some(crate::reqline::Raw::Hash(t)) if t.first() == Some(&b'/') => Some(t.clone()),
            Some(crate::reqline::Raw::Hash(_) | crate::reqline::Raw::Poisoned) => {
                Some(b"/#".to_vec()) // unframeable or non-origin form: never allowed
            }
            _ => None,
        };
        let (raw_path, raw_query): (&[u8], Option<&[u8]>) = match &raw_target {
            Some(t) => crate::reqline::split_target(t),
            None => (
                parts.uri.path().as_bytes(),
                parts.uri.query().map(str::as_bytes),
            ),
        };
        let Ok(path) = goutil::path_unescape(raw_path) else {
            let mut r = Response::new(ProxyBody::new(
                Inner::Full(Some(Bytes::from_static(b"400 Bad Request"))),
                None,
            ));
            *r.status_mut() = StatusCode::BAD_REQUEST;
            r.headers_mut().insert(
                CONTENT_TYPE,
                HeaderValue::from_static("text/plain; charset=utf-8"),
            );
            r.headers_mut()
                .insert(CONNECTION, HeaderValue::from_static("close"));
            return r;
        };
        let content_length = match parts.headers.get(CONTENT_LENGTH) {
            Some(v) => std::str::from_utf8(v.as_bytes())
                .ok()
                .and_then(|s| s.trim().parse::<i64>().ok())
                .unwrap_or(-1),
            None => 0,
        };
        let d = self.pol.decide(&PolicyRequest {
            method: &method,
            path: &path,
            headers: &parts.headers,
            content_length,
            has_transfer_encoding: parts.headers.contains_key(TRANSFER_ENCODING),
        });
        let remote_s = remote_string(&remote);
        if !d.allow {
            let resp = if parts.method == Method::HEAD {
                status_only(d.status)
            } else {
                let mut r = error_response(
                    d.status,
                    &format!("docker-socket-secure-proxy: {}", d.reason),
                );
                if d.status == 405 {
                    r.headers_mut()
                        .insert("allow", HeaderValue::from_static("GET, HEAD"));
                }
                if parts.method == Method::CONNECT {
                    r.headers_mut()
                        .insert(CONNECTION, HeaderValue::from_static("close"));
                }
                r
            };
            self.log.warn(
                "denied",
                &[
                    ("method", V::S(&method)),
                    ("path", V::B(&path)),
                    ("status", V::I(i64::from(d.status))),
                    ("reason", V::S(&d.reason)),
                    ("remote", V::S(&remote_s)),
                ],
            );
            return resp;
        }
        let permit = if d.ping {
            None // keep health checks working when saturated
        } else {
            match self.sem.clone().try_acquire_owned() {
                Ok(p) => Some(p),
                Err(_) => {
                    let mut r = error_response(
                        503,
                        "docker-socket-secure-proxy: too many concurrent requests",
                    );
                    r.headers_mut()
                        .insert("retry-after", HeaderValue::from_static("1"));
                    self.log.warn(
                        "rejected",
                        &[
                            ("method", V::S(&method)),
                            ("path", V::B(&path)),
                            ("status", V::I(503)),
                            ("reason", V::S("MAX_CONCURRENT_REQUESTS")),
                            ("remote", V::S(&remote_s)),
                        ],
                    );
                    return r;
                }
            }
        };
        let timeout = if d.stream || d.raw {
            self.cfg.stream_timeout
        } else {
            self.cfg.request_timeout
        };
        let cancel = self.shutdown.child_token();
        let ctx = ReqCtx {
            deadline: TokioInstant::now() + timeout,
            timeout,
            cancel: cancel.clone(),
        };
        let guard = Guard {
            _permit: permit,
            _cancel: cancel.drop_guard(),
            log: self.log.clone(),
            method: method.clone(),
            path: d.path.clone(),
            status: 0,
            start,
            completed: false,
            failed: false,
        };
        let resp = match self.forward(&d, &parts, raw_query, &ctx).await {
            Ok(r) => r,
            Err(msg) => {
                self.log.warn(
                    "upstream/response error",
                    &[
                        ("method", V::S(&method)),
                        ("path", V::B(&d.path)),
                        ("err", V::S(&msg)),
                    ],
                );
                error_response(502, &format!("docker-socket-secure-proxy: {msg}"))
            }
        };
        with_guard(resp, guard)
    }

    async fn connect(&self, ctx: &ReqCtx) -> Result<SendRequest<Empty<Bytes>>, String> {
        let sock = &self.cfg.socket;
        let stream = match ctx
            .run(tokio::time::timeout(
                self.cfg.dial_timeout,
                UnixStream::connect(sock),
            ))
            .await
        {
            Err(c) => return Err(c.msg()),
            Ok(Err(_)) => return Err(format!("dial unix {sock}: i/o timeout")),
            Ok(Ok(Err(e))) => {
                return Err(format!("dial unix {sock}: connect: {}", os_error_text(&e)))
            }
            Ok(Ok(Ok(s))) => s,
        };
        let (sender, conn) = hyper::client::conn::http1::Builder::new()
            .title_case_headers(true)
            .handshake::<_, Empty<Bytes>>(TokioIo::new(stream))
            .await
            .map_err(|e| upstream_err(&e))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        Ok(sender)
    }

    fn upstream_request(
        &self,
        d: &Decision,
        parts: &http::request::Parts,
        raw_query: Option<&[u8]>,
    ) -> Result<Request<Empty<Bytes>>, String> {
        let mut uri = goutil::escape_path(&d.path);
        if uri.is_empty() {
            uri.push(b'/');
        }
        if let Some(raw_q) = raw_query {
            let q = goutil::clean_query_params(raw_q);
            // Go keeps a bare trailing "?" (ForceQuery) but not a query that
            // was emptied by re-encoding.
            if !q.is_empty() || raw_q.is_empty() {
                uri.push(b'?');
                uri.extend_from_slice(&q);
            }
        }
        let uri = http::Uri::from_maybe_shared(uri).map_err(|e| e.to_string())?;

        let mut h = parts.headers.clone();
        let te_trailers = h.get_all("te").iter().any(|v| {
            v.as_bytes()
                .split(|&b| b == b',')
                .any(|t| t.trim_ascii().eq_ignore_ascii_case(b"trailers"))
        });
        remove_hop_by_hop(&mut h);
        if te_trailers {
            h.insert("te", HeaderValue::from_static("trailers"));
        }
        for n in [
            "forwarded",
            "x-forwarded-for",
            "x-forwarded-host",
            "x-forwarded-proto",
            "x-registry-auth",
            "x-registry-config",
            "authorization",
            "content-length",
            "host",
        ] {
            h.remove(n);
        }
        if h.get("user-agent").is_some_and(|v| v.as_bytes().is_empty()) {
            h.remove("user-agent"); // Go's transport never sends an empty User-Agent
        }
        h.insert(HOST, HeaderValue::from_static("docker"));
        h.insert(ACCEPT_ENCODING, HeaderValue::from_static("identity"));
        let mut b = Request::builder().method(parts.method.clone()).uri(uri);
        *b.headers_mut().expect("builder headers") = h;
        b.body(Empty::new()).map_err(|e| e.to_string())
    }

    /// Forwards the request and applies `modify` to the response. `Err` is
    /// rendered as a 502 by the caller.
    async fn forward(
        &self,
        d: &Decision,
        parts: &http::request::Parts,
        raw_query: Option<&[u8]>,
        ctx: &ReqCtx,
    ) -> Result<ProxyResponse, String> {
        let ureq = self.upstream_request(d, parts, raw_query)?;
        let mut sender = self.connect(ctx).await?;
        let resp = match ctx
            .run(tokio::time::timeout(
                self.cfg.request_timeout,
                sender.send_request(ureq),
            ))
            .await
        {
            // The context timeout and ResponseHeaderTimeout race when both are
            // REQUEST_TIMEOUT; Go reports the header timeout in that case.
            Err(CtxErr::Deadline) if ctx.timeout >= self.cfg.request_timeout => {
                return Err("net/http: timeout awaiting response headers".into())
            }
            Err(c) => return Err(c.msg()),
            Ok(Err(_)) => return Err("net/http: timeout awaiting response headers".into()),
            Ok(Ok(Err(e))) => return Err(upstream_err(&e)),
            Ok(Ok(Ok(r))) => r,
        };
        let (mut rp, body) = resp.into_parts();
        if rp.status == StatusCode::SWITCHING_PROTOCOLS {
            return Err("upstream connection upgrade blocked".into());
        }
        remove_hop_by_hop(&mut rp.headers);
        let cl: Option<u64> = if rp.headers.contains_key(TRANSFER_ENCODING) {
            None
        } else {
            rp.headers
                .get(CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.trim().parse().ok())
        };
        let status = rp.status;
        let mk = |headers: HeaderMap, inner: Inner| {
            let mut r = Response::new(ProxyBody::new(inner, None));
            *r.status_mut() = status;
            *r.headers_mut() = headers;
            r
        };
        let up = |body: Incoming, sender: SendRequest<Empty<Bytes>>| {
            Inner::Up(Box::new(UpBody {
                body,
                deadline: Box::pin(sleep_until(ctx.deadline)),
                cancelled: Box::pin(ctx.cancel.clone().cancelled_owned()),
                _sender: sender,
            }))
        };

        // modify(): validation and redaction
        if parts.method == Method::HEAD
            || status == StatusCode::NO_CONTENT
            || status == StatusCode::NOT_MODIFIED
            || cl == Some(0)
        {
            return Ok(mk(rp.headers, up(body, sender)));
        }
        let mt = media_type(&first_str(&rp.headers, CONTENT_TYPE));
        let is_json = matches!(
            mt.as_str(),
            "application/json"
                | "application/x-ndjson"
                | "application/jsonl"
                | "application/json-seq"
                | "application/x-json-stream"
        ) || mt.ends_with("+json");
        let ok_status = status.as_u16() < 300;
        if is_json {
        } else if d.raw && ok_status {
            return Ok(mk(rp.headers, up(body, sender)));
        } else if d.ping && ok_status && mt == "text/plain" {
            return Ok(mk(rp.headers, up(body, sender)));
        } else if !ok_status && (mt == "text/plain" || mt.is_empty()) {
            if mt.is_empty() {
                // Go's http server sniffs a Content-Type for body-less-typed
                // responses; peek at the first chunk to do the same.
                return self.sniffed(rp, body, sender, ctx).await;
            }
            return Ok(mk(rp.headers, up(body, sender)));
        } else {
            return Err(format!(
                "response content type {} not allowed",
                goutil::go_quote(mt.as_bytes())
            ));
        }

        let enc = first_str(&rp.headers, CONTENT_ENCODING).to_lowercase();
        let gzip = if enc.is_empty() {
            false
        } else if enc != "gzip" {
            return Err(format!(
                "unsupported content encoding {}",
                goutil::go_quote(enc.as_bytes())
            ));
        } else {
            rp.headers.remove(CONTENT_ENCODING);
            true
        };
        rp.headers.remove(CONTENT_LENGTH);
        let mut src = UpSource::new(body, ctx.clone(), gzip).await?;

        if d.stream && ok_status {
            let (out_tx, out_rx) = mpsc::channel::<Result<Bytes, io::Error>>(1);
            let (in_tx, in_rx) = mpsc::channel::<Result<Bytes, io::Error>>(4);
            let red = self.red.clone();
            let log = self.log.clone();
            let path = d.path.clone();
            let ctx2 = ctx.clone();
            tokio::spawn(async move {
                let _sender = sender; // keep the upstream connection open
                loop {
                    let item = tokio::select! {
                        biased;
                        _ = ctx2.cancel.cancelled() => Err(CtxErr::Canceled.msg()),
                        i = src.next() => i,
                    };
                    match item {
                        Ok(Some(c)) => {
                            if in_tx.send(Ok(c)).await.is_err() {
                                break;
                            }
                        }
                        Ok(None) => break,
                        Err(m) => {
                            let _ = in_tx.send(Err(io::Error::other(m))).await;
                            break;
                        }
                    }
                }
            });
            let spawned = std::thread::Builder::new()
                .name("redact-stream".into())
                .spawn(move || {
                    let rd = ChanReader {
                        rx: in_rx,
                        cur: Bytes::new(),
                    };
                    let tx = out_tx;
                    let r = red.stream(rd, |v| {
                        tx.blocking_send(Ok(Bytes::copy_from_slice(v)))
                            .map_err(|_| io::Error::other("io: read/write on closed pipe"))
                    });
                    if let Err(e) = r {
                        let msg = e.to_string();
                        log.warn(
                            "stream redaction aborted",
                            &[("path", V::B(&path)), ("err", V::S(&msg))],
                        );
                        let _ = tx.blocking_send(Err(io::Error::other(msg)));
                    }
                });
            if let Err(e) = spawned {
                return Err(format!("cannot start redaction: {e}"));
            }
            return Ok(mk(rp.headers, Inner::Chan(out_rx)));
        }

        // Buffered path.
        let max = self.cfg.max_body as u64;
        let mut data: Vec<u8> = Vec::new();
        while let Some(c) = src.next().await? {
            data.extend_from_slice(&c);
            if data.len() as u64 > max {
                return Err(format!(
                    "response larger than MAX_BODY_BYTES ({})",
                    self.cfg.max_body
                ));
            }
        }
        drop(sender);
        let red = self.red.clone();
        let out = if data.len() < 256 * 1024 {
            red.bytes(&data)
        } else {
            tokio::task::spawn_blocking(move || red.bytes(&data))
                .await
                .map_err(|e| e.to_string())?
        }
        .map_err(|e| format!("cannot parse JSON response, refusing to forward: {e}"))?;
        rp.headers
            .insert(CONTENT_LENGTH, HeaderValue::from(out.len()));
        Ok(mk(rp.headers, Inner::Full(Some(Bytes::from(out)))))
    }

    /// Plain-text (or untyped) error bodies pass through unmodified; when the
    /// daemon sent no Content-Type, add the sniffed one like Go's server.
    async fn sniffed(
        &self,
        rp: http::response::Parts,
        mut body: Incoming,
        sender: SendRequest<Empty<Bytes>>,
        ctx: &ReqCtx,
    ) -> Result<ProxyResponse, String> {
        let mut first = Vec::new();
        let mut rest_done = false;
        while first.len() < 512 {
            match next_data(&mut body, ctx).await? {
                Some(c) => first.extend_from_slice(&c),
                None => {
                    rest_done = true;
                    break;
                }
            }
        }
        let mut headers = rp.headers;
        if !first.is_empty() && !headers.contains_key(CONTENT_TYPE) {
            headers.insert(
                CONTENT_TYPE,
                HeaderValue::from_static(goutil::sniff_content_type(&first)),
            );
        }
        let (tx, rx) = mpsc::channel::<Result<Bytes, io::Error>>(1);
        let ctx2 = ctx.clone();
        tokio::spawn(async move {
            let _sender = sender;
            if !first.is_empty() && tx.send(Ok(Bytes::from(first))).await.is_err() {
                return;
            }
            if rest_done {
                return;
            }
            loop {
                match next_data(&mut body, &ctx2).await {
                    Ok(Some(c)) => {
                        if tx.send(Ok(c)).await.is_err() {
                            return;
                        }
                    }
                    Ok(None) => return,
                    Err(m) => {
                        let _ = tx.send(Err(io::Error::other(m))).await;
                        return;
                    }
                }
            }
        });
        let mut r = Response::new(ProxyBody::new(Inner::Chan(rx), None));
        *r.status_mut() = rp.status;
        *r.headers_mut() = headers;
        // keep the upstream framing when it was length-delimited
        Ok(r)
    }
}

/// Next data chunk of an upstream body (trailers are skipped).
async fn next_data(body: &mut Incoming, ctx: &ReqCtx) -> Result<Option<Bytes>, String> {
    use http_body_util::BodyExt;
    loop {
        match ctx.run(body.frame()).await {
            Err(c) => return Err(c.msg()),
            Ok(None) => return Ok(None),
            Ok(Some(Err(e))) => return Err(upstream_err(&e)),
            Ok(Some(Ok(f))) => {
                if let Ok(d) = f.into_data() {
                    if !d.is_empty() {
                        return Ok(Some(d));
                    }
                }
            }
        }
    }
}

/// Upstream body reader with optional gzip decoding.
struct UpSource {
    body: Incoming,
    ctx: ReqCtx,
    gz: Option<flate2::write::MultiGzDecoder<Vec<u8>>>,
    first: Option<Bytes>,
    done: bool,
}

impl UpSource {
    async fn new(mut body: Incoming, ctx: ReqCtx, gzip: bool) -> Result<UpSource, String> {
        if !gzip {
            return Ok(UpSource {
                body,
                ctx,
                gz: None,
                first: None,
                done: false,
            });
        }
        // Like gzip.NewReader: the header must be readable right away.
        let mut head: Vec<u8> = Vec::new();
        let mut eof = false;
        while head.len() < 10 {
            match next_data(&mut body, &ctx).await? {
                Some(c) => head.extend_from_slice(&c),
                None => {
                    eof = true;
                    break;
                }
            }
        }
        if head.is_empty() && eof {
            return Err("EOF".into());
        }
        if head.len() < 10 {
            return Err("unexpected EOF".into());
        }
        if head[0] != 0x1f || head[1] != 0x8b || head[2] != 8 {
            return Err("gzip: invalid header".into());
        }
        Ok(UpSource {
            body,
            ctx,
            gz: Some(flate2::write::MultiGzDecoder::new(Vec::new())),
            first: Some(Bytes::from(head)),
            done: eof,
        })
    }

    async fn raw_next(&mut self) -> Result<Option<Bytes>, String> {
        if let Some(f) = self.first.take() {
            return Ok(Some(f));
        }
        if self.done {
            return Ok(None);
        }
        let r = next_data(&mut self.body, &self.ctx).await?;
        if r.is_none() {
            self.done = true;
        }
        Ok(r)
    }

    /// Next decoded chunk.
    async fn next(&mut self) -> Result<Option<Bytes>, String> {
        use std::io::Write;
        loop {
            let chunk = self.raw_next().await?;
            let Some(gz) = self.gz.as_mut() else {
                return Ok(chunk);
            };
            match chunk {
                Some(c) => {
                    gz.write_all(&c).map_err(|e| format!("gzip: {e}"))?;
                    let out = std::mem::take(gz.get_mut());
                    if !out.is_empty() {
                        return Ok(Some(Bytes::from(out)));
                    }
                }
                None => {
                    gz.try_finish().map_err(|e| format!("gzip: {e}"))?;
                    let out = std::mem::take(gz.get_mut());
                    self.gz = None;
                    self.done = true;
                    return Ok(if out.is_empty() {
                        None
                    } else {
                        Some(Bytes::from(out))
                    });
                }
            }
        }
    }
}

/// `io::Read` over a channel of byte chunks (used from a dedicated thread).
struct ChanReader {
    rx: mpsc::Receiver<Result<Bytes, io::Error>>,
    cur: Bytes,
}

impl io::Read for ChanReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        while self.cur.is_empty() {
            match self.rx.blocking_recv() {
                Some(Ok(b)) => self.cur = b,
                Some(Err(e)) => return Err(e),
                None => return Ok(0),
            }
        }
        let n = buf.len().min(self.cur.len());
        buf[..n].copy_from_slice(&self.cur[..n]);
        bytes::Buf::advance(&mut self.cur, n);
        Ok(n)
    }
}
