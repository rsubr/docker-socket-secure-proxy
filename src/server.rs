//! HTTP/1 server, listener and graceful shutdown (the `http.Server` part of
//! the Go main package).

use std::convert::Infallible;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::Mutex;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::TcpListener;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

use crate::goutil::{os_error_text, split_host_port};
use crate::logger::{Logger, V};
use crate::proxy::Handler;

pub const READ_HEADER_TIMEOUT: Duration = Duration::from_secs(10);
pub const MAX_HEADER_BYTES: usize = 32 << 10;
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(120);
pub const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(10);

fn new_socket(domain: Domain, addr: SocketAddr, v6_dual: bool) -> std::io::Result<Socket> {
    let s = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    if domain == Domain::IPV6 {
        s.set_only_v6(!v6_dual)?;
    }
    s.set_reuse_address(true)?;
    s.bind(&addr.into())?;
    s.listen(4096)?;
    s.set_nonblocking(true)?;
    Ok(s)
}

/// `net.Listen("tcp", addr)`. Wildcard hosts listen dual-stack when IPv6 is
/// available, exactly like Go.
pub fn listen(addr: &str) -> Result<TcpListener, String> {
    let fail = |what: &str| format!("listen tcp {addr}: {what}");
    let (host, port) = match split_host_port(addr) {
        Ok(hp) => hp,
        Err(e) => return Err(format!("listen tcp: address {addr}: {e}")),
    };
    let port: u16 = match port.parse() {
        Ok(p) => p,
        Err(_) => return Err(format!("listen tcp: lookup tcp/{port}: unknown port")),
    };
    let ip: Option<IpAddr> = if host.is_empty() {
        Some(IpAddr::V6(Ipv6Addr::UNSPECIFIED))
    } else {
        host.parse().ok()
    };
    let target: IpAddr = match ip {
        Some(ip) => ip,
        None => {
            let addrs: Vec<SocketAddr> = (host.as_str(), port)
                .to_socket_addrs()
                .map_err(|_| format!("listen tcp: lookup {host}: no such host"))?
                .collect();
            addrs
                .iter()
                .find(|a| a.is_ipv4())
                .or(addrs.first())
                .map(|a| a.ip())
                .ok_or_else(|| format!("listen tcp: lookup {host}: no such host"))?
        }
    };
    let result = if target.is_unspecified() {
        match new_socket(
            Domain::IPV6,
            SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), port),
            true,
        ) {
            Ok(s) => Ok(s),
            Err(e) if e.raw_os_error() == Some(libc::EAFNOSUPPORT) => new_socket(
                Domain::IPV4,
                SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), port),
                false,
            ),
            Err(e) => Err(e),
        }
    } else if target.is_ipv4() {
        new_socket(Domain::IPV4, SocketAddr::new(target, port), false)
    } else {
        new_socket(Domain::IPV6, SocketAddr::new(target, port), false)
    };
    let sock = result.map_err(|e| fail(&format!("bind: {}", os_error_text(&e))))?;
    let std_l: std::net::TcpListener = sock.into();
    TcpListener::from_std(std_l).map_err(|e| fail(&os_error_text(&e)))
}

/// Per-connection timeout bookkeeping that reproduces net/http's server
/// timeouts: the first request must arrive within ReadHeaderTimeout (10s);
/// between requests a connection may idle for IdleTimeout (120s), and once the
/// first byte of the next request is in, its headers are due within 10s.
pub struct ConnState {
    inner: Mutex<ConnTimes>,
}

struct ConnTimes {
    start: Instant,
    inflight: usize,
    served: usize,
    idle_since: Instant,
    first_byte: Option<Instant>,
    framer: crate::reqline::Framer,
}

/// Marks one request in flight; dropping it (when the response body is gone)
/// starts the idle period.
pub struct ConnToken(Arc<ConnState>);

impl ConnState {
    pub fn new() -> Arc<ConnState> {
        let now = Instant::now();
        Arc::new(ConnState {
            inner: Mutex::new(ConnTimes {
                start: now,
                inflight: 0,
                served: 0,
                idle_since: now,
                first_byte: None,
                framer: crate::reqline::Framer::default(),
            }),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, ConnTimes> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Raw request-target facts for the request hyper just parsed. An empty
    /// queue means the framer lost sync, which is reported as poisoned.
    pub fn next_raw(&self) -> crate::reqline::Raw {
        self.lock()
            .framer
            .heads
            .pop_front()
            .unwrap_or(crate::reqline::Raw::Poisoned)
    }

    /// A request head has been parsed.
    pub fn begin(self: &Arc<Self>) -> ConnToken {
        self.lock().inflight += 1;
        ConnToken(self.clone())
    }

    fn on_read(&self, data: &[u8]) {
        let mut t = self.lock();
        t.framer.feed(data);
        if t.inflight == 0 && t.first_byte.is_none() {
            t.first_byte = Some(Instant::now());
        }
    }

    fn deadline(&self) -> Option<Instant> {
        let t = self.lock();
        if t.inflight > 0 {
            None
        } else if let Some(fb) = t.first_byte {
            Some(fb + READ_HEADER_TIMEOUT)
        } else if t.served == 0 {
            Some(t.start + READ_HEADER_TIMEOUT)
        } else {
            Some(t.idle_since + IDLE_TIMEOUT)
        }
    }
}

impl Drop for ConnToken {
    fn drop(&mut self) {
        let mut t = self.0.lock();
        t.inflight = t.inflight.saturating_sub(1);
        t.served += 1;
        t.idle_since = Instant::now();
        t.first_byte = None;
    }
}

/// TCP stream that reports incoming bytes to the [`ConnState`].
struct Tracked {
    inner: tokio::net::TcpStream,
    state: Arc<ConnState>,
}

impl AsyncRead for Tracked {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let r = Pin::new(&mut self.inner).poll_read(cx, buf);
        if matches!(r, Poll::Ready(Ok(()))) && buf.filled().len() > before {
            let n = buf.filled().len();
            self.state.on_read(&buf.filled()[before..n]);
        }
        r
    }
}

impl AsyncWrite for Tracked {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

async fn serve_conn(
    stream: tokio::net::TcpStream,
    remote: SocketAddr,
    handler: Arc<Handler>,
    shutdown: CancellationToken,
) {
    let state = ConnState::new();
    let io = TokioIo::new(Tracked {
        inner: stream,
        state: state.clone(),
    });
    let st = state.clone();
    let svc = service_fn(move |req| {
        let h = handler.clone();
        let token = st.begin();
        let mut req = req;
        req.extensions_mut().insert(st.next_raw());
        async move {
            let mut resp = h.handle(req, remote).await;
            resp.body_mut().attach(token);
            Ok::<_, Infallible>(resp)
        }
    });
    let conn = hyper::server::conn::http1::Builder::new()
        .max_buf_size(MAX_HEADER_BYTES + 4096)
        .max_headers(1000)
        .title_case_headers(true)
        .serve_connection(io, svc);
    let mut conn = std::pin::pin!(conn);
    let mut shutting_down = false;
    loop {
        let wait = match state.deadline() {
            Some(d) => {
                let now = Instant::now();
                if d <= now {
                    return; // timed out: drop the connection
                }
                (d - now).min(Duration::from_secs(1))
            }
            None => Duration::from_secs(1),
        };
        tokio::select! {
            _ = conn.as_mut() => break,
            _ = shutdown.cancelled(), if !shutting_down => {
                conn.as_mut().graceful_shutdown();
                shutting_down = true;
            }
            _ = tokio::time::sleep(wait) => {}
        }
    }
}

/// Serves until `shutdown` fires, then drains connections for up to ten
/// seconds. Logs `shutting down` and the forced-close warning like Go.
pub async fn serve(
    listener: TcpListener,
    handler: Arc<Handler>,
    shutdown: CancellationToken,
    log: &Logger,
) -> Result<(), String> {
    let mut set: JoinSet<()> = JoinSet::new();
    let mut backoff = Duration::ZERO;
    loop {
        while set.try_join_next().is_some() {}
        tokio::select! {
            biased;
            _ = shutdown.cancelled() => break,
            r = listener.accept() => match r {
                Ok((stream, remote)) => {
                    backoff = Duration::ZERO;
                    let _ = stream.set_nodelay(true);
                    set.spawn(serve_conn(stream, remote, handler.clone(), shutdown.clone()));
                }
                Err(e) => {
                    let retry = matches!(e.raw_os_error(), Some(libc::EMFILE | libc::ENFILE | libc::ENOBUFS | libc::ENOMEM | libc::ECONNABORTED | libc::EINTR | libc::EPROTO))
                        || matches!(e.kind(), std::io::ErrorKind::ConnectionAborted | std::io::ErrorKind::Interrupted);
                    if !retry {
                        return Err(format!("accept tcp {}: {}", listener.local_addr().map(|a| a.to_string()).unwrap_or_default(), os_error_text(&e)));
                    }
                    backoff = if backoff.is_zero() { Duration::from_millis(5) } else { (backoff * 2).min(Duration::from_secs(1)) };
                    tokio::time::sleep(backoff).await;
                }
            }
        }
    }
    log.info("shutting down", &[]);
    drop(listener);
    let drained = tokio::time::timeout(SHUTDOWN_TIMEOUT, async {
        while set.join_next().await.is_some() {}
    })
    .await;
    if drained.is_err() {
        log.warn(
            "graceful shutdown incomplete, forcing close",
            &[("err", V::S("context deadline exceeded"))],
        );
        set.abort_all();
        while set.join_next().await.is_some() {}
    }
    Ok(())
}
