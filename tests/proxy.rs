//! Ports of internal/proxy/proxy_test.go plus parity checks.

mod common;

use std::time::Duration;

use bytes::Bytes;
use common::*;
use http_body_util::BodyExt;

#[tokio::test]
async fn proxy() {
    let env = setup(&[]).await;
    let a = env.proxy;

    let r = request(a, "GET", "/v1.47/containers/abc/json").await;
    let body = r.text();
    assert!(
        !body.contains("supersecret123")
            && body.contains("OPENAPI_KEY=REDACTED")
            && body.contains("18446744073709551615")
            && body.contains(r#""traefik.enable":"true""#),
        "bad body {body}"
    );
    assert_eq!(
        r.header("content-length").unwrap(),
        body.len().to_string(),
        "content-length vs body"
    );
    assert!(r.header("transfer-encoding").is_none());

    let r = request(a, "GET", "/_ping").await;
    assert!(
        r.status == 200 && r.text() == "OK" && r.header("api-version").as_deref() == Some("1.47"),
        "ping: {} {:?} {:?}",
        r.status,
        r.text(),
        r.headers
    );
    assert_eq!(r.header("server").as_deref(), Some("Docker/fake"));
    assert_eq!(request(a, "HEAD", "/_ping").await.status, 200, "HEAD ping");

    let r = request(a, "GET", "/networks").await; // gzip upstream
    assert!(
        r.status == 200 && !r.text().contains("secret") && r.header("content-encoding").is_none(),
        "gzip: {} {:?} {:?}",
        r.status,
        r.text(),
        r.headers
    );
    assert_eq!(r.text(), "{\"Env\":[\"A=REDACTED\"]}\n");

    let r = request(a, "GET", "/images/json").await;
    assert!(
        r.status == 502 && !r.text().contains(r#"{"broken""#),
        "malformed json: {} {}",
        r.status,
        r.text()
    );
    assert!(
        r.text()
            .contains("cannot parse JSON response, refusing to forward: jsontext: unexpected EOF"),
        "{}",
        r.text()
    );
    let r = request(a, "GET", "/info").await;
    assert!(
        r.status == 502 && !r.text().contains("supersecret"),
        "tar: {} {}",
        r.status,
        r.text()
    );
    assert_eq!(r.text(), "{\"message\":\"docker-socket-secure-proxy: response content type \\\"application/x-tar\\\" not allowed\"}\n");
    let r = request(a, "GET", "/version").await;
    assert!(
        r.status == 404 && r.text().contains("not found"),
        "404 passthrough: {} {}",
        r.status,
        r.text()
    );
    assert_eq!(
        r.header("content-type").as_deref(),
        Some("text/plain; charset=utf-8")
    );

    for m in ["POST", "DELETE", "PUT"] {
        let r = request(a, m, "/containers/abc/stop").await;
        assert_eq!(r.status, 405, "{m}");
        assert_eq!(r.header("allow").as_deref(), Some("GET, HEAD"));
    }
    let r = request(a, "GET", "/containers/abc/archive?path=/etc").await;
    assert!(
        r.status == 403 && r.text().contains(r#""message""#),
        "archive: {} {}",
        r.status,
        r.text()
    );
}

#[tokio::test]
async fn deny_response_format() {
    let env = setup(&[]).await;
    let a = env.proxy;
    let r = request(a, "POST", "/x").await;
    assert_eq!(r.status, 405);
    assert_eq!(
        r.text(),
        "{\"message\":\"docker-socket-secure-proxy: method POST not allowed (read-only proxy)\"}\n"
    );
    assert_eq!(r.text().len(), 84);
    assert_eq!(
        r.header("content-type").as_deref(),
        Some("application/json")
    );
    assert_eq!(r.header("content-length").as_deref(), Some("84"));
    assert!(r.header("date").is_some());
    // HEAD denials carry only the status: no body, content-type or allow
    let r = request(a, "HEAD", "/session").await;
    assert_eq!(r.status, 403);
    assert!(
        r.body.is_empty() && r.header("content-type").is_none() && r.header("allow").is_none(),
        "{:?}",
        r.headers
    );
    let r = request(a, "HEAD", "/_ping").await;
    assert_eq!(r.status, 200);
    let r = request(a, "GET", "/containers/abc/logs").await;
    assert_eq!(r.text(), "{\"message\":\"docker-socket-secure-proxy: category LOGS disabled (set LOGS=1 to enable)\"}\n");
    let r = request(a, "GET", "/unknown").await;
    assert_eq!(
        (r.status.as_u16(), r.text()),
        (
            403,
            "{\"message\":\"docker-socket-secure-proxy: path not allowed\"}\n".to_string()
        )
    );
    // a body or upgrade is refused
    let r = raw(
        a,
        b"GET /containers/json HTTP/1.1\r\nHost: x\r\nContent-Length: 1\r\n\r\nx",
    )
    .await;
    assert!(
        String::from_utf8_lossy(&r).starts_with("HTTP/1.1 400 Bad Request"),
        "{}",
        String::from_utf8_lossy(&r)
    );
    assert!(String::from_utf8_lossy(&r).contains("request body not allowed"));
    let r = request_h(
        a,
        "GET",
        "/containers/json",
        &[("connection", "keep-alive, Upgrade"), ("upgrade", "tcp")],
    )
    .await;
    assert_eq!(r.status, 403);
    assert!(r.text().contains("connection upgrade/hijack not allowed"));
    // invalid escapes are rejected by the server like Go does
    let r = raw(a, b"GET /containers/%zz HTTP/1.1\r\nHost: x\r\n\r\n").await;
    let s = String::from_utf8_lossy(&r).into_owned();
    assert!(
        s.starts_with("HTTP/1.1 400 Bad Request")
            && s.contains("Connection: close")
            && s.ends_with("400 Bad Request"),
        "{s}"
    );
    // backslash / NUL after decoding
    assert_eq!(
        request(a, "GET", "/containers/a%5Cb/json").await.status,
        400
    );
}

#[tokio::test]
async fn error_json_escaping_and_502() {
    let env = setup(&[]).await;
    let r = request(env.proxy, "GET", "/tasks").await;
    assert_eq!(r.status, 502);
    assert_eq!(r.text(), "{\"message\":\"docker-socket-secure-proxy: response content type \\\"application/x\\u0026y\\\" not allowed\"}\n");
    assert_eq!(
        r.header("content-length").unwrap(),
        r.body.len().to_string()
    );
}

#[tokio::test]
async fn request_forwarding() {
    let env = setup(&[]).await;
    let r = request_h(
        env.proxy,
        "GET",
        "/v1.47//volumes/./x/../?filters=%7B%22a%22%3A1%7D&z=1",
        &[
            ("user-agent", "Docker-Client/27"),
            ("accept", "application/json"),
            ("authorization", "Basic abc"),
            ("x-registry-auth", "secret"),
            ("x-registry-config", "secret"),
            ("x-forwarded-for", "1.2.3.4"),
            ("forwarded", "for=1.2.3.4"),
            ("x-custom", "1"),
            ("connection", "keep-alive, x-hop"),
            ("x-hop", "1"),
            ("te", "trailers"),
            ("accept-encoding", "gzip"),
        ],
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.text());
    let t = r.text();
    assert!(
        t.contains(r#""Uri":"/v1.47/volumes?filters=%7B%22a%22%3A1%7D&z=1""#),
        "{t}"
    );
    assert!(
        t.contains(r#""host":"docker""#) && t.contains(r#""accept-encoding":"identity""#),
        "{t}"
    );
    assert!(
        t.contains(r#""user-agent":"Docker-Client/27""#)
            && t.contains(r#""accept":"application/json""#)
            && t.contains(r#""x-custom":"1""#),
        "{t}"
    );
    assert!(
        t.contains(r#""te":"trailers""#),
        "TE: trailers is kept: {t}"
    );
    for gone in [
        "authorization",
        "x-registry",
        "x-forwarded",
        "forwarded",
        "x-hop",
        "proxy.test",
    ] {
        assert!(!t.contains(gone), "{gone} leaked: {t}");
    }
    // no User-Agent from the client means none upstream
    let r = request(env.proxy, "GET", "/volumes").await;
    assert!(!r.text().contains("user-agent"), "{}", r.text());
    // query with ';' and bad escapes is re-encoded (sorted) like httputil does
    let r = request(env.proxy, "GET", "/volumes?b=2;a=1").await;
    assert!(
        r.text().contains(r#""Uri":"/volumes?""#) || r.text().contains(r#""Uri":"/volumes""#),
        "{}",
        r.text()
    );
    let r = request(env.proxy, "GET", "/volumes?b=2&a=%zz&c=1+2").await;
    assert!(
        r.text().contains(r#""Uri":"/volumes?b=2&c=1+2""#),
        "{}",
        r.text()
    );
    // path re-encoding of the decoded path
    let _ = request(env.proxy, "GET", "/volumes/a%20b%C3%A9%2F").await;
    let seen = env.fake.seen.lock().unwrap().last().unwrap().0.clone();
    assert_eq!(seen, "/volumes/a%20b%C3%A9");
}

#[tokio::test]
async fn events_streaming() {
    let mut env = setup(&[]).await;
    let (parts, mut body) = send(env.proxy, "GET", "/events", &[]).await;
    assert_eq!(parts.status, 200);
    assert!(parts.headers.get("content-length").is_none());
    assert_eq!(
        parts
            .headers
            .get("transfer-encoding")
            .map(|v| v.to_str().unwrap()),
        Some("chunked")
    );
    let tx = env.events.take().unwrap();
    for (i, ev) in [
        r#"{"Action":"exec_start: sh -c TOKEN=abc","n":1}"#,
        r#"{"Action":"die","n":2}"#,
    ]
    .iter()
    .enumerate()
    {
        tx.send(Bytes::from(format!("{ev}\n"))).await.unwrap();
        let f = tokio::time::timeout(Duration::from_secs(3), body.frame())
            .await
            .unwrap_or_else(|_| panic!("event {i} not delivered while stream open"));
        let data = f.unwrap().unwrap().into_data().unwrap();
        let l = String::from_utf8(data.to_vec()).unwrap();
        assert!(
            !l.contains("abc") && l.contains(r#""n":"#) && l.ends_with('\n'),
            "event {i}: {l:?}"
        );
    }
    // a value split across upstream chunks is emitted once complete
    tx.send(Bytes::from_static(b"{\"a\":")).await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(300), body.frame())
            .await
            .is_err(),
        "partial value must not be emitted"
    );
    tx.send(Bytes::from_static(b"1}\n")).await.unwrap();
    let f = tokio::time::timeout(Duration::from_secs(3), body.frame())
        .await
        .unwrap();
    assert_eq!(
        f.unwrap().unwrap().into_data().unwrap(),
        Bytes::from_static(b"{\"a\":1}\n")
    );
    drop(tx);
    let end = tokio::time::timeout(Duration::from_secs(3), body.frame())
        .await
        .unwrap();
    assert!(end.is_none(), "clean end of stream");
}

#[tokio::test]
async fn stream_redaction_error_aborts_connection() {
    let mut env = setup(&[]).await;
    let (_, mut body) = send(env.proxy, "GET", "/events", &[]).await;
    let tx = env.events.take().unwrap();
    tx.send(Bytes::from_static(b"{\"ok\":1}\n{\"bad\":}\n"))
        .await
        .unwrap();
    let f = body.frame().await.unwrap().unwrap().into_data().unwrap();
    assert_eq!(f, Bytes::from_static(b"{\"ok\":1}\n"));
    // the connection is dropped without a clean chunk terminator
    let next = tokio::time::timeout(Duration::from_secs(3), body.frame())
        .await
        .unwrap();
    assert!(
        matches!(next, Some(Err(_))),
        "expected an aborted body, got {next:?}"
    );
    tokio::time::sleep(Duration::from_millis(100)).await;
    let logs = env.logs();
    assert!(
        logs.contains("level=WARN msg=\"stream redaction aborted\" path=/events err=\"jsontext: "),
        "{logs}"
    );
    assert!(
        !logs.contains("msg=proxied"),
        "aborted streams are not logged as proxied: {logs}"
    );
}

#[tokio::test]
async fn concurrency_limit() {
    let mut env = setup(&[("MAX_CONCURRENT_REQUESTS", "1")]).await;
    let (_p, _body) = send(env.proxy, "GET", "/events", &[]).await; // holds the only slot
    let r2 = request(env.proxy, "GET", "/containers/abc/json").await;
    assert!(
        r2.status == 503 && r2.header("retry-after").is_some() && r2.text().contains("concurrent"),
        "want 503, got {} {}",
        r2.status,
        r2.text()
    );
    assert_eq!(r2.header("retry-after").as_deref(), Some("1"));
    assert_eq!(
        r2.text(),
        "{\"message\":\"docker-socket-secure-proxy: too many concurrent requests\"}\n"
    );
    assert_eq!(
        request(env.proxy, "GET", "/_ping").await.status,
        200,
        "ping must bypass limit"
    );
    assert!(env.logs().contains("level=WARN msg=rejected method=GET path=/containers/abc/json status=503 reason=MAX_CONCURRENT_REQUESTS remote=127.0.0.1:"), "{}", env.logs());
    drop(env.events.take());
}

#[tokio::test]
async fn stream_timeout() {
    let mut env = setup(&[("STREAM_TIMEOUT", "300ms")]).await;
    let (_, mut body) = send(env.proxy, "GET", "/events", &[]).await;
    let r = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            match body.frame().await {
                None | Some(Err(_)) => break,
                Some(Ok(_)) => {}
            }
        }
    })
    .await;
    assert!(r.is_ok(), "stream not terminated by STREAM_TIMEOUT");
    drop(env.events.take());
}

#[tokio::test]
async fn upstream_unavailable_is_502() {
    let env = setup(&[("DOCKER_SOCKET", "/nonexistent/docker.sock")]).await;
    // DOCKER_SOCKET from the env pairs is overridden by the harness, so point a second handler at a dead socket
    let _ = env;
    let m = std::collections::HashMap::<String, String>::new();
    let cfg = dssp::config::load(&|k| {
        if k == "DOCKER_SOCKET" {
            "/nonexistent/docker.sock".to_string()
        } else {
            m.get(k).cloned().unwrap_or_default()
        }
    })
    .unwrap();
    let (log, buf) = dssp::logger::Logger::buffer(dssp::logger::INFO);
    let tok = tokio_util::sync::CancellationToken::new();
    let h = dssp::proxy::Handler::new(std::sync::Arc::new(cfg), log.clone(), tok.clone());
    let ln = dssp::server::listen("127.0.0.1:0").unwrap();
    let addr = ln.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = dssp::server::serve(ln, h, tok, &log).await;
    });
    let r = request(addr, "GET", "/containers/json").await;
    assert_eq!(r.status, 502);
    assert_eq!(r.text(), "{\"message\":\"docker-socket-secure-proxy: dial unix /nonexistent/docker.sock: connect: no such file or directory\"}\n");
    let logs = String::from_utf8_lossy(&buf.lock().unwrap()).into_owned();
    assert!(logs.contains("level=WARN msg=\"upstream/response error\" method=GET path=/containers/json err=\"dial unix /nonexistent/docker.sock: connect: no such file or directory\""), "{logs}");
    assert!(
        logs.contains("level=INFO msg=proxied method=GET path=/containers/json status=502 dur="),
        "{logs}"
    );
}

#[tokio::test]
async fn log_lines() {
    let env = setup(&[]).await;
    let _ = request(env.proxy, "GET", "/v1.47//containers/./abc/json").await;
    let _ = request(env.proxy, "POST", "/a/../b").await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let logs = env.logs();
    let re = regex::Regex::new(r"(?m)^time=\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}(Z|[+-]\d\d:\d\d) level=INFO msg=proxied method=GET path=/v1.47/containers/abc/json status=200 dur=\d+(\.\d+)?m?s$").unwrap();
    assert!(re.is_match(&logs), "{logs}");
    // denied logs use the original decoded path; remote has ip:port
    assert!(logs.contains("level=WARN msg=denied method=POST path=/a/../b status=405 reason=\"method POST not allowed (read-only proxy)\" remote=127.0.0.1:"), "{logs}");
}

#[tokio::test]
async fn shutdown_cancels_streams_and_drains() {
    let mut env = setup(&[]).await;
    let (_, mut body) = send(env.proxy, "GET", "/events", &[]).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    env.shutdown.cancel();
    let r = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            match body.frame().await {
                None | Some(Err(_)) => break,
                Some(Ok(_)) => {}
            }
        }
    })
    .await;
    assert!(r.is_ok(), "open stream must end when shutdown starts");
    drop(env.events.take());
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        env.logs().contains("level=INFO msg=\"shutting down\""),
        "{}",
        env.logs()
    );
    // the listener is closed
    assert!(tokio::net::TcpStream::connect(env.proxy).await.is_err());
}

#[tokio::test]
async fn request_limits() {
    let env = setup(&[]).await;
    // header block larger than 32 KiB
    let big = "x".repeat(40 * 1024);
    let req = format!("GET /_ping HTTP/1.1\r\nHost: x\r\nX-Big: {big}\r\n\r\n");
    let r = raw(env.proxy, req.as_bytes()).await;
    let s = String::from_utf8_lossy(&r).into_owned();
    assert!(
        s.starts_with("HTTP/1.1 431"),
        "oversized headers: {}",
        &s[..s.len().min(200)]
    );
    // a normal request with many small headers still works
    let mut req = String::from("GET /_ping HTTP/1.1\r\nHost: x\r\nConnection: close\r\n");
    for i in 0..200 {
        req.push_str(&format!("X-H{i}: {}\r\n", "v".repeat(50)));
    }
    req.push_str("\r\n");
    let r = raw(env.proxy, req.as_bytes()).await;
    assert!(
        String::from_utf8_lossy(&r).starts_with("HTTP/1.1 200 OK"),
        "len {} {}",
        req.len(),
        String::from_utf8_lossy(&r)
    );
}

#[tokio::test]
async fn max_body_bytes() {
    let env = setup(&[("MAX_BODY_BYTES", "10")]).await;
    let r = request(env.proxy, "GET", "/containers/abc/json").await;
    assert_eq!(r.status, 502);
    assert_eq!(
        r.text(),
        "{\"message\":\"docker-socket-secure-proxy: response larger than MAX_BODY_BYTES (10)\"}\n"
    );
}

#[tokio::test]
async fn header_read_timeout() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let env = setup(&[]).await;
    let mut s = tokio::net::TcpStream::connect(env.proxy).await.unwrap();
    s.write_all(b"GET /_ping HTTP/1.1\r\nHost: x\r\n")
        .await
        .unwrap(); // never finished
    let mut buf = Vec::new();
    let r = tokio::time::timeout(Duration::from_secs(14), s.read_to_end(&mut buf)).await;
    assert!(
        r.is_ok(),
        "ReadHeaderTimeout (10s) must close the connection"
    );
}

/// Reads one complete response (headers + Content-Length body) from `s`.
async fn read_one(s: &mut tokio::net::TcpStream) -> String {
    use tokio::io::AsyncReadExt;
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    loop {
        let n = tokio::time::timeout(Duration::from_secs(5), s.read(&mut tmp))
            .await
            .expect("read timeout")
            .unwrap();
        assert!(
            n > 0,
            "connection closed: {}",
            String::from_utf8_lossy(&buf)
        );
        buf.extend_from_slice(&tmp[..n]);
        let text = String::from_utf8_lossy(&buf).into_owned();
        if let Some((head, body)) = text.split_once("\r\n\r\n") {
            let cl = head
                .lines()
                .find_map(|l| {
                    l.to_ascii_lowercase()
                        .strip_prefix("content-length: ")
                        .map(|v| v.trim().parse::<usize>().unwrap())
                })
                .unwrap_or(0);
            if body.len() >= cl {
                return text;
            }
        }
    }
}

/// IdleTimeout is 120s, not the 10s header timeout: a keep-alive connection
/// that idles for a while must still be usable.
#[tokio::test]
async fn keep_alive_connection_survives_idle_period() {
    use tokio::io::AsyncWriteExt;
    let env = setup(&[]).await;
    let mut s = tokio::net::TcpStream::connect(env.proxy).await.unwrap();
    let req = b"GET /_ping HTTP/1.1\r\nHost: x\r\n\r\n";
    s.write_all(req).await.unwrap();
    assert!(read_one(&mut s).await.starts_with("HTTP/1.1 200 OK"));
    tokio::time::sleep(Duration::from_secs(12)).await;
    s.write_all(req).await.unwrap();
    assert!(
        read_one(&mut s).await.starts_with("HTTP/1.1 200 OK"),
        "connection must survive 12s idle"
    );
}

/// After the first byte of the next request arrives, its headers are due within 10s.
#[tokio::test]
async fn partial_request_on_idle_connection_times_out() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let env = setup(&[]).await;
    let mut s = tokio::net::TcpStream::connect(env.proxy).await.unwrap();
    s.write_all(b"GET /_ping HTTP/1.1\r\nHost: x\r\n\r\n")
        .await
        .unwrap();
    assert!(read_one(&mut s).await.starts_with("HTTP/1.1 200 OK"));
    tokio::time::sleep(Duration::from_secs(2)).await;
    s.write_all(b"GET /_pi").await.unwrap();
    let start = std::time::Instant::now();
    let mut buf = Vec::new();
    let r = tokio::time::timeout(Duration::from_secs(14), s.read_to_end(&mut buf)).await;
    assert!(r.is_ok(), "stalled request head must be dropped");
    let took = start.elapsed();
    assert!(
        took >= Duration::from_secs(8) && took <= Duration::from_secs(12),
        "closed after {took:?}"
    );
}

/// Go keeps a `#fragment` in the path (net/http never strips it), so these
/// are denied like any unknown path; http::Uri would silently drop it.
#[tokio::test]
async fn fragment_in_target_is_denied() {
    let env = setup(&[]).await;
    for t in ["/info#x", "/containers/abc/archive#/json", "/_ping#"] {
        let req = format!("GET {t} HTTP/1.1\r\nHost: x\r\n\r\n");
        let r = String::from_utf8_lossy(&raw(env.proxy, req.as_bytes()).await).to_string();
        assert!(r.starts_with("HTTP/1.1 403"), "{t}: {r}");
        assert!(r.contains("docker-socket-secure-proxy:"), "{t}: {r}");
    }
}

/// A fragment on a pipelined request, behind a request with a body, is still
/// seen (the framer must skip bodies, incl. ones that look like request lines).
#[tokio::test]
async fn fragment_after_body_is_denied() {
    let env = setup(&[]).await;
    let req = b"POST /nope HTTP/1.1\r\nHost: x\r\nContent-Length: 21\r\n\r\nGET /_ping HTTP/1.1\r\nGET /info#x HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n";
    let r = String::from_utf8_lossy(&raw(env.proxy, req).await).to_string();
    assert!(
        r.contains("HTTP/1.1 405") && r.contains("HTTP/1.1 403"),
        "{r}"
    );
}
