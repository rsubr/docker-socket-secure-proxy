//! Process level tests: flags, usage text, exit codes, log format, healthcheck
//! and signal handling of the real binary.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::os::unix::net::UnixListener;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_docker-socket-secure-proxy");

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn run(args: &[&str], env: &[(&str, &str)]) -> (i32, String, String) {
    let mut c = Command::new(BIN);
    c.args(args).env_clear().stdin(Stdio::null());
    for (k, v) in env {
        c.env(k, v);
    }
    let o = c.output().unwrap();
    (
        o.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&o.stdout).into_owned(),
        String::from_utf8_lossy(&o.stderr).into_owned(),
    )
}

const USAGE_TAIL: &str = "  -healthcheck
    \tHEAD /_ping on the local listener and exit 0/1
  -listen string
    \tlisten address (env LISTEN_ADDR) (default \":2375\")
  -port string
    \tlisten port, replaces the port of --listen (env PORT)
  -socket string
    \tdocker socket path (env DOCKER_SOCKET) (default \"/var/run/docker.sock\")
";

#[test]
fn usage_and_help() {
    let (code, out, err) = run(&["-h"], &[]);
    assert_eq!((code, out.as_str()), (0, ""));
    assert_eq!(err, format!("Usage of {BIN}:\n{USAGE_TAIL}"));
    let (code, _, err2) = run(&["--help"], &[]);
    assert_eq!((code, err2), (0, err));
    // defaults in the usage follow the environment
    let (_, _, err) = run(
        &["-h"],
        &[
            ("LISTEN_ADDR", "127.0.0.1:1"),
            ("PORT", "8080"),
            ("DOCKER_SOCKET", "/s.sock"),
        ],
    );
    assert!(
        err.contains("(default \"127.0.0.1:1\")")
            && err.contains("(env PORT) (default \"8080\")")
            && err.contains("(default \"/s.sock\")"),
        "{err}"
    );
}

#[test]
fn flag_errors_exit_2() {
    let (code, out, err) = run(&["--bogus"], &[]);
    assert_eq!(code, 2);
    assert_eq!(out, "");
    assert_eq!(
        err,
        format!("flag provided but not defined: -bogus\nUsage of {BIN}:\n{USAGE_TAIL}")
    );
    let (code, _, err) = run(&["--listen"], &[]);
    assert_eq!(code, 2);
    assert!(
        err.starts_with("flag needs an argument: -listen\nUsage of "),
        "{err}"
    );
    let (code, _, err) = run(&["-healthcheck=maybe"], &[]);
    assert_eq!(code, 2);
    assert!(
        err.starts_with("invalid boolean value \"maybe\" for -healthcheck: parse error\n"),
        "{err}"
    );
}

#[test]
fn config_errors_exit_2_before_flags() {
    for args in [vec![], vec!["--healthcheck"], vec!["-h"]] {
        let (code, out, err) = run(&args, &[("INFO", "maybe")]);
        assert_eq!(
            (code, out.as_str(), err.as_str()),
            (2, "", "config error: INFO: invalid boolean \"maybe\"\n"),
            "{args:?}"
        );
    }
    let (code, _, err) = run(&[], &[("REQUEST_TIMEOUT", "5")]);
    assert_eq!(
        (code, err.as_str()),
        (2, "config error: REQUEST_TIMEOUT: invalid \"5\"\n")
    );
    let (code, _, err) = run(&["--port", "x"], &[]);
    assert_eq!(
        (code, err.as_str()),
        (2, "config error: invalid port \"x\"\n")
    );
    let (code, _, err) = run(&["--healthcheck", "--listen", "a:b:c", "--port", "80"], &[]);
    assert_eq!(
        (code, err.as_str()),
        (2, "config error: invalid listen address \"a:b:c\"\n")
    );
    let (code, _, err) = run(&["--port", "70000", "--healthcheck"], &[]);
    assert_eq!(
        (code, err.as_str()),
        (2, "config error: invalid port \"70000\"\n")
    );
}

#[test]
fn healthcheck_without_server_exits_1() {
    let p = free_port().to_string();
    let (code, out, err) = run(
        &["--healthcheck", "--listen", "127.0.0.1", "--port", &p],
        &[],
    );
    assert_eq!((code, out.as_str()), (1, ""));
    assert_eq!(err, format!("Head \"http://127.0.0.1:{p}/_ping\": dial tcp 127.0.0.1:{p}: connect: connection refused\n"));
    // an address SplitHostPort rejects fails silently
    let (code, _, err) = run(&["--healthcheck", "--listen", "nonsense"], &[]);
    assert_eq!((code, err.as_str()), (1, ""));
}

#[test]
fn listen_failure_exits_1() {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let p = l.local_addr().unwrap().port().to_string();
    let (code, out, _) = run(&["--listen", "127.0.0.1", "--port", &p], &[]);
    assert_eq!(code, 1);
    assert!(out.contains(&format!("level=ERROR msg=\"listen failed\" err=\"listen tcp 127.0.0.1:{p}: bind: address already in use\"")), "{out}");
}

/// A fake daemon that answers every request with `{"ok":true}` (and /_ping with OK).
fn fake_daemon(path: &std::path::Path) {
    let l = UnixListener::bind(path).unwrap();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { return };
            std::thread::spawn(move || {
                let mut buf = [0u8; 4096];
                loop {
                    let n = match s.read(&mut buf) {
                        Ok(0) | Err(_) => return,
                        Ok(n) => n,
                    };
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let (ct, body) = if req.contains("/_ping") {
                        ("text/plain", "OK")
                    } else {
                        ("application/json", "{\"ok\":true}\n")
                    };
                    let r = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: {ct}\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    );
                    if s.write_all(r.as_bytes()).is_err() {
                        return;
                    }
                }
            });
        }
    });
}

struct Proxy {
    child: Child,
    port: u16,
    lines: std::sync::mpsc::Receiver<String>,
    _dir: tempfile::TempDir,
}

impl Proxy {
    fn start(env: &[(&str, &str)], args: &[&str]) -> Proxy {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("d.sock");
        fake_daemon(&sock);
        let port = free_port();
        let mut c = Command::new(BIN);
        c.args(args)
            .env_clear()
            .env("DOCKER_SOCKET", &sock)
            .env("LISTEN_ADDR", "127.0.0.1")
            .env("PORT", port.to_string());
        for (k, v) in env {
            c.env(k, v);
        }
        let mut child = c
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap();
        let stdout = child.stdout.take().unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            for l in BufReader::new(stdout).lines() {
                if tx.send(l.unwrap_or_default()).is_err() {
                    return;
                }
            }
        });
        Proxy {
            child,
            port,
            lines: rx,
            _dir: dir,
        }
    }

    fn wait_line(&self, needle: &str) -> String {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            match self.lines.recv_timeout(left) {
                Ok(l) if l.contains(needle) => return l,
                Ok(_) => {}
                Err(_) => panic!("timeout waiting for {needle:?}"),
            }
        }
    }

    fn signal(&self, sig: i32) {
        unsafe {
            libc::kill(self.child.id() as i32, sig);
        }
    }

    fn wait_exit(&mut self) -> i32 {
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            if let Some(s) = self.child.try_wait().unwrap() {
                return s.code().unwrap_or(-1);
            }
            assert!(Instant::now() < deadline, "process did not exit");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn get(&self, path: &str) -> String {
        let mut s = std::net::TcpStream::connect(("127.0.0.1", self.port)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        write!(
            s,
            "GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"
        )
        .unwrap();
        let mut out = String::new();
        let _ = s.read_to_string(&mut out);
        out
    }
}

impl Drop for Proxy {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn serves_logs_and_shuts_down_on_sigterm() {
    let mut p = Proxy::start(&[("SYSTEM", "1"), ("CONTAINERS", "0")], &[]);
    let l = p.wait_line("msg=listening");
    let re = regex::Regex::new(&format!(
        r#"^time=\d{{4}}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{{3}}(Z|[+-]\d\d:\d\d) level=INFO msg=listening addr=127\.0\.0\.1:{} socket=\S+/d\.sock allow="\[EVENTS IMAGES INFO NETWORKS NODES PING SERVICES SYSTEM TASKS VERSION VOLUMES\]"$"#,
        p.port
    ))
    .unwrap();
    assert!(re.is_match(&l), "{l}");
    let r = p.get("/v1.47/containers/json");
    assert!(
        r.starts_with("HTTP/1.1 403 Forbidden")
            && r.contains("category CONTAINERS disabled (set CONTAINERS=1 to enable)"),
        "{r}"
    );
    let r = p.get("/info");
    assert!(
        r.starts_with("HTTP/1.1 200 OK") && r.ends_with("{\"ok\":true}\n"),
        "{r}"
    );
    p.wait_line("msg=denied method=GET path=/v1.47/containers/json status=403");
    p.wait_line("msg=proxied method=GET path=/info status=200 dur=");
    // keep an idle keep-alive connection open: it must not delay the shutdown
    let _idle = std::net::TcpStream::connect(("127.0.0.1", p.port)).unwrap();
    p.signal(libc::SIGTERM);
    p.wait_line("msg=\"shutting down\"");
    p.wait_line("msg=stopped");
    assert_eq!(p.wait_exit(), 0);
}

#[test]
fn sigint_also_stops_and_second_signal_is_ignored() {
    let mut p = Proxy::start(&[], &[]);
    p.wait_line("msg=listening");
    p.signal(libc::SIGINT);
    p.signal(libc::SIGTERM);
    p.wait_line("msg=stopped");
    assert_eq!(p.wait_exit(), 0);
}

#[test]
fn healthcheck_against_running_proxy() {
    let p = Proxy::start(&[], &[]);
    p.wait_line("msg=listening");
    let port = p.port.to_string();
    let (code, out, err) = run(
        &["--healthcheck"],
        &[("LISTEN_ADDR", "0.0.0.0"), ("PORT", &port)],
    );
    assert_eq!((code, out.as_str(), err.as_str()), (0, "", ""));
    let (code, ..) = run(
        &["--healthcheck", "--listen", "127.0.0.1", "--port", &port],
        &[],
    );
    assert_eq!(code, 0);
    let (code, ..) = run(
        &["--healthcheck"],
        &[("LISTEN_ADDR", ":".to_string().as_str()), ("PORT", &port)],
    );
    assert_eq!(code, 0, "wildcard host maps to 127.0.0.1");
    drop(p);
    // unhealthy: PING disabled -> 403
    let p = Proxy::start(&[("PING", "0")], &[]);
    p.wait_line("msg=listening");
    let port = p.port.to_string();
    let (code, _, err) = run(
        &["--healthcheck"],
        &[("LISTEN_ADDR", "127.0.0.1"), ("PORT", &port)],
    );
    assert_eq!(
        (code, err.as_str()),
        (1, "unhealthy status 403 Forbidden\n")
    );
}

#[test]
fn log_level_and_flags() {
    let p = Proxy::start(&[("LOG_LEVEL", "error")], &["--socket", "/other.sock"]);
    // INFO "listening" is filtered, so only the later error is visible; check via a request error
    std::thread::sleep(Duration::from_millis(300));
    let r = p.get("/info");
    assert!(
        r.starts_with("HTTP/1.1 502 Bad Gateway")
            && r.contains("dial unix /other.sock: connect: no such file or directory"),
        "{r}"
    );
    std::thread::sleep(Duration::from_millis(200));
    assert!(
        p.lines.try_recv().is_err(),
        "no INFO/WARN lines at LOG_LEVEL=error"
    );
    // invalid LOG_LEVEL silently means info
    let p = Proxy::start(&[("LOG_LEVEL", "nonsense")], &[]);
    p.wait_line("level=INFO msg=listening");
    let p = Proxy::start(
        &[("LOG_LEVEL", "debug")],
        &["--listen", "127.0.0.1:0", "--port", ""],
    );
    let _ = p;
}

#[test]
fn ipv6_dual_stack_wildcard() {
    let port = free_port().to_string();
    let mut c = Command::new(BIN);
    c.env_clear()
        .env("LISTEN_ADDR", ":")
        .env("PORT", &port)
        .env("DOCKER_SOCKET", "/nonexistent")
        .stdout(Stdio::piped());
    let mut child = c.spawn().unwrap();
    let mut r = BufReader::new(child.stdout.take().unwrap());
    let mut line = String::new();
    r.read_line(&mut line).unwrap();
    let _ = child.kill();
    let _ = child.wait();
    assert!(
        line.contains(&format!("addr=[::]:{port}"))
            || line.contains(&format!("addr=0.0.0.0:{port}")),
        "{line}"
    );
}
