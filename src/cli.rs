//! Command line handling: Go `flag` compatible parsing, usage text,
//! `--healthcheck` and the process entry point.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio_util::sync::CancellationToken;

use crate::config::{self, Config};
use crate::goutil::{go_quote, join_host_port, os_error_text, split_host_port};
use crate::logger::{Logger, V};

/// Parsed command line flags.
#[derive(Debug, Clone, PartialEq)]
pub struct Flags {
    pub listen: String,
    pub port: String,
    pub socket: String,
    pub healthcheck: bool,
}

/// Result of parsing the command line.
#[derive(Debug, PartialEq)]
pub enum Parsed {
    Flags(Flags),
    /// `-h` / `-help`: usage was requested (exit 0).
    Help,
    /// A parse error: message to print before the usage (exit 2).
    Error(String),
}

/// Go's `flag.PrintDefaults` output for the four flags.
pub fn usage(argv0: &str, d: &Flags) -> String {
    let mut s = format!("Usage of {argv0}:\n");
    s.push_str("  -healthcheck\n    \tHEAD /_ping on the local listener and exit 0/1\n");
    let mut str_flag = |name: &str, usage: &str, def: &str| {
        s.push_str(&format!("  -{name} string\n    \t{usage}"));
        if !def.is_empty() {
            s.push_str(&format!(" (default {})", go_quote(def.as_bytes())));
        }
        s.push('\n');
    };
    str_flag("listen", "listen address (env LISTEN_ADDR)", &d.listen);
    str_flag(
        "port",
        "listen port, replaces the port of --listen (env PORT)",
        &d.port,
    );
    str_flag(
        "socket",
        "docker socket path (env DOCKER_SOCKET)",
        &d.socket,
    );
    s
}

fn parse_bool(s: &str) -> Option<bool> {
    match s {
        "1" | "t" | "T" | "TRUE" | "true" | "True" => Some(true),
        "0" | "f" | "F" | "FALSE" | "false" | "False" => Some(false),
        _ => None,
    }
}

/// Parses `args` (without argv0) like Go's `flag.CommandLine.Parse`.
pub fn parse_flags(args: &[String], defaults: &Flags) -> Parsed {
    let mut f = defaults.clone();
    f.healthcheck = false;
    let mut i = 0;
    while i < args.len() {
        let s = &args[i];
        if s.len() < 2 || !s.starts_with('-') {
            break;
        }
        let mut minuses = 1;
        if s.as_bytes()[1] == b'-' {
            minuses += 1;
            if s.len() == 2 {
                break; // "--" terminates the flags
            }
        }
        let mut name = &s[minuses..];
        if name.is_empty() || name.starts_with('-') || name.starts_with('=') {
            return Parsed::Error(format!("bad flag syntax: {s}"));
        }
        i += 1;
        let mut value: Option<&str> = None;
        if let Some(eq) = name
            .char_indices()
            .skip(1)
            .find(|(_, c)| *c == '=')
            .map(|(i, _)| i)
        {
            value = Some(&name[eq + 1..]);
            name = &name[..eq];
        }
        match name {
            "healthcheck" => match value {
                Some(v) => match parse_bool(v) {
                    Some(b) => f.healthcheck = b,
                    None => {
                        return Parsed::Error(format!(
                            "invalid boolean value {} for -{name}: parse error",
                            go_quote(v.as_bytes())
                        ))
                    }
                },
                None => f.healthcheck = true,
            },
            "listen" | "port" | "socket" => {
                let v = match value {
                    Some(v) => v.to_string(),
                    None if i < args.len() => {
                        i += 1;
                        args[i - 1].clone()
                    }
                    None => return Parsed::Error(format!("flag needs an argument: -{name}")),
                };
                match name {
                    "listen" => f.listen = v,
                    "port" => f.port = v,
                    _ => f.socket = v,
                }
            }
            "help" | "h" => return Parsed::Help,
            _ => return Parsed::Error(format!("flag provided but not defined: -{name}")),
        }
    }
    Parsed::Flags(f)
}

/// The `--healthcheck` implementation: `HEAD /_ping` on the local listener.
pub fn healthcheck(addr: &str) -> i32 {
    let Ok((mut host, port)) = split_host_port(addr) else {
        return 1;
    };
    if host.is_empty() || host == "0.0.0.0" || host == "::" {
        host = "127.0.0.1".into();
    }
    let hp = join_host_port(&host, &port);
    let url = format!("http://{hp}/_ping");
    let deadline = Instant::now() + Duration::from_secs(3);
    let remaining = || {
        deadline
            .saturating_duration_since(Instant::now())
            .max(Duration::from_millis(1))
    };
    let fail = |msg: String| {
        eprintln!("Head {}: {msg}", go_quote(url.as_bytes()));
        1
    };
    let addrs: Vec<SocketAddr> = match hp.to_socket_addrs() {
        Ok(a) => a.collect(),
        Err(_) => return fail(format!("dial tcp: lookup {host}: no such host")),
    };
    let mut stream = None;
    let mut last = String::new();
    for a in &addrs {
        match TcpStream::connect_timeout(a, remaining()) {
            Ok(s) => {
                stream = Some(s);
                break;
            }
            Err(e) => last = format!("dial tcp {a}: connect: {}", os_error_text(&e)),
        }
    }
    let Some(mut s) = stream else {
        return fail(last);
    };
    let _ = s.set_write_timeout(Some(remaining()));
    let req = format!("HEAD /_ping HTTP/1.1\r\nHost: {hp}\r\nUser-Agent: Go-http-client/1.1\r\nAccept-Encoding: gzip\r\n\r\n");
    if let Err(e) = s.write_all(req.as_bytes()) {
        return fail(os_error_text(&e));
    }
    let mut buf = Vec::new();
    let mut tmp = [0u8; 1024];
    loop {
        if buf.windows(2).any(|w| w == b"\r\n") {
            break;
        }
        let _ = s.set_read_timeout(Some(remaining()));
        match s.read(&mut tmp) {
            Ok(0) => return fail("EOF".into()),
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                return fail(
                    "context deadline exceeded (Client.Timeout exceeded while awaiting headers)"
                        .into(),
                );
            }
            Err(e) => return fail(os_error_text(&e)),
        }
    }
    let line_end = buf
        .windows(2)
        .position(|w| w == b"\r\n")
        .unwrap_or(buf.len());
    let line = String::from_utf8_lossy(&buf[..line_end]).into_owned();
    let status = line.split_once(' ').map_or("", |(_, r)| r);
    let code: u16 = status
        .split(' ')
        .next()
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
    if code != 200 {
        eprintln!("unhealthy status {status}");
        return 1;
    }
    0
}

fn enabled(c: &Config) -> String {
    let mut v: Vec<&str> = c
        .allow
        .iter()
        .filter(|(_, &on)| on)
        .map(|(k, _)| k.as_str())
        .collect();
    v.sort_unstable();
    format!("[{}]", v.join(" "))
}

/// The process entry point; returns the exit code.
pub fn run_main(args: Vec<String>) -> i32 {
    let argv0 = args
        .first()
        .cloned()
        .unwrap_or_else(|| "docker-socket-secure-proxy".into());
    let mut cfg = match config::from_os() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("config error: {e}");
            return 2;
        }
    };
    let defaults = Flags {
        listen: cfg.listen_addr.clone(),
        port: cfg.port.clone(),
        socket: cfg.socket.clone(),
        healthcheck: false,
    };
    let flags = match parse_flags(args.get(1..).unwrap_or(&[]), &defaults) {
        Parsed::Flags(f) => f,
        Parsed::Help => {
            eprint!("{}", usage(&argv0, &defaults));
            return 0;
        }
        Parsed::Error(m) => {
            eprintln!("{m}");
            eprint!("{}", usage(&argv0, &defaults));
            return 2;
        }
    };
    cfg.socket = flags.socket.clone();
    cfg.listen_addr = match config::resolve_listen(&flags.listen, &flags.port) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("config error: {e}");
            return 2;
        }
    };
    if flags.healthcheck {
        return healthcheck(&cfg.listen_addr);
    }
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(e) => {
            eprintln!("cannot start runtime: {e}");
            return 1;
        }
    };
    rt.block_on(serve_main(cfg))
}

async fn serve_main(cfg: Config) -> i32 {
    use tokio::signal::unix::{signal, SignalKind};
    let log = Logger::stdout(&cfg.log_level);
    let token = CancellationToken::new();
    if let (Ok(mut term), Ok(mut int)) = (
        signal(SignalKind::terminate()),
        signal(SignalKind::interrupt()),
    ) {
        let t = token.clone();
        tokio::spawn(async move {
            tokio::select! {
                _ = term.recv() => {}
                _ = int.recv() => {}
            }
            t.cancel();
            // keep the handlers installed: further signals are ignored
            std::future::pending::<()>().await;
        });
    }
    let ln = match crate::server::listen(&cfg.listen_addr) {
        Ok(l) => l,
        Err(e) => {
            log.error("listen failed", &[("err", V::S(&e))]);
            return 1;
        }
    };
    let addr = ln
        .local_addr()
        .map(|a| a.to_string())
        .unwrap_or_else(|_| cfg.listen_addr.clone());
    log.info(
        "listening",
        &[
            ("addr", V::S(&addr)),
            ("socket", V::S(&cfg.socket)),
            ("allow", V::S(&enabled(&cfg))),
        ],
    );
    let handler = crate::proxy::Handler::new(Arc::new(cfg), log.clone(), token.clone());
    match crate::server::serve(ln, handler, token, &log).await {
        Ok(()) => {
            log.info("stopped", &[]);
            0
        }
        Err(e) => {
            log.error("serve failed", &[("err", V::S(&e))]);
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d() -> Flags {
        Flags {
            listen: ":2375".into(),
            port: String::new(),
            socket: "/var/run/docker.sock".into(),
            healthcheck: false,
        }
    }

    fn p(a: &[&str]) -> Parsed {
        parse_flags(&a.iter().map(|s| s.to_string()).collect::<Vec<_>>(), &d())
    }

    #[test]
    fn flags() {
        let Parsed::Flags(f) = p(&[
            "--listen",
            "1.2.3.4:5",
            "-port=80",
            "--socket=/x",
            "-healthcheck",
        ]) else {
            panic!()
        };
        assert_eq!(
            (
                f.listen.as_str(),
                f.port.as_str(),
                f.socket.as_str(),
                f.healthcheck
            ),
            ("1.2.3.4:5", "80", "/x", true)
        );
        let Parsed::Flags(f) = p(&["--healthcheck=false"]) else {
            panic!()
        };
        assert!(!f.healthcheck);
        let Parsed::Flags(f) = p(&["pos", "--listen", "x"]) else {
            panic!()
        };
        assert_eq!(f.listen, ":2375", "parsing stops at the first non-flag");
        let Parsed::Flags(f) = p(&["--", "--listen", "x"]) else {
            panic!()
        };
        assert_eq!(f.listen, ":2375");
        let Parsed::Flags(f) = p(&["--listen="]) else {
            panic!()
        };
        assert_eq!(f.listen, "");
        assert_eq!(p(&["-h"]), Parsed::Help);
        assert_eq!(p(&["--help"]), Parsed::Help);
        assert_eq!(
            p(&["-bogus"]),
            Parsed::Error("flag provided but not defined: -bogus".into())
        );
        assert_eq!(
            p(&["--listen"]),
            Parsed::Error("flag needs an argument: -listen".into())
        );
        assert_eq!(p(&["---x"]), Parsed::Error("bad flag syntax: ---x".into()));
        assert_eq!(p(&["-=x"]), Parsed::Error("bad flag syntax: -=x".into()));
        assert_eq!(
            p(&["-healthcheck=maybe"]),
            Parsed::Error("invalid boolean value \"maybe\" for -healthcheck: parse error".into())
        );
        assert!(matches!(p(&["-"]), Parsed::Flags(_)));
    }

    #[test]
    fn usage_text() {
        let want = "Usage of prog:
  -healthcheck
    \tHEAD /_ping on the local listener and exit 0/1
  -listen string
    \tlisten address (env LISTEN_ADDR) (default \":2375\")
  -port string
    \tlisten port, replaces the port of --listen (env PORT)
  -socket string
    \tdocker socket path (env DOCKER_SOCKET) (default \"/var/run/docker.sock\")
";
        assert_eq!(usage("prog", &d()), want);
    }
}
