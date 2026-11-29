//! Proxy configuration loaded from environment variables.

use std::collections::BTreeMap;
use std::time::Duration;

use crate::goregex::{self, Regex};
use crate::goutil::{self, go_quote};

pub const CONTAINERS: &str = "CONTAINERS";
pub const IMAGES: &str = "IMAGES";
pub const NETWORKS: &str = "NETWORKS";
pub const VOLUMES: &str = "VOLUMES";
pub const SERVICES: &str = "SERVICES";
pub const TASKS: &str = "TASKS";
pub const NODES: &str = "NODES";
pub const INFO: &str = "INFO";
pub const VERSION: &str = "VERSION";
pub const EVENTS: &str = "EVENTS";
pub const PING: &str = "PING";
pub const SWARM: &str = "SWARM";
pub const SECRETS: &str = "SECRETS";
pub const CONFIGS: &str = "CONFIGS";
pub const PLUGINS: &str = "PLUGINS";
pub const DISTRIBUTION: &str = "DISTRIBUTION";
pub const SYSTEM: &str = "SYSTEM";
pub const LOGS: &str = "LOGS";
pub const EXEC: &str = "EXEC";

/// Every category with its default state.
pub const DEFAULTS: [(&str, bool); 19] = [
    (CONTAINERS, true),
    (IMAGES, true),
    (NETWORKS, true),
    (VOLUMES, true),
    (SERVICES, true),
    (TASKS, true),
    (NODES, true),
    (INFO, true),
    (VERSION, true),
    (EVENTS, true),
    (PING, true),
    (SWARM, false),
    (SECRETS, false),
    (CONFIGS, false),
    (PLUGINS, false),
    (DISTRIBUTION, false),
    (SYSTEM, false),
    (LOGS, false),
    (EXEC, false),
];

/// The full runtime configuration.
#[derive(Debug, Clone)]
pub struct Config {
    /// PORT env; replaces the port of `listen_addr`.
    pub port: String,
    pub listen_addr: String,
    pub socket: String,
    pub allow: BTreeMap<String, bool>,

    pub redact_labels: bool,
    pub redact_label_keys: Vec<Regex>,
    pub redact_patterns: Vec<Regex>,

    pub max_body: i64,
    pub request_timeout: Duration,
    pub log_level: String,

    pub max_concurrent: usize,
    /// STREAM_TIMEOUT: max lifetime of log/event streams.
    pub stream_timeout: Duration,
    /// DIAL_TIMEOUT: connect to the docker socket.
    pub dial_timeout: Duration,
}

/// Returns the address to listen on. A non-empty port (from `--port` or the
/// PORT env) replaces the port of `listen`; the host part is kept.
pub fn resolve_listen(listen: &str, port: &str) -> Result<String, String> {
    if port.is_empty() {
        return Ok(listen.to_string());
    }
    let n = goutil::parse_int(port).filter(|n| (1..=65535).contains(n));
    if n.is_none() {
        return Err(format!("invalid port {}", go_quote(port.as_bytes())));
    }
    let host = match goutil::split_host_port(listen) {
        Ok((h, _)) => h,
        Err(_) if listen.contains(':') => {
            return Err(format!(
                "invalid listen address {}",
                go_quote(listen.as_bytes())
            ));
        }
        Err(_) => listen.to_string(),
    };
    Ok(goutil::join_host_port(&host, port))
}

fn or(v: String, d: &str) -> String {
    if v.is_empty() {
        d.to_string()
    } else {
        v
    }
}

/// Reads configuration using `getenv` (the process environment in production).
pub fn load(getenv: &dyn Fn(&str) -> String) -> Result<Config, String> {
    let mut c = Config {
        port: getenv("PORT"),
        listen_addr: or(getenv("LISTEN_ADDR"), ":2375"),
        // SOCKET_PATH: tecnativa alias
        socket: or(
            getenv("DOCKER_SOCKET"),
            &or(getenv("SOCKET_PATH"), "/var/run/docker.sock"),
        ),
        allow: BTreeMap::new(),
        redact_labels: false,
        redact_label_keys: Vec::new(),
        redact_patterns: Vec::new(),
        max_body: 64 << 20,
        request_timeout: Duration::from_secs(60),
        log_level: or(getenv("LOG_LEVEL"), "info"),
        max_concurrent: 256,
        stream_timeout: Duration::from_secs(24 * 3600),
        dial_timeout: Duration::from_secs(5),
    };
    for (k, def) in DEFAULTS {
        let v = bool_env(getenv, k, def)?;
        c.allow.insert(k.to_string(), v);
    }
    c.redact_labels = bool_env(getenv, "REDACT_LABELS", false)?;
    c.redact_label_keys = regex_list("REDACT_LABEL_KEYS", &getenv("REDACT_LABEL_KEYS"))?;
    c.redact_patterns = regex_list("REDACT_PATTERNS", &getenv("REDACT_PATTERNS"))?;
    let invalid = |k: &str, s: &str| format!("{k}: invalid {}", go_quote(s.as_bytes()));
    let s = getenv("MAX_BODY_BYTES");
    if !s.is_empty() {
        match goutil::parse_int(&s) {
            Some(n) if n > 0 => c.max_body = n,
            _ => return Err(invalid("MAX_BODY_BYTES", &s)),
        }
    }
    let s = getenv("REQUEST_TIMEOUT");
    if !s.is_empty() {
        c.request_timeout =
            goutil::parse_positive_duration(&s).ok_or_else(|| invalid("REQUEST_TIMEOUT", &s))?;
    }
    let s = getenv("MAX_CONCURRENT_REQUESTS");
    if !s.is_empty() {
        match goutil::parse_int(&s) {
            Some(n) if n > 0 => c.max_concurrent = usize::try_from(n).unwrap_or(usize::MAX),
            _ => return Err(invalid("MAX_CONCURRENT_REQUESTS", &s)),
        }
    }
    let s = getenv("STREAM_TIMEOUT");
    if !s.is_empty() {
        c.stream_timeout =
            goutil::parse_positive_duration(&s).ok_or_else(|| invalid("STREAM_TIMEOUT", &s))?;
    }
    let s = getenv("DIAL_TIMEOUT");
    if !s.is_empty() {
        c.dial_timeout =
            goutil::parse_positive_duration(&s).ok_or_else(|| invalid("DIAL_TIMEOUT", &s))?;
    }
    Ok(c)
}

/// Loads the configuration from the process environment. Like Go's
/// `os.Getenv`, values that are not valid unicode are read lossily.
pub fn from_os() -> Result<Config, String> {
    load(&|k| {
        std::env::var_os(k)
            .map(|v| v.to_string_lossy().into_owned())
            .unwrap_or_default()
    })
}

fn bool_env(getenv: &dyn Fn(&str) -> String, k: &str, def: bool) -> Result<bool, String> {
    let v = getenv(k).to_lowercase();
    let v = v.trim();
    match v {
        "" => Ok(def),
        "1" | "true" | "yes" | "on" => Ok(true),
        "0" | "false" | "no" | "off" => Ok(false),
        _ => Err(format!("{k}: invalid boolean {}", go_quote(v.as_bytes()))),
    }
}

/// Splits on newlines or ";;" and compiles each entry.
fn regex_list(name: &str, s: &str) -> Result<Vec<Regex>, String> {
    let mut out = Vec::new();
    for part in s.replace(";;", "\n").split('\n') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        out.push(goregex::compile(part).map_err(|e| format!("{name}: {e}"))?);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn env(m: &[(&str, &str)]) -> impl Fn(&str) -> String {
        let m: HashMap<String, String> = m
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        move |k| m.get(k).cloned().unwrap_or_default()
    }

    fn allow(c: &Config, k: &str) -> bool {
        c.allow[k]
    }

    #[test]
    fn defaults_and_overrides() {
        let c = load(&env(&[])).unwrap();
        assert!(
            c.listen_addr == ":2375"
                && c.socket == "/var/run/docker.sock"
                && allow(&c, CONTAINERS)
                && !allow(&c, SECRETS)
                && !allow(&c, LOGS),
            "{c:?}"
        );
        let c = load(&env(&[
            ("CONTAINERS", "0"),
            ("LOGS", "true"),
            ("REDACT_PATTERNS", r"a+;;b\d"),
            ("REDACT_LABELS", "1"),
        ]))
        .unwrap();
        assert!(
            !allow(&c, CONTAINERS)
                && allow(&c, LOGS)
                && c.redact_patterns.len() == 2
                && c.redact_labels,
            "{c:?}"
        );
    }

    #[test]
    fn invalid() {
        for m in [
            ("INFO", "maybe"),
            ("REDACT_PATTERNS", "("),
            ("MAX_BODY_BYTES", "x"),
            ("REQUEST_TIMEOUT", "-1s"),
            ("MAX_CONCURRENT_REQUESTS", "0"),
            ("STREAM_TIMEOUT", "x"),
            ("DIAL_TIMEOUT", "0s"),
        ] {
            assert!(load(&env(&[m])).is_err(), "expected error for {m:?}");
        }
    }

    #[test]
    fn resolve_listen_table() {
        for (l, p, want) in [
            (":2375", "", ":2375"),
            (":2375", "8080", ":8080"),
            ("127.0.0.1:2375", "8080", "127.0.0.1:8080"),
            ("[::1]:2375", "9", "[::1]:9"),
            ("localhost", "80", "localhost:80"),
        ] {
            assert_eq!(resolve_listen(l, p).as_deref(), Ok(want), "{l} {p}");
        }
        for p in ["x", "0", "70000"] {
            assert!(
                resolve_listen(":2375", p).is_err(),
                "port {p:?} should fail"
            );
        }
        assert!(
            resolve_listen("a:b:c", "80").is_err(),
            "bad listen should fail"
        );
        let c = load(&env(&[("PORT", "8081")])).unwrap();
        assert_eq!(c.port, "8081");
    }

    #[test]
    fn socket_path_alias() {
        let c = load(&env(&[("SOCKET_PATH", "/a.sock")])).unwrap();
        assert_eq!(c.socket, "/a.sock");
        let c = load(&env(&[
            ("SOCKET_PATH", "/a.sock"),
            ("DOCKER_SOCKET", "/b.sock"),
        ]))
        .unwrap();
        assert_eq!(c.socket, "/b.sock");
    }

    #[test]
    fn limits() {
        let c = load(&env(&[])).unwrap();
        assert!(
            c.max_concurrent == 256 && !c.stream_timeout.is_zero() && !c.dial_timeout.is_zero()
        );
        let c = load(&env(&[
            ("MAX_CONCURRENT_REQUESTS", "5"),
            ("STREAM_TIMEOUT", "2h"),
            ("DIAL_TIMEOUT", "1s"),
        ]))
        .unwrap();
        assert!(
            c.max_concurrent == 5
                && c.stream_timeout.as_secs() == 7200
                && c.dial_timeout.as_secs() == 1
        );
    }

    #[test]
    fn error_messages_and_quirks() {
        assert_eq!(
            load(&env(&[("INFO", " Maybe ")])).unwrap_err(),
            "INFO: invalid boolean \"maybe\""
        );
        assert_eq!(
            load(&env(&[("MAX_BODY_BYTES", "-5")])).unwrap_err(),
            "MAX_BODY_BYTES: invalid \"-5\""
        );
        assert_eq!(
            load(&env(&[("REQUEST_TIMEOUT", "5")])).unwrap_err(),
            "REQUEST_TIMEOUT: invalid \"5\""
        );
        assert_eq!(
            load(&env(&[("STREAM_TIMEOUT", "0")])).unwrap_err(),
            "STREAM_TIMEOUT: invalid \"0\""
        );
        assert_eq!(
            load(&env(&[("DIAL_TIMEOUT", "1h30m")]))
                .unwrap()
                .dial_timeout
                .as_secs(),
            5400
        );
        assert_eq!(load(&env(&[("MAX_BODY_BYTES", "+5")])).unwrap().max_body, 5);
        assert_eq!(
            load(&env(&[("EXEC", " YES ")])).map(|c| c.allow["EXEC"]),
            Ok(true)
        );
        assert_eq!(
            load(&env(&[("MAX_CONCURRENT_REQUESTS", "x")])).unwrap_err(),
            "MAX_CONCURRENT_REQUESTS: invalid \"x\""
        );
        assert!(load(&env(&[("REDACT_LABEL_KEYS", "(")]))
            .unwrap_err()
            .starts_with("REDACT_LABEL_KEYS: "));
        // Go joins the raw port text, so "+80" is kept verbatim
        assert_eq!(resolve_listen(":2375", "+80").as_deref(), Ok(":+80"));
        assert_eq!(
            resolve_listen("[::1]:2375", "x").unwrap_err(),
            "invalid port \"x\""
        );
        assert_eq!(
            resolve_listen("a:b:c", "80").unwrap_err(),
            "invalid listen address \"a:b:c\""
        );
        assert_eq!(
            load(&env(&[("REDACT_PATTERNS", " a ;;\n\n ;; b ")]))
                .unwrap()
                .redact_patterns
                .len(),
            2
        );
        let c = load(&env(&[("DOCKER_SOCKET", ""), ("SOCKET_PATH", "/x")])).unwrap();
        assert_eq!(c.socket, "/x");
    }
}
