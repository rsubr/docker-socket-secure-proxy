//! Decides whether a request may be forwarded to the Docker daemon.
//!
//! The rule order mirrors the Go switch statements one to one, which is why a
//! few lint exceptions below keep identical branches separate.
#![allow(clippy::if_same_then_else, clippy::collapsible_match)]

use std::collections::BTreeMap;

use http::HeaderMap;

use crate::config as cat;
use crate::goutil::path_clean;

/// The parts of a request the policy looks at. `path` is the *decoded* URL
/// path (Go's `r.URL.Path`).
pub struct Request<'a> {
    pub method: &'a str,
    pub path: &'a [u8],
    pub headers: &'a HeaderMap,
    /// Declared Content-Length (-1 when unknown, like Go).
    pub content_length: i64,
    /// Any Transfer-Encoding present (e.g. chunked).
    pub has_transfer_encoding: bool,
}

/// The verdict for one request.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Decision {
    pub allow: bool,
    /// HTTP status when denied.
    pub status: u16,
    /// Human readable reason (also logged).
    pub reason: String,
    /// Normalised path to forward (version prefix kept).
    pub path: Vec<u8>,
    /// Category that allowed the request.
    pub cat: &'static str,
    /// Response is a long-lived JSON stream.
    pub stream: bool,
    /// Response is non-JSON and passes unmodified (logs).
    pub raw: bool,
    /// Plain-text ping response is acceptable.
    pub ping: bool,
}

/// Evaluates requests against the enabled categories.
#[derive(Debug, Clone)]
pub struct Policy {
    allow: BTreeMap<String, bool>,
}

fn deny(status: u16, reason: impl Into<String>) -> Decision {
    Decision {
        status,
        reason: reason.into(),
        ..Default::default()
    }
}

fn ok(cat: &'static str) -> Decision {
    Decision {
        allow: true,
        cat,
        ..Default::default()
    }
}

fn blocked(reason: &str) -> Decision {
    deny(403, reason)
}

/// Length of the `^/v[0-9]+(\.[0-9]+)*(/|$)` match on `clean` (0 = none).
fn version_prefix_len(clean: &[u8]) -> usize {
    if !clean.starts_with(b"/v") {
        return 0;
    }
    let mut i = 2;
    let digits = |i: &mut usize| {
        let s = *i;
        while *i < clean.len() && clean[*i].is_ascii_digit() {
            *i += 1;
        }
        *i > s
    };
    if !digits(&mut i) {
        return 0;
    }
    while i < clean.len() && clean[i] == b'.' {
        let mut j = i + 1;
        if !digits(&mut j) {
            break;
        }
        i = j;
    }
    if i == clean.len() {
        i
    } else if clean[i] == b'/' {
        i + 1
    } else {
        0
    }
}

impl Policy {
    pub fn new(allow: BTreeMap<String, bool>) -> Self {
        Policy { allow }
    }

    pub fn from_config(c: &crate::config::Config) -> Self {
        Self::new(c.allow.clone())
    }

    /// Evaluates method, URL path and relevant headers.
    pub fn decide(&self, r: &Request) -> Decision {
        if r.method != "GET" && r.method != "HEAD" {
            return deny(
                405,
                format!("method {} not allowed (read-only proxy)", r.method),
            );
        }
        if is_upgrade(r.headers) {
            return deny(403, "connection upgrade/hijack not allowed");
        }
        if r.content_length > 0 || r.has_transfer_encoding {
            return deny(400, "request body not allowed");
        }
        let raw = r.path;
        if raw.is_empty() || raw[0] != b'/' || raw.iter().any(|&b| b == 0 || b == b'\\') {
            return deny(400, "invalid path");
        }
        let clean = path_clean(raw);
        let mut rest: &[u8] = &clean;
        let m = version_prefix_len(&clean);
        if m > 0 {
            let keep = if clean[m - 1] == b'/' { m - 1 } else { m };
            rest = &clean[keep..];
            if rest.is_empty() {
                rest = b"/";
            }
        }
        let trimmed = trim_slashes(rest);
        let segs: Vec<&[u8]> = trimmed.split(|&b| b == b'/').collect();
        if segs.len() == 1 && segs[0].is_empty() {
            return deny(403, "path not allowed");
        }
        let mut d = classify(&segs);
        d.path = clean;
        if d.reason.is_empty() && !d.allow {
            d.reason = "path not allowed".into();
        }
        if d.status == 0 && !d.allow {
            d.status = 403;
        }
        if d.allow && !self.allow.get(d.cat).copied().unwrap_or(false) {
            return deny(
                403,
                format!("category {0} disabled (set {0}=1 to enable)", d.cat),
            );
        }
        d
    }
}

fn trim_slashes(s: &[u8]) -> &[u8] {
    let mut a = 0;
    let mut b = s.len();
    while a < b && s[a] == b'/' {
        a += 1;
    }
    while b > a && s[b - 1] == b'/' {
        b -= 1;
    }
    &s[a..b]
}

fn is_upgrade(h: &HeaderMap) -> bool {
    if let Some(v) = h.get("upgrade") {
        if !v.as_bytes().is_empty() {
            return true;
        }
    }
    for v in h.get_all("connection") {
        for t in v.as_bytes().split(|&b| b == b',') {
            if trim_ascii_ws(t).eq_ignore_ascii_case(b"upgrade") {
                return true;
            }
        }
    }
    false
}

fn trim_ascii_ws(mut s: &[u8]) -> &[u8] {
    while let [first, rest @ ..] = s {
        if first.is_ascii_whitespace() {
            s = rest;
        } else {
            break;
        }
    }
    while let [rest @ .., last] = s {
        if last.is_ascii_whitespace() {
            s = rest;
        } else {
            break;
        }
    }
    s
}

/// Maps path segments (version prefix removed) to a category.
fn classify(s: &[&[u8]]) -> Decision {
    let n = s.len();
    let last = s[n - 1];
    match s[0] {
        b"_ping" => {
            if n == 1 {
                let mut d = ok(cat::PING);
                d.ping = true;
                return d;
            }
        }
        b"version" => {
            if n == 1 {
                return ok(cat::VERSION);
            }
        }
        b"info" => {
            if n == 1 {
                return ok(cat::INFO);
            }
        }
        b"events" => {
            if n == 1 {
                let mut d = ok(cat::EVENTS);
                d.stream = true;
                return d;
            }
        }
        b"system" => {
            if n == 2 && s[1] == b"df" {
                return ok(cat::SYSTEM);
            }
        }
        b"containers" => {
            if n == 2 && s[1] == b"json" {
                return ok(cat::CONTAINERS);
            } else if n == 3 && (last == b"json" || last == b"changes") {
                return ok(cat::CONTAINERS);
            } else if n == 3 && last == b"stats" {
                let mut d = ok(cat::CONTAINERS);
                d.stream = true;
                return d;
            } else if n == 3 && last == b"logs" {
                let mut d = ok(cat::LOGS);
                d.raw = true;
                return d;
            } else if n == 3 && last == b"top" {
                return blocked("container top exposes process command lines");
            } else if n >= 3 && (last == b"archive" || last == b"export") {
                return blocked("file/filesystem export blocked");
            } else if n >= 3 && (last.starts_with(b"attach") || last == b"ws") {
                return blocked("attach blocked");
            }
        }
        b"images" => {
            if n == 2 && s[1] == b"json" {
                return ok(cat::IMAGES);
            } else if (n == 2 && s[1] == b"get") || (n >= 3 && last == b"get") {
                return blocked("image export blocked");
            } else if n == 2 && s[1] == b"search" {
                return blocked("image search blocked");
            } else if n >= 3 && (last == b"json" || last == b"history") {
                return ok(cat::IMAGES); // name may contain slashes
            }
        }
        b"networks" => {
            if n <= 2 {
                return ok(cat::NETWORKS);
            }
        }
        b"volumes" => {
            if n <= 2 {
                return ok(cat::VOLUMES);
            }
        }
        b"services" => return list_inspect_logs(n, last, cat::SERVICES),
        b"tasks" => return list_inspect_logs(n, last, cat::TASKS),
        b"nodes" => {
            if n <= 2 {
                return ok(cat::NODES);
            }
        }
        b"swarm" => {
            if n == 1 {
                return ok(cat::SWARM);
            }
            if n == 2 && last == b"unlockkey" {
                return blocked("swarm unlock key blocked");
            }
        }
        b"secrets" => {
            if n <= 2 {
                return ok(cat::SECRETS);
            }
        }
        b"configs" => {
            if n <= 2 {
                return ok(cat::CONFIGS);
            }
        }
        b"plugins" => {
            if n == 1 {
                return ok(cat::PLUGINS);
            } else if n == 2 && last == b"privileges" {
                return blocked("plugin privileges lookup blocked");
            } else if n >= 3 && last == b"json" {
                return ok(cat::PLUGINS);
            }
        }
        b"distribution" => {
            if n >= 3 && last == b"json" {
                return ok(cat::DISTRIBUTION);
            }
        }
        b"exec" => {
            if n == 3 && last == b"json" {
                return ok(cat::EXEC);
            }
        }
        _ => {}
    }
    blocked("path not allowed")
}

fn list_inspect_logs(n: usize, last: &[u8], category: &'static str) -> Decision {
    if n <= 2 {
        ok(category)
    } else if n == 3 && last == b"logs" {
        let mut d = ok(cat::LOGS);
        d.raw = true;
        d
    } else {
        blocked("path not allowed")
    }
}

/// Test/helper: splits a request target like `httptest.NewRequest` (decoded
/// path, query dropped).
pub fn decode_target(target: &str) -> Vec<u8> {
    let p = target.split('?').next().unwrap_or("");
    crate::goutil::path_unescape(p.as_bytes()).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config;
    use http::HeaderValue;
    use std::collections::HashMap;

    fn decide(env: &[(&str, &str)], method: &str, target: &str) -> Decision {
        let m: HashMap<String, String> = env
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        let c = config::load(&|k| m.get(k).cloned().unwrap_or_default()).unwrap();
        let path = decode_target(target);
        let h = HeaderMap::new();
        Policy::from_config(&c).decide(&Request {
            method,
            path: &path,
            headers: &h,
            content_length: 0,
            has_transfer_encoding: false,
        })
    }

    const LOGS: &[(&str, &str)] = &[("LOGS", "1")];
    const ALL: &[(&str, &str)] = &[
        ("SWARM", "1"),
        ("SECRETS", "1"),
        ("CONFIGS", "1"),
        ("PLUGINS", "1"),
        ("SYSTEM", "1"),
        ("DISTRIBUTION", "1"),
        ("EXEC", "1"),
        ("LOGS", "1"),
    ];
    const NONE: &[(&str, &str)] = &[];

    #[test]
    fn matrix() {
        type Case<'a> = (&'a [(&'a str, &'a str)], &'a str, &'a str, bool);
        let cases: Vec<Case> = vec![
            (NONE, "GET", "/_ping", true),
            (NONE, "HEAD", "/_ping", true),
            (NONE, "GET", "/v1.47/containers/json?all=1", true),
            (NONE, "GET", "/containers/abc/json", true),
            (NONE, "GET", "/v1.47/containers/abc/stats", true),
            (NONE, "GET", "/events?filters=%7B%7D", true),
            (NONE, "GET", "/version", true),
            (NONE, "GET", "/v1.47/info", true),
            (NONE, "GET", "/networks", true),
            (NONE, "GET", "/networks/bridge", true),
            (NONE, "GET", "/volumes", true),
            (NONE, "GET", "/services", true),
            (NONE, "GET", "/tasks", true),
            (NONE, "GET", "/nodes", true),
            (NONE, "GET", "/images/json", true),
            (NONE, "GET", "/images/docker.io/library/alpine/json", true),
            (NONE, "GET", "/images/alpine/history", true),
            // writes
            (NONE, "POST", "/containers/create", false),
            (NONE, "POST", "/containers/abc/start", false),
            (NONE, "DELETE", "/containers/abc", false),
            (NONE, "PUT", "/containers/abc/archive", false),
            (NONE, "POST", "/_ping", false),
            (NONE, "POST", "/exec/abc/start", false),
            (NONE, "POST", "/images/create", false),
            // dangerous GETs
            (ALL, "GET", "/containers/abc/archive", false),
            (ALL, "HEAD", "/containers/abc/archive", false),
            (ALL, "GET", "/containers/abc/export", false),
            (ALL, "GET", "/containers/abc/attach/ws", false),
            (ALL, "GET", "/containers/abc/top", false),
            (ALL, "GET", "/images/get", false),
            (ALL, "GET", "/images/alpine/get", false),
            (ALL, "GET", "/images/search", false),
            (ALL, "GET", "/swarm/unlockkey", false),
            (ALL, "GET", "/plugins/privileges", false),
            (ALL, "GET", "/session", false),
            // traversal / odd paths
            (NONE, "GET", "/containers/json/../abc/archive", false),
            (
                NONE,
                "GET",
                "/v1.47/containers/abc/../../../images/get",
                false,
            ),
            (NONE, "GET", "//containers//abc//archive", false),
            (NONE, "GET", "/", false),
            (NONE, "GET", "/unknown", false),
            // category toggles
            (NONE, "GET", "/containers/abc/logs", false),
            (LOGS, "GET", "/containers/abc/logs", true),
            (LOGS, "GET", "/services/x/logs", true),
            (NONE, "GET", "/swarm", false),
            (NONE, "GET", "/secrets", false),
            (NONE, "GET", "/configs/x", false),
            (NONE, "GET", "/system/df", false),
            (ALL, "GET", "/swarm", true),
            (ALL, "GET", "/secrets/x", true),
            (ALL, "GET", "/configs", true),
            (ALL, "GET", "/system/df", true),
            (ALL, "GET", "/plugins/foo/bar/json", true),
            (ALL, "GET", "/distribution/alpine/json", true),
            (&[("CONTAINERS", "0")], "GET", "/containers/json", false),
            (&[("PING", "0")], "GET", "/_ping", false),
        ];
        for (env, method, path, allow) in cases {
            let d = decide(env, method, path);
            assert_eq!(
                d.allow, allow,
                "{method} {path}: allow={} want {allow} ({})",
                d.allow, d.reason
            );
            assert!(
                d.allow || d.status >= 400,
                "{method} {path}: bad status {}",
                d.status
            );
        }
    }

    #[test]
    fn normalised_path_and_flags() {
        let d = decide(NONE, "GET", "/v1.47//containers/./json");
        assert!(d.allow && d.path == b"/v1.47/containers/json", "{d:?}");
        assert!(
            decide(NONE, "GET", "/events").stream,
            "events should stream"
        );
        assert!(
            decide(LOGS, "GET", "/containers/a/logs").raw,
            "logs should be raw"
        );
        assert_eq!(decide(NONE, "POST", "/containers/json").status, 405);
    }

    #[test]
    fn upgrade_and_body_blocked() {
        let c = config::load(&|_| String::new()).unwrap();
        let p = Policy::from_config(&c);
        let mut h = HeaderMap::new();
        h.insert(
            "connection",
            HeaderValue::from_static("keep-alive, Upgrade"),
        );
        h.insert("upgrade", HeaderValue::from_static("tcp"));
        let r = Request {
            method: "GET",
            path: b"/containers/a/json",
            headers: &h,
            content_length: 0,
            has_transfer_encoding: false,
        };
        assert!(!p.decide(&r).allow, "upgrade allowed");
        let h = HeaderMap::new();
        let r = Request {
            method: "GET",
            path: b"/containers/json",
            headers: &h,
            content_length: 1,
            has_transfer_encoding: false,
        };
        assert!(!p.decide(&r).allow, "body allowed");
    }

    #[test]
    fn reasons_statuses_and_edges() {
        let d = decide(NONE, "POST", "/x");
        assert_eq!(
            (d.status, d.reason.as_str()),
            (405, "method POST not allowed (read-only proxy)")
        );
        let d = decide(NONE, "GET", "/containers/abc/logs");
        assert_eq!(
            (d.status, d.reason.as_str()),
            (403, "category LOGS disabled (set LOGS=1 to enable)")
        );
        assert_eq!(
            decide(ALL, "GET", "/containers/abc/top").reason,
            "container top exposes process command lines"
        );
        assert_eq!(
            decide(ALL, "GET", "/containers/abc/attach/ws").reason,
            "attach blocked"
        );
        assert_eq!(
            decide(ALL, "GET", "/containers/abc/attach").reason,
            "attach blocked"
        );
        assert_eq!(
            decide(NONE, "GET", "/containers/abc").reason,
            "path not allowed"
        );
        assert_eq!(decide(NONE, "GET", "/v1.47").reason, "path not allowed");
        assert_eq!(decide(NONE, "GET", "/v1.47/").reason, "path not allowed");
        // version prefix is kept in the forwarded path; "/v1x" is no version
        assert_eq!(
            decide(NONE, "GET", "/v1.47/_ping").path,
            b"/v1.47/_ping".to_vec()
        );
        assert_eq!(decide(NONE, "GET", "/v1x/_ping").reason, "path not allowed");
        assert!(decide(NONE, "GET", "/v1.2.3/version").allow);
        // services/tasks logs are LOGS (raw), not SERVICES/TASKS
        let d = decide(
            &[("SERVICES", "0"), ("LOGS", "1")],
            "GET",
            "/services/x/logs",
        );
        assert!(d.allow && d.raw && d.cat == "LOGS");
        assert_eq!(decide(NONE, "GET", "/tasks/x/y").reason, "path not allowed");
        // decoded path semantics
        assert!(!decide(ALL, "GET", "/containers/abc%2Farchive").allow);
        assert!(decide(NONE, "GET", "/containers/%2e%2e/containers/json").allow);
        assert_eq!(decide(NONE, "GET", "/a%5Cb").status, 400);
        assert_eq!(decide(NONE, "GET", "/a%00b").reason, "invalid path");
        assert_eq!(
            decide(NONE, "GET", "/containers/json/").path,
            b"/containers/json".to_vec()
        );
        assert!(decide(NONE, "GET", "/containers/json/").allow);
        // case sensitive segments
        assert!(!decide(NONE, "GET", "/Containers/json").allow);
        assert_eq!(decide(NONE, "OPTIONS", "*").status, 405);
        assert_eq!(decide(NONE, "GET", "").status, 400);
    }

    #[test]
    fn headers_and_body_rules() {
        let c = config::load(&|_| String::new()).unwrap();
        let p = Policy::from_config(&c);
        let run = |hs: &[(&str, &str)], cl: i64, te: bool| {
            let mut h = HeaderMap::new();
            for (k, v) in hs {
                h.append(
                    http::header::HeaderName::from_bytes(k.as_bytes()).unwrap(),
                    HeaderValue::from_str(v).unwrap(),
                );
            }
            p.decide(&Request {
                method: "GET",
                path: b"/_ping",
                headers: &h,
                content_length: cl,
                has_transfer_encoding: te,
            })
        };
        assert!(run(&[], 0, false).allow);
        assert!(run(&[("connection", "close")], 0, false).allow);
        assert_eq!(
            run(
                &[("connection", "close"), ("connection", " UPGRADE ")],
                0,
                false
            )
            .status,
            403
        );
        assert_eq!(run(&[("upgrade", "h2c")], 0, false).status, 403);
        assert_eq!(run(&[], 5, false).status, 400);
        assert_eq!(run(&[], -1, true).reason, "request body not allowed");
        assert!(run(&[], -1, false).allow);
        // upgrade is checked before the body rule
        assert_eq!(run(&[("upgrade", "x")], 5, false).status, 403);
    }
}
