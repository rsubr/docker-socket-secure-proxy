//! A tiny logger that produces the exact output of Go's `log/slog` text
//! handler: `time=... level=INFO msg=... key=value ...`.

use std::io::Write;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::goutil::go_quote;

pub const DEBUG: i32 = -4;
pub const INFO: i32 = 0;
pub const WARN: i32 = 4;
pub const ERROR: i32 = 8;

/// Attribute value.
#[derive(Debug, Clone, Copy)]
pub enum V<'a> {
    /// Goes through the slog quoting rules.
    S(&'a str),
    /// Same, for byte strings that may be invalid UTF-8.
    B(&'a [u8]),
    /// Integers are written as is.
    I(i64),
    /// A pre-formatted duration string (never quoted).
    Raw(&'a str),
}

enum Sink {
    Stdout,
    Discard,
    Buffer(Arc<Mutex<Vec<u8>>>),
}

/// slog-compatible text logger (cheap to clone).
#[derive(Clone)]
pub struct Logger {
    inner: Arc<Inner>,
}

struct Inner {
    level: i32,
    sink: Sink,
    lock: Mutex<()>,
}

/// Mirrors `slog.Level.UnmarshalText`; errors leave the level at INFO.
pub fn parse_level(s: &str) -> i32 {
    let (name, offset) = match s.find(['+', '-']) {
        Some(i) => match crate::goutil::parse_int(&s[i..]) {
            Some(n) => (&s[..i], n),
            None => return INFO,
        },
        None => (s, 0),
    };
    let base = match name.to_uppercase().as_str() {
        "DEBUG" => DEBUG,
        "INFO" => INFO,
        "WARN" => WARN,
        "ERROR" => ERROR,
        _ => return INFO,
    };
    i32::try_from(i64::from(base) + offset).unwrap_or(if offset < 0 { i32::MIN } else { i32::MAX })
}

fn level_name(l: i32) -> String {
    let (base, name) = if l < INFO {
        (DEBUG, "DEBUG")
    } else if l < WARN {
        (INFO, "INFO")
    } else if l < ERROR {
        (WARN, "WARN")
    } else {
        (ERROR, "ERROR")
    };
    match l - base {
        0 => name.to_string(),
        d => format!("{name}{d:+}"),
    }
}

fn needs_quoting(s: &[u8]) -> bool {
    if s.is_empty() {
        return true;
    }
    let mut i = 0;
    while i < s.len() {
        let b = s[i];
        if b < 0x80 {
            if b != b'\\' && (b == b' ' || b == b'=' || b == b'"' || b < 0x20) {
                return true;
            }
            i += 1;
            continue;
        }
        match crate::goutil::decode_rune(&s[i..]) {
            Some((c, w)) => {
                if c.is_whitespace() || !crate::goutil::is_print(c) {
                    return true;
                }
                i += w;
            }
            None => return true,
        }
    }
    false
}

fn append_string(buf: &mut Vec<u8>, s: &[u8]) {
    if needs_quoting(s) {
        buf.extend_from_slice(go_quote(s).as_bytes());
    } else {
        buf.extend_from_slice(s);
    }
}

extern "C" {
    fn tzset();
    // time_t is 64-bit on every supported target (x86_64/aarch64, glibc and musl >= 1.2)
    fn localtime_r(t: *const i64, tm: *mut libc::tm) -> *mut libc::tm;
}

/// Formats a time like slog: `2006-01-02T15:04:05.000Z07:00` in local time.
pub fn format_time(t: SystemTime) -> String {
    let d = t.duration_since(UNIX_EPOCH).unwrap_or_default();
    let secs = d.as_secs() as i64;
    let ms = d.subsec_millis();
    // SAFETY: localtime_r only writes into the provided tm struct.
    let tm = unsafe {
        static TZ_INIT: std::sync::Once = std::sync::Once::new();
        TZ_INIT.call_once(|| tzset());
        let mut tm: libc::tm = std::mem::zeroed();
        localtime_r(&secs, &mut tm);
        tm
    };
    let off: i64 = tm.tm_gmtoff;
    let zone = if off == 0 {
        "Z".to_string()
    } else {
        let a = off.abs();
        format!(
            "{}{:02}:{:02}",
            if off < 0 { '-' } else { '+' },
            a / 3600,
            (a % 3600) / 60
        )
    };
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}{}",
        tm.tm_year + 1900,
        tm.tm_mon + 1,
        tm.tm_mday,
        tm.tm_hour,
        tm.tm_min,
        tm.tm_sec,
        ms,
        zone
    )
}

impl Logger {
    /// Text logger on stdout with the given level string (LOG_LEVEL).
    pub fn stdout(level: &str) -> Logger {
        Self::with(parse_level(level), Sink::Stdout)
    }

    /// A logger that drops everything.
    pub fn discard() -> Logger {
        Self::with(ERROR + 1000, Sink::Discard)
    }

    /// A logger writing into a shared buffer (tests).
    pub fn buffer(level: i32) -> (Logger, Arc<Mutex<Vec<u8>>>) {
        let b = Arc::new(Mutex::new(Vec::new()));
        (Self::with(level, Sink::Buffer(b.clone())), b)
    }

    fn with(level: i32, sink: Sink) -> Logger {
        Logger {
            inner: Arc::new(Inner {
                level,
                sink,
                lock: Mutex::new(()),
            }),
        }
    }

    pub fn log(&self, level: i32, msg: &str, attrs: &[(&str, V)]) {
        if level < self.inner.level {
            return;
        }
        let mut b: Vec<u8> = Vec::with_capacity(160);
        b.extend_from_slice(b"time=");
        b.extend_from_slice(format_time(SystemTime::now()).as_bytes());
        b.extend_from_slice(b" level=");
        b.extend_from_slice(level_name(level).as_bytes());
        b.extend_from_slice(b" msg=");
        append_string(&mut b, msg.as_bytes());
        for (k, v) in attrs {
            b.push(b' ');
            append_string(&mut b, k.as_bytes());
            b.push(b'=');
            match v {
                V::S(s) => append_string(&mut b, s.as_bytes()),
                V::B(s) => append_string(&mut b, s),
                V::I(n) => b.extend_from_slice(n.to_string().as_bytes()),
                V::Raw(s) => b.extend_from_slice(s.as_bytes()),
            }
        }
        b.push(b'\n');
        let _g = self.inner.lock.lock().unwrap_or_else(|e| e.into_inner());
        match &self.inner.sink {
            Sink::Stdout => {
                let mut o = std::io::stdout().lock();
                let _ = o.write_all(&b);
                let _ = o.flush();
            }
            Sink::Discard => {}
            Sink::Buffer(buf) => buf
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .extend_from_slice(&b),
        }
    }

    pub fn info(&self, msg: &str, attrs: &[(&str, V)]) {
        self.log(INFO, msg, attrs);
    }

    pub fn warn(&self, msg: &str, attrs: &[(&str, V)]) {
        self.log(WARN, msg, attrs);
    }

    pub fn error(&self, msg: &str, attrs: &[(&str, V)]) {
        self.log(ERROR, msg, attrs);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn levels() {
        assert_eq!(parse_level("debug"), DEBUG);
        assert_eq!(parse_level("INFO+2"), 2);
        assert_eq!(parse_level("warn"), WARN);
        assert_eq!(parse_level("Error-1"), 7);
        assert_eq!(parse_level("bogus"), INFO);
        assert_eq!(parse_level("info+x"), INFO);
        assert_eq!(parse_level(""), INFO);
        assert_eq!(level_name(2), "INFO+2");
        assert_eq!(level_name(WARN), "WARN");
    }

    #[test]
    fn line_format() {
        let (l, buf) = Logger::buffer(INFO);
        l.info(
            "listening",
            &[
                ("addr", V::S("127.0.0.1:19555")),
                ("allow", V::S("[A B]")),
                ("n", V::I(3)),
                ("dur", V::Raw("1.5ms")),
                ("empty", V::S("")),
            ],
        );
        l.warn(
            "shutting down",
            &[("err", V::S("a=b \"q\"")), ("p", V::B(b"/\xff"))],
        );
        l.log(DEBUG, "hidden", &[]);
        let out = String::from_utf8(buf.lock().unwrap().clone()).unwrap();
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines.len(), 2, "{out}");
        let re = regex::Regex::new(r#"^time=\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}(Z|[+-]\d\d:\d\d) level=INFO msg=listening addr=127\.0\.0\.1:19555 allow="\[A B\]" n=3 dur=1\.5ms empty=""$"#).unwrap();
        assert!(re.is_match(lines[0]), "{}", lines[0]);
        assert!(
            lines[1]
                .ends_with("level=WARN msg=\"shutting down\" err=\"a=b \\\"q\\\"\" p=\"/\\xff\""),
            "{}",
            lines[1]
        );
    }
}
