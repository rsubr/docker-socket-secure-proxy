//! Command-line secret heuristics (port of internal/redact/heuristic.go).

use std::borrow::Cow;
use std::sync::LazyLock;

use crate::goregex::{self, Regex};

use super::REDACTED;

const SENS: &str = r"(?:pass(?:word|wd)?|secret|token|api[_-]?key|private[_-]?key|credential)";

fn re(p: &str) -> Regex {
    goregex::compile(p).unwrap_or_else(|e| panic!("builtin regexp {p}: {e}"))
}

pub(crate) static PRIVATE_KEY_RE: LazyLock<Regex> = LazyLock::new(|| {
    re(r"(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)")
});

/// name=value where the name looks sensitive (--password=x, db_pass=x).
static SENS_ASSIGN: LazyLock<Regex> = LazyLock::new(|| {
    re(&format!(
        r#"(?i)((?:--?)?[a-z0-9_.-]*{SENS}[a-z0-9_.-]*)=("[^"]*"|'[^']*'|[^\s"']+)"#
    ))
});
/// Upper-case environment style assignment (FOO=bar). Case sensitive on
/// purpose so that ordinary flags such as --log-level=debug stay intact.
static UPPER_ASSIGN: LazyLock<Regex> =
    LazyLock::new(|| re(r#"\b([A-Z][A-Z0-9_]*)=("[^"]*"|'[^']*'|[^\s"']+)"#));
/// --password VALUE style long flags followed by a separate value.
static FLAG_RE: LazyLock<Regex> = LazyLock::new(|| {
    re(&format!(
        r#"(?i)(--?[a-z0-9_-]*{SENS}[a-z0-9_-]*)(\s+)("[^"]*"|'[^']*'|[^\s"'-][^\s"']*)"#
    ))
});
/// scheme://user:pass@host
static URL_CRED_RE: LazyLock<Regex> =
    LazyLock::new(|| re(r"([a-zA-Z][a-zA-Z0-9+.-]*://[^\s:/@]*):[^\s@/]+@"));
/// Authorization: Bearer xxx / Basic xxx
static BEARER_RE: LazyLock<Regex> =
    LazyLock::new(|| re(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}"));
/// ENV/ARG instructions in image history: "ENV KEY value"
static ENV_INSTR_RE: LazyLock<Regex> = LazyLock::new(|| {
    re(r#"\b(ENV|ARG)\s+([A-Za-z_][A-Za-z0-9_]*)(\s+|=)("[^"]*"|'[^']*'|[^\s"']+)"#)
});
static FLAG_ONLY_RE: LazyLock<Regex> =
    LazyLock::new(|| re(&format!(r"(?i)^--?[a-z0-9_-]*{SENS}[a-z0-9_-]*$")));

/// Reports whether an argv element is a secret-bearing flag whose value is
/// the next element (e.g. "--password").
pub fn flag_wants_value(s: &str) -> bool {
    FLAG_ONLY_RE.is_match(s)
}

/// Redacts probable secrets in a command line fragment. Best effort, not a
/// guarantee.
pub fn heuristic(s: &str) -> Cow<'_, str> {
    if s.is_empty() {
        return Cow::Borrowed(s);
    }
    let mut cur: Cow<str> = Cow::Borrowed(s);
    macro_rules! step {
        ($re:expr, $rep:expr) => {
            let new = match $re.replace_all(&cur, $rep) {
                Cow::Owned(n) => Some(n),
                Cow::Borrowed(_) => None,
            };
            if let Some(n) = new {
                cur = Cow::Owned(n);
            }
        };
    }
    step!(
        ENV_INSTR_RE,
        format!("${{1}} ${{2}}${{3}}{REDACTED}").as_str()
    );
    step!(URL_CRED_RE, format!("${{1}}:{REDACTED}@").as_str());
    step!(BEARER_RE, format!("${{1}} {REDACTED}").as_str());
    step!(FLAG_RE, format!("${{1}}${{2}}{REDACTED}").as_str());
    step!(SENS_ASSIGN, format!("${{1}}={REDACTED}").as_str());
    step!(UPPER_ASSIGN, format!("${{1}}={REDACTED}").as_str());
    cur
}
