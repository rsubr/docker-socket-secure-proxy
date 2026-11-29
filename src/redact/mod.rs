//! Removes environment values and secrets from Docker API JSON.
//!
//! The JSON text is walked token by token, never parsed into a value tree, so
//! everything the redactor does not touch keeps its exact text: numbers are
//! never converted to floats, key order and duplicate keys are preserved, and
//! unchanged strings keep their original escapes (and even invalid UTF-8).

mod heuristic;
mod walker;

use std::borrow::Cow;
use std::collections::HashSet;
use std::io::{self, Read};
use std::sync::LazyLock;

use crate::goregex::{self, Regex};

pub use heuristic::{flag_wants_value, heuristic};

/// Replacement for removed values.
pub const REDACTED: &str = "REDACTED";

/// Optional behaviour.
#[derive(Debug, Clone, Default)]
pub struct Options {
    /// Redact every label value.
    pub redact_labels: bool,
    /// Redact label values whose key matches.
    pub redact_label_keys: Vec<Regex>,
    /// Extra regexes; matches in any string become REDACTED.
    pub patterns: Vec<Regex>,
}

/// Error returned by [`Redactor::stream`] and [`Redactor::bytes`].
#[derive(Debug)]
pub enum Error {
    /// Malformed JSON.
    Syntax(String),
    /// Reading the input failed.
    Read(io::Error),
    /// Writing the output failed.
    Io(io::Error),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Syntax(s) => f.write_str(s),
            Error::Read(e) => write!(f, "jsontext: read error: {e}"),
            Error::Io(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Error::Io(e)
    }
}

/// Thread-safe JSON redactor.
#[derive(Debug, Clone, Default)]
pub struct Redactor {
    opt: Options,
}

static SENSITIVE_KEY: LazyLock<Regex> = LazyLock::new(|| {
    goregex::compile(r"(?i)passw(or)?d|passwd|secret|token|api[_-]?key|private[_-]?key|credential|^auths?$|^auth[_-]?config$|signingca|unlockkey|trustroot|^x-registry").expect("sensitiveKey")
});
/// Keys that merely reference secrets by name/ID; the value is not sensitive.
static REFERENCE_KEY: LazyLock<Regex> = LazyLock::new(|| {
    goregex::compile(r"(?i)^(secrets|secret_?names?|secret_?ids?)$").expect("referenceKey")
});

static ENV_KEYS: LazyLock<HashSet<&'static str>> =
    LazyLock::new(|| ["env", "envs", "environment"].into_iter().collect());
static HEUR_KEYS: LazyLock<HashSet<&'static str>> = LazyLock::new(|| {
    [
        "cmd",
        "entrypoint",
        "args",
        "command",
        "createdby",
        "test",
        "shell",
        "arguments",
        "action",
    ]
    .into_iter()
    .collect()
});
static LABEL_KEYS: LazyLock<HashSet<&'static str>> =
    LazyLock::new(|| ["labels", "attributes"].into_iter().collect());

#[derive(Clone, Copy, Default, Debug)]
pub(crate) struct Ctx {
    /// every string below is replaced
    pub all: bool,
    /// strings are KEY=VALUE
    pub env: bool,
    /// apply command-line heuristics
    pub heur: bool,
    /// object is a label map
    pub labels: bool,
    /// below a "Spec" key
    pub in_spec: bool,
}

impl Redactor {
    pub fn new(o: Options) -> Self {
        Redactor { opt: o }
    }

    /// Redacts one or more concatenated JSON values and returns them
    /// newline-terminated. Fails on any syntax error.
    pub fn bytes(&self, input: &[u8]) -> Result<Vec<u8>, Error> {
        let mut out = Vec::with_capacity(input.len() + 1);
        self.stream(input, |b| {
            out.extend_from_slice(b);
            Ok(())
        })?;
        Ok(out)
    }

    /// Reads concatenated/NDJSON values from `src` and calls `dst` once per
    /// redacted value, newline-terminated, as soon as the value is complete.
    pub fn stream<R: Read, F: FnMut(&[u8]) -> io::Result<()>>(
        &self,
        src: R,
        dst: F,
    ) -> Result<(), Error> {
        walker::run(self, src, dst)
    }

    /// Derives the context for the value stored under `key`.
    pub(crate) fn child(&self, c: Ctx, key: &str) -> Ctx {
        let lk = key.to_lowercase();
        if c.labels {
            // Label keys are arbitrary user data: never apply key heuristics.
            let mut n = Ctx {
                all: c.all,
                ..Default::default()
            };
            if self.opt.redact_labels {
                n.all = true;
            }
            for re in &self.opt.redact_label_keys {
                if re.is_match(key) {
                    n.all = true;
                }
            }
            return n;
        }
        let mut n = Ctx {
            all: c.all,
            in_spec: c.in_spec || lk == "spec",
            ..Default::default()
        };
        if ENV_KEYS.contains(lk.as_str()) {
            n.env = true;
        } else if HEUR_KEYS.contains(lk.as_str()) {
            n.heur = true;
        } else if LABEL_KEYS.contains(lk.as_str()) {
            n.labels = true;
        }
        if SENSITIVE_KEY.is_match(key) && !REFERENCE_KEY.is_match(key) {
            n.all = true;
        }
        if lk == "data" && c.in_spec {
            // swarm config/secret payload
            n.all = true;
        }
        n
    }

    /// Applies the context rules to a string value; `Some` when it changed.
    pub(crate) fn str(&self, c: Ctx, s: &str) -> Option<String> {
        if c.all {
            if s.is_empty() || s == REDACTED {
                return None;
            }
            return Some(REDACTED.to_string());
        }
        let mut cur: Cow<str> = Cow::Borrowed(s);
        if c.env {
            if let Some(i) = cur.find('=') {
                cur = Cow::Owned(format!("{}{REDACTED}", &cur[..=i]));
            }
        }
        if c.heur {
            let new = match heuristic(&cur) {
                Cow::Owned(n) => Some(n),
                Cow::Borrowed(_) => None,
            };
            if let Some(n) = new {
                cur = Cow::Owned(n);
            }
        }
        if cur.contains("PRIVATE KEY-----") {
            let new = match heuristic::PRIVATE_KEY_RE.replace_all(&cur, regex::NoExpand(REDACTED)) {
                Cow::Owned(n) => Some(n),
                Cow::Borrowed(_) => None,
            };
            if let Some(n) = new {
                cur = Cow::Owned(n);
            }
        }
        for re in &self.opt.patterns {
            let new = match re.replace_all(&cur, regex::NoExpand(REDACTED)) {
                Cow::Owned(n) => Some(n),
                Cow::Borrowed(_) => None,
            };
            if let Some(n) = new {
                cur = Cow::Owned(n);
            }
        }
        if cur == s {
            None
        } else {
            Some(cur.into_owned())
        }
    }
}
