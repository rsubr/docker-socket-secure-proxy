//! Raw request-target tracking.
//!
//! `http::Uri` silently drops a `#fragment`, while Go's `net/http` keeps it as
//! part of the path. hyper gives the service no access to the raw request
//! line, so this module watches the inbound byte stream, frames the HTTP/1
//! requests the same way hyper does (using the same `httparse` parser) and
//! records, per request in order, whether the target contains a `#`.
//!
//! Anything it cannot frame with certainty poisons the connection: every later
//! request is then reported as [`Raw::Poisoned`] and denied (fail closed).

use std::collections::VecDeque;

/// What the framer saw for one request, in arrival order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Raw {
    /// Target without a `#`.
    Plain,
    /// Target containing a `#`; holds the raw request-target bytes.
    Hash(Vec<u8>),
    /// Framing lost: the request must be denied.
    Poisoned,
}

const MAX_HEAD: usize = 128 << 10;

enum Mode {
    Head,
    Body(u64),
    ChunkSize,
    ChunkData(u64),
    ChunkCrlf,
    Trailer,
    Poisoned,
}

pub struct Framer {
    mode: Mode,
    buf: Vec<u8>,
    pub heads: VecDeque<Raw>,
}

impl Default for Framer {
    fn default() -> Self {
        Framer {
            mode: Mode::Head,
            buf: Vec::new(),
            heads: VecDeque::new(),
        }
    }
}

enum Body {
    None,
    Length(u64),
    Chunked,
    Bad,
}

fn body_kind(h: &[httparse::Header<'_>]) -> Body {
    let mut te: Option<bool> = None;
    let mut cl: Option<u64> = None;
    for x in h {
        if x.name.eq_ignore_ascii_case("transfer-encoding") {
            let last = x.value.split(|&b| b == b',').next_back().unwrap_or(b"");
            te = Some(last.trim_ascii().eq_ignore_ascii_case(b"chunked"));
        } else if x.name.eq_ignore_ascii_case("content-length") {
            let Some(n) = std::str::from_utf8(x.value)
                .ok()
                .map(str::trim)
                .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
                .and_then(|s| s.parse::<u64>().ok())
            else {
                return Body::Bad;
            };
            if cl.is_some_and(|c| c != n) {
                return Body::Bad;
            }
            cl = Some(n);
        }
    }
    match (te, cl) {
        (Some(true), _) => Body::Chunked,
        (Some(false), _) => Body::Bad,
        (None, Some(n)) => Body::Length(n),
        (None, None) => Body::None,
    }
}

impl Framer {
    fn poison(&mut self) {
        self.mode = Mode::Poisoned;
        self.buf = Vec::new();
    }

    /// Consumes bytes read from the client.
    pub fn feed(&mut self, mut data: &[u8]) {
        while !data.is_empty() {
            match self.mode {
                Mode::Poisoned => return,
                Mode::Head => {
                    self.buf.extend_from_slice(data);
                    let mut hdrs = [httparse::EMPTY_HEADER; 1024];
                    let mut req = httparse::Request::new(&mut hdrs);
                    match req.parse(&self.buf) {
                        Ok(httparse::Status::Partial) => {
                            if self.buf.len() > MAX_HEAD {
                                self.poison();
                            }
                            return;
                        }
                        Ok(httparse::Status::Complete(n)) => {
                            let target = req.path.unwrap_or("");
                            let raw = if target.contains('#') {
                                Raw::Hash(target.as_bytes().to_vec())
                            } else {
                                Raw::Plain
                            };
                            let kind = body_kind(req.headers);
                            self.heads.push_back(raw);
                            let rest = self.buf.split_off(n);
                            self.buf = Vec::new();
                            self.mode = match kind {
                                Body::None => Mode::Head,
                                Body::Length(0) => Mode::Head,
                                Body::Length(n) => Mode::Body(n),
                                Body::Chunked => Mode::ChunkSize,
                                Body::Bad => Mode::Poisoned,
                            };
                            if matches!(self.mode, Mode::Head) && rest.is_empty() {
                                return;
                            }
                            // re-feed the leftover bytes through the new mode
                            self.feed_owned(rest);
                            return;
                        }
                        Err(_) => {
                            self.poison();
                            return;
                        }
                    }
                }
                Mode::Body(n) => {
                    let k = (data.len() as u64).min(n);
                    data = &data[k as usize..];
                    self.mode = if n == k {
                        Mode::Head
                    } else {
                        Mode::Body(n - k)
                    };
                }
                Mode::ChunkSize | Mode::Trailer => {
                    let Some(i) = data.iter().position(|&b| b == b'\n') else {
                        self.buf.extend_from_slice(data);
                        if self.buf.len() > 64 {
                            self.poison();
                        }
                        return;
                    };
                    self.buf.extend_from_slice(&data[..=i]);
                    data = &data[i + 1..];
                    let line = std::mem::take(&mut self.buf);
                    let Some(line) = line.strip_suffix(b"\r\n") else {
                        self.poison();
                        return;
                    };
                    if matches!(self.mode, Mode::Trailer) {
                        if line.is_empty() {
                            self.mode = Mode::Head;
                        } else {
                            self.poison(); // trailers are not tracked
                        }
                        continue;
                    }
                    let size = (!line.is_empty()
                        && line.len() <= 16
                        && line.iter().all(u8::is_ascii_hexdigit))
                    .then(|| u64::from_str_radix(std::str::from_utf8(line).unwrap_or(""), 16))
                    .and_then(Result::ok);
                    self.mode = match size {
                        Some(0) => Mode::Trailer,
                        Some(n) => Mode::ChunkData(n),
                        None => Mode::Poisoned,
                    };
                }
                Mode::ChunkData(n) => {
                    let k = (data.len() as u64).min(n);
                    data = &data[k as usize..];
                    self.mode = if n == k {
                        Mode::ChunkCrlf
                    } else {
                        Mode::ChunkData(n - k)
                    };
                }
                Mode::ChunkCrlf => {
                    let need = 2 - self.buf.len();
                    let k = need.min(data.len());
                    self.buf.extend_from_slice(&data[..k]);
                    data = &data[k..];
                    if self.buf.len() == 2 {
                        let ok = self.buf == b"\r\n";
                        self.buf.clear();
                        if ok {
                            self.mode = Mode::ChunkSize;
                        } else {
                            self.poison();
                        }
                    }
                }
            }
        }
    }

    fn feed_owned(&mut self, rest: Vec<u8>) {
        self.feed(&rest);
    }
}

/// Splits a raw origin-form target into (path, query) like Go's
/// `url.ParseRequestURI`: the fragment stays in the path.
pub fn split_target(target: &[u8]) -> (&[u8], Option<&[u8]>) {
    match target.iter().position(|&b| b == b'?') {
        Some(i) => (&target[..i], Some(&target[i + 1..])),
        None => (target, None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(chunks: &[&[u8]]) -> Vec<Raw> {
        let mut f = Framer::default();
        for c in chunks {
            f.feed(c);
        }
        f.heads.into_iter().collect()
    }

    #[test]
    fn plain_and_hash() {
        let v =
            run(&[b"GET /info#x HTTP/1.1\r\nHost: a\r\n\r\nGET /a HTTP/1.1\r\nHost: a\r\n\r\n"]);
        assert_eq!(v, vec![Raw::Hash(b"/info#x".to_vec()), Raw::Plain]);
    }

    #[test]
    fn split_reads_byte_by_byte() {
        let raw = b"GET /_ping# HTTP/1.1\r\nHost: a\r\n\r\nGET /b HTTP/1.1\r\nHost: a\r\n\r\n";
        let chunks: Vec<&[u8]> = raw.chunks(1).collect();
        assert_eq!(
            run(&chunks),
            vec![Raw::Hash(b"/_ping#".to_vec()), Raw::Plain]
        );
    }

    #[test]
    fn bodies_are_skipped() {
        let v = run(&[
            b"POST /a HTTP/1.1\r\nHost: a\r\nContent-Length: 19\r\n\r\nGET /x#y HTTP/1.1\r\n",
            b"POST /b HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n",
            b"15\r\nGET /x#y HTTP/1.1\r\n\r\n\r\n0\r\n\r\nGET /c#d HTTP/1.1\r\nHost: a\r\n\r\n",
        ]);
        assert_eq!(v, vec![Raw::Plain, Raw::Plain, Raw::Hash(b"/c#d".to_vec())]);
    }

    #[test]
    fn unframeable_poisons() {
        let v = run(&[
            b"POST /a HTTP/1.1\r\nHost: a\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nGET /b#c HTTP/1.1\r\nHost: a\r\n\r\n",
        ]);
        assert_eq!(v, vec![Raw::Plain]); // later requests find an empty queue
    }
}
