//! Raw-text preserving JSON token walker (the equivalent of Go's
//! `encoding/json/jsontext` decoder + encoder with `PreserveRawStrings`).

use std::borrow::Cow;
use std::io::{self, Read};

use super::heuristic::flag_wants_value;
use super::{Ctx, Error, Redactor, REDACTED};
use crate::goutil::lossy_per_byte;

const MAX_DEPTH: usize = 10000;

struct Src<R> {
    r: R,
    buf: Vec<u8>,
    pos: usize,
    len: usize,
    /// absolute offset of `buf[pos]`
    off: u64,
    eof: bool,
}

impl<R: Read> Src<R> {
    fn fill(&mut self) -> Result<bool, Error> {
        if self.pos < self.len {
            return Ok(true);
        }
        if self.eof {
            return Ok(false);
        }
        loop {
            match self.r.read(&mut self.buf) {
                Ok(0) => {
                    self.eof = true;
                    return Ok(false);
                }
                Ok(n) => {
                    self.pos = 0;
                    self.len = n;
                    return Ok(true);
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(Error::Read(e)),
            }
        }
    }

    fn peek(&mut self) -> Result<Option<u8>, Error> {
        Ok(if self.fill()? {
            Some(self.buf[self.pos])
        } else {
            None
        })
    }

    fn bump(&mut self) {
        self.pos += 1;
        self.off += 1;
    }
}

enum Frame {
    Obj {
        ctx: Ctx,
        key: Option<(usize, usize)>,
    },
    Arr {
        ctx: Ctx,
        idx: usize,
        redact_next: bool,
    },
}

struct Walker<'a, R> {
    red: &'a Redactor,
    src: Src<R>,
    out: Vec<u8>,
    stack: Vec<Frame>,
}

pub(super) fn run<R: Read, F: FnMut(&[u8]) -> io::Result<()>>(
    red: &Redactor,
    src: R,
    mut dst: F,
) -> Result<(), Error> {
    let mut w = Walker {
        red,
        src: Src {
            r: src,
            buf: vec![0; 16 * 1024],
            pos: 0,
            len: 0,
            off: 0,
            eof: false,
        },
        out: Vec::new(),
        stack: Vec::new(),
    };
    loop {
        w.skip_ws()?;
        if w.src.peek()?.is_none() {
            return Ok(());
        }
        w.out.clear();
        w.parse(Ctx::default())?;
        w.out.push(b'\n');
        dst(&w.out).map_err(Error::Io)?;
        if w.out.capacity() > 1 << 20 {
            w.out = Vec::new();
        }
    }
}

/// Go's `jsonwire.QuoteRune`: a quoted single rune, `\xNN` for invalid bytes.
fn quote_rune(b: &[u8]) -> String {
    match crate::goutil::decode_rune(b) {
        Some((c, _)) => {
            let q = crate::goutil::go_quote(c.to_string().as_bytes());
            let inner = &q[1..q.len() - 1];
            match c {
                '\'' => "'\\''".to_string(),
                '"' => "'\"'".to_string(),
                _ => format!("'{inner}'"),
            }
        }
        None => format!("'\\x{:02x}'", b.first().copied().unwrap_or(0)),
    }
}

/// Quotes an offending escape sequence like `InvalidTextError.Error`.
fn quote_seq(seq: &[u8]) -> String {
    let s = String::from_utf8_lossy(seq);
    let need_escape = s
        .chars()
        .any(|c| c == '`' || c == '\u{fffd}' || c.is_whitespace() || !crate::goutil::is_print(c));
    if need_escape || std::str::from_utf8(seq).is_err() {
        crate::goutil::go_quote(seq)
    } else {
        format!("`{s}`")
    }
}

fn is_hex(b: u8) -> bool {
    b.is_ascii_hexdigit()
}

impl<R: Read> Walker<'_, R> {
    // ---- errors -----------------------------------------------------------

    fn pointer(&self, full: bool) -> String {
        let n = if full {
            self.stack.len()
        } else {
            self.stack.len().saturating_sub(1)
        };
        let mut p = String::new();
        for f in &self.stack[..n] {
            match f {
                Frame::Obj {
                    key: Some((a, b)), ..
                } => {
                    let k = decode_string(&self.out[*a + 1..*b - 1]);
                    p.push('/');
                    p.push_str(&k.replace('~', "~0").replace('/', "~1"));
                }
                Frame::Obj { key: None, .. } => {}
                Frame::Arr { idx, .. } => {
                    p.push('/');
                    p.push_str(&idx.to_string());
                }
            }
        }
        p
    }

    fn err(&self, msg: &str, off: u64, full: bool) -> Error {
        let mut s = format!("jsontext: {msg}");
        let p = self.pointer(full);
        if !p.is_empty() {
            s.push_str(&format!(
                " within {}",
                crate::goutil::go_quote(p.as_bytes())
            ));
        }
        if off > 0 {
            s.push_str(&format!(" after offset {off}"));
        }
        Error::Syntax(s)
    }

    fn eof_err(&self, full: bool) -> Error {
        self.err("unexpected EOF", self.src.off, full)
    }

    /// Reads (and consumes) the rune at the cursor and quotes it.
    fn qrune(&mut self) -> String {
        let mut bytes = Vec::new();
        if let Ok(Some(b)) = self.src.peek() {
            bytes.push(b);
            self.src.bump();
            let need = match b {
                0xc2..=0xdf => 2,
                0xe0..=0xef => 3,
                0xf0..=0xf4 => 4,
                _ => 1,
            };
            while bytes.len() < need {
                match self.src.peek() {
                    Ok(Some(c)) if c & 0xc0 == 0x80 => {
                        bytes.push(c);
                        self.src.bump();
                    }
                    _ => break,
                }
            }
        }
        quote_rune(&bytes)
    }

    /// "invalid character <rune> <tail>" for the rune at the cursor.
    fn char_err(&mut self, tail: &str, off: u64, full: bool) -> Error {
        let q = self.qrune();
        self.err(&format!("invalid character {q} {tail}"), off, full)
    }

    fn need(&mut self, full: bool) -> Result<u8, Error> {
        match self.src.peek()? {
            Some(b) => Ok(b),
            None => Err(self.eof_err(full)),
        }
    }

    fn skip_ws(&mut self) -> Result<(), Error> {
        while let Some(b) = self.src.peek()? {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.src.bump();
            } else {
                break;
            }
        }
        Ok(())
    }

    fn take(&mut self) {
        let b = self.src.buf[self.src.pos];
        self.out.push(b);
        self.src.bump();
    }

    // ---- scanning ---------------------------------------------------------

    /// Copies a string (including quotes) to `out`, returning its start index.
    fn read_string(&mut self) -> Result<usize, Error> {
        let start = self.out.len();
        self.take(); // opening quote
        loop {
            if !self.src.fill()? {
                return Err(self.eof_err(true));
            }
            let src = &mut self.src;
            let chunk = &src.buf[src.pos..src.len];
            let n = chunk
                .iter()
                .position(|&b| b == b'"' || b == b'\\' || b < 0x20)
                .unwrap_or(chunk.len());
            self.out.extend_from_slice(&chunk[..n]);
            src.pos += n;
            src.off += n as u64;
            if src.pos == src.len {
                continue;
            }
            match src.buf[src.pos] {
                b'"' => {
                    self.take();
                    return Ok(start);
                }
                b'\\' => {
                    let bs_off = self.src.off;
                    self.take();
                    let Some(e) = self.src.peek()? else {
                        return Err(self.err("unexpected EOF", bs_off, true));
                    };
                    match e {
                        b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => self.take(),
                        b'u' => {
                            self.take();
                            let mut seq: Vec<u8> = vec![b'\\', b'u'];
                            let mut bad = false;
                            for _ in 0..4 {
                                let Some(h) = self.src.peek()? else {
                                    if bad {
                                        break;
                                    }
                                    return Err(self.err("unexpected EOF", bs_off, true));
                                };
                                if !is_hex(h) {
                                    bad = true;
                                }
                                seq.push(h);
                                self.src.bump();
                            }
                            if bad {
                                return Err(self.err(
                                    &format!(
                                        "invalid escape sequence {} in string",
                                        quote_seq(&seq)
                                    ),
                                    bs_off,
                                    true,
                                ));
                            }
                            self.out.extend_from_slice(&seq[2..]);
                        }
                        c => {
                            return Err(self.err(
                                &format!(
                                    "invalid escape sequence {} in string",
                                    quote_seq(&[b'\\', c])
                                ),
                                bs_off,
                                true,
                            ));
                        }
                    }
                }
                _ => {
                    let off = self.src.off;
                    return Err(self.char_err(
                        "in string (expecting non-control character)",
                        off,
                        true,
                    ));
                }
            }
        }
    }

    fn read_digits(&mut self, min1: bool) -> Result<(), Error> {
        let mut n = 0;
        while let Some(b) = self.src.peek()? {
            if b.is_ascii_digit() {
                self.take();
                n += 1;
            } else {
                break;
            }
        }
        if min1 && n == 0 {
            return match self.src.peek()? {
                None => Err(self.eof_err(true)),
                Some(_) => {
                    let off = self.src.off;
                    Err(self.char_err("in number (expecting digit)", off, true))
                }
            };
        }
        Ok(())
    }

    fn read_number(&mut self) -> Result<(), Error> {
        let start_off = self.src.off;
        let eof = |s: &Self| s.err("unexpected EOF", start_off, true);
        if self.src.peek()? == Some(b'-') {
            self.take();
        }
        match self.src.peek()? {
            None => return Err(eof(self)),
            Some(b'0') => self.take(),
            Some(b'1'..=b'9') => self.read_digits(true)?,
            Some(_) => {
                let off = self.src.off;
                return Err(self.char_err("in number (expecting digit)", off, true));
            }
        }
        if self.src.peek()? == Some(b'.') {
            self.take();
            match self.src.peek()? {
                None => return Err(eof(self)),
                _ => self.read_digits(true)?,
            }
        }
        if matches!(self.src.peek()?, Some(b'e' | b'E')) {
            self.take();
            if matches!(self.src.peek()?, Some(b'+' | b'-')) {
                self.take();
            }
            match self.src.peek()? {
                None => return Err(eof(self)),
                _ => self.read_digits(true)?,
            }
        }
        Ok(())
    }

    fn read_literal(&mut self, lit: &[u8]) -> Result<(), Error> {
        self.take();
        for &e in &lit[1..] {
            match self.src.peek()? {
                None => return Err(self.eof_err(true)),
                Some(c) if c == e => self.take(),
                Some(_) => {
                    let off = self.src.off;
                    let tail = format!(
                        "in literal {} (expecting {})",
                        String::from_utf8_lossy(lit),
                        quote_rune(&[e])
                    );
                    return Err(self.char_err(&tail, off, true));
                }
            }
        }
        Ok(())
    }

    /// Reads `"key":` and returns the decoded key.
    fn read_member_key(&mut self) -> Result<String, Error> {
        self.skip_ws()?;
        let b = self.need(true)?;
        if b != b'"' {
            let off = self.src.off;
            match b {
                b'n' => self.read_literal(b"null")?,
                b't' => self.read_literal(b"true")?,
                b'f' => self.read_literal(b"false")?,
                _ => {}
            }
            if matches!(b, b'-' | b'0'..=b'9' | b'n' | b't' | b'f' | b'{' | b'[') {
                return Err(self.err("object member name must be a string", off, true));
            }
            return Err(self.char_err("at start of value", off, true));
        }
        let start = self.read_string()?;
        let end = self.out.len();
        if let Some(Frame::Obj { key, .. }) = self.stack.last_mut() {
            *key = Some((start, end));
        }
        let key = decode_string(&self.out[start + 1..end - 1]).into_owned();
        self.skip_ws()?;
        let c = self.need(true)?;
        if c != b':' {
            let off = self.src.off;
            return Err(self.char_err("after object name (expecting ':')", off, true));
        }
        self.take();
        Ok(key)
    }

    fn push_frame(&mut self, f: Frame) -> Result<(), Error> {
        if self.stack.len() + 1 > MAX_DEPTH {
            let off = self.src.off;
            return Err(self.err("exceeded max depth", off, true));
        }
        self.stack.push(f);
        Ok(())
    }

    // ---- main loop --------------------------------------------------------

    fn parse(&mut self, root: Ctx) -> Result<(), Error> {
        self.stack.clear();
        let mut vctx = root;
        loop {
            self.skip_ws()?;
            let b = self.need(true)?;
            match b {
                b'{' => {
                    if self.stack.len() + 1 > MAX_DEPTH {
                        let off = self.src.off;
                        return Err(self.err("exceeded max depth", off, true));
                    }
                    self.take();
                    self.skip_ws()?;
                    if self.need(true)? == b'}' {
                        self.take();
                    } else {
                        self.push_frame(Frame::Obj {
                            ctx: vctx,
                            key: None,
                        })?;
                        let key = self.read_member_key()?;
                        vctx = self.red.child(vctx, &key);
                        continue;
                    }
                }
                b'[' => {
                    if self.stack.len() + 1 > MAX_DEPTH {
                        let off = self.src.off;
                        return Err(self.err("exceeded max depth", off, true));
                    }
                    self.take();
                    self.skip_ws()?;
                    if self.need(true)? == b']' {
                        self.take();
                    } else {
                        self.push_frame(Frame::Arr {
                            ctx: vctx,
                            idx: 0,
                            redact_next: false,
                        })?;
                        continue;
                    }
                }
                b'"' => self.string_value(vctx)?,
                b'-' | b'0'..=b'9' => self.read_number()?,
                b'n' => self.read_literal(b"null")?,
                b't' => self.read_literal(b"true")?,
                b'f' => self.read_literal(b"false")?,
                c => {
                    let off = self.src.off;
                    return Err(self.char_err("at start of value", off, c != b':'));
                }
            }
            // A value is complete: close containers / move to the next member.
            loop {
                match self.stack.last() {
                    None => return Ok(()),
                    Some(Frame::Obj { ctx, .. }) => {
                        let ctx = *ctx;
                        self.skip_ws()?;
                        match self.need(false)? {
                            b',' => {
                                let comma_off = self.src.off;
                                self.take();
                                self.skip_ws()?;
                                if self.need(false)? == b'}' {
                                    return Err(self.err(
                                        "invalid character ',' at start of value",
                                        comma_off,
                                        false,
                                    ));
                                }
                                if let Some(Frame::Obj { key, .. }) = self.stack.last_mut() {
                                    *key = None;
                                }
                                let key = self.read_member_key()?;
                                vctx = self.red.child(ctx, &key);
                                break;
                            }
                            b'}' => {
                                self.take();
                                self.stack.pop();
                            }
                            _ => {
                                let off = self.src.off;
                                return Err(self.char_err(
                                    "after object value (expecting ',' or '}')",
                                    off,
                                    false,
                                ));
                            }
                        }
                    }
                    Some(Frame::Arr { ctx, .. }) => {
                        let ctx = *ctx;
                        self.skip_ws()?;
                        match self.need(false)? {
                            b',' => {
                                let comma_off = self.src.off;
                                self.take();
                                self.skip_ws()?;
                                if self.need(false)? == b']' {
                                    return Err(self.err(
                                        "invalid character ',' at start of value",
                                        comma_off,
                                        false,
                                    ));
                                }
                                if let Some(Frame::Arr { idx, .. }) = self.stack.last_mut() {
                                    *idx += 1;
                                }
                                vctx = ctx;
                                break;
                            }
                            b']' => {
                                self.take();
                                self.stack.pop();
                            }
                            _ => {
                                let off = self.src.off;
                                return Err(self.char_err(
                                    "after array element (expecting ',' or ']')",
                                    off,
                                    false,
                                ));
                            }
                        }
                    }
                }
            }
        }
    }

    fn string_value(&mut self, ctx: Ctx) -> Result<(), Error> {
        let start = self.read_string()?;
        let end = self.out.len();
        let heur_arr = ctx.heur && matches!(self.stack.last(), Some(Frame::Arr { .. }));
        let result: Option<String> = {
            let decoded = decode_string(&self.out[start + 1..end - 1]);
            if heur_arr {
                let Some(Frame::Arr { redact_next, .. }) = self.stack.last_mut() else {
                    unreachable!()
                };
                if *redact_next {
                    *redact_next = false;
                    Some(REDACTED.to_string())
                } else {
                    let r = self.red.str(ctx, &decoded);
                    if r.is_none() && flag_wants_value(&decoded) {
                        *redact_next = true;
                    }
                    r
                }
            } else {
                self.red.str(ctx, &decoded)
            }
        };
        if let Some(ns) = result {
            self.out.truncate(start);
            write_json_string(&mut self.out, &ns);
        }
        Ok(())
    }
}

/// Decodes the content of a JSON string (between the quotes). Invalid UTF-8
/// bytes and lone surrogate escapes become U+FFFD.
fn decode_string(raw: &[u8]) -> Cow<'_, str> {
    if !raw.contains(&b'\\') {
        return lossy_per_byte(raw);
    }
    let mut out: Vec<u8> = Vec::with_capacity(raw.len());
    let mut i = 0;
    let hex4 = |s: &[u8]| -> Option<u32> {
        if s.len() < 4 {
            return None;
        }
        let mut v = 0u32;
        for &c in &s[..4] {
            v = v * 16 + (c as char).to_digit(16)?;
        }
        Some(v)
    };
    while i < raw.len() {
        let b = raw[i];
        if b != b'\\' {
            out.push(b);
            i += 1;
            continue;
        }
        let e = raw.get(i + 1).copied().unwrap_or(b'\\');
        i += 2;
        match e {
            b'b' => out.push(8),
            b'f' => out.push(12),
            b'n' => out.push(b'\n'),
            b'r' => out.push(b'\r'),
            b't' => out.push(b'\t'),
            b'u' => {
                let v = hex4(&raw[i.min(raw.len())..]).unwrap_or(0xfffd);
                i += 4;
                let mut ch = char::from_u32(v);
                if (0xd800..0xdc00).contains(&v) {
                    // high surrogate: needs an immediately following low surrogate
                    let mut combined = None;
                    if raw.len() >= i + 6 && raw[i] == b'\\' && raw[i + 1] == b'u' {
                        if let Some(v2) = hex4(&raw[i + 2..]) {
                            if (0xdc00..0xe000).contains(&v2) {
                                combined =
                                    char::from_u32(0x10000 + ((v - 0xd800) << 10) + (v2 - 0xdc00));
                                i += 6;
                            }
                        }
                    }
                    ch = combined;
                }
                let c = ch.unwrap_or('\u{fffd}');
                let mut tmp = [0u8; 4];
                out.extend_from_slice(c.encode_utf8(&mut tmp).as_bytes());
            }
            other => out.push(other), // " \ /
        }
    }
    Cow::Owned(lossy_per_byte(&out).into_owned())
}

/// Encodes a changed string like jsontext's default encoder.
fn write_json_string(out: &mut Vec<u8>, s: &str) {
    out.push(b'"');
    for c in s.chars() {
        match c {
            '"' => out.extend_from_slice(b"\\\""),
            '\\' => out.extend_from_slice(b"\\\\"),
            '\n' => out.extend_from_slice(b"\\n"),
            '\r' => out.extend_from_slice(b"\\r"),
            '\t' => out.extend_from_slice(b"\\t"),
            '\u{8}' => out.extend_from_slice(b"\\b"),
            '\u{c}' => out.extend_from_slice(b"\\f"),
            c if (c as u32) < 0x20 => {
                out.extend_from_slice(format!("\\u{:04x}", c as u32).as_bytes())
            }
            c => {
                let mut tmp = [0u8; 4];
                out.extend_from_slice(c.encode_utf8(&mut tmp).as_bytes());
            }
        }
    }
    out.push(b'"');
}
