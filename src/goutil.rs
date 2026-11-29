//! Small re-implementations of Go standard library behaviour that the proxy
//! depends on for byte-for-byte parity (time.ParseDuration, path.Clean,
//! net.SplitHostPort, url escaping, strconv.Quote, json.Marshal strings...).

use std::time::Duration;

// ---------------------------------------------------------------------------
// time.ParseDuration / Duration.String
// ---------------------------------------------------------------------------

const I63: u64 = 1 << 63;

fn leading_int(s: &[u8]) -> Result<(u64, &[u8]), ()> {
    let mut x: u64 = 0;
    let mut i = 0;
    while i < s.len() {
        let c = s[i];
        if !c.is_ascii_digit() {
            break;
        }
        if x > I63 / 10 {
            return Err(());
        }
        x = x * 10 + u64::from(c - b'0');
        if x > I63 {
            return Err(());
        }
        i += 1;
    }
    Ok((x, &s[i..]))
}

fn leading_fraction(s: &[u8]) -> (u64, f64, &[u8]) {
    let mut i = 0;
    let mut scale = 1f64;
    let mut x: u64 = 0;
    let mut overflow = false;
    while i < s.len() {
        let c = s[i];
        if !c.is_ascii_digit() {
            break;
        }
        i += 1;
        if overflow {
            continue;
        }
        if x > (I63 - 1) / 10 {
            overflow = true;
            continue;
        }
        let y = x * 10 + u64::from(c - b'0');
        if y > I63 {
            overflow = true;
            continue;
        }
        x = y;
        scale *= 10.0;
    }
    (x, scale, &s[i..])
}

fn unit_ns(u: &[u8]) -> Option<u64> {
    Some(match u {
        b"ns" => 1,
        b"us" => 1_000,
        b"ms" => 1_000_000,
        b"s" => 1_000_000_000,
        b"m" => 60 * 1_000_000_000,
        b"h" => 3600 * 1_000_000_000,
        _ if u == "\u{b5}s".as_bytes() || u == "\u{3bc}s".as_bytes() => 1_000,
        _ => return None,
    })
}

/// Port of Go's `time.ParseDuration`; returns nanoseconds.
pub fn parse_duration(orig: &str) -> Result<i64, String> {
    let err = || format!("time: invalid duration {}", go_quote(orig.as_bytes()));
    let mut s = orig.as_bytes();
    let mut d: u64 = 0;
    let mut neg = false;
    if let Some(&c) = s.first() {
        if c == b'-' || c == b'+' {
            neg = c == b'-';
            s = &s[1..];
        }
    }
    if s == b"0" {
        return Ok(0);
    }
    if s.is_empty() {
        return Err(err());
    }
    while !s.is_empty() {
        if !(s[0] == b'.' || s[0].is_ascii_digit()) {
            return Err(err());
        }
        let pl = s.len();
        let (mut v, rest) = leading_int(s).map_err(|_| err())?;
        s = rest;
        let pre = pl != s.len();
        let mut f: u64 = 0;
        let mut scale = 1f64;
        let mut post = false;
        if !s.is_empty() && s[0] == b'.' {
            s = &s[1..];
            let pl = s.len();
            let (ff, sc, rest) = leading_fraction(s);
            f = ff;
            scale = sc;
            s = rest;
            post = pl != s.len();
        }
        if !pre && !post {
            return Err(err());
        }
        let mut i = 0;
        while i < s.len() {
            let c = s[i];
            if c == b'.' || c.is_ascii_digit() {
                break;
            }
            i += 1;
        }
        if i == 0 {
            return Err(err());
        }
        let unit = unit_ns(&s[..i]).ok_or_else(err)?;
        s = &s[i..];
        if v > I63 / unit {
            return Err(err());
        }
        v *= unit;
        if f > 0 {
            v += ((f as f64) * (unit as f64 / scale)) as u64;
            if v > I63 {
                return Err(err());
            }
        }
        d += v;
        if d > I63 {
            return Err(err());
        }
    }
    if neg {
        return Ok((d as i64).wrapping_neg());
    }
    if d > I63 - 1 {
        return Err(err());
    }
    Ok(d as i64)
}

/// Parses like Go's ParseDuration and converts to a positive `Duration`.
pub fn parse_positive_duration(s: &str) -> Option<Duration> {
    match parse_duration(s) {
        Ok(n) if n > 0 => Some(Duration::from_nanos(n as u64)),
        _ => None,
    }
}

fn fmt_frac(buf: &mut Vec<u8>, mut v: u64, prec: usize) -> u64 {
    // Writes the fraction of v/10**prec (dropping trailing zeros) in reverse.
    let mut print = false;
    for _ in 0..prec {
        let digit = v % 10;
        print = print || digit != 0;
        if print {
            buf.push(b'0' + digit as u8);
        }
        v /= 10;
    }
    if print {
        buf.push(b'.');
    }
    v
}

fn fmt_int(buf: &mut Vec<u8>, mut v: u64) {
    if v == 0 {
        buf.push(b'0');
        return;
    }
    while v > 0 {
        buf.push(b'0' + (v % 10) as u8);
        v /= 10;
    }
}

/// Port of Go's `Duration.String`.
pub fn duration_string(d: i64) -> String {
    // Built in reverse, like the Go implementation.
    let mut buf: Vec<u8> = Vec::with_capacity(32);
    let neg = d < 0;
    let mut u = d.unsigned_abs();
    if u < 1_000_000_000 {
        if u == 0 {
            return "0s".to_string();
        }
        let prec;
        if u < 1_000 {
            prec = 0;
            buf.extend_from_slice(b"sn");
        } else if u < 1_000_000 {
            prec = 3;
            buf.extend_from_slice(&[b's', 0xb5, 0xc2]); // reversed "µs"
        } else {
            prec = 6;
            buf.extend_from_slice(b"sm");
        }
        u = fmt_frac(&mut buf, u, prec);
        fmt_int(&mut buf, u);
    } else {
        buf.push(b's');
        u = fmt_frac(&mut buf, u, 9);
        fmt_int(&mut buf, u % 60);
        u /= 60;
        if u > 0 {
            buf.push(b'm');
            fmt_int(&mut buf, u % 60);
            u /= 60;
            if u > 0 {
                buf.push(b'h');
                fmt_int(&mut buf, u);
            }
        }
    }
    if neg {
        buf.push(b'-');
    }
    buf.reverse();
    String::from_utf8_lossy(&buf).into_owned()
}

/// `d.Round(time.Millisecond)` for non-negative durations, as nanoseconds.
pub fn round_ms(d: Duration) -> i64 {
    let ns = d.as_nanos().min(i64::MAX as u128) as i64;
    let m = 1_000_000i64;
    let r = ns % m;
    if r + r < m {
        ns - r
    } else {
        ns.saturating_add(m - r)
    }
}

// ---------------------------------------------------------------------------
// strconv
// ---------------------------------------------------------------------------

/// strconv.ParseInt(s, 10, 64) / strconv.Atoi on 64-bit.
pub fn parse_int(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    let (neg, digits) = match b.first() {
        Some(b'-') => (true, &b[1..]),
        Some(b'+') => (false, &b[1..]),
        _ => (false, b),
    };
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let mut v: i128 = 0;
    for &c in digits {
        v = v * 10 + i128::from(c - b'0');
        if v > i128::from(i64::MAX) + 1 {
            return None;
        }
    }
    if neg {
        v = -v;
    }
    i64::try_from(v).ok()
}

pub fn is_print(c: char) -> bool {
    // Approximation of unicode.IsPrint: letters, marks, numbers, punctuation,
    // symbols and ASCII space.
    if c == ' ' {
        return true;
    }
    if c.is_control() || c.is_whitespace() {
        return false;
    }
    !matches!(c as u32, 0xad | 0x200b..=0x200f | 0x2028..=0x202e | 0x2060..=0x206f | 0xfeff | 0xe000..=0xf8ff | 0xfff9..=0xfffb | 0xfffe | 0xffff)
        && (c as u32) < 0xf0000
}

/// strconv.Quote over (possibly invalid) UTF-8 bytes.
pub fn go_quote(s: &[u8]) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    let mut i = 0;
    while i < s.len() {
        let b = s[i];
        if b < 0x80 {
            i += 1;
            match b {
                b'"' => out.push_str("\\\""),
                b'\\' => out.push_str("\\\\"),
                0x07 => out.push_str("\\a"),
                0x08 => out.push_str("\\b"),
                0x0c => out.push_str("\\f"),
                b'\n' => out.push_str("\\n"),
                b'\r' => out.push_str("\\r"),
                b'\t' => out.push_str("\\t"),
                0x0b => out.push_str("\\v"),
                0x20..=0x7e => out.push(b as char),
                _ => out.push_str(&format!("\\x{b:02x}")),
            }
            continue;
        }
        match decode_rune(&s[i..]) {
            Some((c, w)) => {
                if is_print(c) {
                    out.push(c);
                } else if (c as u32) < 0x10000 {
                    out.push_str(&format!("\\u{:04x}", c as u32));
                } else {
                    out.push_str(&format!("\\U{:08x}", c as u32));
                }
                i += w;
            }
            None => {
                out.push_str(&format!("\\x{b:02x}"));
                i += 1;
            }
        }
    }
    out.push('"');
    out
}

/// Decodes one UTF-8 rune from the start of `s`; `None` for an invalid byte.
pub fn decode_rune(s: &[u8]) -> Option<(char, usize)> {
    let n = match s.first()? {
        0x00..=0x7f => 1,
        0xc2..=0xdf => 2,
        0xe0..=0xef => 3,
        0xf0..=0xf4 => 4,
        _ => return None,
    };
    if s.len() < n {
        return None;
    }
    std::str::from_utf8(&s[..n])
        .ok()
        .and_then(|t| t.chars().next())
        .map(|c| (c, n))
}

/// Converts bytes to a `String`, replacing every invalid byte with U+FFFD
/// (Go's per-byte behaviour, unlike `String::from_utf8_lossy`).
pub fn lossy_per_byte(b: &[u8]) -> std::borrow::Cow<'_, str> {
    match std::str::from_utf8(b) {
        Ok(s) => std::borrow::Cow::Borrowed(s),
        Err(_) => {
            let mut out = String::with_capacity(b.len() + 8);
            let mut rest = b;
            loop {
                match std::str::from_utf8(rest) {
                    Ok(s) => {
                        out.push_str(s);
                        break;
                    }
                    Err(e) => {
                        let v = e.valid_up_to();
                        out.push_str(std::str::from_utf8(&rest[..v]).unwrap_or(""));
                        out.push('\u{fffd}');
                        rest = &rest[v + 1..];
                    }
                }
            }
            std::borrow::Cow::Owned(out)
        }
    }
}

// ---------------------------------------------------------------------------
// encoding/json string quoting as used by json.Marshal (HTML-escaping on)
// ---------------------------------------------------------------------------

/// Appends the Go `json.Marshal` encoding of a string.
pub fn json_marshal_string(out: &mut Vec<u8>, s: &str) {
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
            '<' => out.extend_from_slice(b"\\u003c"),
            '>' => out.extend_from_slice(b"\\u003e"),
            '&' => out.extend_from_slice(b"\\u0026"),
            '\u{2028}' => out.extend_from_slice(b"\\u2028"),
            '\u{2029}' => out.extend_from_slice(b"\\u2029"),
            c if (c as u32) < 0x20 => {
                out.extend_from_slice(format!("\\u{:04x}", c as u32).as_bytes())
            }
            c => {
                let mut b = [0u8; 4];
                out.extend_from_slice(c.encode_utf8(&mut b).as_bytes());
            }
        }
    }
    out.push(b'"');
}

/// `json.Marshal(map[string]string{"message": msg})`.
pub fn json_message(msg: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(msg.len() + 16);
    out.extend_from_slice(b"{\"message\":");
    json_marshal_string(&mut out, msg);
    out.push(b'}');
    out
}

// ---------------------------------------------------------------------------
// path / net / url
// ---------------------------------------------------------------------------

/// Go's `path.Clean` on bytes.
#[allow(clippy::if_same_then_else)]
pub fn path_clean(path: &[u8]) -> Vec<u8> {
    if path.is_empty() {
        return b".".to_vec();
    }
    let rooted = path[0] == b'/';
    let n = path.len();
    let mut out: Vec<u8> = Vec::with_capacity(n);
    let mut r = 0usize;
    let mut dotdot = 0usize;
    if rooted {
        out.push(b'/');
        r = 1;
        dotdot = 1;
    }
    while r < n {
        if path[r] == b'/' {
            r += 1;
        } else if path[r] == b'.' && (r + 1 == n || path[r + 1] == b'/') {
            r += 1;
        } else if path[r] == b'.' && path[r + 1] == b'.' && (r + 2 == n || path[r + 2] == b'/') {
            r += 2;
            if out.len() > dotdot {
                let mut w = out.len() - 1;
                while w > dotdot && out[w] != b'/' {
                    w -= 1;
                }
                out.truncate(w);
            } else if !rooted {
                if !out.is_empty() {
                    out.push(b'/');
                }
                out.extend_from_slice(b"..");
                dotdot = out.len();
            }
        } else {
            if (rooted && out.len() != 1) || (!rooted && !out.is_empty()) {
                out.push(b'/');
            }
            while r < n && path[r] != b'/' {
                out.push(path[r]);
                r += 1;
            }
        }
    }
    if out.is_empty() {
        return b".".to_vec();
    }
    out
}

fn unhex(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// url.PathUnescape-style decoding used for `URL.Path` ('+' is kept).
#[allow(clippy::result_unit_err)]
pub fn path_unescape(s: &[u8]) -> Result<Vec<u8>, ()> {
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        if s[i] == b'%' {
            if i + 2 >= s.len() {
                return Err(());
            }
            match (unhex(s[i + 1]), unhex(s[i + 2])) {
                (Some(h), Some(l)) => out.push(h << 4 | l),
                _ => return Err(()),
            }
            i += 3;
        } else {
            out.push(s[i]);
            i += 1;
        }
    }
    Ok(out)
}

const HEX: &[u8; 16] = b"0123456789ABCDEF";

/// `URL.EscapedPath()` for a path without RawPath.
pub fn escape_path(p: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(p.len());
    for &c in p {
        let keep = c.is_ascii_alphanumeric()
            || matches!(
                c,
                b'-' | b'_'
                    | b'.'
                    | b'~'
                    | b'$'
                    | b'&'
                    | b'+'
                    | b','
                    | b'/'
                    | b':'
                    | b';'
                    | b'='
                    | b'@'
            );
        if keep {
            out.push(c);
        } else {
            out.push(b'%');
            out.push(HEX[(c >> 4) as usize]);
            out.push(HEX[(c & 15) as usize]);
        }
    }
    out
}

fn query_unescape(s: &[u8]) -> Result<Vec<u8>, ()> {
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        match s[i] {
            b'%' => {
                if i + 2 >= s.len() {
                    return Err(());
                }
                match (unhex(s[i + 1]), unhex(s[i + 2])) {
                    (Some(h), Some(l)) => out.push(h << 4 | l),
                    _ => return Err(()),
                }
                i += 3;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    Ok(out)
}

fn query_escape(s: &[u8], out: &mut Vec<u8>) {
    for &c in s {
        if c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.' | b'~') {
            out.push(c);
        } else if c == b' ' {
            out.push(b'+');
        } else {
            out.push(b'%');
            out.push(HEX[(c >> 4) as usize]);
            out.push(HEX[(c & 15) as usize]);
        }
    }
}

fn url_encode_query(s: &[u8]) -> Vec<u8> {
    // url.ParseQuery(s) followed by Values.Encode().
    let mut vals: Vec<(Vec<u8>, Vec<Vec<u8>>)> = Vec::new();
    if s.iter().filter(|&&c| c == b'&').count() < 10000 {
        for part in s.split(|&c| c == b'&') {
            if part.contains(&b';') || part.is_empty() {
                continue;
            }
            let (k, v) = match part.iter().position(|&c| c == b'=') {
                Some(i) => (&part[..i], &part[i + 1..]),
                None => (part, &part[part.len()..]),
            };
            let (Ok(k), Ok(v)) = (query_unescape(k), query_unescape(v)) else {
                continue;
            };
            match vals.iter_mut().find(|(kk, _)| *kk == k) {
                Some((_, l)) => l.push(v),
                None => vals.push((k, vec![v])),
            }
        }
    }
    vals.sort_by(|a, b| a.0.cmp(&b.0));
    let mut out = Vec::new();
    for (k, l) in &vals {
        for v in l {
            if !out.is_empty() {
                out.push(b'&');
            }
            query_escape(k, &mut out);
            out.push(b'=');
            query_escape(v, &mut out);
        }
    }
    out
}

/// httputil's `cleanQueryParams`: re-encodes unparsable queries.
pub fn clean_query_params(s: &[u8]) -> Vec<u8> {
    if s.iter().filter(|&&c| c == b'&').count() + 1 > 10000 {
        return url_encode_query(s);
    }
    let mut i = 0;
    while i < s.len() {
        match s[i] {
            b';' => return url_encode_query(s),
            b'%' => {
                if i + 2 >= s.len() || unhex(s[i + 1]).is_none() || unhex(s[i + 2]).is_none() {
                    return url_encode_query(s);
                }
                i += 3;
            }
            _ => i += 1,
        }
    }
    s.to_vec()
}

/// Port of Go's `net.SplitHostPort`.
pub fn split_host_port(hostport: &str) -> Result<(String, String), String> {
    let missing_port = "missing port in address";
    let too_many = "too many colons in address";
    let b = hostport.as_bytes();
    let i = match hostport.rfind(':') {
        Some(i) => i,
        None => return Err(missing_port.into()),
    };
    let (host, j, k);
    if b[0] == b'[' {
        let end = match hostport.find(']') {
            Some(e) => e,
            None => return Err("missing ']' in address".into()),
        };
        if end + 1 == b.len() {
            return Err(missing_port.into());
        } else if end + 1 == i {
            // ok
        } else if b[end + 1] == b':' {
            return Err(too_many.into());
        } else {
            return Err(missing_port.into());
        }
        host = hostport[1..end].to_string();
        j = 1;
        k = end + 1;
    } else {
        let h = &hostport[..i];
        if h.contains(':') {
            return Err(too_many.into());
        }
        host = h.to_string();
        j = 0;
        k = 0;
    }
    if hostport[j..].contains('[') {
        return Err("unexpected '[' in address".into());
    }
    if hostport[k..].contains(']') {
        return Err("unexpected ']' in address".into());
    }
    Ok((host, hostport[i + 1..].to_string()))
}

/// Port of Go's `net.JoinHostPort`.
pub fn join_host_port(host: &str, port: &str) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// Go-style lowercase errno text ("connection refused").
pub fn os_error_text(e: &std::io::Error) -> String {
    match e.raw_os_error() {
        Some(_) => {
            let s = e.to_string();
            let s = match s.rfind(" (os error") {
                Some(i) => &s[..i],
                None => &s,
            };
            let mut cs = s.chars();
            match cs.next() {
                Some(c) => c.to_lowercase().collect::<String>() + cs.as_str(),
                None => String::new(),
            }
        }
        None => e.to_string(),
    }
}

fn is_token_byte(b: u8) -> bool {
    b > 0x20 && b < 0x7f && !b"()<>@,;:\\\"/[]?=".contains(&b)
}

fn consume_token(v: &str) -> (&str, &str) {
    let end = v.bytes().position(|b| !is_token_byte(b)).unwrap_or(v.len());
    v.split_at(end)
}

fn consume_value(v: &str) -> (Option<String>, &str) {
    if v.is_empty() {
        return (None, v);
    }
    if !v.starts_with('"') {
        let (t, r) = consume_token(v);
        return (Some(t.to_string()), r);
    }
    let b = v.as_bytes();
    let mut buf = Vec::new();
    let mut i = 1;
    while i < b.len() {
        let r = b[i];
        if r == b'"' {
            return (
                Some(String::from_utf8_lossy(&buf).into_owned()),
                &v[i + 1..],
            );
        }
        if r == b'\\' && i + 1 < b.len() && b"()<>@,;:\\\"/[]?= \t".contains(&b[i + 1]) {
            buf.push(b[i + 1]);
            i += 2;
            continue;
        }
        if r == b'\r' || r == b'\n' {
            return (None, v);
        }
        buf.push(r);
        i += 1;
    }
    (None, v)
}

/// Port of Go's `mime.ParseMediaType` reduced to the returned media type:
/// lowercased, "" when the type itself is invalid or a parameter is
/// duplicated with a different value. A malformed parameter keeps the type
/// (the Go caller ignores the error).
pub fn media_type(v: &str) -> String {
    let base = v.split(';').next().unwrap_or("");
    let mt = base.to_lowercase().trim().to_string();
    // checkMediaTypeDisposition
    let (typ, rest) = consume_token(&mt);
    if typ.is_empty() {
        return String::new();
    }
    if !rest.is_empty() {
        let Some(r) = rest.strip_prefix('/') else {
            return String::new();
        };
        let (sub, r) = consume_token(r);
        if sub.is_empty() || !r.is_empty() {
            return String::new();
        }
    }
    let mut seen: Vec<(String, String)> = Vec::new();
    let mut rest = &v[base.len()..];
    while !rest.is_empty() {
        rest = rest.trim_start();
        if rest.is_empty() {
            break;
        }
        // consumeMediaParam
        let parsed = (|| {
            let r = rest.trim_start().strip_prefix(';')?;
            let r = r.trim_start();
            let (p, r) = consume_token(r);
            if p.is_empty() {
                return None;
            }
            let r = r.trim_start().strip_prefix('=')?.trim_start();
            let (val, r2) = consume_value(r);
            let val = val?;
            if val.is_empty() && r2 == r {
                return None;
            }
            Some((p.to_lowercase(), val, r2))
        })();
        match parsed {
            None => {
                if rest.trim() == ";" {
                    break;
                }
                return mt;
            }
            Some((k, val, r)) => {
                if let Some((_, old)) = seen.iter().find(|(kk, _)| *kk == k) {
                    if *old != val {
                        return String::new();
                    }
                } else {
                    seen.push((k, val));
                }
                rest = r;
            }
        }
    }
    mt
}

/// A tiny equivalent of http.DetectContentType restricted to the cases that
/// matter for plain-text daemon errors: text/plain or application/octet-stream.
pub fn sniff_content_type(data: &[u8]) -> &'static str {
    let d = &data[..data.len().min(512)];
    let t: &[u8] = {
        let mut i = 0;
        while i < d.len() && matches!(d[i], b'\t' | b'\n' | 0x0c | b'\r' | b' ') {
            i += 1;
        }
        &d[i..]
    };
    let starts_ci = |p: &[u8]| {
        t.len() > p.len()
            && t[..p.len()].eq_ignore_ascii_case(p)
            && matches!(t[p.len()], b' ' | b'>')
    };
    for p in [
        &b"<!DOCTYPE HTML"[..],
        b"<HTML",
        b"<HEAD",
        b"<SCRIPT",
        b"<IFRAME",
        b"<H1",
        b"<DIV",
        b"<FONT",
        b"<TABLE",
        b"<A",
        b"<STYLE",
        b"<TITLE",
        b"<B",
        b"<BODY",
        b"<BR",
        b"<P",
        b"<!--",
    ] {
        if starts_ci(p) {
            return "text/html; charset=utf-8";
        }
    }
    if t.starts_with(b"<?xml") {
        return "text/xml; charset=utf-8";
    }
    if d.starts_with(b"%PDF-") {
        return "application/pdf";
    }
    if d.starts_with(b"\x89PNG\x0d\x0a\x1a\x0a") {
        return "image/png";
    }
    if d.starts_with(b"\xff\xd8\xff") {
        return "image/jpeg";
    }
    if d.starts_with(b"GIF87a") || d.starts_with(b"GIF89a") {
        return "image/gif";
    }
    if d.starts_with(b"\x1f\x8b\x08") {
        return "application/x-gzip";
    }
    if d.iter()
        .any(|&b| matches!(b, 0x00..=0x08 | 0x0b | 0x0e..=0x1a | 0x1c..=0x1f))
    {
        return "application/octet-stream";
    }
    "text/plain; charset=utf-8"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations() {
        assert_eq!(parse_duration("1h30m"), Ok(5_400_000_000_000));
        assert_eq!(parse_duration("1.5s"), Ok(1_500_000_000));
        assert_eq!(parse_duration("300ms"), Ok(300_000_000));
        assert_eq!(parse_duration("-1s"), Ok(-1_000_000_000));
        assert_eq!(parse_duration("0"), Ok(0));
        assert_eq!(parse_duration("+0"), Ok(0));
        assert_eq!(parse_duration("1\u{b5}s"), Ok(1000));
        assert_eq!(parse_duration("1\u{3bc}s"), Ok(1000));
        assert_eq!(parse_duration(".5s"), Ok(500_000_000));
        assert_eq!(
            parse_duration("5s."),
            Err("time: invalid duration \"5s.\"".into())
        );
        for bad in [
            "",
            "5",
            "x",
            "s",
            "1d",
            "1 s",
            "-",
            "1.s5",
            "1s2",
            "9223372036854775808ns",
            "3000000h",
        ] {
            assert!(parse_duration(bad).is_err(), "{bad}");
        }
        assert_eq!(parse_duration("2562047h47m16.854775807s"), Ok(i64::MAX));
        assert!(parse_duration("2562047h47m16.854775808s").is_err());
    }

    #[test]
    fn duration_strings() {
        assert_eq!(duration_string(0), "0s");
        assert_eq!(duration_string(7_000_000), "7ms");
        assert_eq!(duration_string(1_200_000_000), "1.2s");
        assert_eq!(duration_string(62_500_000_000), "1m2.5s");
        assert_eq!(duration_string(3_600_000_000_000), "1h0m0s");
        assert_eq!(duration_string(1500), "1.5\u{b5}s");
        assert_eq!(duration_string(12), "12ns");
        assert_eq!(round_ms(Duration::from_micros(1499)), 1_000_000);
        assert_eq!(round_ms(Duration::from_micros(1500)), 2_000_000);
        assert_eq!(round_ms(Duration::from_micros(400)), 0);
    }

    #[test]
    fn clean() {
        let c = |s: &str| String::from_utf8(path_clean(s.as_bytes())).unwrap();
        assert_eq!(c("/v1.47//containers/./json"), "/v1.47/containers/json");
        assert_eq!(c("//containers//abc//archive"), "/containers/abc/archive");
        assert_eq!(
            c("/containers/json/../abc/archive"),
            "/containers/abc/archive"
        );
        assert_eq!(c("/a/../../.."), "/");
        assert_eq!(c("/a/b/"), "/a/b");
        assert_eq!(c("/"), "/");
        assert_eq!(c("/.."), "/");
        assert_eq!(c("/a/./b/.."), "/a");
        assert_eq!(c("/..a/.b/..."), "/..a/.b/...");
    }

    #[test]
    fn host_port() {
        assert_eq!(split_host_port(":2375"), Ok((String::new(), "2375".into())));
        assert_eq!(split_host_port("[::1]:9"), Ok(("::1".into(), "9".into())));
        assert!(split_host_port("a:b:c").is_err());
        assert!(split_host_port("localhost").is_err());
        assert!(split_host_port("[::1]").is_err());
        assert_eq!(join_host_port("::1", "9"), "[::1]:9");
        assert_eq!(join_host_port("", "80"), ":80");
    }

    #[test]
    fn escaping() {
        assert_eq!(
            escape_path(b"/a b/\xc3\xa9/$&+,/:;=@?!*'()%"),
            b"/a%20b/%C3%A9/$&+,/:;=@%3F%21%2A%27%28%29%25".to_vec()
        );
        assert_eq!(
            path_unescape(b"/a%2Fb%2e%2E+c").unwrap(),
            b"/a/b..+c".to_vec()
        );
        assert!(path_unescape(b"/a%2").is_err());
        assert!(path_unescape(b"/a%zz").is_err());
        assert!(path_unescape(b"%").is_err());
        assert_eq!(
            clean_query_params(b"all=1&filters=%7B%7D"),
            b"all=1&filters=%7B%7D".to_vec()
        );
        assert_eq!(clean_query_params(b"b=2;a=1"), b"".to_vec());
        assert_eq!(
            clean_query_params(b"b=2&a=%zz&a=1+2"),
            b"a=1+2&b=2".to_vec()
        );
    }

    #[test]
    fn quoting() {
        assert_eq!(go_quote(b"a b\"c\n\xff"), "\"a b\\\"c\\n\\xff\"");
        assert_eq!(go_quote("é".as_bytes()), "\"é\"");
        assert_eq!(
            String::from_utf8(json_message("a<b>&\u{2028}\x01")).unwrap(),
            "{\"message\":\"a\\u003cb\\u003e\\u0026\\u2028\\u0001\"}"
        );
    }

    #[test]
    fn media() {
        assert_eq!(
            media_type("Application/JSON; charset=utf-8"),
            "application/json"
        );
        assert_eq!(media_type("text/plain"), "text/plain");
        assert_eq!(media_type(""), "");
        assert_eq!(media_type("bad type"), "");
        assert_eq!(
            media_type("application/vnd.docker.raw-stream"),
            "application/vnd.docker.raw-stream"
        );
        assert_eq!(media_type("text/plain; charset"), "text/plain");
        assert_eq!(media_type("text/plain; a=1; a=2"), "");
        assert_eq!(media_type("text/plain; a=\"x y\";"), "text/plain");
    }

    #[test]
    fn ints() {
        assert_eq!(parse_int("+5"), Some(5));
        assert_eq!(parse_int("-5"), Some(-5));
        assert_eq!(parse_int("5_0"), None);
        assert_eq!(parse_int(""), None);
        assert_eq!(parse_int("9223372036854775808"), None);
        assert_eq!(parse_int("-9223372036854775808"), Some(i64::MIN));
    }
}
