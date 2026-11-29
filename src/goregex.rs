//! Compiles Go (RE2) regular expressions with the `regex` crate.
//!
//! The two engines agree on most syntax. The relevant difference is that Go's
//! `\b \d \s \w` (and their negations) are ASCII-only while the `regex`
//! crate is Unicode-aware by default. [`translate`] rewrites those classes to
//! their ASCII equivalents, and also fixes a few class-syntax differences
//! (`[` inside a class, `&&`, `~~`) and supports `\Q...\E`.

pub use regex::Regex;

/// Compiles a Go regexp.
pub fn compile(pattern: &str) -> Result<Regex, String> {
    let t = translate(pattern)?;
    Regex::new(&t).map_err(|e| {
        let msg = e.to_string();
        let first = msg
            .lines()
            .rfind(|l| !l.trim().is_empty())
            .unwrap_or("invalid");
        format!(
            "error parsing regexp: {}",
            first.trim().trim_start_matches("error: ")
        )
    })
}

const WS: &str = "\\t\\n\\f\\r ";

/// Rewrites a Go pattern into an equivalent `regex` crate pattern.
pub fn translate(p: &str) -> Result<String, String> {
    check_nested_repetition(p).map_err(|e| format!("error parsing regexp: {e}"))?;
    let chars: Vec<char> = p.chars().collect();
    let mut out = String::with_capacity(p.len() + 16);
    let mut i = 0;
    let mut in_class = false;
    let mut class_start = 0usize; // index right after '[' and optional '^'
    while i < chars.len() {
        let c = chars[i];
        if c == '\\' {
            let Some(&n) = chars.get(i + 1) else {
                out.push('\\');
                i += 1;
                continue;
            };
            if n == 'Q' && !in_class {
                // literal text up to \E
                let mut j = i + 2;
                let mut lit = String::new();
                while j < chars.len() {
                    if chars[j] == '\\' && chars.get(j + 1) == Some(&'E') {
                        j += 2;
                        break;
                    }
                    lit.push(chars[j]);
                    j += 1;
                }
                out.push_str(&regex::escape(&lit));
                i = j;
                continue;
            }
            let rep: Option<&str> = if in_class {
                match n {
                    'd' => Some("0-9"),
                    'D' => Some("[^0-9]"),
                    's' => Some(WS),
                    'S' => Some("[^\\t\\n\\f\\r ]"),
                    'w' => Some("0-9A-Za-z_"),
                    'W' => Some("[^0-9A-Za-z_]"),
                    _ => None,
                }
            } else {
                match n {
                    'd' => Some("[0-9]"),
                    'D' => Some("[^0-9]"),
                    's' => Some("[\\t\\n\\f\\r ]"),
                    'S' => Some("[^\\t\\n\\f\\r ]"),
                    'w' => Some("[0-9A-Za-z_]"),
                    'W' => Some("[^0-9A-Za-z_]"),
                    'b' => Some("(?-u:\\b)"),
                    'B' => Some("(?-u:\\B)"),
                    _ => None,
                }
            };
            match rep {
                Some(r) => out.push_str(r),
                None => {
                    out.push('\\');
                    out.push(n);
                    // \p{...} and \x{...}: copy the braces verbatim
                    if (n == 'p' || n == 'P' || n == 'x') && chars.get(i + 2) == Some(&'{') {
                        let mut j = i + 2;
                        while j < chars.len() {
                            out.push(chars[j]);
                            if chars[j] == '}' {
                                break;
                            }
                            j += 1;
                        }
                        i = j + 1;
                        continue;
                    }
                }
            }
            i += 2;
            continue;
        }
        if in_class {
            if c == '[' {
                // POSIX class [:alpha:] stays as is, otherwise literal '['.
                if chars.get(i + 1) == Some(&':') {
                    if let Some(end) = (i + 2..chars.len().saturating_sub(1))
                        .find(|&j| chars[j] == ':' && chars[j + 1] == ']')
                    {
                        out.extend(&chars[i..end + 2]);
                        i = end + 2;
                        continue;
                    }
                }
                out.push_str("\\[");
            } else if c == ']' && i > class_start {
                in_class = false;
                out.push(']');
            } else if c == ']' {
                out.push_str("\\]");
            } else if c == '&' || c == '~' {
                out.push('\\');
                out.push(c);
            } else {
                out.push(c);
            }
            i += 1;
            continue;
        }
        if c == '{' {
            // Go treats a malformed counted repetition as a literal brace.
            match counted_repeat_len(&chars[i..]) {
                Some(l) => {
                    out.extend(&chars[i..i + l]);
                    i += l;
                }
                None => {
                    out.push_str("\\{");
                    i += 1;
                }
            }
            continue;
        }
        if c == '[' {
            in_class = true;
            out.push('[');
            i += 1;
            if chars.get(i) == Some(&'^') {
                out.push('^');
                i += 1;
            }
            class_start = i;
            continue;
        }
        out.push(c);
        i += 1;
    }
    Ok(out)
}

/// Length of a valid counted repetition `{n}`, `{n,}`, `{n,m}` at the start of `s`.
fn counted_repeat_len(s: &[char]) -> Option<usize> {
    if s.first() != Some(&'{') {
        return None;
    }
    let mut i = 1;
    let d = |i: &mut usize| {
        let st = *i;
        while *i < s.len() && s[*i].is_ascii_digit() {
            *i += 1;
        }
        *i > st
    };
    if !d(&mut i) {
        return None;
    }
    if s.get(i) == Some(&',') {
        i += 1;
        d(&mut i);
    }
    if s.get(i) == Some(&'}') {
        Some(i + 1)
    } else {
        None
    }
}

/// Go rejects stacked repetition operators (`a**`, `a+*`, `a{2}{3}`, `a*??`)
/// that the `regex` crate accepts.
fn check_nested_repetition(p: &str) -> Result<(), String> {
    let chars: Vec<char> = p.chars().collect();
    let mut i = 0;
    let mut in_class = false;
    let mut state = 0u8; // 0 none, 1 after an operator, 2 after operator + lazy '?'
    let mut last_op = String::new();
    while i < chars.len() {
        let c = chars[i];
        if c == '\\' {
            if chars.get(i + 1) == Some(&'Q') {
                // skip literal block
                let mut j = i + 2;
                while j + 1 < chars.len() && !(chars[j] == '\\' && chars[j + 1] == 'E') {
                    j += 1;
                }
                i = (j + 2).min(chars.len());
            } else {
                i += 2;
            }
            state = 0;
            continue;
        }
        if in_class {
            if c == ']' {
                in_class = false;
            }
            i += 1;
            continue;
        }
        match c {
            '[' => {
                in_class = true;
                i += 1;
                if chars.get(i) == Some(&'^') {
                    i += 1;
                }
                if chars.get(i) == Some(&']') {
                    i += 1;
                }
                state = 0;
            }
            '(' => {
                i += 1;
                if chars.get(i) == Some(&'?') {
                    i += 1;
                }
                state = 0;
            }
            '*' | '+' | '?' | '{' => {
                let len = if c == '{' {
                    match counted_repeat_len(&chars[i..]) {
                        Some(l) => l,
                        None => {
                            i += 1;
                            state = 0;
                            continue;
                        }
                    }
                } else {
                    1
                };
                let op: String = chars[i..i + len].iter().collect();
                match state {
                    0 => {
                        state = 1;
                        last_op = op;
                    }
                    1 if c == '?' => {
                        state = 2;
                        last_op.push('?');
                    }
                    _ => {
                        return Err(format!(
                            "invalid nested repetition operator: `{last_op}{op}`"
                        ))
                    }
                }
                i += len;
            }
            _ => {
                state = 0;
                i += 1;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ascii_classes() {
        let re = compile(r"\d+").unwrap();
        assert!(re.is_match("12"));
        assert!(!re.is_match("\u{0663}")); // ARABIC-INDIC DIGIT THREE
        assert!(compile(r"a\sb").unwrap().is_match("a b"));
        assert!(!compile(r"a\sb").unwrap().is_match("a\u{a0}b"));
        assert!(compile(r"\w+").unwrap().find("é").is_none());
        assert!(compile(r"[\w-]+x").unwrap().is_match("a-x"));
        // é is not a word character, so there is a \b between "a" and "é"
        assert!(compile(r"\bé").unwrap().is_match("aé"));
        assert!(compile(r"\bx").unwrap().is_match("éx"));
        assert!(!compile(r"\Bx").unwrap().is_match("éx"));
        assert!(compile(r"[^\s]+").unwrap().is_match("é"));
        assert!(compile(r"[\D]").unwrap().is_match("x"));
    }

    #[test]
    fn misc_syntax() {
        assert!(compile(r"[[]").unwrap().is_match("["));
        assert!(compile(r"[]a]").unwrap().is_match("]"));
        assert!(compile(r"[^]a]").unwrap().is_match("b"));
        assert!(compile(r"[[:alpha:]]+").unwrap().is_match("abc"));
        assert!(compile(r"\Qa.b\E").unwrap().is_match("a.b"));
        assert!(!compile(r"\Qa.b\E").unwrap().is_match("axb"));
        assert!(compile(r"a&&b").unwrap().is_match("a&&b"));
        assert!(compile(r"[a&&b]").unwrap().is_match("&"));
        assert!(compile(r"\pL").unwrap().is_match("é"));
        assert!(compile(r"\p{Greek}").unwrap().is_match("α"));
        assert!(compile("(").is_err());
        for bad in ["a**", "a++", "a+*", "a{2}{3}", "a*{2}", "a*??", "a???"] {
            assert!(compile(bad).is_err(), "{bad}");
        }
        for good in [
            "a*?", "a+?", "a??", "a{2}?", "(a*)*", "a{,2}", "(?i)a*", "[*+]+", "a\\**",
        ] {
            let r = compile(good);
            assert!(r.is_ok(), "{good}: {r:?}");
        }
    }
}
