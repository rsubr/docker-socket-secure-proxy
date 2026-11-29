//! Ports of internal/redact/redact_test.go plus parity checks.

use std::io::{self, Read};
use std::sync::mpsc;
use std::time::Duration;

use dssp::goregex::compile;
use dssp::redact::{Options, Redactor};

fn run(o: Options, input: &str) -> String {
    let out = Redactor::new(o)
        .bytes(input.as_bytes())
        .unwrap_or_else(|e| panic!("{e}"));
    String::from_utf8(out).unwrap().trim().to_string()
}

fn run_bytes(o: Options, input: &[u8]) -> Vec<u8> {
    Redactor::new(o)
        .bytes(input)
        .unwrap_or_else(|e| panic!("{e}"))
}

fn opts() -> Options {
    Options::default()
}

#[test]
fn env_and_preservation() {
    let input = r#"{"Id":"abc","Size":18446744073709551615,"F":1.50,"E":1e3,"Config":{"Env":["OPENAPI_KEY=supersecret123","DB_PASSWORD=hunter2","PATH=/usr/bin","NOEQ"],"Labels":{"traefik.enable":"true","a.password":"keepme"}},"Mounts":null,"x":"a<b"}"#;
    let want = r#"{"Id":"abc","Size":18446744073709551615,"F":1.50,"E":1e3,"Config":{"Env":["OPENAPI_KEY=REDACTED","DB_PASSWORD=REDACTED","PATH=REDACTED","NOEQ"],"Labels":{"traefik.enable":"true","a.password":"keepme"}},"Mounts":null,"x":"a<b"}"#;
    assert_eq!(run(opts(), input), want);
}

#[test]
fn key_based_and_swarm() {
    let input = r#"{"JoinTokens":{"Worker":"SWMTKN-1-x","Manager":"SWMTKN-1-y"},"Spec":{"Name":"cfg","Data":"c2VjcmV0","CAConfig":{"SigningCAKey":"K","SigningCACert":"C","NodeCertExpiry":1},"TaskTemplate":{"ContainerSpec":{"Env":["A=b"],"Secrets":[{"SecretName":"s1","SecretID":"id1","File":{"Name":"s1"}}]}}},"AuthConfig":{"username":"u","password":"p"},"IdentityToken":"tok","Password":"","Settings":{"Env":["X=1"]}}"#;
    let got = run(opts(), input);
    for bad in [
        "SWMTKN", "c2VjcmV0", "\"K\"", "\"C\"", "\"p\"", "\"tok\"", "A=b", "X=1",
    ] {
        assert!(!got.contains(bad), "leaked {bad} in {got}");
    }
    for good in [
        r#""SecretName":"s1""#,
        r#""SecretID":"id1""#,
        r#""NodeCertExpiry":1"#,
        r#""Password":"""#,
        r#""Name":"cfg""#,
    ] {
        assert!(got.contains(good), "lost {good} in {got}");
    }
}

#[test]
fn data_outside_spec_kept() {
    let got = run(opts(), r#"{"GraphDriver":{"Data":{"LowerDir":"/x"}}}"#);
    assert!(got.contains("/x"), "{got}");
}

#[test]
fn heuristics() {
    let cases = [
        (
            r#"{"Cmd":["app","--password","pw1","--token=abc","--log-level=debug"]}"#,
            r#"{"Cmd":["app","--password","REDACTED","--token=REDACTED","--log-level=debug"]}"#,
        ),
        (r#"{"Command":"sleep 3600"}"#, r#"{"Command":"sleep 3600"}"#),
        (
            r#"{"Command":"sh -c \"DB_PASS=x run --api-key 123 --port 80\""}"#,
            r#"{"Command":"sh -c \"DB_PASS=REDACTED run --api-key REDACTED --port 80\""}"#,
        ),
        (
            r#"{"History":[{"CreatedBy":"/bin/sh -c #(nop)  ENV TOKEN=abc"}]}"#,
            r#"{"History":[{"CreatedBy":"/bin/sh -c #(nop)  ENV TOKEN=REDACTED"}]}"#,
        ),
        (
            r#"{"Entrypoint":["curl","https://user:pw@host/x"]}"#,
            r#"{"Entrypoint":["curl","https://user:REDACTED@host/x"]}"#,
        ),
        (
            r#"{"Args":["-H","Authorization: Bearer abcdefghijkl"]}"#,
            r#"{"Args":["-H","Authorization: Bearer REDACTED"]}"#,
        ),
        (
            r#"{"x":"-----BEGIN RSA PRIVATE KEY-----\nabc\n-----END RSA PRIVATE KEY-----"}"#,
            r#"{"x":"REDACTED"}"#,
        ),
    ];
    for (input, want) in cases {
        assert_eq!(run(opts(), input), want, "in {input}");
    }
}

#[test]
fn labels() {
    let input = r#"{"Labels":{"traefik.http.middlewares.a.basicauth.users":"u:$apr1$x","k":"v"}}"#;
    let o = Options {
        redact_labels: true,
        ..Default::default()
    };
    assert_eq!(
        run(o, input),
        r#"{"Labels":{"traefik.http.middlewares.a.basicauth.users":"REDACTED","k":"REDACTED"}}"#
    );
    let o = Options {
        redact_label_keys: vec![compile("basicauth").unwrap()],
        ..Default::default()
    };
    assert_eq!(
        run(o, input),
        r#"{"Labels":{"traefik.http.middlewares.a.basicauth.users":"REDACTED","k":"v"}}"#
    );
    let o = Options {
        patterns: vec![compile(r"\$apr1\$\S+").unwrap()],
        ..Default::default()
    };
    let got = run(o, input);
    assert!(got.contains(r#""u:REDACTED""#), "{got}");
}

#[test]
fn ndjson() {
    let input = r#"{"Type":"container","Action":"exec_start: sh -c TOKEN=abc","Actor":{"Attributes":{"name":"x","image":"y"}}}"#.to_string() + "\n" + r#"{"a":1}"# + "{\"b\":[]}";
    let got = run(opts(), &input);
    let lines: Vec<&str> = got.split('\n').collect();
    assert!(lines.len() == 3 && !got.contains("abc"), "{got:?}");
}

#[test]
fn invalid_fails_closed() {
    for input in [r#"{"a":"#, r#"{"a":1}}"#, "[1,2", "nope"] {
        assert!(
            Redactor::new(opts()).bytes(input.as_bytes()).is_err(),
            "expected error for {input:?}"
        );
    }
}

/// A `Read` fed from a channel; EOF when the sender is dropped.
struct ChanRead {
    rx: mpsc::Receiver<Vec<u8>>,
    cur: Vec<u8>,
}

impl Read for ChanRead {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        while self.cur.is_empty() {
            match self.rx.recv() {
                Ok(v) => self.cur = v,
                Err(_) => return Ok(0),
            }
        }
        let n = buf.len().min(self.cur.len());
        buf[..n].copy_from_slice(&self.cur[..n]);
        self.cur.drain(..n);
        Ok(n)
    }
}

/// Stream must emit each value as soon as it is complete, without waiting for EOF.
#[test]
fn streaming_flushes_per_object() {
    let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>();
    let (out_tx, out_rx) = mpsc::channel::<Vec<u8>>();
    let h = std::thread::spawn(move || {
        Redactor::new(Options::default()).stream(
            ChanRead {
                rx: in_rx,
                cur: Vec::new(),
            },
            |v| {
                out_tx
                    .send(v.to_vec())
                    .map_err(|_| io::Error::other("closed"))
            },
        )
    });
    in_tx.send(b"{\"Env\":[\"A=b\"]}\n".to_vec()).unwrap();
    let s = out_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("first event not flushed before stream end");
    assert_eq!(
        String::from_utf8(s).unwrap(),
        "{\"Env\":[\"A=REDACTED\"]}\n"
    );
    drop(in_tx);
    h.join().unwrap().expect("stream error");
}

// ---------------------------------------------------------------------------
// parity pitfalls
// ---------------------------------------------------------------------------

#[test]
fn order_numbers_and_raw_text_preserved() {
    // duplicate keys, key order, escapes, number text and invalid UTF-8 survive untouched
    let input =
        br#"{ "b" : 1.50 , "a":[ 1e999, -0, 0.0e-0 ], "b":"\/\u003c\ud800x", "k\/ey":"v\u00e9" }"#;
    let want = br#"{"b":1.50,"a":[1e999,-0,0.0e-0],"b":"\/\u003c\ud800x","k\/ey":"v\u00e9"}"#;
    assert_eq!(run_bytes(opts(), input), [&want[..], b"\n"].concat());
    let raw = b"{\"a\":\"\xff\xfe\"}";
    assert_eq!(run_bytes(opts(), raw), [&raw[..], b"\n"].concat());
}

#[test]
fn changed_strings_are_reencoded_like_jsontext() {
    // only quote, backslash and control characters are escaped; everything else is raw
    let got = run_bytes(
        opts(),
        br#"{"Env":["A=\u001f\b\f\n\r\t\"\\/<>&\u007f\u2028\u00e9"]}"#,
    );
    assert_eq!(got, b"{\"Env\":[\"A=REDACTED\"]}\n");
    let o = Options {
        patterns: vec![compile("X").unwrap()],
        ..Default::default()
    };
    let got = run_bytes(
        o,
        b"{\"v\":\"X\\u001f\\b\\f\\n\\r\\t\\\"\\\\\\/<>&\\u007f\\u2028\\u00e9\\ud800\xff\"}",
    );
    assert_eq!(got, "{\"v\":\"REDACTED\\u001f\\b\\f\\n\\r\\t\\\"\\\\/<>&\u{7f}\u{2028}\u{e9}\u{fffd}\u{fffd}\"}\n".as_bytes());
}

#[test]
fn leading_zero_numbers_split_like_go() {
    // jsontext reads "01" as the two values 0 and 1
    assert_eq!(run(opts(), "01"), "0\n1");
    assert_eq!(run(opts(), "nullnull 12 true"), "null\nnull\n12\ntrue");
    assert_eq!(run(opts(), ""), "");
    assert_eq!(run(opts(), " \n\t "), "");
    assert_eq!(run(opts(), "true 1 \"s\" null"), "true\n1\n\"s\"\nnull");
}

#[test]
fn syntax_errors() {
    let bad: &[&[u8]] = &[
        b"truex",
        b"1.5.5",
        b"[1,]",
        b"{\"a\":1,}",
        b"-",
        b"1e",
        b"1.",
        b"{\"a\" 1}",
        b"{1:2}",
        b"\"\\x\"",
        b"\"a\nb\"",
        b"[}",
        b"{\"a\":1 \"b\":2}",
        b"[1 2]",
        b"tru",
        b"{",
        b"\"abc",
        b"x",
        b"[1]x",
        b"\xef\xbb\xbf{}",
        b"{\"a\":\"\\u00zz\"}",
        b"]",
        b":",
        b"{\"a\":1:2}",
    ];
    for b in bad {
        let e = Redactor::new(opts())
            .bytes(b)
            .err()
            .unwrap_or_else(|| panic!("expected error for {:?}", String::from_utf8_lossy(b)));
        assert!(e.to_string().starts_with("jsontext: "), "{e}");
    }
    let msg = |s: &str| {
        Redactor::new(opts())
            .bytes(s.as_bytes())
            .unwrap_err()
            .to_string()
    };
    assert_eq!(
        msg(r#"{"a":"#),
        r#"jsontext: unexpected EOF within "/a" after offset 5"#
    );
    assert_eq!(
        msg(r#"{"a":1}}"#),
        "jsontext: invalid character '}' at start of value after offset 7"
    );
    assert_eq!(msg("[1,2"), "jsontext: unexpected EOF after offset 4");
    assert_eq!(
        msg("nope"),
        "jsontext: invalid character 'o' in literal null (expecting 'u') after offset 1"
    );
    assert_eq!(
        msg("truex"),
        "jsontext: invalid character 'x' at start of value after offset 4"
    );
    assert_eq!(
        msg("x"),
        "jsontext: invalid character 'x' at start of value"
    );
}

#[test]
fn max_depth() {
    let ok = format!("{}{}", "[".repeat(10000), "]".repeat(10000));
    assert!(Redactor::new(opts()).bytes(ok.as_bytes()).is_ok());
    let deep = format!("{}{}", "[".repeat(10001), "]".repeat(10001));
    let e = Redactor::new(opts())
        .bytes(deep.as_bytes())
        .unwrap_err()
        .to_string();
    assert!(e.starts_with("jsontext: exceeded max depth"), "{e}");
}

#[test]
fn context_rules() {
    // labels: not redacted by default, nested objects below label values use normal rules
    assert_eq!(
        run(opts(), r#"{"Labels":{"password":"x"}}"#),
        r#"{"Labels":{"password":"x"}}"#
    );
    assert_eq!(
        run(opts(), r#"{"Labels":{"a":{"Env":["x=y"],"password":"z"}}}"#),
        r#"{"Labels":{"a":{"Env":["x=REDACTED"],"password":"REDACTED"}}}"#
    );
    // Env: scalar strings, non-strings untouched, objects recursed
    assert_eq!(run(opts(), r#"{"Env":"A=b"}"#), r#"{"Env":"A=REDACTED"}"#);
    assert_eq!(
        run(opts(), r#"{"Env":[1,null,true,{"password":"p"},["B=c"]]}"#),
        r#"{"Env":[1,null,true,{"password":"REDACTED"},["B=REDACTED"]]}"#
    );
    // numbers/bools/null under an "all" key stay, empty strings stay
    assert_eq!(
        run(opts(), r#"{"password":[1,null,true,"","s",{"x":"y"}]}"#),
        r#"{"password":[1,null,true,"","REDACTED",{"x":"REDACTED"}]}"#
    );
    // reference keys keep their value; Secret inside is redacted; authorization is not
    assert_eq!(
        run(
            opts(),
            r#"{"Secrets":[{"SecretName":"x","Secret":"y"}],"authorization":"Bearer x","Auth":"a","Auths":{"h":"b"},"AuthConfig":"c"}"#
        ),
        r#"{"Secrets":[{"SecretName":"x","Secret":"REDACTED"}],"authorization":"Bearer x","Auth":"REDACTED","Auths":{"h":"REDACTED"},"AuthConfig":"REDACTED"}"#
    );
    // Spec.Data at any depth below Spec
    assert_eq!(
        run(opts(), r#"{"Spec":{"a":{"b":{"Data":"x"}}},"Data":"keep"}"#),
        r#"{"Spec":{"a":{"b":{"Data":"REDACTED"}}},"Data":"keep"}"#
    );
    // heuristics inside arrays: redactNext is per array, reset after use
    assert_eq!(
        run(opts(), r#"{"Cmd":["--password","--token","x"]}"#),
        r#"{"Cmd":["--password","REDACTED","x"]}"#
    );
    assert_eq!(
        run(opts(), r#"{"Cmd":["--password",[ "a","--token","b"],"c"]}"#),
        r#"{"Cmd":["--password",["a","--token","REDACTED"],"REDACTED"]}"#
    );
    // a private key anywhere is redacted, an unterminated one to the end of the string
    assert_eq!(
        run(opts(), r#"{"x":"a -----BEGIN PRIVATE KEY-----\nabc"}"#),
        r#"{"x":"a REDACTED"}"#
    );
    // already REDACTED values are left byte-identical
    assert_eq!(
        run(opts(), r#"{"password":"REDACTED"}"#),
        r#"{"password":"REDACTED"}"#
    );
}

#[test]
fn heuristic_examples_match_go() {
    let cmd = r#"{"Cmd":"curl https://u:p@h/ Basic abcdefgh --user-pass=x FOO=bar foo=bar mypassword=\"a b\" --token 'a b' -token x"}"#;
    assert_eq!(
        run(opts(), cmd),
        r#"{"Cmd":"curl https://u:REDACTED@h/ Basic REDACTED --user-pass=REDACTED FOO=REDACTED foo=bar mypassword=REDACTED --token REDACTED -token REDACTED"}"#
    );
    assert_eq!(
        run(opts(), r#"{"Cmd":"a --password -x b"}"#),
        r#"{"Cmd":"a --password -x b"}"#
    );
    assert_eq!(
        run(opts(), r#"{"Cmd":"ENV A b"}"#),
        r#"{"Cmd":"ENV A REDACTED"}"#
    );
    assert_eq!(
        run(opts(), r#"{"Cmd":"ARG X=y"}"#),
        r#"{"Cmd":"ARG X=REDACTED"}"#
    );
    assert_eq!(
        run(opts(), r#"{"Cmd":"ENV   A    b"}"#),
        r#"{"Cmd":"ENV A    REDACTED"}"#
    );
    // ASCII-only \b, \s, \w semantics: a non-breaking space is not whitespace for the flag rule
    assert_eq!(
        run(opts(), "{\"Cmd\":\"--token\u{a0}abc\"}"),
        "{\"Cmd\":\"--token\u{a0}abc\"}"
    );
    // é is not a word char: "é" + ENV is not a word boundary problem
    assert_eq!(
        run(opts(), "{\"Cmd\":\"\u{e9}ENV A b\"}"),
        "{\"Cmd\":\"\u{e9}ENV A REDACTED\"}"
    );
    assert_eq!(
        run(opts(), "{\"Cmd\":\"aENV A b\"}"),
        "{\"Cmd\":\"aENV A b\"}"
    );
}

#[test]
fn user_patterns_use_ascii_classes() {
    let o = Options {
        patterns: vec![compile(r"\d+").unwrap(), compile(r"\bfoo\b").unwrap()],
        ..Default::default()
    };
    // Arabic-indic digit is not \d in Go
    assert_eq!(
        run(o, "{\"v\":\"12 \u{663} foo \u{e9}foo\"}"),
        "{\"v\":\"REDACTED \u{663} REDACTED \u{e9}foo\"}".replace("\u{e9}foo", "\u{e9}REDACTED")
    );
}
