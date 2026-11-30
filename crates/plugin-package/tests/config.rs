mod common;
use common::payment;
use plugin_package::{Manifest, json::canonical};
use serde_json::{Value, json};
use std::collections::BTreeMap;

fn definition(kind: &str, constraints: Value) -> Value {
    let mut field = json!({"type":kind,"required":true});
    field
        .as_object_mut()
        .unwrap()
        .extend(constraints.as_object().unwrap().clone());
    field
}

fn parse_config(config: Value) -> anyhow::Result<Manifest> {
    let mut m = payment();
    m["config"] = config;
    Manifest::parse(&canonical(&m))
}

#[test]
fn schema_constraints() {
    for (kind, limit) in [("string", 8192), ("digits", 8192)] {
        for (max, ok) in [(0, false), (1, true), (limit, true), (limit + 1, false)] {
            assert_eq!(
                parse_config(json!({"v":definition(kind,json!({"max":max}))})).is_ok(),
                ok
            );
        }
        for c in [
            json!({}),
            json!({"max":1,"min":0}),
            json!({"max":1,"values":["a"]}),
        ] {
            assert!(parse_config(json!({"v":definition(kind,c)})).is_err());
        }
    }
    for (kind, c) in [
        ("integer", json!({"min":0})),
        ("integer", json!({"max":1})),
        ("integer", json!({"min":2,"max":1})),
        ("integer", json!({"min":0,"max":u64::MAX})),
        ("enum", json!({"values":["a",""]})),
        ("integer", json!({"min":0,"max":1,"values":["1"]})),
        ("enum", json!({})),
        ("enum", json!({"values":["a","a"]})),
        ("enum", json!({"values":["a"],"max":1})),
        ("enum", json!({"values":["a"],"min":0})),
        ("unknown", json!({})),
    ] {
        assert!(
            parse_config(json!({"v":definition(kind,c)})).is_err(),
            "{kind}"
        );
    }
    assert!(parse_config(json!({"v":definition("integer",json!({"min":1,"max":1}))})).is_ok());
    for kind in ["boolean", "base_url", "timezone"] {
        for c in [json!({"min":0}), json!({"max":1}), json!({"values":["a"]})] {
            assert!(parse_config(json!({"v":definition(kind,c)})).is_err());
        }
    }
    for n in [0, 1, 300] {
        let values = (0..n).map(|i| i.to_string()).collect::<Vec<_>>();
        assert_eq!(
            parse_config(json!({"v":definition("enum",json!({"values":values}))})).is_ok(),
            n > 0
        );
    }
    for n in [0, 1, 256, 257] {
        assert_eq!(
            parse_config(json!({"v":definition("enum",json!({"values":["x".repeat(n)]}))})).is_ok(),
            (1..=256).contains(&n)
        );
    }
    for n in [0, 1, 64, 65] {
        assert_eq!(
            parse_config(json!({("a".repeat(n)):definition("boolean",json!({}))})).is_ok(),
            (1..=64).contains(&n)
        );
    }
    for n in [0, 300] {
        let fields: BTreeMap<_, _> = (0..n)
            .map(|i| (format!("v{i}"), definition("boolean", json!({}))))
            .collect();
        assert!(parse_config(json!(fields)).is_ok());
    }
    for bad in [
        json!({"entry":{"type":"boolean"}}),
        json!({"_x":{"type":"boolean","required":false}}),
    ] {
        assert!(parse_config(bad).is_err());
    }
}

fn check_values(kind: &str, constraints: Value, valid: &[&str], invalid: &[&str]) {
    let m = parse_config(json!({"value":definition(kind,constraints)})).unwrap();
    for (cases, ok) in [(valid, true), (invalid, false)] {
        for &v in cases {
            assert_eq!(
                m.check_config(&BTreeMap::from([("value".into(), v.into())]), false)
                    .is_ok(),
                ok,
                "{kind} value {v:?}"
            );
        }
    }
}

#[test]
fn config_values_and_references() {
    check_values(
        "string",
        json!({"max":4}),
        &["雪", "a雪", "abcd", "a\r\n\t"],
        &["", "雪球", "abcde", "\0", "a\u{1b}b", "\u{7f}", "\u{85}"],
    );
    check_values(
        "digits",
        json!({"max":2}),
        &["0", "00", "99"],
        &["", "003", "-1", "+1", "２", "1 "],
    );
    check_values(
        "integer",
        json!({"min":-3,"max":4}),
        &["-3", "0", "4"],
        &["-4", "5", "-0", "01", "+1", "-01", "1.0", "1e0", " 0", ""],
    );
    check_values(
        "integer",
        json!({"min":i64::MIN,"max":i64::MAX}),
        &["-9223372036854775808", "9223372036854775807"],
        &["-9223372036854775809", "9223372036854775808"],
    );
    check_values(
        "boolean",
        json!({}),
        &["true", "false"],
        &["True", "FALSE", "1", "0", ""],
    );
    check_values(
        "enum",
        json!({"values":["yes","雪"]}),
        &["yes", "雪"],
        &["Yes", "", "no"],
    );
    check_values(
        "timezone",
        json!({}),
        &["Z", "+00:00", "-00:00", "-13:59", "+14:00", "-14:00"],
        &[
            "z",
            "UTC",
            "±00:00",
            "+14:01",
            "-14:01",
            "+15:00",
            "+00:60",
            "00:00",
            "+1:00",
            "+01:0x",
            "+0/:00",
            "+０１:00",
        ],
    );
    let m=parse_config(json!({"opt":{"type":"boolean","required":false},"flag":{"type":"boolean","required":true}})).unwrap();
    assert!(m.check_config(&BTreeMap::new(), false).is_err());
    let mut values = BTreeMap::from([("flag".into(), "false".into())]);
    m.check_config(&values, false).unwrap();
    values.insert("undeclared".into(), "UNTRUSTED".repeat(80));
    assert!(!format!("{:#}", m.check_config(&values, false).unwrap_err()).contains("UNTRUSTED"));
    values.remove("undeclared");
    values.insert("opt".into(), "UNTRUSTED".repeat(80));
    assert!(!format!("{:#}", m.check_config(&values, false).unwrap_err()).contains("UNTRUSTED"));
}

#[test]
fn config_base_urls_and_http_switch() {
    check_values(
        "base_url",
        json!({}),
        &[
            "https://localhost",
            "https://api.svc",
            "https://127.0.0.1:1",
            "https://api.test:65535/path",
            "https://a.b/c/",
            "https://a.b/a%2Fb//%2E",
        ],
        &[
            "http://api.example.com",
            "https://ok/{{secret:x}}",
            "https://Bad",
            "https://a:b@c",
            "https://ok/a/../b",
            "https://ok/.",
            "https://ok/%2",
            "https://ok:0",
            "https://ok:65536",
            "https://ok?q",
            "https://ok/#f",
            "https://ok\\path",
        ],
    );
    let m = parse_config(json!({"base":definition("base_url",json!({}))})).unwrap();
    let v = BTreeMap::from([("base".into(), "http://localhost:8080/x".into())]);
    assert!(m.check_config(&v, false).is_err());
    m.check_config(&v, true).unwrap();
    for url in ["http://a:b@localhost", "http://ok/../bad", "ftp://host"] {
        assert!(
            m.check_config(&BTreeMap::from([("base".into(), url.into())]), true)
                .is_err()
        );
    }
    for n in [2048, 2049] {
        let prefix = "https://x/";
        let v = BTreeMap::from([(
            "base".into(),
            format!("{prefix}{}", "a".repeat(n - prefix.len())),
        )]);
        assert_eq!(m.check_config(&v, false).is_ok(), n == 2048);
    }
}

#[test]
fn config_value_length_limits_count_bytes() {
    for (kind, limit, unit) in [("digits", 8192, "9"), ("string", 8192, "é")] {
        let m = parse_config(json!({"v":definition(kind,json!({"max":limit}))})).unwrap();
        let largest = unit.repeat(limit / unit.len());
        for (s, ok) in [(largest.clone(), true), (format!("{largest}0"), false)] {
            assert_eq!(
                m.check_config(&BTreeMap::from([("v".into(), s)]), false)
                    .is_ok(),
                ok
            );
        }
    }
    let mut m = payment();
    m["config"] = json!({"v":definition("integer",json!({"min":i64::MIN,"max":i64::MAX}))});
    let valid = String::from_utf8(canonical(&m)).unwrap();
    for (accepted, overflow) in [
        ("-9223372036854775808", "-9223372036854775809"),
        ("9223372036854775807", "9223372036854775808"),
    ] {
        assert!(Manifest::parse(valid.replace(accepted, overflow).as_bytes()).is_err());
    }
}
