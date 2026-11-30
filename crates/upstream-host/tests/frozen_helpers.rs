//! Host-facing v3 values used in request validation and replay projections.
use kaivo_upstream_sdk::{form, time, valid_money};
use serde_json::json;
use upstream_host::json::{canonical, object, projected_len};

#[test]
fn frozen_money() {
    let max = "9".repeat(78);
    let over = "1".repeat(79);
    for (amount, currency, valid) in [
        ("0", "CNY", true),
        ("1", "A00", true),
        (&max, "ABCDEFGHIJK9", true),
        (&over, "CNY", false),
        ("", "CNY", false),
        ("01", "CNY", false),
        ("-1", "USD", false),
        ("1.0", "USD", false),
        ("１", "USD", false),
        ("1", "AB", false),
        ("1", "ABCDEFGHIJKLM", false),
        ("1", "0BC", false),
        ("1", "AbC", false),
        ("1", "A-B", false),
    ] {
        assert_eq!(valid_money(amount, currency), valid, "{amount} {currency}");
    }
}

#[test]
fn frozen_utc_time() {
    for (raw, timestamp, utc) in [
        (
            "0001-01-01T00:00:00Z",
            (-62_135_596_800, 0),
            "0001-01-01T00:00:00Z",
        ),
        (
            "1969-12-31T23:59:59.999999999Z",
            (-1, 999_999_999),
            "1969-12-31T23:59:59.999999999Z",
        ),
        ("1969-12-31T18:30:00-05:30", (0, 0), "1970-01-01T00:00:00Z"),
        (
            "1970-01-01T00:00:00.000000001Z",
            (0, 1),
            "1970-01-01T00:00:00.000000001Z",
        ),
        (
            "2000-02-29T23:59:59.120000000+00:30",
            (951_866_999, 120_000_000),
            "2000-02-29T23:29:59.12Z",
        ),
        (
            "9999-12-31T23:59:59.999999999Z",
            (253_402_300_799, 999_999_999),
            "9999-12-31T23:59:59.999999999Z",
        ),
    ] {
        assert_eq!(time::parse(raw), Some(timestamp), "{raw}");
        assert!(time::valid(timestamp));
        assert_eq!(time::format(timestamp).as_deref(), Some(utc));
    }
    for t in [
        (-62_135_596_801, 999_999_999),
        (253_402_300_800, 0),
        (0, 1_000_000_000),
    ] {
        assert!(!time::valid(t));
        assert_eq!(time::format(t), None);
    }
    for raw in [
        "0001-01-01T00:00:00+00:01",
        "9999-12-31T23:59:59-00:01",
        "0000-01-01T00:00:00Z",
        "1900-02-29T00:00:00Z",
        "2024-02-30T00:00:00Z",
        "1970-01-01T00:00:60Z",
        "1970-01-01T00:00:00.Z",
        "1970-01-01T00:00:00.0123456789Z",
        "1970-01-01T00:00:00+24:00",
        "1970-01-01T00:00:00+00:60",
    ] {
        assert_eq!(time::parse(raw), None, "{raw}");
    }
}

#[test]
fn frozen_json_object() {
    for (raw, value) in [
        (" {}", json!({})),
        (
            r#"{"a":[-9223372036854775808,18446744073709551615,true,false,null]}"#,
            json!({"a":[i64::MIN,u64::MAX,true,false,null]}),
        ),
        (r#"{"emoji":"\ud83d\ude00"}"#, json!({"emoji":"😀"})),
    ] {
        assert_eq!(object(raw.as_bytes()).unwrap(), value);
    }
    for raw in [
        br#"{"a":1,"\u0061":2}"#.as_slice(),
        br#"{"x":18446744073709551616}"#,
        br#"{"x":-9223372036854775809}"#,
        b"{}x",
        br#"{"n":1.0}"#,
        b"[]",
        br#"{"s":"\ud800"}"#,
    ] {
        assert_eq!(
            object(raw).unwrap_err().to_string(),
            "invalid strict JSON object"
        );
    }
    let mut full = b"{}".to_vec();
    full.resize(1 << 20, b' ');
    assert_eq!(object(&full).unwrap(), json!({}));
    full.push(b' ');
    assert_eq!(
        object(&full).unwrap_err().to_string(),
        "invalid strict JSON object"
    );
    for (depth, valid) in [(64, true), (65, false)] {
        for (open, close) in [("[", "]"), ("{\"a\":", "}")] {
            let raw = format!(
                "{{\"x\":{}0{}}}",
                open.repeat(depth - 1),
                close.repeat(depth - 1)
            );
            assert_eq!(object(raw.as_bytes()).is_ok(), valid);
        }
    }
}

#[test]
fn frozen_json_encodings() {
    for (v, bytes, len) in [
        (json!({}), "{}", 2),
        (json!([false, null, -10]), "[false,null,-10]", 16),
        (json!({"z":"é","a":2}), "{\"a\":2,\"z\":\"é\"}", 16),
        (json!("<&>"), "\"<&>\"", 20),
        (json!("\u{2028}\u{2029}"), "\"\u{2028}\u{2029}\"", 14),
        (
            json!("\0\u{1f}\n\t\r\u{8}\u{c}"),
            r#""\u0000\u001f\u000a\u0009\u000d\u0008\u000c""#,
            24,
        ),
        (json!("\"\\"), r#""\"\\""#, 6),
    ] {
        assert_eq!(canonical(&v), bytes.as_bytes());
        assert_eq!(projected_len(&v), len, "{v:?}");
    }
}

#[test]
fn frozen_form_bytes() {
    for (input, escaped) in [
        (b"".as_slice(), ""),
        (b"AZaz09-._~", "AZaz09-._~"),
        (b" +%&=/", "+%2B%25%26%3D%2F"),
        (&[0, 9, 127, 128, 255], "%00%09%7F%80%FF"),
        ("é".as_bytes(), "%C3%A9"),
    ] {
        assert_eq!(form::query_escape(input), escaped);
    }
    for (raw, fields) in [
        (b"&&".as_slice(), form::Values::new()),
        (
            b"key&key=+&k%65y=%2B&=%00%ff",
            form::Values::from([
                (vec![], vec![vec![0, 255]]),
                (b"key".to_vec(), vec![vec![], b" ".to_vec(), b"+".to_vec()]),
            ]),
        ),
        (
            b"x=a=b&semi=%3B",
            form::Values::from([
                (b"x".to_vec(), vec![b"a=b".to_vec()]),
                (b"semi".to_vec(), vec![b";".to_vec()]),
            ]),
        ),
    ] {
        assert_eq!(form::parse(raw), Some(fields));
    }
    for bad in [
        b"x=%".as_slice(),
        b"x=%0",
        b"x=%xz",
        b"%xx=v",
        b"ok=1&bad=;",
    ] {
        assert_eq!(form::parse(bad), None);
    }

    for (raw, encoded, signing) in [
        ("", "", Some("")),
        (
            "z=two+words&a=%ff&sign=old",
            "a=%FF&sign=old&z=two+words",
            Some("a=%FF&z=two+words"),
        ),
        ("b=2&a=1&a=", "a=1&a=&b=2", None),
        ("=v", "=v", None),
    ] {
        let fields = form::parse(raw.as_bytes()).unwrap();
        assert_eq!(form::encode_bytes(&fields), encoded.as_bytes());
        assert_eq!(form::encode(&fields), encoded);
        assert_eq!(form::canonical(&fields).as_deref(), signing);
    }
    let mut fields = form::parse(b"sign=old&sign=older").unwrap();
    form::set(&mut fields, "sign", "replacement value");
    assert_eq!(form::encode_bytes(&fields), b"sign=replacement+value");
}
