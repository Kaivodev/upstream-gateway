use kaivo_upstream_sdk::{form, json, money::valid_money, request::SecretName, time};
fn strict_canonical(b: &[u8]) -> Option<Vec<u8>> {
    Some(json::object(b)?.canonical().into_bytes())
}
fn placeholder(name: &str) -> Option<String> {
    Some(SecretName::new(name)?.placeholder())
}
include!("../../../testdata/v4-sdk-vectors.rs");
#[test]
fn decimal_precision_and_signed_json_spans() {
    use kaivo_upstream_sdk::money::{format_decimal, parse_decimal};
    for scale in [0, 2, 36] {
        let amount = "9".repeat(78);
        let text = format_decimal(&amount, scale).unwrap();
        assert_eq!(
            parse_decimal(&text, scale).as_deref(),
            Some(amount.as_str())
        );
    }
    assert_eq!(parse_decimal("0.01", 2).as_deref(), Some("1"));
    for s in ["1.001", "-1", "+1", "1.", "1e5", ""] {
        assert!(parse_decimal(s, 2).is_none());
    }
    let raw = br#"{"a/b":[{ "k" : "\u0061" }],"~":true}"#;
    let doc = json::object(raw).unwrap();
    assert_eq!(
        doc.pointer("/a~1b/0").unwrap().raw(),
        br#"{ "k" : "\u0061" }"#
    );
    assert_eq!(doc.pointer("/~0").unwrap().raw(), b"true");
    assert!(doc.pointer("/a~1b/00").is_none());
    assert!(json::object(br#"{"a":[{"x":1,"x":2}]}"#).is_none());
}
#[test]
fn standard_codes_match_the_registry() {
    let bytes = std::fs::read(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../crates/plugin-package/registry/codes.json"),
    )
    .unwrap();
    let registry = json::object(&bytes).unwrap();
    let codes = registry.pointer("/standard").unwrap().array().unwrap();
    assert_eq!(
        codes
            .iter()
            .map(|v| v.string().unwrap())
            .collect::<Vec<_>>(),
        kaivo_upstream_sdk::result::STANDARD_CODES
    );
}
#[test]
fn typed_graph_request_and_result_boundaries() {
    use kaivo_upstream_sdk::{graph::*, request::*, result::*};
    let key = SecretName::new("merchant").unwrap();
    let mut graph = Graph::default();
    let decoded = graph.decode(key, Decode::Hex).unwrap();
    let signature = graph
        .hmac(Hash::Sha256, decoded, vec![data(b"payload")], Encoding::Hex)
        .unwrap();
    assert!(graph.concat(vec![signature; 65]).is_err());
    let mut graph = Graph::default();
    assert!(graph.concat(vec![operand_node(0)]).is_err());
    let mut operand = data(b"x");
    for _ in 0..16 {
        operand = graph.concat(vec![operand]).unwrap();
    }
    assert!(graph.concat(vec![operand]).is_err());
    let mut req = http("api", "POST", "/orders");
    query_secret(&mut req, "a b", key);
    header_secret(&mut req, "Authorization", "Bearer ", key, "");
    form_secret(&mut req, "token", key);
    assert_eq!(req.target, "/orders?a+b=%7B%7Bsecret%3Amerchant%7D%7D");
    assert_eq!(req.headers[0].1[0], "Bearer {{secret:merchant}}");
    assert_eq!(req.body, b"token=%7B%7Bsecret%3Amerchant%7D%7D");
    assert_eq!(
        json_secret(br#"{ "nested" : ["replace"] }"#, "/nested/0", key).unwrap(),
        br#"{ "nested" : ["{{secret:merchant}}"] }"#
    );
    assert!(extra(None, None).unwrap().state.is_none());
    assert_eq!(extra(None, Some(vec![])).unwrap().state, Some(vec![]));
    assert!(extra(None, Some(vec![0; 4097])).is_none());
    let fields = vec![attribute("b", "2"), attribute("a", "1")];
    assert_eq!(
        form_post("https://api.example.com", fields).fields[0].name,
        "b"
    );
}

#[test]
fn json_depth_escapes_and_ordered_wire_fields() {
    let nested = |n| format!("{{\"key\":{}0{}}}", "[".repeat(n), "]".repeat(n));
    assert!(json::object(nested(63).as_bytes()).is_some());
    assert!(json::object(nested(64).as_bytes()).is_none());
    assert_eq!(
        json::object(br#"{"\ud83d\ude00":"\ud83d\ude01"}"#)
            .unwrap()
            .pointer("/😀")
            .unwrap()
            .string(),
        Some("😁")
    );
    for bad in [
        br#"{"a":1,}"#.as_slice(),
        br#"{"a":[1,]}"#,
        br#"{"a":"\udc00"}"#,
        br#"{"a":01}"#,
        br#"{"a":-9223372036854775809}"#,
        b"{\"x\":\"\xff\"}",
    ] {
        assert!(json::object(bad).is_none());
    }
    assert_eq!(
        form::ordered(b"z=1&a=2&z=%ff").unwrap(),
        vec![
            (b"z".to_vec(), b"1".to_vec()),
            (b"a".to_vec(), b"2".to_vec()),
            (b"z".to_vec(), vec![255])
        ]
    );
}

#[test]
fn result_helpers_use_the_registered_operation_types() {
    use kaivo_upstream_sdk::{result::*, types::Money};
    let money = Money {
        amount: "5".into(),
        currency: "USD".into(),
    };
    let r = refund(
        "order",
        "refund",
        money.clone(),
        money.clone(),
        RefundStatus::Succeeded,
        RefundBinding::RefundId,
    );
    assert_eq!(r.status, "succeeded");
    assert_eq!(r.binding, "refund-id");
    let m = movement(MovementKind::Reversal, money, true);
    assert_eq!(m.kind, "reversal");
    assert!(m.final_);
    let a = AttributeDeclaration {
        name: "buyer.ip",
        kind: AttributeType::Ip,
        required: true,
        privacy: Privacy::Buyer,
    };
    let fields = [attribute("buyer.ip", "127.0.0.1")];
    assert!(matches!(a.read(&fields),Ok(Some(AttributeValue::Ip(ip))) if ip.is_loopback()));
    assert!(a.read(&[]).is_err());
}

#[test]
fn query_template_preserves_question_marks_inside_values() {
    use kaivo_upstream_sdk::request::*;
    let key = SecretName::new("key").unwrap();
    for (target, want) in [
        ("/lookup?", "/lookup?sig="),
        ("/lookup?return=/a?", "/lookup?return=/a?&sig="),
        ("/lookup?return=/a?&", "/lookup?return=/a?&sig="),
    ] {
        let mut r = http("api", "GET", target);
        query_secret(&mut r, "sig", key);
        assert_eq!(r.target, format!("{want}%7B%7Bsecret%3Akey%7D%7D"));
    }
}

fn encode_bytes(format: &str, raw: &[u8]) -> Vec<u8> {
    use kaivo_upstream_sdk::encoding::*;
    match format {
        "hex" => hex_encode(raw, false),
        "hex-upper" => hex_encode(raw, true),
        "base64" => base64_encode(raw),
        "base64url" => base64url_encode(raw),
        _ => unreachable!(),
    }
    .into_bytes()
}

fn decode_bytes(format: &str, raw: &[u8]) -> Option<Vec<u8>> {
    use kaivo_upstream_sdk::encoding::*;
    match format {
        "hex" => hex_decode(raw),
        "base64" => base64_decode(raw),
        "base64url" => base64url_decode(raw),
        _ => unreachable!(),
    }
}

#[test]
fn sdk_decoders_require_canonical_padding() {
    use kaivo_upstream_sdk::encoding::*;
    for format in ["hex", "base64", "base64url"] {
        assert_eq!(decode_bytes(format, b""), Some(vec![]));
    }
    for (standard, url) in [("Zg==", "Zg"), ("Zm8=", "Zm8"), ("+/8=", "-_8")] {
        assert!(base64_decode(standard.trim_end_matches('=').as_bytes()).is_none());
        assert!(base64url_decode([url, "="].concat().as_bytes()).is_none());
        assert!(base64url_decode(standard.as_bytes()).is_none());
    }
}

#[test]
fn json_members_follow_document_order_and_expose_typed_values() {
    use json::Kind::*;
    let doc =
        json::object(br#"{"z":{"\u0062":true,"a":false}, "a":[null,"3",2], "\u006d":{}}"#).unwrap();
    let members: Vec<_> = doc.members().unwrap().map(|(k, v)| (k, v.kind())).collect();
    assert_eq!(members, [("z", Object), ("a", Array), ("m", Object)]);
    let inner = doc
        .pointer("/z")
        .unwrap()
        .members()
        .unwrap()
        .map(|(k, v)| (k, v.as_bool()))
        .collect::<Vec<_>>();
    assert_eq!(inner, [("b", Some(true)), ("a", Some(false))]);
    assert_eq!(doc.pointer("/m").unwrap().members().unwrap().count(), 0);
    assert_eq!(
        doc.canonical(),
        r#"{"a":[null,"3",2],"m":{},"z":{"a":false,"b":true}}"#
    );
    for (path, kind) in [
        ("", Object),
        ("/a", Array),
        ("/a/0", Null),
        ("/a/1", String),
        ("/a/2", Number),
        ("/z/b", Bool),
    ] {
        let value = doc.pointer(path).unwrap();
        assert_eq!(value.kind(), kind);
        assert_eq!(value.is_null(), kind == Null);
        assert_eq!(value.members().is_some(), kind == Object);
        assert_eq!(value.as_bool().is_some(), kind == Bool);
        assert_eq!(value.as_i64().is_some(), kind == Number);
        assert_eq!(value.as_u64().is_some(), kind == Number);
    }
    assert!(json::object(br#"{"z":{"a":0,"\u0061":1}}"#).is_none());
}

#[test]
fn json_integer_accessors_respect_spelling_and_range() {
    for (text, signed, unsigned) in [
        ("0", Some(0), Some(0)),
        ("-1", Some(-1), None),
        ("-9223372036854775808", Some(i64::MIN), None),
        ("9223372036854775807", Some(i64::MAX), Some(i64::MAX as u64)),
        ("9223372036854775808", None, Some(i64::MAX as u64 + 1)),
        ("18446744073709551615", None, Some(u64::MAX)),
    ] {
        let raw = format!(r#"{{"n":{text}}}"#);
        let doc = json::object(raw.as_bytes()).unwrap();
        let n = doc.pointer("/n").unwrap();
        assert_eq!((n.as_i64(), n.as_u64()), (signed, unsigned));
    }
    for text in [
        "-9223372036854775809",
        "18446744073709551616",
        "-0",
        "1.0",
        "1e3",
    ] {
        let raw = format!(r#"{{"n":{text}}}"#);
        assert!(json::object(raw.as_bytes()).is_none(), "{text}");
    }
}

#[test]
fn form_accessors_distinguish_absent_empty_and_repeated_bytes() {
    let mut values = form::parse(b"x=&%ff=1&%ff=%00&z=kept").unwrap();
    assert_eq!(form::single(&values, b"x"), Some(b"".as_slice()));
    for key in [b"x0".as_slice(), b"\xff"] {
        assert_eq!(form::single(&values, key), None);
    }
    assert!(form::all(&values, b"absent").is_empty());
    assert_eq!(form::all(&values, b"\xff"), [b"1".to_vec(), vec![0]]);
    form::set(&mut values, b"\xff", b"\x00\xff");
    form::set(&mut values, b"new", b"v");
    assert_eq!(form::single(&values, b"\xff"), Some(b"\x00\xff".as_slice()));
    assert_eq!(form::encode(&values), "new=v&x=&z=kept&%FF=%00%FF");
}

#[test]
fn quote_spells_strings_like_canonical_serialization() {
    for s in [
        "",
        "plain",
        "quote \" and backslash \\",
        "controls \u{0}\u{8}\n\r\t\u{1f}",
        "del \u{7f} and line separator \u{2028}",
        "non-ascii \u{4e2d}\u{6587} \u{1f600}",
        "/slash</script>",
    ] {
        let quoted = json::quote(s);
        let object = format!("{{\"k\":{quoted}}}");
        let value = json::object(object.as_bytes()).expect("quoted string parses");
        assert_eq!(value.pointer("/k").and_then(|v| v.string()), Some(s));
        assert_eq!(value.canonical(), object, "{s:?}");
        assert_eq!(
            strict_canonical(object.as_bytes()).as_deref(),
            Some(object.as_bytes())
        );
    }
}
