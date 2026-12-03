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
