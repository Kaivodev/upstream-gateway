use super::*;

fn classify(body: &[u8]) -> Step {
    crate::response::api_response(200, body, &["msg"], |code, fields| {
        assert_eq!(code, -1);
        if crate::response::string_field(fields, "msg").as_deref() == Some("🍵") {
            rejected("decoded")
        } else {
            rejected("other")
        }
    })
}

#[test]
fn decodes_keys_and_selected_strings_but_only_checks_escape_syntax_in_skipped_strings() {
    for body in [
        br#"{"\u0063ode":-1,"m\u0073g":"\uD83C\uDF75","extra":{"\ud800":[true,null,1e999,-0.0]}}"#
            .as_slice(),
        b"{\"code\":-1,\"msg\":\"\\ud83c\\udf75\",\"extra\":\"\xff\"}",
    ] {
        assert!(matches!(classify(body), Step::Fail(Failure::Rejected(code)) if code == "decoded"));
    }
    for body in [
        br#"{"code":-1,"\udc00":0}"#.as_slice(),
        br#"{"code":-1,"extra":"\ud80z"}"#,
        br#"{"code":-1,"extra":[0,]}"#,
        br#"{"code":-1,"extra":{"x":false,}}"#,
        br#"{"code":-1,"extra":01}"#,
        b"{\"code\":-1,\"\xff\":0}",
        b"{\"code\":-1,\"extra\":\"a\nb\"}",
        // A repeated recognized member is ambiguous, however it is spelled.
        br#"{"code":1,"\u0063ode":-1,"msg":"\ud800"}"#,
        br#"{"code":-1,"code":-1}"#,
    ] {
        assert_unknown(classify(body), "response_json");
    }
    // A repeated msg only loses its text; unrecognized members may repeat.
    for body in [
        br#"{"code":-1,"msg":"\uD83C\uDF75","m\u0073g":"\uD83C\uDF75"}"#.as_slice(),
        br#"{"code":-1,"extra":1,"extra":2}"#,
    ] {
        assert!(matches!(classify(body), Step::Fail(Failure::Rejected(code)) if code == "other"));
    }
}

#[test]
fn only_query_trims_before_stripping_one_bom() {
    let prefixed = b" \t\xef\xbb\xbf \n{\"code\":-1}";
    let order = order("A");
    let query = |body| {
        query_payment(
            &order,
            &[http(200, body)],
            Some(&config().endpoint),
            || panic!(),
        )
    };
    assert!(
        matches!(query(prefixed), Step::Fail(Failure::Rejected(code)) if code == "epay_code_-1")
    );
    assert_unknown(classify(prefixed), "response_json");
    assert_unknown(
        query(b"\xef\xbb\xbf\xef\xbb\xbf{\"code\":-1}"),
        "response_json",
    );
    assert_unknown(query(b"{\"code\":-1,\"extra\":\"\xff\"}"), "response_json");
}

#[test]
fn skips_nested_containers_without_a_depth_limit_like_v3() {
    for depth in [1, 128, 129, 1024, 100_000] {
        let body = format!(
            r#"{{"code":-1,"extra":{}0{}}}"#,
            "[".repeat(depth),
            "]".repeat(depth)
        );
        let step = classify(body.as_bytes());
        assert!(matches!(step, Step::Fail(Failure::Rejected(code)) if code == "other"));
        let unclosed = format!(r#"{{"code":-1,"extra":{}0}}"#, "[".repeat(depth));
        assert_unknown(classify(unclosed.as_bytes()), "response_json");
    }
}
