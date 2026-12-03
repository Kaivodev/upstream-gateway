use super::*;
use crate::create::yuan;
use kaivo_upstream_sdk::result::attribute;

fn create_input(order: &Order) -> Create<'_> {
    Create {
        order,
        method: "wxpay",
        callback_url: Some("https://example.test/notify"),
        attributes: &[],
    }
}

fn create(input: Create<'_>, responses: &[Response]) -> Step {
    create_payment(input, responses, Some(&config()), |_| {
        panic!("unexpected signing")
    })
}

fn trade_order() -> Order {
    let mut order = order("Order-7_a");
    order.money = cny(150);
    order
}

#[test]
fn config_requires_decimal_pid_and_bounded_product_bytes() {
    let check =
        |pid: &str, name: &str| Config::new(Endpoint::new(pid.into(), "2400")?, name.into());
    for pid in ["", "0", "01", "+1", "-1", "1 ", "1.0", "１"] {
        assert!(check(pid, "x").is_none(), "{pid}");
    }
    let limit = format!("{}x", "茶".repeat(42));
    assert!(check(&"9".repeat(30), &limit).is_some());
    for name in ["", &format!("{limit}x")] {
        assert!(check("42", name).is_none());
    }
}

#[test]
fn each_role_reads_its_required_config() {
    let get = |name: &str| {
        Some(
            match name {
                "pid" => "42",
                "unpaid_timeout_seconds" => "2400",
                "product_name" => "Tea 茶",
                _ => panic!("unexpected config lookup: {name}"),
            }
            .to_owned(),
        )
    };
    for missing in ["pid", "unpaid_timeout_seconds", "product_name"] {
        let read = |name: &str| if name == missing { None } else { get(name) };
        assert!(Config::read(read).is_none());
        assert_eq!(Endpoint::read(read).is_some(), missing == "product_name");
    }
    assert!(Config::read(get).is_some());
    assert_failed(
        create_payment(create_input(&trade_order()), &[], None, |_| panic!()),
        "config",
    );
}

#[test]
fn mapi_signs_raw_fields_and_posts_exact_encoded_bytes() {
    let mut order = trade_order();
    for (device, method, device_field) in [
        (None, "alipay", ""),
        (Some("mobile"), "wxpay", "device=mobile&"),
    ] {
        let mut attrs = vec![attribute("buyer.ip", "127.0.0.1")];
        if let Some(device) = device {
            attrs.push(attribute("buyer.device", device));
        }
        let input = Create {
            method,
            callback_url: Some("https://example.test/notify/a=1&b=2"),
            attributes: &attrs,
            ..create_input(&order)
        };
        let step = create_payment(input, &[], Some(&config()), |bytes| {
            let expected = format!(
                "clientip=127.0.0.1&{device_field}money=1.50&name=Tea 茶&notify_url=https://example.test/notify/a=1&b=2&out_trade_no=Order-7_a&pid=42&type={method}"
            );
            assert_eq!(bytes, expected.as_bytes());
            "test-signature".into()
        });
        let Step::Request(req) = step else {
            panic!("{step:?}")
        };
        assert_eq!(req.method, "POST");
        assert_eq!(req.endpoint, "api");
        assert_eq!(req.target, "/mapi.php");
        assert_eq!(
            req.headers,
            [(
                "Content-Type".into(),
                vec!["application/x-www-form-urlencoded".into()]
            )]
        );
        let expected = format!(
            "clientip=127.0.0.1&{device_field}money=1.50&name=Tea+%E8%8C%B6&notify_url=https%3A%2F%2Fexample.test%2Fnotify%2Fa%3D1%26b%3D2&out_trade_no=Order-7_a&pid=42&sign=test-signature&sign_type=MD5&type={method}"
        );
        assert_eq!(req.body, expected.as_bytes());
    }
    order.money.currency = "USD".into();
    let attrs = [attribute("buyer.ip", "127.0.0.1")];
    assert_failed(
        create(
            Create {
                attributes: &attrs,
                ..create_input(&order)
            },
            &[],
        ),
        "amount",
    );
}

#[test]
fn create_returns_local_errors_before_dispatch() {
    let order = trade_order();
    assert_failed(create(create_input(&order), &[]), "client_ip_unavailable");
    assert_failed(
        create(
            Create {
                method: "other",
                ..create_input(&order)
            },
            &[],
        ),
        "unsupported_method",
    );
    assert_failed(
        create(create_input(&order), &[http(200, b"{}"), http(200, b"{}")]),
        "response_count",
    );
}

#[test]
fn create_requires_a_callback_without_query_or_fragment() {
    let order = trade_order();
    for suffix in ["?", "?a=1&b=2", "#", "#fragment", "?a=1#fragment"] {
        let url = format!("https://example.test/notify{suffix}");
        assert_failed(
            create(
                Create {
                    callback_url: Some(&url),
                    ..create_input(&order)
                },
                &[],
            ),
            "callback_url",
        );
    }
    assert_failed(
        create(
            Create {
                callback_url: None,
                ..create_input(&order)
            },
            &[],
        ),
        "callback_url",
    );
    assert_failed(
        create(
            Create {
                callback_url: Some("https://example.test/notify/%3F%23"),
                ..create_input(&order)
            },
            &[],
        ),
        "client_ip_unavailable",
    );
}

#[test]
fn device_is_a_lowercase_ascii_token_of_at_most_32_bytes() {
    let order = trade_order();
    for device in ["", "Mobile", "a-b", "a b", "茶", &"a".repeat(33)] {
        let attrs = [
            attribute("buyer.ip", "127.0.0.1"),
            attribute("buyer.device", device),
        ];
        assert_failed(
            create(
                Create {
                    attributes: &attrs,
                    ..create_input(&order)
                },
                &[],
            ),
            "device",
        );
    }
    for device in ["_", "mobile_42", &"a".repeat(32)] {
        let attrs = [
            attribute("buyer.ip", "127.0.0.1"),
            attribute("buyer.device", device),
        ];
        assert!(matches!(
            create_payment(
                Create {
                    attributes: &attrs,
                    ..create_input(&order)
                },
                &[],
                Some(&config()),
                |_| "test-signature".into()
            ),
            Step::Request(_)
        ));
    }
}

#[test]
fn canonical_uses_sorted_decoded_bytes_and_omits_unsigned_fields() {
    let fields =
        form::parse(b"z=%FF&sign=x&name=%E8%8C%B6+shop&sign_type=MD5&Z=A%26B%3DC&empty=&_a=%2B")
            .unwrap();
    let mut expected = "Z=A&B=C&_a=+&name=茶 shop&z=".as_bytes().to_vec();
    expected.push(0xff);
    assert_eq!(canonical(&fields), expected);
    assert!(canonical(&form::parse(b"empty=&sign=x&sign_type=MD5").unwrap()).is_empty());
}

#[test]
fn formats_only_positive_cny_minor_units() {
    for (amount, formatted) in [
        ("1", "0.01"),
        ("100", "1.00"),
        ("12345", "123.45"),
        ("9223372036854775807", "92233720368547758.07"),
    ] {
        assert_eq!(
            yuan(&Money {
                amount: amount.into(),
                currency: "CNY".into()
            })
            .as_deref(),
            Some(formatted)
        );
    }
    for (amount, currency) in [
        ("0", "CNY"),
        ("01", "CNY"),
        ("-1", "CNY"),
        ("9223372036854775808", "CNY"),
        ("1", "USD"),
    ] {
        assert!(
            yuan(&Money {
                amount: amount.into(),
                currency: currency.into()
            })
            .is_none()
        );
    }
}

#[test]
fn parses_decimal_yuan_exactly_through_i64_max() {
    for (raw, expected) in [
        ("0.01", 1),
        ("0.1", 10),
        ("1", 100),
        ("1.5", 150),
        ("1.50", 150),
        ("92233720368547758.07", i64::MAX),
    ] {
        assert_eq!(minor_units(raw), Some(expected), "{raw}");
    }
    for raw in [
        "",
        "0",
        "0.00",
        "1.505",
        "01.00",
        "+1",
        "1e2",
        " 1.00",
        "1.00 ",
        "-1",
        ".01",
        "1.",
        "1..0",
        "1.a",
        "１",
        "92233720368547758.08",
        "92233720368547759",
        "99999999999999999999",
    ] {
        assert_eq!(minor_units(raw), None, "{raw:?}");
    }
}

#[test]
fn response_decodes_bom_php_escapes_and_exactly_one_instruction() {
    let mut body = b"\xef\xbb\xbf \t\r\n".to_vec();
    body.extend_from_slice(br#"{"code":"1","trade_no":"T7","payurl":"https:\/\/example.test\/\u8336","qrcode":null,"urlscheme":"","extra":{"cost":1.25}}"#);
    body.extend_from_slice(b" \r\n");
    let qr = br#"{"code":1,"trade_no":"T7","qrcode":"abc"}"#.to_vec();
    let padded = br#"{"code":"01","trade_no":"T7","extra":1e999,"qrcode":"abc"}"#.to_vec();
    for (body, url, qrcode) in [
        (body, Some("https://example.test/茶"), None),
        (qr, None, Some("abc")),
        (padded, None, Some("abc")),
    ] {
        let p = payment(create(create_input(&trade_order()), &[http(200, &body)]));
        assert_eq!(p.order_id, "host-order");
        assert_eq!(p.upstream_id.as_deref(), Some("T7"));
        assert_eq!(p.money.amount, "150");
        assert_eq!(p.money.currency, "CNY");
        assert_eq!(p.status, "pending");
        assert_eq!(p.binding, "reference");
        let instruction = p.instruction.unwrap();
        let expected = url
            .map(|v| ("redirect", v))
            .or_else(|| qrcode.map(|v| ("qr", v)))
            .unwrap();
        assert_eq!(
            (instruction.kind.as_str(), instruction.value.as_str()),
            expected
        );
        assert!(instruction.fields.is_empty() && p.movements.is_empty());
        assert!(p.paid_at.is_none() && p.expires_at.is_none());
    }
    assert_unknown(
        create(
            create_input(&trade_order()),
            &[http(
                200,
                br#"{"code":1,"trade_no":"T7","urlscheme":"weixin://pay"}"#,
            )],
        ),
        "urlscheme_unsupported",
    );
}

#[test]
fn response_keeps_missing_or_ambiguous_payment_details_unknown() {
    for fields in [
        r#""payurl":"x""#,
        r#""payurl":"x","trade_no":"""#,
        r#""trade_no":7,"qrcode":"x""#,
        r#""trade_no":"T7""#,
        r#""trade_no":"T7","payurl":"","qrcode":null"#,
        r#""trade_no":"T7","payurl":"x","qrcode":"y""#,
        r#""trade_no":"T7","qrcode":"x","urlscheme":"y""#,
        r#""trade_no":"T7","payurl":"x","qrcode":false"#,
    ] {
        let body = format!(r#"{{"code":1,{fields}}}"#);
        assert_unknown(
            create(create_input(&trade_order()), &[http(200, body.as_bytes())]),
            "response_instruction",
        );
    }
}

#[test]
fn create_requires_utf8_throughout_a_200_response_like_query() {
    // The reader skips unselected members, so only this check rejects the first body.
    for body in [
        b"{\"code\":1,\"trade_no\":\"T7\",\"qrcode\":\"abc\",\"extra\":\"\xff\"}".as_slice(),
        b"{\"code\":-1,\"extra\":\"\xff\"}",
        b"\xff",
    ] {
        assert_unknown(
            create(create_input(&trade_order()), &[http(200, body)]),
            "response_json",
        );
    }
    assert_unknown(
        create(create_input(&trade_order()), &[http(503, b"\xff")]),
        "http_status",
    );
}

#[test]
fn create_keeps_the_provider_code_for_an_order_not_found_message() {
    let body = r#"{"code":-1,"msg":"订单号不存在"}"#.as_bytes();
    let step = create(create_input(&trade_order()), &[http(200, body)]);
    assert!(matches!(step, Step::Fail(Failure::Rejected(code)) if code == "epay_code_-1"));
}

#[test]
fn response_separates_transport_json_and_provider_errors() {
    assert_unknown(
        create(
            create_input(&trade_order()),
            &[http(503, br#"{"code":-1}"#)],
        ),
        "http_status",
    );
    for body in [
        "bad",
        "[]",
        "{}{}",
        "{}",
        r#"{"code":1,}"#,
        r#"{"code":1 "trade_no":"T7"}"#,
        r#"{"code":-0.0}"#,
        r#"{"code":-0e0}"#,
        r#"{"code":1e0}"#,
        r#"{"code":1.0}"#,
        r#"{"code":"1e2"}"#,
        r#"{"code":"+1"}"#,
        r#"{"code":" 1"}"#,
        r#"{"code":"-"}"#,
        r#"{"code":"１"}"#,
        r#"{"code":9223372036854775808}"#,
        r#"{"code":-9223372036854775809}"#,
        r#"{"code":18446744073709551616}"#,
        r#"{"code":"18446744073709551616"}"#,
        r#"{"code":true}"#,
        r#"{"code":null}"#,
        r#"{"code":{}}"#,
    ] {
        assert_unknown(
            create(create_input(&trade_order()), &[http(200, body.as_bytes())]),
            "response_json",
        );
    }
    for (raw, expected) in [
        ("0", "0"),
        ("-0", "0"),
        ("-2", "-2"),
        (r#""-2""#, "-2"),
        (r#""-002""#, "-2"),
        ("-9223372036854775808", "-9223372036854775808"),
        ("9223372036854775807", "9223372036854775807"),
    ] {
        let body = format!(r#"{{"code":{raw}}}"#);
        let step = create(create_input(&trade_order()), &[http(200, body.as_bytes())]);
        assert!(
            matches!(step, Step::Fail(Failure::Rejected(code)) if code == format!("epay_code_{expected}"))
        );
    }
}
