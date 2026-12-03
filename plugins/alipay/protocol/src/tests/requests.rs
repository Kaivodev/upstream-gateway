use super::*;
use kaivo_upstream_sdk::result::attribute;

const ORDER_JSON: &str = r#"{"out_trade_no":"00000000000000000000000000000001"}"#;
const ORDER_FORM: &str = "%7B%22out_trade_no%22%3A%2200000000000000000000000000000001%22%7D";
const QR_JSON: &str = r#"{"out_trade_no":"00000000000000000000000000000001","total_amount":"1.50","subject":"Fake item"}"#;
const QR_FORM: &str = "%7B%22out_trade_no%22%3A%2200000000000000000000000000000001%22%2C%22total_amount%22%3A%221.50%22%2C%22subject%22%3A%22Fake+item%22%7D";
const PAGE_JSON: &str = r#"{"out_trade_no":"00000000000000000000000000000001","total_amount":"1.50","subject":"Fake item","product_code":"FAST_INSTANT_TRADE_PAY"}"#;
const PAGE_FORM: &str = "%7B%22out_trade_no%22%3A%2200000000000000000000000000000001%22%2C%22total_amount%22%3A%221.50%22%2C%22subject%22%3A%22Fake+item%22%2C%22product_code%22%3A%22FAST_INSTANT_TRADE_PAY%22%7D";
const REFUND_JSON: &str = r#"{"out_trade_no":"00000000000000000000000000000001","refund_amount":"0.25","out_request_no":"00000000000000000000000000000002","refund_reason":"Fake \"雪\"\\\u000a&"}"#;
const REFUND_FORM: &str = "%7B%22out_trade_no%22%3A%2200000000000000000000000000000001%22%2C%22refund_amount%22%3A%220.25%22%2C%22out_request_no%22%3A%2200000000000000000000000000000002%22%2C%22refund_reason%22%3A%22Fake+%5C%22%E9%9B%AA%5C%22%5C%5C%5Cu000a%26%22%7D";
const LOOKUP_JSON: &str = r#"{"out_trade_no":"00000000000000000000000000000001","out_request_no":"00000000000000000000000000000002"}"#;
const LOOKUP_FORM: &str = "%7B%22out_trade_no%22%3A%2200000000000000000000000000000001%22%2C%22out_request_no%22%3A%2200000000000000000000000000000002%22%7D";

struct WireCase<'a> {
    method: &'a str,
    json: &'a str,
    encoded: &'a str,
    has_notify: bool,
    has_return: bool,
}
impl WireCase<'_> {
    fn expected(&self, app: &str, cert: bool) -> (String, String) {
        let serial = if cert && app == READ_APP {
            "alipay_root_cert_sn=fake-root&app_cert_sn=fake-query-app&"
        } else if cert {
            "alipay_root_cert_sn=fake-root&app_cert_sn=fake-app&"
        } else {
            ""
        };
        let (notify, notify_form) = if self.has_notify {
            (
                "&notify_url=https://merchant.invalid/notify",
                "&notify_url=https%3A%2F%2Fmerchant.invalid%2Fnotify",
            )
        } else {
            ("", "")
        };
        let (ret, ret_form) = if self.has_return {
            (
                "&return_url=https://merchant.invalid/return?x=1&y=2",
                "&return_url=https%3A%2F%2Fmerchant.invalid%2Freturn%3Fx%3D1%26y%3D2",
            )
        } else {
            ("", "")
        };
        (
            format!(
                "{serial}app_id={app}&biz_content={}&charset=utf-8&method={}{notify}{ret}&sign_type=RSA2&timestamp=1970-01-01 08:00:00&version=1.0",
                self.json, self.method
            ),
            format!(
                "{serial}app_id={app}&biz_content={}&charset=utf-8&method={}{notify_form}{ret_form}&sign=ZmFrZS1zaWduYXR1cmU%3D&sign_type=RSA2&timestamp=1970-01-01+08%3A00%3A00&version=1.0",
                self.encoded, self.method
            ),
        )
    }
}

#[test]
fn every_online_request_and_signing_input_match_wire_bytes() {
    for (method, json, encoded, notify) in [
        (PRECREATE, QR_JSON, QR_FORM, true),
        (QUERY, ORDER_JSON, ORDER_FORM, false),
        (CLOSE, ORDER_JSON, ORDER_FORM, false),
        (REFUND, REFUND_JSON, REFUND_FORM, false),
        (QUERY_REFUND, LOOKUP_JSON, LOOKUP_FORM, false),
    ] {
        for role in [Role::Trade, Role::Verify] {
            let verify = matches!(role, Role::Verify);
            if verify && !matches!(method, QUERY | QUERY_REFUND) {
                continue;
            }
            for cert in [false, true] {
                let serials = [
                    ("cert_mode", "true"),
                    (
                        "app_cert_sn",
                        if verify { "fake-query-app" } else { "fake-app" },
                    ),
                    ("alipay_root_cert_sn", "fake-root"),
                ];
                let cfg = config(role, if cert { &serials } else { &[] });
                let (message, body) = WireCase {
                    method,
                    json,
                    encoded,
                    has_notify: notify,
                    has_return: false,
                }
                .expected(if verify { READ_APP } else { APP }, cert);
                let fake = Fake::signing(
                    if verify {
                        "query_private_key"
                    } else {
                        "app_private_key"
                    },
                    &message,
                );
                let api = api(&cfg, &fake);
                let order = Order {
                    pay_before: None,
                    ..order()
                };
                let amount = cash("25");
                let input = refund_input(&order, &amount);
                let req = match method {
                    PRECREATE => request(api.create_payment(create(&order), &[])),
                    QUERY => request(api.query_payment(&order, &[])),
                    CLOSE => request(api.close_payment(&order, &[])),
                    REFUND => request(api.create_refund(input, Some("Fake \"雪\"\\\n&"), &[])),
                    QUERY_REFUND => request(api.query_refund(input, &[])),
                    _ => unreachable!(),
                };
                assert_eq!(fake.signed.get(), 1);
                assert_eq!(
                    (
                        req.transport.as_str(),
                        req.endpoint.as_str(),
                        req.method.as_str(),
                        req.target.as_str()
                    ),
                    ("http", "api", "POST", "/gateway.do")
                );
                assert_eq!(
                    req.headers,
                    [(
                        "Content-Type".into(),
                        vec!["application/x-www-form-urlencoded;charset=utf-8".to_string()]
                    )]
                );
                assert_eq!(req.body, body.as_bytes());
            }
        }
    }
}

#[test]
fn offline_page_pay_signs_only_the_redirect_query() {
    for optional in [false, true] {
        let case = WireCase {
            method: PAGE,
            json: PAGE_JSON,
            encoded: PAGE_FORM,
            has_notify: optional,
            has_return: optional,
        };
        let (message, form) = case.expected(APP, false);
        let fake = Fake::signing("app_private_key", &message);
        let cfg = config(Role::Trade, &[("create_mode", "page_pay")]);
        let api = api(&cfg, &fake);
        let order = Order {
            pay_before: None,
            ..order()
        };
        let attrs = [attribute(
            "order.return_url",
            "https://merchant.invalid/return?x=1&y=2",
        )];
        let input = CreatePayment {
            callback_url: optional.then_some(NOTIFY),
            attributes: if optional { &attrs } else { &[] },
            ..create(&order)
        };
        let (p, extra) = completed(api.create_payment(input, &[]));
        assert_eq!(fake.signed.get(), 1);
        assert_eq!(
            (
                p.order_id.as_str(),
                p.status.as_str(),
                p.binding.as_str(),
                p.money.amount.as_str(),
                p.money.currency.as_str()
            ),
            (order.order_id.as_str(), "pending", "none", "150", "CNY")
        );
        assert!(
            p.upstream_id.is_none()
                && p.references.is_empty()
                && p.facts.is_empty()
                && p.movements.is_empty()
        );
        assert!(
            p.expires_at.is_none()
                && p.paid_at.is_none()
                && extra.code.is_none()
                && extra.state.is_none()
        );
        let instruction = p.instruction.unwrap();
        assert_eq!(instruction.kind, "redirect");
        assert_eq!(
            instruction.value,
            format!("https://gateway.invalid/base/gateway.do?{form}")
        );
        assert!(instruction.fields.is_empty());
    }
}

#[test]
fn refund_without_optional_fields() {
    let json = REFUND_JSON
        .split(",\"refund_reason\"")
        .next()
        .unwrap()
        .to_string()
        + "}";
    let form = REFUND_FORM
        .split("%2C%22refund_reason%22")
        .next()
        .unwrap()
        .to_string()
        + "%7D";
    let (message, body) = WireCase {
        method: REFUND,
        json: &json,
        encoded: &form,
        has_notify: false,
        has_return: false,
    }
    .expected(APP, false);
    let fake = Fake::signing("app_private_key", &message);
    let cfg = config(Role::Trade, &[]);
    let req =
        request(api(&cfg, &fake).create_refund(refund_input(&order(), &cash("25")), None, &[]));
    assert_eq!(req.body, body.as_bytes());
}

#[test]
fn create_rejects_invalid_local_inputs_before_signing() {
    let cfg = config(Role::Trade, &[]);
    let fake = Fake::verifying("", "");
    let api = api(&cfg, &fake);
    let order = order();
    for (method, intent, notify, code) in [
        ("other", "sale", Some(NOTIFY), "method_unsupported"),
        ("alipay", "auth", Some(NOTIFY), "intent_unsupported"),
        ("alipay", "sale", None, "callback_url_required"),
        ("alipay", "sale", Some(""), "callback_url_required"),
    ] {
        assert_failure(
            api.create_payment(
                CreatePayment {
                    method,
                    intent,
                    callback_url: notify,
                    ..create(&order)
                },
                &[],
            ),
            "failed",
            code,
        );
    }
}

#[test]
fn every_operation_rejects_foreign_currency_before_signing() {
    let cfg = config(Role::Trade, &[]);
    let fake = Fake::verifying("", "");
    let api = api(&cfg, &fake);
    let mut order = order();
    order.money.currency = "USD".into();
    let code = "currency_unsupported";
    assert_failure(api.create_payment(create(&order), &[]), "failed", code);
    assert_failure(api.query_payment(&order, &[]), "failed", code);
    assert_failure(api.close_payment(&order, &[]), "failed", code);
    order.money.currency = "CNY".into();
    let foreign = Money {
        amount: "25".into(),
        currency: "USD".into(),
    };
    for (total, money) in [(&foreign, &order.money), (&order.money, &foreign)] {
        let input = || RefundInput {
            total,
            ..refund_input(&order, money)
        };
        assert_failure(api.create_refund(input(), None, &[]), "failed", code);
        assert_failure(api.query_refund(input(), &[]), "failed", code);
    }
}

#[test]
fn offline_instruction_must_fit_the_host_url_limit() {
    let cfg = config(Role::Trade, &[("create_mode", "page_pay")]);
    let url = format!("https://merchant.invalid/{}", "/".repeat(1500));
    let expected = format!(
        "app_id={APP}&biz_content={PAGE_JSON}&charset=utf-8&method={PAGE}&notify_url={url}&return_url={url}&sign_type=RSA2&timestamp=1970-01-01 08:00:00&version=1.0"
    );
    let fake = Fake::signing("app_private_key", &expected);
    let order = Order {
        pay_before: None,
        ..order()
    };
    let attrs = [attribute("order.return_url", &url)];
    assert_failure(
        api(&cfg, &fake).create_payment(
            CreatePayment {
                callback_url: Some(&url),
                attributes: &attrs,
                ..create(&order)
            },
            &[],
        ),
        "failed",
        "instruction_too_long",
    );
}

#[test]
fn both_create_modes_sign_the_absolute_deadline_rounded_down() {
    // One nanosecond before local midnight on the following day.
    let order = Order {
        pay_before: Some(utc((57599, 999_999_999))),
        ..order()
    };
    for (mode, method, suffix) in [
        ("precreate", PRECREATE, ""),
        (
            "page_pay",
            PAGE,
            r#","product_code":"FAST_INSTANT_TRADE_PAY""#,
        ),
    ] {
        let json = format!(
            r#"{{"out_trade_no":"{WIRE}","total_amount":"1.50","subject":"Fake item","time_expire":"1970-01-01 23:59:59"{suffix}}}"#
        );
        let (message, _) = WireCase {
            method,
            json: &json,
            encoded: "",
            has_notify: true,
            has_return: false,
        }
        .expected(APP, false);
        let fake = Fake::signing("app_private_key", &message);
        let cfg = config(Role::Trade, &[("create_mode", mode)]);
        let step = api(&cfg, &fake)
            .create_payment(create(&order), &[])
            .unwrap();
        let body = match step {
            Next::Request(r) => r.body,
            Next::Done(p, _) => p
                .instruction
                .unwrap()
                .value
                .split_once('?')
                .unwrap()
                .1
                .as_bytes()
                .to_vec(),
        };
        let form = kaivo_upstream_sdk::form::parse(&body).unwrap();
        assert_eq!(
            kaivo_upstream_sdk::form::single(&form, b"biz_content"),
            Some(json.as_bytes())
        );
    }
}

#[test]
fn both_create_modes_reject_a_deadline_that_rounds_to_the_current_second() {
    let fake = Fake::verifying("", "");
    let order = Order {
        pay_before: Some(utc((NOW.0, NOW.1 + 500_000_000))),
        ..order()
    };
    for mode in ["precreate", "page_pay"] {
        let cfg = config(Role::Trade, &[("create_mode", mode)]);
        assert_failure(
            api(&cfg, &fake).create_payment(create(&order), &[]),
            "failed",
            "input_time",
        );
    }
}

#[test]
fn both_create_modes_reject_elapsed_deadlines_before_signing() {
    let fake = Fake::verifying("", "");
    for mode in ["precreate", "page_pay"] {
        let cfg = config(Role::Trade, &[("create_mode", mode)]);
        let api = api(&cfg, &fake);
        for deadline in [(0, 122), NOW, (253402300799, 0)] {
            let order = Order {
                pay_before: Some(utc(deadline)),
                ..order()
            };
            assert_failure(
                api.create_payment(create(&order), &[]),
                "failed",
                "input_time",
            );
        }
    }
}
