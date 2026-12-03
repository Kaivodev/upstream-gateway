use crate::{
    Config, Step, canonical, done, failed,
    response::{Fields, api_response, provider_rejection, string_field},
    set, supported_method, unknown,
};
use kaivo_upstream_sdk::{
    form, money, request,
    result::{self, PaymentBinding, PaymentStatus},
    types::{Attribute, Money, Order, Response},
};

pub struct Create<'a> {
    pub order: &'a Order,
    pub method: &'a str,
    pub callback_url: Option<&'a str>,
    pub attributes: &'a [Attribute],
}

pub(crate) fn yuan(money: &Money) -> Option<String> {
    if money.currency != "CNY" || money.amount.parse::<i64>().ok()? <= 0 {
        return None;
    }
    money::format_decimal(&money.amount, 2)
}

pub fn create_payment(
    input: Create<'_>,
    responses: &[Response],
    config: Option<&Config>,
    sign: impl FnOnce(Vec<u8>) -> String,
) -> Step {
    let Some(config) = config else {
        return failed("config");
    };
    if !supported_method(input.method) {
        return failed("unsupported_method");
    }
    let Some(callback_url) = input.callback_url.filter(|s| !s.contains(['?', '#'])) else {
        return failed("callback_url");
    };
    match responses {
        [] => {
            let attribute = |name| {
                input
                    .attributes
                    .iter()
                    .find(|a| a.name == name)
                    .map(|a| a.value.as_str())
            };
            let Some(ip) = attribute("buyer.ip") else {
                return failed("client_ip_unavailable");
            };
            let device = attribute("buyer.device");
            if device.is_some_and(|s| {
                !(1..=32).contains(&s.len())
                    || !s
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
            }) {
                return failed("device");
            }
            let Some(money) = yuan(&input.order.money) else {
                return failed("amount");
            };
            let mut fields = form::Values::new();
            for (key, value) in [
                ("pid", config.endpoint.pid.as_str()),
                ("type", input.method),
                ("out_trade_no", &input.order.wire_id),
                ("notify_url", callback_url),
                ("name", &config.product_name),
                ("money", &money),
                ("clientip", ip),
            ] {
                set(&mut fields, key.as_bytes(), value.as_bytes());
            }
            if let Some(device) = device {
                set(&mut fields, b"device", device.as_bytes());
            }
            let signature = sign(canonical(&fields));
            set(&mut fields, b"sign", signature.as_bytes());
            set(&mut fields, b"sign_type", b"MD5");
            let mut req = request::http("api", "POST", "/mapi.php");
            req.headers.push((
                "Content-Type".into(),
                vec!["application/x-www-form-urlencoded".into()],
            ));
            req.body = form::encode(&fields).into_bytes();
            Step::Request(req)
        }
        [r] if r.status == 200 && std::str::from_utf8(&r.body).is_err() => unknown("response_json"),
        [r] => api_response(
            r.status,
            &r.body,
            &["trade_no", "payurl", "qrcode", "urlscheme"],
            |code, fields| {
                if code == 1 {
                    mapi_payment(input.order, fields)
                } else {
                    provider_rejection(code)
                }
            },
        ),
        _ => failed("response_count"),
    }
}

fn mapi_payment(order: &Order, fields: &Fields<'_>) -> Step {
    let Some(upstream_id) = string_field(fields, "trade_no").filter(|s| !s.is_empty()) else {
        return unknown("response_instruction");
    };
    let [Some(url), Some(qr), Some(scheme)] =
        ["payurl", "qrcode", "urlscheme"].map(|name| string_field(fields, name))
    else {
        return unknown("response_instruction");
    };
    let instruction = match (url.is_empty(), qr.is_empty(), scheme.is_empty()) {
        (false, true, true) => result::redirect(&url),
        (true, false, true) => result::qr(&qr),
        (true, true, false) => return unknown("urlscheme_unsupported"),
        _ => return unknown("response_instruction"),
    };
    let mut p = result::payment(order, PaymentStatus::Pending, PaymentBinding::Reference);
    p.upstream_id = Some(upstream_id);
    p.instruction = Some(instruction);
    done(p, None)
}
