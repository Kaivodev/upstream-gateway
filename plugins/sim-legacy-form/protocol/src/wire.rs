use kaivo_upstream_sdk::{
    form, json, money,
    result::{self, MovementKind, PaymentBinding, PaymentStatus},
    time,
    types::{Failure, Headers, Order, Payment, Response, UtcTime},
};
use std::collections::BTreeMap;

pub(crate) type Fields = BTreeMap<String, String>;
pub(crate) type Result<T> = std::result::Result<T, Failure>;

pub(crate) fn unknown(reason: &str) -> Failure {
    Failure::Unknown(reason.into())
}

pub(crate) fn field<'a>(f: &'a Fields, name: &str) -> Result<&'a str> {
    f.get(name)
        .map(String::as_str)
        .ok_or_else(|| unknown("malformed"))
}

pub(crate) fn opaque(s: &str, prefix: &str) -> bool {
    s.strip_prefix(prefix).is_some_and(|tail| {
        tail.len() == 26
            && tail
                .bytes()
                .all(|b| b.is_ascii_lowercase() || (b'2'..=b'7').contains(&b))
    })
}

pub(crate) fn merchant(s: &str) -> bool {
    s.strip_prefix("m_").is_some_and(|tail| {
        tail.len() == 16
            && tail
                .bytes()
                .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
    })
}

pub(crate) fn reference(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
}

pub(crate) fn utc(s: &str) -> Result<UtcTime> {
    let (seconds, nanos) = time::parse(s)
        .filter(|_| s.len() == 24 && s.as_bytes()[19] == b'.' && s.ends_with('Z'))
        .ok_or_else(|| unknown("invalid_time"))?;
    Ok(UtcTime { seconds, nanos })
}

pub(crate) fn decimal(order: &Order) -> Result<String> {
    if order.money.currency != "CNY" || !order.money.amount.parse::<i64>().is_ok_and(|v| v > 0) {
        return Err(Failure::Failed("invalid_amount".into()));
    }
    money::format_decimal(&order.money.amount, 2)
        .ok_or_else(|| Failure::Failed("invalid_amount".into()))
}

pub(crate) fn media(headers: &Headers) -> Option<&str> {
    let mut matches = headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("content-type"));
    let (_, values) = matches.next()?;
    match values.as_slice() {
        [v] if matches.next().is_none() => Some(v),
        _ => None,
    }
}

pub(crate) fn form_fields(raw: &[u8]) -> Result<Fields> {
    let pairs = form::ordered(raw).ok_or_else(|| unknown("malformed"))?;
    let mut fields = Fields::new();
    for (k, v) in pairs {
        let text = |b| String::from_utf8(b).map_err(|_| unknown("malformed"));
        if fields.insert(text(k)?, text(v)?).is_some() {
            return Err(unknown("malformed"));
        }
    }
    Ok(fields)
}

#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Api {
    Create,
    Query,
    Close,
    RecoverQuery,
    RecoverClose,
    Read,
}

fn refusal(code: &str) -> Failure {
    Failure::Rejected(code.into())
}

pub(crate) fn check_status(r: &Response, api: Api) -> Result<()> {
    if r.status == 200 {
        return Ok(());
    }
    if api == Api::Create && r.status == 500 && media(&r.headers) == Some("text/xml; charset=utf-8")
    {
        for (code, message, reason) in [
            ("AmountInvalid", "Invalid amount", "amount_invalid"),
            ("MerchantDisabled", "Merchant disabled", "merchant_disabled"),
            ("RiskRejected", "Risk rejected", "risk_rejected"),
        ] {
            let envelope = format!(
                r#"<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/" xmlns:lf="urn:sim-legacy-form:v1"><soap:Body><soap:Fault><faultcode>lf:{code}</faultcode><faultstring>{message}</faultstring></soap:Fault></soap:Body></soap:Envelope>"#
            );
            if r.body == envelope.as_bytes() {
                return Err(refusal(reason));
            }
        }
    }
    if media(&r.headers) != Some("text/plain; charset=utf-8") {
        return Err(unknown("unexpected_response"));
    }
    Err(match (r.status, r.body.as_slice()) {
        (400, b"MALFORMED") => refusal("malformed"),
        (401, b"BAD_KEY") => refusal("bad_key"),
        (403, b"BAD_SESSION") => unknown("bad_session"),
        (404, b"NOT_FOUND") if matches!(api, Api::Read | Api::Query | Api::RecoverQuery) => {
            refusal("not_found")
        }
        (404, b"NOT_FOUND") if matches!(api, Api::Close | Api::RecoverClose) => {
            refusal("order_absent")
        }
        (409, b"ORDER_CONFLICT") if api == Api::Create => refusal("order_conflict"),
        (422, b"ALREADY_PAID") if api == Api::Close => refusal("already_paid"),
        (501, b"CLOSE_UNSUPPORTED") => unknown("close_unsupported"),
        (503, b"UNKNOWN") => unknown("unavailable"),
        _ => unknown("unexpected_response"),
    })
}

pub(crate) fn response(r: &Response, api: Api) -> Result<Fields> {
    check_status(r, api)?;
    let expected = if api == Api::Read {
        "application/json"
    } else {
        "application/x-www-form-urlencoded"
    };
    let mime = media(&r.headers).and_then(|v| v.split(';').next());
    if mime != Some(expected) || r.body.len() > 65536 {
        return Err(unknown("malformed"));
    }
    if api != Api::Read {
        let mut prev = &[][..];
        for pair in r.body.split(|b| *b == b'&') {
            let i = pair
                .iter()
                .position(|b| *b == b'=')
                .ok_or_else(|| unknown("malformed"))?;
            let key = &pair[..i];
            if key <= prev || !key.iter().all(|b| b.is_ascii_lowercase() || *b == b'_') {
                return Err(unknown("malformed"));
            }
            prev = key;
        }
        return form_fields(&r.body);
    }
    let object = json::object(&r.body).ok_or_else(|| unknown("malformed"))?;
    object
        .members()
        .ok_or_else(|| unknown("malformed"))?
        .map(|(k, v)| {
            Ok((
                k.into(),
                v.string().ok_or_else(|| unknown("malformed"))?.into(),
            ))
        })
        .collect()
}

pub(crate) fn identity<'a>(f: &'a Fields, account: &str, order: &Order) -> Result<&'a str> {
    let id = field(f, "order_no")?;
    if field(f, "merchant_no")? != account
        || field(f, "out_order_no")? != order.wire_id
        || !opaque(id, "ord_")
        || order
            .upstream_id
            .as_deref()
            .is_some_and(|known| known != id)
    {
        return Err(unknown("identity_mismatch"));
    }
    Ok(id)
}

pub(crate) fn snapshot(f: &Fields, account: &str, order: &Order) -> Result<Payment> {
    let id = identity(f, account, order)?;
    // Preserve the observed amount for the host's independent amount_mismatch check.
    let amount = field(f, "amount")?;
    let minor = money::parse_decimal(amount, 2)
        .filter(|n| {
            n.parse::<i64>().is_ok_and(|n| n >= 0)
                && money::format_decimal(n, 2).as_deref() == Some(amount)
        })
        .ok_or_else(|| unknown("invalid_amount"))?;
    if field(f, "currency")? != "CNY" {
        return Err(unknown("invalid_currency"));
    }
    let status = match (field(f, "status")?, f.get("paid_time")) {
        ("waiting", None) => PaymentStatus::Pending,
        ("closed", None) => PaymentStatus::Closed,
        ("paid", Some(_)) => PaymentStatus::Paid,
        ("closed", Some(_)) => return Err(unknown("closed_with_paid_time")),
        _ => return Err(unknown("invalid_status")),
    };
    let mut p = result::payment(order, status, PaymentBinding::OrderId);
    p.money.amount = minor;
    p.upstream_id = Some(id.into());
    if let Some(t) = f.get("paid_time") {
        let at = utc(t)?;
        let mut movement = result::movement(MovementKind::Charge, p.money.clone(), true);
        movement.occurred_at = Some(at);
        p.paid_at = Some(at);
        p.movements.push(movement);
    }
    Ok(p)
}
