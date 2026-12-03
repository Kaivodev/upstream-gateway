use crate::{
    decode::with_object,
    observed_payment, pay_status,
    response::{fields, text},
};
use kaivo_upstream_sdk::{
    encoding::base64_decode,
    graph::{self, Rsa},
    json::Value,
    request::SecretName,
    result::PaymentStatus,
    types::{Money, Order, Payment},
};

#[derive(Clone, Copy)]
pub struct Inbound<'a> {
    pub method: &'a str,
    pub raw_query: &'a [u8],
    pub body: &'a [u8],
    pub headers: &'a [(String, Vec<String>)],
}

fn valid_input(raw: Inbound<'_>) -> bool {
    raw.method == "POST" && raw.raw_query.is_empty()
}

fn event<T>(body: &[u8], read: impl FnOnce(&Value<'_>) -> T) -> Option<T> {
    with_object(body, |v| {
        fields(
            v,
            &[
                "event_id",
                "account_id",
                "order_id",
                "upstream_id",
                "currency",
                "status",
                "paid_at",
            ],
            &["amount", "sequence"],
        )
        .then(|| read(v))
    })?
}

pub fn route_callback(raw: Inbound<'_>) -> Result<String, &'static str> {
    if !valid_input(raw) {
        return Err("route_input");
    }
    event(raw.body, |v| text(v, "/order_id").to_owned())
        .filter(|id| !id.is_empty())
        .ok_or("route_json")
}

fn signature(headers: &[(String, Vec<String>)]) -> Option<&str> {
    let mut values = headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("x-signature"))
        .flat_map(|(_, vs)| vs);
    let first = values.next()?;
    values.next().is_none().then_some(first)
}

pub fn verify_signature(key: &str, body: &[u8], signature: &[u8]) -> bool {
    graph::verify(
        Rsa::Sha256,
        SecretName::new(key).expect("manifest credential name"),
        None,
        &[graph::data(body)],
        signature,
    )
}

pub fn verify_callback(
    raw: Inbound<'_>,
    order: Option<&Order>,
    subject: Option<&str>,
    account: Option<&str>,
    key: &str,
    verify: impl FnOnce(&str, &[u8], &[u8]) -> bool,
) -> Result<(String, Payment), &'static str> {
    if !valid_input(raw) {
        return Err("callback_input");
    }
    let account = account.ok_or("config")?;
    let sig = signature(raw.headers)
        .and_then(|s| base64_decode(s.as_bytes()))
        .ok_or("callback_signature")?;
    if !verify(key, raw.body, &sig) {
        return Err("callback_signature");
    }
    event(raw.body, |v| {
        let integer = |path: &str| v.pointer(path).and_then(Value::as_i64).unwrap_or_default();
        let amount = integer("/amount");
        if text(v, "/account_id") != account
            || amount <= 0
            || integer("/sequence") <= 0
            || text(v, "/event_id").is_empty()
            || text(v, "/currency") != "CNY"
        {
            return Err("callback_identity");
        }
        let status = pay_status(text(v, "/status")).ok_or("callback_status")?;
        // A payment time fits only a paid or unknown status.
        if !text(v, "/paid_at").is_empty()
            && !matches!(status, PaymentStatus::Paid | PaymentStatus::Unknown)
        {
            return Err("callback_status");
        }
        let order = order.ok_or("callback_order")?;
        let wire_id = text(v, "/order_id");
        if subject.is_some_and(|id| id != wire_id) {
            return Err("callback_identity");
        }
        let money = Money {
            amount: amount.to_string(),
            currency: text(v, "/currency").into(),
        };
        let payment = observed_payment(order, wire_id, text(v, "/upstream_id"), money, status)
            .ok_or("callback_identity")?;
        Ok((text(v, "/event_id").into(), payment))
    })
    .ok_or("callback_json")?
}
