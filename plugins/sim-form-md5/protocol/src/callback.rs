use crate::{observed_payment, pay_status, positive_minor};
use kaivo_upstream_sdk::form::{self, single};
use kaivo_upstream_sdk::{
    result::PaymentStatus,
    types::{Money, Order, Payment},
};

#[derive(Clone, Copy)]
pub struct Inbound<'a> {
    pub method: &'a str,
    pub raw_query: &'a [u8],
    pub body: &'a [u8],
}

fn callback_form(raw: Inbound<'_>) -> Option<form::Values> {
    if raw.method != "POST" || !raw.raw_query.is_empty() {
        return None;
    }
    let values = form::parse(raw.body)?;
    values
        .iter()
        .all(|(k, v)| !k.is_empty() && v.len() == 1)
        .then_some(values)
}

fn field<'a>(values: &'a form::Values, name: &str) -> &'a str {
    single(values, name.as_bytes())
        .and_then(|b| std::str::from_utf8(b).ok())
        .unwrap_or_default()
}

pub fn route_callback(raw: Inbound<'_>) -> Result<String, &'static str> {
    let values = callback_form(raw).ok_or("route_form")?;
    let order = field(&values, "order_id");
    if order.is_empty() {
        return Err("route_form");
    }
    Ok(order.into())
}

pub fn verify_callback(
    raw: Inbound<'_>,
    order: Option<&Order>,
    subject: Option<&str>,
    account: Option<&str>,
    key: &str,
    sign: impl FnOnce(&str, &[u8]) -> String,
    equal: impl FnOnce(&[u8], &[u8]) -> bool,
) -> Result<(String, Payment), &'static str> {
    let mut values = callback_form(raw).ok_or("callback_form")?;
    let account = account.ok_or("config")?;
    // Sign the sorted, re-encoded fields, including any unrecognized fields.
    let signature = values
        .remove(b"sign".as_slice())
        .and_then(|mut vs| vs.pop())
        .unwrap_or_default();
    let expected = sign(key, form::encode(&values).as_bytes());
    if !equal(expected.as_bytes(), &signature) {
        return Err("callback_signature");
    }
    if !values.keys().all(|k| {
        matches!(
            k.as_slice(),
            b"account_id"
                | b"event_id"
                | b"order_id"
                | b"upstream_id"
                | b"amount"
                | b"currency"
                | b"status"
                | b"sequence"
                | b"paid_at"
        )
    }) {
        return Err("callback_field");
    }
    let get = |name| field(&values, name);
    if !positive_minor(get("sequence")) || !positive_minor(get("amount")) {
        return Err("callback_amount");
    }
    if get("account_id") != account || get("currency") != "CNY" || get("event_id").is_empty() {
        return Err("callback_identity");
    }
    let status = pay_status(get("status")).ok_or("callback_status")?;
    // A payment time fits only a paid or unknown status.
    if !get("paid_at").is_empty() && !matches!(status, PaymentStatus::Paid | PaymentStatus::Unknown)
    {
        return Err("callback_status");
    }
    let order = order.ok_or("callback_order")?;
    let wire_id = get("order_id");
    if subject.is_some_and(|id| id != wire_id) {
        return Err("callback_identity");
    }
    let money = Money {
        amount: get("amount").into(),
        currency: get("currency").into(),
    };
    let payment = observed_payment(order, wire_id, get("upstream_id"), money, status)
        .ok_or("callback_identity")?;
    Ok((get("event_id").into(), payment))
}
