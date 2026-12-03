use crate::{Config, canonical, cny, minor_units, single, supported_method};
use kaivo_upstream_sdk::{
    form,
    result::{self, PaymentBinding, PaymentStatus},
    types::{Order, Payment},
};

#[derive(Clone, Copy)]
pub struct Inbound<'a> {
    pub method: &'a str,
    pub raw_query: &'a [u8],
    pub body: &'a [u8],
}

impl Inbound<'_> {
    fn fields(self) -> Option<form::Values> {
        if self.method != "GET" || !self.body.is_empty() || self.raw_query.is_empty() {
            return None;
        }
        form::parse(self.raw_query).filter(|fields| {
            fields
                .iter()
                .all(|(key, values)| !key.is_empty() && values.len() == 1)
        })
    }
}

fn get<'a>(fields: &'a form::Values, key: &str) -> Option<&'a str> {
    std::str::from_utf8(single(fields, key.as_bytes())?).ok()
}

fn valid_order(id: &str) -> bool {
    (1..=100).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

pub fn route_callback(raw: Inbound<'_>) -> Result<String, &'static str> {
    let fields = raw.fields().ok_or("route_query")?;
    get(&fields, "out_trade_no")
        .filter(|id| valid_order(id))
        .map(str::to_owned)
        .ok_or("route_query")
}

pub fn verify_callback(
    raw: Inbound<'_>,
    order: Option<&Order>,
    subject_wire_id: Option<&str>,
    config: &Config,
    sign: impl FnOnce(Vec<u8>) -> String,
    equal: impl FnOnce(&[u8], &[u8]) -> bool,
) -> Result<(String, Payment), &'static str> {
    let order = order.ok_or("callback_order")?;
    let fields = raw.fields().ok_or("callback_query")?;
    let required = [
        "pid",
        "trade_no",
        "out_trade_no",
        "type",
        "name",
        "money",
        "trade_status",
        "sign",
        "sign_type",
    ];
    if required
        .iter()
        .any(|key| fields.get(key.as_bytes()).is_none_or(|v| v[0].is_empty()))
    {
        return Err("callback_field");
    }
    let text = |key| get(&fields, key).unwrap_or_default();
    let wire_id = text("out_trade_no");
    if !valid_order(wire_id) {
        return Err("callback_query");
    }
    let signature = text("sign");
    if text("sign_type") != "MD5"
        || signature.len() != 32
        || !signature
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        || !equal(sign(canonical(&fields)).as_bytes(), signature.as_bytes())
    {
        return Err("callback_signature");
    }
    let trade_no = get(&fields, "trade_no");
    if text("pid") != config.endpoint.pid
        || wire_id != order.wire_id
        || subject_wire_id.is_some_and(|id| id != wire_id)
        || order
            .upstream_id
            .as_deref()
            .zip(trade_no)
            .is_some_and(|(known, received)| known != received)
    {
        return Err("callback_identity");
    }
    if text("trade_status") != "TRADE_SUCCESS" {
        return Err("callback_status");
    }
    if !supported_method(text("type")) {
        return Err("callback_type");
    }
    let amount = minor_units(text("money")).ok_or("callback_amount")?;
    let trade_no = trade_no.ok_or("callback_field")?;
    let mut payment = result::payment(order, PaymentStatus::Paid, PaymentBinding::OrderId);
    payment.upstream_id = Some(trade_no.into());
    payment.money = cny(amount);
    Ok((trade_no.into(), payment))
}
