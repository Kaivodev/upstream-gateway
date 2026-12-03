use crate::{Config, Crypto, wire};
use kaivo_upstream_sdk::{
    form::{self, Values, single},
    result::{self, PaymentBinding, PaymentStatus},
    types::{Order, Payment},
};

// upstream-sim notifyEPay2 appends these fields, including empty values, to the original query.
const SIGNED: &[&str] = &[
    "pid",
    "trade_no",
    "out_trade_no",
    "api_trade_no",
    "type",
    "trade_status",
    "addtime",
    "endtime",
    "name",
    "money",
    "param",
    "buyer",
    "timestamp",
];

pub struct Inbound<'a> {
    pub method: &'a str,
    pub raw_query: &'a [u8],
    pub headers: &'a [(String, Vec<String>)],
    pub body: &'a [u8],
}

pub struct Subject<'a> {
    pub kind: &'a str,
    pub wire_id: Option<&'a str>,
    pub reference: Option<&'a str>,
    pub order: Option<&'a Order>,
}

pub struct Route {
    pub wire_id: String,
    pub reference: String,
}

pub enum Event {
    Payment { event_id: String, payment: Payment },
}

pub struct Verified {
    pub event: Event,
    pub ack: &'static str,
}

fn parse(raw: &Inbound<'_>) -> Result<Values, &'static str> {
    if raw.method != "GET" || !raw.body.is_empty() {
        return Err("malformed");
    }
    let data = form::parse(raw.raw_query).ok_or("malformed")?;
    for name in SIGNED.iter().copied().chain(["sign", "sign_type"]) {
        let value = match form::all(&data, name.as_bytes()) {
            [] => continue,
            [value] => value,
            _ => return Err("malformed"),
        };
        if !matches!(name, "sign" | "sign_type") && std::str::from_utf8(value).is_err() {
            return Err("malformed");
        }
    }
    Ok(data)
}

fn value<'a>(data: &'a Values, name: &str) -> Option<&'a str> {
    std::str::from_utf8(single(data, name.as_bytes())?).ok()
}

fn routed(data: &Values) -> Result<Route, &'static str> {
    let wire_id = value(data, "out_trade_no")
        .filter(|s| {
            (1..=64).contains(&s.len())
                && s.bytes()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
        })
        .ok_or("malformed")?;
    let reference = value(data, "trade_no")
        .filter(|s| wire::identifier(s))
        .ok_or("malformed")?;
    Ok(Route {
        wire_id: wire_id.into(),
        reference: reference.into(),
    })
}

pub fn route(raw: Inbound<'_>) -> Result<Route, &'static str> {
    routed(&parse(&raw)?)
}

pub fn verify(
    config: &Config,
    crypto: &impl Crypto,
    subject: Subject<'_>,
    raw: Inbound<'_>,
) -> Result<Verified, &'static str> {
    if subject.kind != "order" {
        return Err("unsupported_event");
    }
    let order = subject.order.ok_or("identity_mismatch")?;
    let data = parse(&raw)?;
    let mut fields = Values::new();
    for &name in SIGNED {
        if let Some(value) = single(&data, name.as_bytes()) {
            form::set(&mut fields, name.as_bytes(), value);
        }
    }
    if !wire::verify(
        crypto,
        single(&data, b"sign"),
        single(&data, b"sign_type"),
        &wire::canonical(&fields),
    ) {
        return Err("signature_error");
    }
    let route = routed(&data)?;
    if value(&data, "pid") != Some(&config.pid)
        || route.wire_id != order.wire_id
        || subject.wire_id != Some(route.wire_id.as_str())
        || subject.reference.is_some_and(|id| id != route.reference)
        || order
            .upstream_id
            .as_ref()
            .is_some_and(|id| id != &route.reference)
    {
        return Err("identity_mismatch");
    }
    if value(&data, "trade_status") != Some("TRADE_SUCCESS") {
        return Err("unsupported_event");
    }
    if !value(&data, "timestamp").is_some_and(wire::valid_timestamp) {
        return Err("malformed");
    }
    let mut p = result::payment(order, PaymentStatus::Paid, PaymentBinding::OrderId);
    p.upstream_id = Some(route.reference.clone());
    p.money = value(&data, "money")
        .and_then(wire::decimal)
        .ok_or("malformed")?;
    if let Some(raw) = value(&data, "endtime").filter(|v| !v.is_empty()) {
        p.paid_at = Some(wire::local_time(raw).ok_or("malformed")?);
    }
    Ok(Verified {
        event: Event::Payment {
            event_id: route.reference,
            payment: p,
        },
        ack: "success",
    })
}

#[cfg(test)]
#[test]
fn signed_names_match_epay2_notification() {
    let mut names = SIGNED.to_vec();
    names.sort_unstable();
    assert_eq!(
        names.join(","),
        "addtime,api_trade_no,buyer,endtime,money,name,out_trade_no,param,pid,timestamp,trade_no,trade_status,type"
    );
}
