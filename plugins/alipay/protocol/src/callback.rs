use crate::{
    Gateway, currency,
    wire::{self, Fields, Params, canonical},
};
use kaivo_upstream_sdk::{
    form,
    types::{Failure, Headers, Order, Payment, UtcTime},
};

pub struct Inbound<'a> {
    pub method: &'a str,
    pub raw_query: &'a [u8],
    pub headers: &'a Headers,
    pub body: &'a [u8],
}

pub struct Subject {
    pub wire_id: String,
    pub reference: Option<String>,
}
pub struct Input<'a> {
    pub raw: Inbound<'a>,
    pub kind: &'a str,
    pub wire_id: Option<&'a str>,
    pub order: Option<&'a Order>,
}
#[derive(Debug)]
pub enum Event {
    Payment {
        event_id: String,
        occurred_at: Option<UtcTime>,
        payment: Payment,
    },
}
pub const ACK: &str = "success";

fn parse(raw: &Inbound) -> Result<Params, &'static str> {
    // The host validates the content type and strips headers. Only the POST body is signed.
    if raw.method != "POST" {
        return Err("malformed");
    }
    let form = form::parse(raw.body).ok_or("malformed")?;
    form.keys()
        .map(|key| {
            if key.is_empty() {
                return Err("malformed");
            }
            let value = form::single(&form, key).ok_or("malformed")?;
            let text = |s| {
                std::str::from_utf8(s)
                    .map(str::to_owned)
                    .map_err(|_| "malformed")
            };
            Ok((text(key)?, text(value)?))
        })
        .collect()
}

pub fn route(raw: &Inbound) -> Result<Subject, &'static str> {
    let params = parse(raw)?;
    Ok(Subject {
        wire_id: params
            .required("out_trade_no")
            .map_err(|_| "malformed")?
            .into(),
        reference: params.get("trade_no").filter(|s| !s.is_empty()).cloned(),
    })
}

fn diagnostic(f: Failure) -> String {
    match f {
        Failure::Failed(code) | Failure::Unknown(code) | Failure::Rejected(code) => code,
    }
}
pub fn verify(api: &Gateway, input: &Input) -> Result<Event, String> {
    let params = parse(&input.raw)?;
    let sig = params.get("sign").ok_or("signature_error")?;
    if !api.authenticated(None, canonical(&params, true).as_bytes(), sig) {
        return Err("signature_error".into());
    }
    if input.kind != "order" {
        return Err("identity_mismatch".into());
    }
    let order = input.order.ok_or("identity_mismatch")?;
    let wire_id = params.required("out_trade_no").map_err(diagnostic)?;
    if input.wire_id != Some(wire_id)
        || wire_id != order.wire_id
        || params.get("app_id") != Some(&api.config.trade_id)
        || params.get("seller_id") != Some(&api.config.seller_id)
    {
        return Err("identity_mismatch".into());
    }
    currency(&order.money).map_err(diagnostic)?;
    let event_id = params.required("notify_id").map_err(diagnostic)?;
    if !wire::visible(event_id) {
        return Err("malformed".into());
    }
    let occurred_at = params.date("notify_time").map_err(diagnostic)?;
    let payment = api
        .observation(order, &params, crate::payments::Observation::Notification)
        .map_err(diagnostic)?;
    Ok(Event::Payment {
        event_id: event_id.to_owned(),
        occurred_at,
        payment,
    })
}
