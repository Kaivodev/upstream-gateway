//! URL routing supplies the order. Only the authenticated transaction can name a payment event.
use crate::{
    Config, Crypto,
    auth::authenticate,
    response::{identities, required, transaction, visible},
    utc,
};
use kaivo_upstream_sdk::{
    encoding::base64_decode,
    json,
    result::PaymentStatus,
    time,
    types::{Headers, Order, Payment, UtcTime},
};

pub struct Inbound<'a> {
    pub method: &'a str,
    pub raw_query: &'a [u8],
    pub headers: &'a Headers,
    pub body: &'a [u8],
}

pub struct Subject<'a> {
    pub kind: &'a str,
    pub wire_id: Option<&'a str>,
    pub order: Option<&'a Order>,
}

#[derive(Debug)]
pub enum EventBody {
    Payment(Payment),
}

#[derive(Debug)]
pub struct Event {
    pub id: String,
    pub occurred_at: Option<UtcTime>,
    pub body: EventBody,
}

pub fn route(_: &Inbound<'_>) -> Result<std::convert::Infallible, &'static str> {
    Err("unsupported")
}

pub fn verify(
    cfg: &Config,
    crypto: &impl Crypto,
    subject: Subject<'_>,
    raw: &Inbound<'_>,
) -> Result<Event, &'static str> {
    if subject.kind != "order" {
        return Err("unsupported_event");
    }
    let order = subject.order.ok_or("malformed")?;
    if subject.wire_id.is_some_and(|wire| wire != order.wire_id) {
        return Err("identity_mismatch");
    }
    if raw.method != "POST" {
        return Err("malformed");
    }
    authenticate(crypto, raw.headers, raw.body, None)?;
    let envelope = json::object(raw.body).ok_or("malformed")?;
    identities(&envelope, cfg, order, None)?;
    let id = required(&envelope, "/id")?;
    let created = required(&envelope, "/create_time")?;
    let event_type = required(&envelope, "/event_type")?;
    if !visible(id)
        || required(&envelope, "/resource_type")? != "encrypt-resource"
        || required(&envelope, "/resource/algorithm")? != "AEAD_AES_256_GCM"
    {
        return Err("malformed");
    }
    let aad = required(&envelope, "/resource/associated_data")?;
    if event_type != "TRANSACTION.SUCCESS"
        || aad != "transaction"
        || required(&envelope, "/resource/original_type")? != "transaction"
    {
        return Err("unsupported_event");
    }
    let nonce = required(&envelope, "/resource/nonce")?;
    if !nonce.is_ascii() || nonce.len() != 12 {
        return Err("malformed");
    }
    let ciphertext = required(&envelope, "/resource/ciphertext")?;
    let sealed = base64_decode(ciphertext.as_bytes()).ok_or("malformed")?;
    let plain = crypto
        .open("api_v3_key", nonce.as_bytes(), aad.as_bytes(), &sealed)
        .ok_or("decrypt_error")?;
    let doc = json::object(&plain).ok_or("malformed")?;
    identities(&doc, cfg, order, None)?;
    required(&doc, "/transaction_id")?;
    let mut payment = transaction(&doc, order)?;
    if payment.status != PaymentStatus::Paid.as_str() || payment.paid_at.is_none() {
        payment.status = PaymentStatus::Unknown.as_str().into();
    }
    Ok(Event {
        id: id.into(),
        occurred_at: time::parse(created).map(utc),
        body: EventBody::Payment(payment),
    })
}
