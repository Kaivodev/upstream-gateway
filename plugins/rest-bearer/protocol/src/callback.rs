//! The owner binds the notification URL to the original payment before verification.
use crate::{Call, Error, wire::*};
use kaivo_upstream_sdk::{
    encoding::hex_decode,
    graph::{self, Decode, Encoding, Graph, Hash},
    json,
    request::SecretName,
    result::{self, PaymentBinding, PaymentStatus},
    types::{Headers, Order, Payment, UtcTime},
};

pub struct Inbound<'a> {
    pub method: &'a str,
    pub headers: &'a Headers,
    pub body: &'a [u8],
}
pub struct Subject<'a> {
    pub kind: &'a str,
    pub wire_id: Option<&'a str>,
    pub order: Option<&'a Order>,
}
pub struct Event {
    pub id: String,
    pub occurred_at: UtcTime,
    pub payment: Payment,
}

fn header<'a>(headers: &'a Headers, name: &str) -> Result<&'a str, &'static str> {
    let mut matching = headers.iter().filter(|(k, _)| k.eq_ignore_ascii_case(name));
    let Some((_, values)) = matching.next() else {
        return Err("signature_error");
    };
    match values.as_slice() {
        [v] if matching.next().is_none() => Ok(v),
        _ => Err("signature_error"),
    }
}
pub fn host_hmac(message: &[u8], signature: &[u8]) -> bool {
    let mut g = Graph::default();
    let key = g
        .decode(SecretName::new("webhook_secret").unwrap(), Decode::Hex)
        .expect("one secret decoder");
    g.hmac(Hash::Sha256, key, vec![graph::data(message)], Encoding::Raw)
        .expect("connected HMAC");
    g.compute()
        .is_ok_and(|expected| graph::equal(&expected, signature))
}
fn diagnostic(e: Error) -> String {
    match e {
        Error::Unknown(s) | Error::Failed(s) | Error::Rejected(s) => s,
    }
}
pub fn verify(
    call: &Call,
    subject: Subject,
    raw: Inbound,
    authenticate: impl FnOnce(&[u8], &[u8]) -> bool,
) -> Result<Event, String> {
    if raw.method != "POST" {
        return Err("malformed".into());
    }
    let delivery = header(raw.headers, "rb-delivery")?;
    let timestamp = header(raw.headers, "rb-timestamp")?;
    let sig = header(raw.headers, "rb-signature")?
        .strip_prefix("hmac-sha256=")
        .ok_or("signature_error")?;
    if sig.len() != 64
        || !sig
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
    {
        return Err("signature_error".into());
    }
    if timestamp.is_empty() || !timestamp.bytes().all(|b| b.is_ascii_digit()) {
        return Err("invalid_timestamp".into());
    }
    let ms = timestamp.parse::<u64>().map_err(|_| "invalid_timestamp")?;
    let now_ns = i128::from(call.now.0) * 1_000_000_000 + i128::from(call.now.1);
    if (i128::from(ms) * 1_000_000 - now_ns).abs() > 300_000_000_000 {
        return Err("stale_timestamp".into());
    }
    let mut message = format!("{timestamp}:{delivery}:").into_bytes();
    message.extend_from_slice(raw.body);
    if !authenticate(
        &message,
        &hex_decode(sig.as_bytes()).ok_or("signature_error")?,
    ) {
        return Err("signature_error".into());
    }
    let event = json::object(raw.body).ok_or("malformed")?;
    keys(&event, &["event_id", "type", "created_at", "object"]).map_err(diagnostic)?;
    let id = text(&event, "/event_id").map_err(diagnostic)?;
    if id != delivery
        || !id.starts_with("ev_")
        || !(4..=128).contains(&id.len())
        || !id.bytes().all(|b| b.is_ascii_graphic())
    {
        return Err("identity_mismatch".into());
    }
    let order = subject.order.ok_or("identity_mismatch")?;
    if subject.kind != "order" || subject.wire_id.is_some_and(|wire| wire != order.wire_id) {
        return Err("identity_mismatch".into());
    }
    let v = field(&event, "/object").map_err(diagnostic)?;
    let occurred_at = date(text(&event, "/created_at").map_err(diagnostic)?).map_err(diagnostic)?;
    let payment = match text(&event, "/type").map_err(diagnostic)? {
        "payment.updated" => call.payment(order, v, false).map_err(diagnostic)?,
        "refund.updated" => {
            let parent = order.upstream_id.as_deref().ok_or("parent_id_required")?;
            call.refund_fields(v, parent).map_err(diagnostic)?;
            if text(v, "/merchant_reference").map_err(diagnostic)? == order.wire_id {
                return Err("identity_mismatch".into());
            }
            result::payment(order, PaymentStatus::Unknown, PaymentBinding::Reference)
        }
        _ => return Err("unsupported_event".into()),
    };
    Ok(Event {
        id: id.into(),
        occurred_at,
        payment,
    })
}
