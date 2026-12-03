use crate::{Config, config::Role};
use kaivo_upstream_sdk::{
    encoding,
    form::{self, Values},
    graph::{self, Encoding, Graph, Rsa},
    json::{self, Kind, Value},
    request::{self, SecretName},
    time,
    types::{Failure, Money, Order, Request, Response, UtcTime},
};

pub trait Crypto {
    fn sign_base64(&self, key: &str, message: &[u8]) -> Result<String, Failure>;
    fn verify(&self, key: &str, key_id: Option<&str>, message: &[u8], signature: &[u8]) -> bool;
}

pub struct HostCrypto;

impl Crypto for HostCrypto {
    fn sign_base64(&self, key: &str, message: &[u8]) -> Result<String, Failure> {
        let error = || Failure::Failed("signing_error".into());
        let mut g = Graph::default();
        g.sign(
            Rsa::Sha256,
            SecretName::new(key).ok_or_else(error)?,
            vec![graph::data(message)],
            Encoding::Base64,
        )
        .map_err(|_| error())?;
        String::from_utf8(g.compute().map_err(|_| error())?).map_err(|_| error())
    }

    fn verify(&self, key: &str, key_id: Option<&str>, message: &[u8], signature: &[u8]) -> bool {
        SecretName::new(key).is_some_and(|name| {
            graph::verify(
                Rsa::Sha256,
                name,
                key_id,
                &[graph::data(message)],
                signature,
            )
        })
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Operation {
    Create,
    Query,
    Close,
    Refund,
    RefundQuery,
}

const CLOSE_REFUSALS: &[(&str, &str)] = &[
    ("订单已支付", "order_paid"),
    ("订单不存在", "order_not_found"),
];

const REFUND_REFUSALS: &[(&str, &str)] = &[
    ("退款失败", "refund_failed"),
    ("订单未支付", "order_unpaid"),
    ("退款金额超过可退金额", "refund_exceeds_refundable"),
    ("订单不存在", "order_not_found"),
];

impl Operation {
    fn path(self) -> &'static str {
        match self {
            Self::Create => "/api/pay/create",
            Self::Query => "/api/pay/query",
            Self::Close => "/api/pay/close",
            Self::Refund => "/api/pay/refund",
            Self::RefundQuery => "/api/pay/refundquery",
        }
    }

    fn unsigned_refusal(self, msg: &str) -> Failure {
        let refusals = match self {
            Self::Close => CLOSE_REFUSALS,
            Self::Refund => REFUND_REFUSALS,
            Self::Create | Self::Query | Self::RefundQuery => {
                return Failure::Rejected("upstream_refused".into());
            }
        };
        for &(text, code) in refusals {
            if msg == text {
                return Failure::Rejected(code.into());
            }
        }
        Failure::Unknown("unsigned_refusal".into())
    }
}

pub(crate) fn invalid() -> Failure {
    Failure::Unknown("invalid_response".into())
}
pub(crate) fn mismatch() -> Failure {
    Failure::Unknown("identity_mismatch".into())
}
fn signature_error() -> Failure {
    Failure::Unknown("signature_error".into())
}

pub(crate) fn canonical(fields: &Values) -> Vec<u8> {
    let mut bytes = Vec::new();
    for (name, values) in fields {
        if matches!(name.as_slice(), b"sign" | b"sign_type") {
            continue;
        }
        for value in values.iter().filter(|v| !v.is_empty()) {
            if !bytes.is_empty() {
                bytes.push(b'&');
            }
            bytes.extend(name);
            bytes.push(b'=');
            bytes.extend(value);
        }
    }
    bytes
}

pub(crate) fn put(fields: &mut Values, key: &str, value: &str) {
    form::set(fields, key.as_bytes(), value.as_bytes());
}

pub(crate) fn build(
    config: &Config,
    crypto: &impl Crypto,
    now: time::Timestamp,
    op: Operation,
    mut fields: Values,
) -> Result<Request, Failure> {
    let key = match config.role {
        Role::Trade { .. } => "merchant_private_key",
        Role::Verify if matches!(op, Operation::Query | Operation::RefundQuery) => {
            "query_private_key"
        }
        Role::Verify => return Err(Failure::Failed("unsupported_operation".into())),
    };
    let stamp = now.0.to_string();
    if !valid_timestamp(&stamp) {
        return Err(Failure::Failed("invalid_time".into()));
    }
    put(&mut fields, "pid", &config.pid);
    put(&mut fields, "timestamp", &stamp);
    put(&mut fields, "sign_type", "RSA");
    let sig = crypto.sign_base64(key, &canonical(&fields))?;
    put(&mut fields, "sign", &sig);
    let mut req = request::http("api", "POST", op.path());
    req.headers.push((
        "Content-Type".into(),
        vec!["application/x-www-form-urlencoded".into()],
    ));
    req.body = form::encode(&fields).into_bytes();
    Ok(req)
}

pub(crate) fn valid_timestamp(stamp: &str) -> bool {
    stamp.len() == 10 && stamp.bytes().all(|b| b.is_ascii_digit())
}

pub(crate) fn verify(
    crypto: &impl Crypto,
    sign: Option<&[u8]>,
    sign_type: Option<&[u8]>,
    message: &[u8],
) -> bool {
    sign_type == Some(b"RSA")
        && sign.and_then(encoding::base64_decode).is_some_and(|sig| {
            !sig.is_empty() && crypto.verify("epay_public_keys", None, message, &sig)
        })
}

fn scalar<'a>(v: &'a Value<'_>) -> Option<&'a str> {
    match v.kind() {
        Kind::String => v.string(),
        Kind::Number => std::str::from_utf8(v.raw()).ok(),
        _ => None,
    }
}

pub(crate) fn response<'a>(
    op: Operation,
    resp: &'a Response,
    now: time::Timestamp,
    crypto: &impl Crypto,
) -> Result<Value<'a>, Failure> {
    if resp.transport != "http" || resp.status != 200 {
        return Err(Failure::Unknown("unexpected_response".into()));
    }
    let doc = json::object(&resp.body).ok_or_else(invalid)?;
    let members: Vec<_> = doc.members().ok_or_else(invalid)?.collect();
    match doc.pointer("/code").and_then(Value::as_i64) {
        Some(0) => (),
        Some(-1) if members.len() == 2 => {
            let msg = doc
                .pointer("/msg")
                .and_then(Value::string)
                .ok_or_else(invalid)?;
            return Err(op.unsigned_refusal(msg));
        }
        _ => return Err(invalid()),
    }
    let mut fields = Values::new();
    for (name, member) in members {
        if matches!(name, "sign" | "sign_type") || member.is_null() {
            continue;
        }
        put(
            &mut fields,
            name,
            scalar(member).ok_or_else(signature_error)?,
        );
    }
    let string = |key| doc.pointer(key).and_then(Value::string);
    if !verify(
        crypto,
        string("/sign").map(str::as_bytes),
        string("/sign_type").map(str::as_bytes),
        &canonical(&fields),
    ) {
        return Err(signature_error());
    }
    if !string("/timestamp")
        .filter(|s| valid_timestamp(s))
        .and_then(|s| s.parse::<i64>().ok())
        .is_some_and(|t| t.abs_diff(now.0) <= 300)
    {
        return Err(Failure::Unknown("stale_response".into()));
    }
    string("/msg").ok_or_else(invalid)?;
    Ok(doc)
}

pub(crate) fn identifier(text: &str) -> bool {
    (1..=128).contains(&text.len()) && text.bytes().all(|b| b.is_ascii_graphic())
}

pub(crate) fn text<'a>(doc: &'a Value<'_>, path: &str) -> Result<&'a str, Failure> {
    doc.pointer(path)
        .and_then(Value::string)
        .filter(|s| !s.is_empty())
        .ok_or_else(invalid)
}

pub(crate) fn id<'a>(
    doc: &'a Value<'_>,
    path: &str,
    expected: Option<&str>,
) -> Result<&'a str, Failure> {
    let field = doc.pointer(path).ok_or_else(invalid)?;
    let value = field.string();
    if expected.is_some_and(|want| Some(want) != value) {
        return Err(mismatch());
    }
    value.filter(|s| identifier(s)).ok_or_else(invalid)
}

pub(crate) fn check_identity(
    doc: &Value<'_>,
    op: Operation,
    config: &Config,
    order: &Order,
) -> Result<(), Failure> {
    let pid = doc.pointer("/pid");
    if (op == Operation::Query || pid.is_some()) && pid.and_then(scalar) != Some(&config.pid) {
        return Err(mismatch());
    }
    if op != Operation::Create || doc.pointer("/out_trade_no").is_some() {
        id(doc, "/out_trade_no", Some(&order.wire_id))?;
    }
    id(doc, "/trade_no", order.upstream_id.as_deref())?;
    Ok(())
}

pub(crate) fn status<'a>(doc: &'a Value<'_>) -> Result<&'a str, Failure> {
    doc.pointer("/status").and_then(scalar).ok_or_else(invalid)
}

pub(crate) fn decimal(value: &str) -> Option<Money> {
    Some(Money {
        amount: kaivo_upstream_sdk::money::parse_decimal(value, 2)?,
        currency: "CNY".into(),
    })
}

pub(crate) fn amount(value: &Value<'_>) -> Result<Money, Failure> {
    value.string().and_then(decimal).ok_or_else(invalid)
}

pub(crate) fn money(doc: &Value<'_>, fallback: Option<&Money>) -> Result<Money, Failure> {
    match doc.pointer("/money") {
        Some(value) if value.is_null() && fallback.is_none() => {
            Err(Failure::Unknown("malformed".into()))
        }
        Some(value) => amount(value),
        None => fallback
            .cloned()
            .ok_or_else(|| Failure::Unknown("malformed".into())),
    }
}

pub(crate) fn local_time(raw: &str) -> Option<UtcTime> {
    let (date, clock) = raw.split_once(' ')?;
    if raw.len() != 19 {
        return None;
    }
    let (seconds, nanos) = time::parse(&format!("{date}T{clock}+08:00"))?;
    Some(UtcTime { seconds, nanos })
}

pub(crate) fn paid_at(doc: &Value<'_>) -> Result<Option<UtcTime>, Failure> {
    match doc.pointer("/endtime") {
        None => Ok(None),
        Some(v) if v.is_null() || v.string() == Some("") => Ok(None),
        Some(v) => v
            .string()
            .and_then(local_time)
            .map(Some)
            .ok_or_else(invalid),
    }
}
