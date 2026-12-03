//! EPay V1 protocol shared by the trade and verification components.
use kaivo_upstream_sdk::{
    form,
    request::SecretName,
    result,
    types::{Extra, Failure, Money, Payment, Request},
};

mod callback;
mod create;
mod query;
mod response;
pub use callback::{Inbound, route_callback, verify_callback};
pub use create::{Create, create_payment};
use form::{set, single};
pub use query::query_payment;

pub const CALLBACK_ACK: &str = "ok";

#[derive(Debug)]
pub enum Step {
    Request(Request),
    Done(Box<(Payment, Extra)>),
    Fail(Failure),
}

fn done(payment: Payment, code: Option<&str>) -> Step {
    Step::Done(Box::new((
        payment,
        result::extra(code.map(str::to_owned), None).unwrap(),
    )))
}

fn failed(code: &str) -> Step {
    Step::Fail(Failure::Failed(code.into()))
}

fn unknown(code: &str) -> Step {
    Step::Fail(Failure::Unknown(code.into()))
}

fn rejected(code: &str) -> Step {
    Step::Fail(Failure::Rejected(code.into()))
}

pub struct Endpoint {
    pid: String,
    unpaid_timeout_seconds: i64,
}

impl Endpoint {
    pub fn read(mut get: impl FnMut(&str) -> Option<String>) -> Option<Self> {
        Self::new(get("pid")?, &get("unpaid_timeout_seconds")?)
    }

    fn new(pid: String, timeout: &str) -> Option<Self> {
        if !digits(&pid) || pid.starts_with('0') || !digits(timeout) || timeout.starts_with('0') {
            return None;
        }
        let unpaid_timeout_seconds = timeout.parse().ok()?;
        (1..=2_592_000)
            .contains(&unpaid_timeout_seconds)
            .then_some(Self {
                pid,
                unpaid_timeout_seconds,
            })
    }
}

pub struct Config {
    pub endpoint: Endpoint,
    product_name: String,
}

impl Config {
    pub fn read(mut get: impl FnMut(&str) -> Option<String>) -> Option<Self> {
        Self::new(Endpoint::read(&mut get)?, get("product_name")?)
    }

    fn new(endpoint: Endpoint, product_name: String) -> Option<Self> {
        (1..=127).contains(&product_name.len()).then_some(Self {
            endpoint,
            product_name,
        })
    }
}

fn digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

fn minor_units(raw: &str) -> Option<i64> {
    let whole = raw.split('.').next()?;
    if whole.len() > 1 && whole.starts_with('0') {
        return None;
    }
    kaivo_upstream_sdk::money::parse_decimal(raw, 2)?
        .parse::<i64>()
        .ok()
        .filter(|n| *n > 0)
}

fn cny(amount: i64) -> Money {
    Money {
        amount: amount.to_string(),
        currency: "CNY".into(),
    }
}

pub fn merchant_key() -> SecretName<'static> {
    SecretName::new("merchant_key").unwrap()
}

fn supported_method(method: &str) -> bool {
    matches!(method, "alipay" | "wxpay")
}

// EPay signs decoded bytes, including unknown fields. Each key has one value.
fn canonical(fields: &form::Values) -> Vec<u8> {
    let mut data = Vec::new();
    for (key, values) in fields {
        let value = &values[0];
        if matches!(key.as_slice(), b"sign" | b"sign_type") || value.is_empty() {
            continue;
        }
        if !data.is_empty() {
            data.push(b'&');
        }
        data.extend_from_slice(key);
        data.push(b'=');
        data.extend_from_slice(value);
    }
    data
}

#[cfg(test)]
mod tests;
