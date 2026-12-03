//! Alipay gateway protocol shared by the trade and read-only verification components.
pub mod callback;
mod config;
mod payments;
mod refunds;
mod wire;

pub use config::{Config, Role};
use kaivo_upstream_sdk::{time, types::*};
pub use payments::CreatePayment;
pub use refunds::RefundInput;
pub use wire::{Crypto, HostCrypto};

pub struct Gateway<'a> {
    pub config: &'a Config,
    pub crypto: &'a dyn Crypto,
    pub now: time::Timestamp,
}

#[derive(Debug)]
pub enum Next<T> {
    Request(Request),
    Done(T, Extra),
}
pub type Step<T> = Result<Next<T>, Failure>;

fn done<T>(value: T) -> Next<T> {
    Next::Done(
        value,
        Extra {
            code: None,
            state: None,
        },
    )
}
fn failed(code: &str) -> Failure {
    Failure::Failed(code.into())
}
fn unknown(code: &str) -> Failure {
    Failure::Unknown(code.into())
}
fn malformed() -> Failure {
    unknown("malformed")
}
fn mismatch() -> Failure {
    unknown("identity_mismatch")
}

fn single(responses: &[Response]) -> Result<Option<&Response>, Failure> {
    match responses {
        [] => Ok(None),
        [r] => Ok(Some(r)),
        _ => Err(unknown("unexpected_response")),
    }
}

fn currency(money: &Money) -> Result<(), Failure> {
    if money.currency == "CNY" {
        Ok(())
    } else {
        Err(failed("currency_unsupported"))
    }
}

fn timestamp(t: UtcTime) -> time::Timestamp {
    (t.seconds, t.nanos)
}
fn utc((seconds, nanos): time::Timestamp) -> UtcTime {
    UtcTime { seconds, nanos }
}

impl Gateway<'_> {
    fn expired(&self, order: &Order) -> bool {
        order
            .pay_before
            .and_then(|t| Some((t.seconds.checked_add(self.config.margin)?, t.nanos)))
            .is_some_and(|end| self.now >= end)
    }
}

#[cfg(test)]
mod tests;
