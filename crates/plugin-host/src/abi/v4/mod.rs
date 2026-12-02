//! ABI v4 release-candidate component admission, sandboxed steps and HTTP operations.
mod common {
    wasmtime::component::bindgen!({
        path: "../../wit/v4", world: "imports", imports: { default: trappable },
    });
}
use common::kaivo::upstream::runtime;
pub(crate) use common::kaivo::upstream::types;

macro_rules! operation {
    ($module:ident, $world:literal) => {
        mod $module {
            wasmtime::component::bindgen!({
                path: "../../wit/v4", world: $world, imports: { default: trappable },
                with: {
                    "kaivo:upstream/types": super::common::kaivo::upstream::types,
                    "kaivo:upstream/runtime": super::common::kaivo::upstream::runtime,
                    "kaivo:crypto/crypto": super::common::kaivo::crypto::crypto,
                },
            });
        }
    };
}
operation!(create_payment, "op-create-payment");
operation!(query_payment, "op-query-payment");
operation!(close_payment, "op-close-payment");
operation!(create_refund, "op-create-refund");
operation!(query_refund, "op-query-refund");
operation!(callback, "op-callback");

pub(crate) mod ops {
    pub(crate) use super::callback::exports::kaivo::upstream::callback;
    pub(crate) use super::close_payment::exports::kaivo::upstream::close_payment;
    pub(crate) use super::create_payment::exports::kaivo::upstream::create_payment;
    pub(crate) use super::create_refund::exports::kaivo::upstream::create_refund;
    pub(crate) use super::query_payment::exports::kaivo::upstream::query_payment;
    pub(crate) use super::query_refund::exports::kaivo::upstream::query_refund;
}

/// Budgets enforced by the host. Each HTTP response can lead to one more sandbox step.
pub struct Limits;
impl Limits {
    pub const REQUESTS: usize = 4;
    pub const STEPS: usize = Self::REQUESTS + 1;
    pub const BODY_BYTES: usize = http::BODY_LIMIT;
    pub const URL_BYTES: usize = http::URL_LIMIT;
    pub const ORDER_STATE_BYTES: usize = 4096;
    pub const STEP_IO_BYTES: usize = measure::STEP_BYTES;
    pub const CALLBACK_QUERY_BYTES: usize = 16 << 10;
    pub const CALLBACK_BODY_BYTES: usize = 64 << 10;
    pub const COMPONENT_BYTES: usize = 4 << 20;
    pub const MEMORY_BYTES: usize = 32 << 20;
    pub const REQUEST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
    pub const OPERATION_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);
    pub const CLASSES: [(&'static str, u64, std::time::Duration); 2] = [
        ("standard", step::STANDARD.fuel, step::STANDARD.wall_clock),
        ("large", step::LARGE.fuel, step::LARGE.wall_clock),
    ];
}

mod attributes;
mod callbacks;
mod component;
mod crypto;
pub(crate) mod execute;
mod http;
mod identifiers;
mod measure;
pub mod replay;
mod results;
mod scan;
type Check<T> = Result<T, &'static str>;
type Config = std::collections::BTreeMap<String, String>;
pub(crate) mod state;
pub(crate) mod step;

pub use callbacks::Subject as RoutedSubject;
pub(crate) use component::Runtime;
pub use component::{LoadError, Loaded};
pub use execute::{Completed, Execution, Outcome};
pub use ops::{
    callback::{Event, EventBody, Inbound, Input as VerifyInput, RefundBinding, Subject},
    create_payment::Input as CreatePaymentInput,
    create_refund::Input as CreateRefundInput,
    query_refund::Input as QueryRefundInput,
};
pub use results::PaymentResult;
pub use scan::OrderStateScan;
pub use state::valid_credential;
pub use step::Input;
pub use types::{Attribute, Extra, Instruction, Money, Movement, Order, Payment, Refund, UtcTime};

#[cfg(test)]
mod tests;
