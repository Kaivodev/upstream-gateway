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

mod attributes;
mod callbacks;
mod component;
mod crypto;
pub(crate) mod execute;
mod http;
mod identifiers;
mod measure;
mod results;
mod scan;
type Check<T> = Result<T, &'static str>;
type Config = std::collections::BTreeMap<String, String>;
pub(crate) mod state;
pub(crate) mod step;

pub(crate) use component::Runtime;
pub use component::{LoadError, Loaded};

#[cfg(test)]
mod tests;
