//! Guest-side protocol translation and operation bindings for ABI v4.
#[path = "bindings/imports.rs"]
mod imports;
pub use imports::kaivo::{
    crypto::crypto,
    upstream::{runtime, types},
};
macro_rules! names {
    ($name:ident { $($case:ident => $text:literal),+ }) => {
        #[derive(Clone,Copy)]
        pub enum $name { $($case),+ }
        impl $name { pub fn as_str(self)->&'static str { match self {$(Self::$case=>$text),+} } }
    };
}

pub mod encoding;
pub mod form;
pub mod graph;
pub mod json;
pub mod money;
pub mod request;
pub mod result;
pub mod time;

#[cfg(feature = "create-payment")]
#[path = "bindings/op_create_payment.rs"]
pub mod op_create_payment;
#[cfg(feature = "create-payment")]
pub use op_create_payment::export_create_payment;
#[cfg(feature = "create-payment")]
pub use op_create_payment::exports::kaivo::upstream::create_payment;
#[cfg(feature = "query-payment")]
#[path = "bindings/op_query_payment.rs"]
pub mod op_query_payment;
#[cfg(feature = "query-payment")]
pub use op_query_payment::export_query_payment;
#[cfg(feature = "query-payment")]
pub use op_query_payment::exports::kaivo::upstream::query_payment;
#[cfg(feature = "close-payment")]
#[path = "bindings/op_close_payment.rs"]
pub mod op_close_payment;
#[cfg(feature = "close-payment")]
pub use op_close_payment::export_close_payment;
#[cfg(feature = "close-payment")]
pub use op_close_payment::exports::kaivo::upstream::close_payment;
#[cfg(feature = "create-refund")]
#[path = "bindings/op_create_refund.rs"]
pub mod op_create_refund;
#[cfg(feature = "create-refund")]
pub use op_create_refund::export_create_refund;
#[cfg(feature = "create-refund")]
pub use op_create_refund::exports::kaivo::upstream::create_refund;
#[cfg(feature = "query-refund")]
#[path = "bindings/op_query_refund.rs"]
pub mod op_query_refund;
#[cfg(feature = "query-refund")]
pub use op_query_refund::export_query_refund;
#[cfg(feature = "query-refund")]
pub use op_query_refund::exports::kaivo::upstream::query_refund;
#[cfg(feature = "callback")]
#[path = "bindings/op_callback.rs"]
pub mod op_callback;
#[cfg(feature = "callback")]
pub use op_callback::export_callback;
#[cfg(feature = "callback")]
pub use op_callback::exports::kaivo::upstream::callback;

/// Per-call limits mirror the runtime. The host also enforces per-step totals.
pub mod services {
    pub use crate::runtime::{config, now};
    pub fn random(length: u32) -> Option<Vec<u8>> {
        (length <= 64 << 10).then(|| crate::runtime::random(length))
    }
    pub fn log(
        level: &str,
        message: &str,
        fields: &[(String, String)],
    ) -> Result<(), &'static str> {
        if !matches!(level, "debug" | "info" | "warn" | "error") {
            return Err("log_level");
        }
        let mut names = std::collections::BTreeSet::new();
        let mut bytes = level.len() + message.len();
        for (name, value) in fields {
            if !names.insert(name) {
                return Err("log_fields");
            }
            bytes += name.len() + value.len();
        }
        if bytes > 8192 {
            return Err("log_limit");
        }
        crate::runtime::log(level, message, fields);
        Ok(())
    }
}
