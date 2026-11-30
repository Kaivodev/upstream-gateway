//! Plugin ABI v3: WIT bindings, manifest and package format, admission, execution
//! and replay.
pub mod trade {
    wasmtime::component::bindgen!({
        path:"../../wit",world:"trade-plugin",imports:{default:trappable},
        additional_derives:[serde::Serialize,serde::Deserialize],
    });
}
pub mod verification {
    wasmtime::component::bindgen!({
        path:"../../wit",world:"verification-plugin",imports:{default:trappable},
        with:{"kaivo:upstream/host":crate::abi::v3::trade::kaivo::upstream::host,
              "kaivo:upstream/types":crate::abi::v3::trade::exports::kaivo::upstream::types},
    });
}
pub use trade::exports::kaivo::upstream::types;
pub use trade::kaivo::upstream::host as imports;
pub mod component;
pub mod execute;
pub mod http;
pub mod json;
pub mod package;
pub mod replay;
pub(crate) mod state;
#[cfg(test)]
pub(crate) mod tests;
pub mod values;
