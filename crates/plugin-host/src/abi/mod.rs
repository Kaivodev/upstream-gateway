//! Plugin ABI generations.
pub mod v3;
pub mod v4;

/// WIT packages used to build the host reference components.
pub const INTERFACES: [&str; 3] = [env!("UPSTREAM_V3"), env!("UPSTREAM_V4"), env!("CRYPTO_V1")];
