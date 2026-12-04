//! Package metadata and admission for the v4 release candidate.
mod admission;
mod config;
mod digest;
pub mod json;
mod manifest;
mod registry;

pub use admission::{Admitted, Code, Enabled, Mode, Rejection, admit};
pub use digest::{fixtures_sha256, package_sha256};
pub use manifest::*;
pub use registry::{Capability, Promotion, Registry, Review, ReviewKind, Risk, Tier};
