//! Offline ABI v4 authoring and approval evidence.
pub mod coverage;
pub mod declarations;
mod diff;
pub mod inspect;
pub mod lint;
mod material;
mod mutations;
pub use mutations::DEFECT_PART;
mod probes;
pub mod report;
pub mod resources;
pub mod scenarios;
pub mod state;
pub mod verification;
mod wire;

use anyhow::{Error, Result};
use plugin_host::abi::v4::LoadError;
use serde::Serialize;
use std::fmt;

/// A public diagnostic with a pointer into the input document.
#[derive(Debug, Serialize)]
pub struct Finding {
    pub severity: &'static str,
    pub path: String,
    pub message: String,
}
impl Finding {
    fn error(path: &str, message: impl Into<String>) -> Self {
        Self {
            severity: "error",
            path: path.into(),
            message: message.into(),
        }
    }
}
impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.path, self.message)
    }
}
impl std::error::Error for Finding {}

#[derive(Debug)]
struct Internal;
impl fmt::Display for Internal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("host service failed")
    }
}
impl std::error::Error for Internal {}

pub fn is_fault(e: &Error) -> bool {
    e.is::<std::io::Error>()
        || e.is::<Internal>()
        || e.downcast_ref::<LoadError>()
            .is_some_and(|e| e.code == "host_service")
}

fn at<T>(result: Result<T>, path: &str) -> Result<T> {
    result.map_err(|e| {
        if is_fault(&e) {
            e
        } else {
            Finding::error(path, e.to_string()).into()
        }
    })
}

pub fn finding(e: &Error) -> Finding {
    if let Some(f) = e.downcast_ref::<Finding>() {
        return Finding::error(&f.path, &f.message);
    }
    Finding::error("", e.to_string())
}
