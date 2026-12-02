pub mod api {
    tonic::include_proto!("aipay.upstream.v1");
}

pub static DESCRIPTOR: &[u8] = tonic::include_file_descriptor_set!("upstream");

pub mod crypto;
mod db;
mod db_tls;
pub mod egress;
mod encoding;
pub mod wire;
pub use db::pool;

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Trade,
    Verification,
}
impl Role {
    fn name(self) -> &'static str {
        match self {
            Self::Trade => "trade",
            Self::Verification => "verification",
        }
    }
    fn caller(self) -> &'static str {
        match self {
            Self::Trade => "payment",
            Self::Verification => "reconciliation",
        }
    }
    fn world(self) -> &'static str {
        match self {
            Self::Trade => "payment",
            Self::Verification => "verification",
        }
    }
}
#[derive(Clone, Copy)]
pub enum Mode {
    Production,
    Development {
        allow_loopback_http: bool,
        allow_private_http: bool,
        allow_uncommitted: bool,
    },
}
impl From<Mode> for plugin_package::Mode {
    fn from(mode: Mode) -> Self {
        match mode {
            Mode::Production => Self::Production,
            Mode::Development { .. } => Self::Development,
        }
    }
}
impl Mode {
    fn allow_http(self) -> bool {
        matches!(
            self,
            Self::Development {
                allow_loopback_http: true,
                ..
            } | Self::Development {
                allow_private_http: true,
                ..
            }
        )
    }
    fn allow_uncommitted(self) -> bool {
        matches!(
            self,
            Self::Development {
                allow_uncommitted: true,
                ..
            }
        )
    }
}

mod check;
pub use check::check;
mod config;
mod health;
mod kms;
pub use kms::wrap_kek;
mod schema;
pub use schema::{AppRole, migrate, migrate_with_draft};
mod server;
mod service_token;
mod tls;
pub use server::run;
pub use tls::VerifiedCaller;

mod admin;
mod business;
mod callback;
mod journal;
mod order_state;
mod service;
pub use service::{Events, Gateway};

#[cfg(test)]
mod tests;
