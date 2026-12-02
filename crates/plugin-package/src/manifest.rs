mod types;
pub use syntax::{base_url_host, domain as dns_name, media, path_segment};
pub use types::*;
pub(crate) mod syntax;
use crate::{Registry, json, registry::capability_name};
use anyhow::{Context, Result, anyhow, ensure};
use serde_json::Value;
use std::collections::BTreeSet;
use syntax::*;

pub const ABI: u32 = 4;
pub const ABI_RC: u32 = 1;
pub const MANIFEST_BYTES: usize = 65536;
// One leap year, in seconds.
const LONGEST_DELAY: u32 = 366 * 86400;
const OPERATIONS: [&str; 6] = [
    "create_payment",
    "query_payment",
    "close_payment",
    "create_refund",
    "query_refund",
    "callback",
];

pub fn generation(bytes: &[u8]) -> Result<u64> {
    json::object(bytes)?["abi_version"]
        .as_u64()
        .context("expected unsigned abi_version")
}

pub(crate) fn manifest_object(bytes: &[u8]) -> Result<Value> {
    ensure!(bytes.len() <= MANIFEST_BYTES, "manifest size limit");
    let value = json::object(bytes)?;
    ensure!(
        value["abi_version"].as_u64() == Some(u64::from(ABI)),
        "invalid abi_version"
    );
    Ok(value)
}

/// Operations and the package type imply their own names.
pub(crate) fn requirement(s: &str) -> bool {
    capability_name(s)
        && !["op.", "type.", "abi."]
            .iter()
            .any(|prefix| s.starts_with(prefix))
}

fn unique<T: Ord>(values: &[T]) -> bool {
    values.iter().collect::<BTreeSet<_>>().len() == values.len()
}
fn registered(kind: &str, value: &str) -> bool {
    Registry::values(kind).iter().any(|s| s == value)
}
fn enum_values(values: Option<&[String]>) -> bool {
    values.is_some_and(|v| {
        !v.is_empty() && unique(v) && v.iter().all(|s| (1..=256).contains(&s.len()))
    })
}

impl Manifest {
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        Self::from_object(bytes, manifest_object(bytes)?)
    }

    pub(crate) fn from_object(bytes: &[u8], value: Value) -> Result<Self> {
        let manifest: Manifest = serde_json::from_value(value)
            .map_err(|_| anyhow!("invalid manifest members or field types"))?;
        // Serde can decode structs from positional arrays and absent options from null.
        ensure!(
            json::canonical(&serde_json::to_value(&manifest)?) == bytes,
            "manifest must use canonical JSON and named members, omitting absent options"
        );
        manifest.validate()?;
        Ok(manifest)
    }

    fn validate(&self) -> Result<()> {
        ensure!(self.abi_rc == ABI_RC, "invalid abi_rc");
        ensure!(
            matches!(self.r#type.as_str(), "payment" | "verification"),
            "invalid package type"
        );
        ensure!(
            (2..=32).contains(&self.code.len())
                && self
                    .code
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'),
            "invalid code"
        );
        ensure!(valid_version(&self.version), "invalid version");
        self.build.validate()?;
        ensure!(
            !self.operations.is_empty()
                && unique(&self.operations)
                && self
                    .operations
                    .iter()
                    .all(|s| OPERATIONS.contains(&s.as_str())),
            "invalid operations"
        );
        ensure!(
            !self.has("create_refund") || self.has("query_refund"),
            "create_refund requires query_refund"
        );
        ensure!(
            self.r#type != "verification"
                || self.has("query_payment")
                    && self
                        .operations
                        .iter()
                        .all(|s| matches!(s.as_str(), "query_payment" | "query_refund")),
            "invalid verification operations"
        );
        ensure!(
            unique(&self.requires) && self.requires.iter().all(|s| requirement(s)),
            "invalid requires"
        );
        self.validate_fields()?;
        self.validate_endpoints_and_secrets()?;
        self.validate_operations()?;
        ensure!(
            registered("resource_class", &self.resource_class),
            "invalid resource_class"
        );
        if !self.critical.is_empty() {
            let members = serde_json::to_value(self)?;
            ensure!(
                unique(&self.critical) && self.critical.iter().all(|s| members.get(s).is_some()),
                "invalid critical members"
            );
        }
        Ok(())
    }

    fn has(&self, op: &str) -> bool {
        self.operations.iter().any(|s| s == op)
    }

    fn validate_fields(&self) -> Result<()> {
        ensure!(
            self.config.iter().all(|(n, c)| name(n) && c.valid()),
            "invalid config definition"
        );
        ensure!(
            self.config
                .get("unpaid_timeout_seconds")
                .is_none_or(|c| c.r#type == "integer"),
            "unpaid_timeout_seconds requires integer config"
        );
        ensure!(
            self.attributes
                .iter()
                .all(|(n, a)| attribute(n) && a.valid()),
            "invalid attributes"
        );
        ensure!(
            self.credentials.len() <= 32
                && self.credentials.iter().all(|(n, k)| name(n)
                    && !self.config.contains_key(n)
                    && registered("credential", k)),
            "invalid credentials or config name collision"
        );
        Ok(())
    }

    fn validate_endpoints_and_secrets(&self) -> Result<()> {
        for (n, endpoint) in &self.endpoints {
            ensure!(name(n), "invalid endpoint name");
            match endpoint {
                Endpoint::Fixed { fixed } => {
                    ensure!(
                        base_url_host(fixed, false).is_some_and(public_host),
                        "invalid fixed endpoint"
                    )
                }
                Endpoint::Config { config, hosts } => {
                    ensure!(
                        self.config
                            .get(config)
                            .is_some_and(|c| c.r#type == "base_url"),
                        "endpoint requires base_url config"
                    );
                    ensure!(
                        !hosts.is_empty() && unique(hosts) && hosts.iter().all(|s| public_host(s)),
                        "invalid endpoint hosts"
                    );
                }
            }
        }
        self.validate_secret_placements()
    }

    /// Check placement definitions before admitting a deserialized or constructed manifest.
    pub fn validate_secret_placements(&self) -> Result<()> {
        ensure!(
            self.secret_placements.len() <= 64,
            "invalid secret_placements"
        );
        let mut positions = BTreeSet::new();
        for p in &self.secret_placements {
            let credential = p.credential();
            // One placeholder in one position has one meaning.
            let unique = positions.insert((p.capability(), p.field(), &credential.name));
            let valid = match p {
                Placement::Header { name, .. } => {
                    lowercase_token(name)
                        && !matches!(
                            name.as_str(),
                            "host"
                                | "content-length"
                                | "content-type"
                                | "transfer-encoding"
                                | "connection"
                                | "proxy-authorization"
                                | "proxy-connection"
                                | "te"
                                | "trailer"
                                | "upgrade"
                        )
                }
                Placement::Query { name, .. } | Placement::Form { name, .. } => {
                    (1..=128).contains(&name.len()) && !name.chars().any(char::is_control)
                }
                Placement::Json { pointer: path, .. } => pointer(path),
            };
            let transform_valid = credential.transform.as_ref().is_none_or(|steps| {
                (1..=4).contains(&steps.len())
                    && steps.iter().enumerate().all(|(i, step)| {
                        registered("digest", &step.digest)
                            && match step.encoding.as_str() {
                                "raw" => i + 1 < steps.len(),
                                "hex" | "hex-upper" | "base64" | "base64url" => true,
                                _ => false,
                            }
                    })
            });
            ensure!(
                valid
                    && transform_valid
                    && unique
                    && self
                        .credentials
                        .get(&credential.name)
                        .is_some_and(|k| k == "shared"),
                "invalid secret placement or shared credential"
            );
        }
        Ok(())
    }

    fn validate_operations(&self) -> Result<()> {
        let create = self.has("create_payment");
        ensure!(
            self.payment_methods.is_empty() != create
                && unique(&self.payment_methods)
                && self.payment_methods.iter().all(|s| name(s)),
            "invalid payment_methods"
        );
        ensure!(
            !self.currencies.is_empty()
                && self
                    .currencies
                    .iter()
                    .all(|(s, decimals)| currency(s) && *decimals <= 36),
            "invalid currencies"
        );
        ensure!(
            (create || self.instructions.is_empty())
                && unique(&self.instructions)
                && self
                    .instructions
                    .iter()
                    .all(|s| registered("instruction", s)),
            "invalid instructions"
        );
        ensure!(
            self.callback.is_some() == self.has("callback"),
            "callback operation mismatch"
        );
        if let Some(cb) = &self.callback {
            cb.validate()?;
        }
        if let Some(ids) = &self.identifiers {
            ensure!(
                ids.order.is_some() || ids.refund.is_some(),
                "empty identifiers"
            );
            ensure!(
                ids.refund.is_none() || self.has("query_refund"),
                "refund identifier requires refund operation"
            );
            for id in ids.order.iter().chain(&ids.refund) {
                ensure!(
                    id.max_length > 0
                        && registered("identifier_mapping", &id.mapping)
                        && registered("identifier_charset", &id.charset),
                    "invalid identifier mapping"
                );
                ensure!(
                    id.prefix.as_ref().is_none_or(|n| self
                        .config
                        .get(n)
                        .is_some_and(|c| matches!(c.r#type.as_str(), "string" | "digits"))),
                    "invalid identifier prefix config"
                );
            }
        }
        if let Some(state) = &self.state {
            ensure!(
                state.schema > 0
                    && !state.write.is_empty()
                    && unique(&state.write)
                    && state.write.iter().all(|s| self.has(s)
                        && matches!(
                            s.as_str(),
                            "create_payment" | "close_payment" | "create_refund"
                        )),
                "invalid state schema or write operations"
            );
        }
        ensure!(
            self.lazy_create.is_none_or(|v| v
                && self.has("query_payment")
                && self
                    .config
                    .get("unpaid_timeout_seconds")
                    .is_some_and(|c| c.required)),
            "invalid lazy_create"
        );
        ensure!(
            self.offline_operations
                .as_ref()
                .is_none_or(|v| create && v == &["create_payment"]),
            "invalid offline_operations"
        );
        ensure!(
            self.settle_delay_seconds
                .is_none_or(|n| (1..=LONGEST_DELAY).contains(&n)),
            "invalid settle_delay_seconds"
        );
        ensure!(
            self.min_query_interval_seconds
                .is_none_or(|n| (1..=LONGEST_DELAY).contains(&n)),
            "invalid min_query_interval_seconds"
        );
        ensure!(
            self.max_response_bytes
                .is_none_or(|n| (1..=262144).contains(&n)),
            "invalid max_response_bytes"
        );
        Ok(())
    }
}

impl Build {
    fn validate(&self) -> Result<()> {
        ensure!(
            self.builder
                .split_once('/')
                .is_some_and(|(n, v)| !n.is_empty()
                    && n.bytes()
                        .all(|c| c.is_ascii_digit() || c.is_ascii_lowercase() || c == b'-')
                    && !v.is_empty()
                    && v.bytes().all(|c| c.is_ascii_digit())),
            "invalid build.builder"
        );
        ensure!(
            [&self.sdk, &self.rust, &self.wasm_tools]
                .into_iter()
                .all(|s| valid_version(s))
                && self.target == "wasm32-unknown-unknown",
            "invalid build toolchain"
        );
        ensure!(
            self.source_tree_sha256.len() == 64
                && lower_hex(&self.source_tree_sha256)
                && (self.source_commit == "uncommitted"
                    || matches!(self.source_commit.len(), 40 | 64)
                        && lower_hex(&self.source_commit)),
            "invalid build provenance"
        );
        Ok(())
    }
}

impl ConfigField {
    fn valid(&self) -> bool {
        let length = |limit| {
            self.min.is_none()
                && self.max.is_some_and(|v| (1..=limit).contains(&v))
                && self.values.is_none()
        };
        match self.r#type.as_str() {
            "string" | "digits" => length(8192),
            "integer" => {
                self.min.zip(self.max).is_some_and(|(min, max)| min <= max) && self.values.is_none()
            }
            "enum" => {
                self.min.is_none() && self.max.is_none() && enum_values(self.values.as_deref())
            }
            "boolean" | "base_url" | "timezone" => {
                self.min.is_none() && self.max.is_none() && self.values.is_none()
            }
            _ => false,
        }
    }
}
impl Attribute {
    fn valid(&self) -> bool {
        let length =
            |limit| self.max.is_some_and(|v| (1..=limit).contains(&v)) && self.values.is_none();
        self.privacy.as_deref().is_none_or(|p| p == "buyer")
            && match self.r#type.as_str() {
                "ip" => self.max.is_none() && self.values.is_none(),
                "enum" => self.max.is_none() && enum_values(self.values.as_deref()),
                "token" | "digits" | "https_url" | "text" => length(4096),
                _ => false,
            }
    }
}

// The currency codes of the frozen v3 money rule.
fn currency(s: &str) -> bool {
    (3..=12).contains(&s.len())
        && s.as_bytes()[0].is_ascii_uppercase()
        && s.bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
}

fn lowercase_token(s: &str) -> bool {
    token(s) && !s.bytes().any(|c| c.is_ascii_uppercase())
}

impl Callback {
    fn validate(&self) -> Result<()> {
        ensure!(
            !self.methods.is_empty()
                && unique(&self.methods)
                && self
                    .methods
                    .iter()
                    .all(|s| registered("callback_method", s)),
            "invalid callback methods"
        );
        ensure!(
            match &self.body {
                CallbackBody::Mode(s) => matches!(s.as_str(), "none" | "any"),
                CallbackBody::Content { content_types } =>
                    !content_types.is_empty()
                        && content_types.iter().all(|s| media(s).as_ref() == Some(s)),
            },
            "invalid callback body"
        );
        ensure!(
            self.headers.len() <= 16
                && unique(&self.headers)
                && self.headers.iter().all(|s| lowercase_token(s)
                    && !matches!(
                        s.as_str(),
                        "cookie" | "authorization" | "forwarded" | "x-real-ip"
                    )
                    && !["x-forwarded-", "x-kaivo-", "x-aipay-"]
                        .iter()
                        .any(|p| s.starts_with(p))),
            "invalid callback headers"
        );
        ensure!(
            registered("callback_routing", &self.routing),
            "invalid callback routing"
        );
        ensure!(
            !self.events.is_empty()
                && unique(&self.events)
                && self.events.iter().all(|s| registered("event", s)),
            "invalid callback events"
        );
        ensure!(
            !self.acks.is_empty()
                && self.acks.iter().all(|(n, a)| name(n)
                    && (200..=599).contains(&a.status)
                    && a.body.len() <= 1024
                    // These statuses carry no content.
                    && (!matches!(a.status, 204 | 205 | 304)
                        || a.body.is_empty() && a.content_type.is_none())
                    && a.content_type
                        .as_ref()
                        .is_none_or(|s| s.len() <= 256 && s.is_ascii() && media(s).is_some())),
            "invalid callback acknowledgement"
        );
        Ok(())
    }
}
