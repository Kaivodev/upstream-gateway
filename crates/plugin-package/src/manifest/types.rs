use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub r#type: String,
    pub code: String,
    pub version: String,
    pub abi_version: u32,
    pub abi_rc: u32,
    pub operations: Vec<String>,
    pub requires: Vec<String>,
    pub endpoints: BTreeMap<String, Endpoint>,
    pub credentials: BTreeMap<String, String>,
    pub secret_placements: Vec<Placement>,
    pub config: BTreeMap<String, ConfigField>,
    pub attributes: BTreeMap<String, Attribute>,
    pub payment_methods: Vec<String>,
    pub currencies: BTreeMap<String, u8>,
    pub instructions: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub callback: Option<Callback>,
    pub resource_class: String,
    pub critical: Vec<String>,
    pub build: Build,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub identifiers: Option<Identifiers>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state: Option<State>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lazy_create: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub settle_delay_seconds: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub offline_operations: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min_query_interval_seconds: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_response_bytes: Option<u32>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum Endpoint {
    Fixed { fixed: String },
    Config { config: String, hosts: Vec<String> },
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(tag = "in", rename_all = "lowercase", deny_unknown_fields)]
pub enum Placement {
    Header { name: String, credential: String },
    Query { name: String, credential: String },
    Form { name: String, credential: String },
    Json { pointer: String, credential: String },
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigField {
    pub r#type: String,
    pub required: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub values: Option<Vec<String>>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Attribute {
    pub r#type: String,
    pub required: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub values: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub privacy: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Build {
    pub builder: String,
    pub sdk: String,
    pub rust: String,
    pub wasm_tools: String,
    pub target: String,
    pub source_commit: String,
    pub source_tree_sha256: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Identifiers {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub order: Option<Identifier>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refund: Option<Identifier>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Identifier {
    pub mapping: String,
    pub max_length: u8,
    pub charset: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prefix: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct State {
    pub schema: u16,
    pub write: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Callback {
    pub methods: Vec<String>,
    pub body: CallbackBody,
    pub allow_query: bool,
    pub headers: Vec<String>,
    pub routing: String,
    pub events: Vec<String>,
    pub acks: BTreeMap<String, Ack>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum CallbackBody {
    Mode(String),
    Content { content_types: Vec<String> },
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ack {
    pub status: u16,
    pub body: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
}
