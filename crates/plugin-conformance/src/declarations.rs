//! Public, declarative input. There are no verdicts or test-selection switches.
use anyhow::{Context, Result, ensure};
use plugin_host::package::{digest, entry_path, file, safe_path};
use plugin_package::{Manifest, json::object};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{collections::BTreeSet, num::NonZeroU64, path::Path};

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Declarations {
    pub schema: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refunds: Option<Refunds>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub events: Option<Events>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub query: Option<MessageFacts>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub callback: Option<MessageFacts>,
    #[serde(default)]
    pub fields: Vec<Field>,
    #[serde(default)]
    pub unsigned_messages: Vec<Unsigned>,
    #[serde(default)]
    pub routes: Vec<Route>,
    #[serde(default)]
    pub credential_authority: Vec<Authority>,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Refunds {
    pub partial: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub per_order: Option<NonZeroU64>,
}

/// Protocol facts about an upstream message class (query response or callback), with
/// checkable evidence. They are cross-checked against the recorded fixtures.
/// - `statuses`: the payment statuses the class can express. Without `closed`, the class's
///   closed-with-paid-time control is inapplicable; another recorded status contradicts it.
/// - `payee_on_wire: false`: the class carries no payee; an authenticated per-merchant
///   credential binds it. The wrong-payee control is then inapplicable. A recipe public
///   identity on the wire, or a role without credentials, contradicts it.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MessageFacts {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub statuses: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payee_on_wire: Option<bool>,
    pub evidence: String,
}
pub const PAYMENT_STATUSES: [&str; 6] =
    ["pending", "paid", "closed", "failed", "reversed", "unknown"];

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Events {
    pub per_order: NonZeroU64,
    pub evidence: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Field {
    pub fixture: String,
    pub message: Message,
    pub selector: Selector,
    pub class: FieldClass,
}
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FieldClass {
    /// The merchant the message is for. Its value equals a recipe public identity.
    Payee,
    Identity,
    OrderId,
    RefundId,
    Amount,
    Signature,
    Binding,
    NativeStatus,
    PaidTime,
    Other,
}
/// A recorded message. `sealed` selects the plaintext of the sealing slot placed in it.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum Message {
    Response {
        exchange: u8,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        sealed: bool,
    },
    Callback {
        callback: CallbackPart,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        sealed: bool,
    },
}
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CallbackPart {
    Query,
    Body,
    Headers,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Selector {
    Json {
        pointer: String,
    },
    Form {
        name: String,
        occurrence: u16,
        pointer: Option<String>,
    },
    Query {
        name: String,
        occurrence: u16,
        pointer: Option<String>,
    },
    Header {
        name: String,
        occurrence: u16,
    },
    Delimited {
        delimiter: String,
        index: u16,
    },
}
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Unsigned {
    pub operation: String,
    pub message: Message,
    pub evidence: String,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Action {
    pub selector: Selector,
    pub value: String,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Route {
    pub endpoint: String,
    pub method: String,
    pub path: String,
    pub action: Option<Action>,
    pub credential: Option<String>,
    #[serde(rename = "use")]
    pub usage: Usage,
    pub authority: Scope,
}
#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Usage {
    Signing,
    Placement,
    None,
}
#[derive(Debug, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum Scope {
    ReadOnly,
    MoneyMoving,
    Unknown,
}
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Authority {
    pub credential: String,
    pub scope: Scope,
    pub evidence: String,
    pub exception: Option<String>,
}

fn pointer(s: &str) -> bool {
    (s.is_empty() || s.starts_with('/')) && s.split('~').skip(1).all(|t| t.starts_with(['0', '1']))
}
impl Selector {
    fn valid(&self) -> bool {
        match self {
            Self::Json { pointer: p } => pointer(p),
            Self::Form {
                name, pointer: p, ..
            }
            | Self::Query {
                name, pointer: p, ..
            } => !name.is_empty() && p.as_deref().is_none_or(pointer),
            Self::Header { name, .. } => !name.trim().is_empty(),
            Self::Delimited { delimiter, .. } => delimiter.len() == 1 && delimiter.is_ascii(),
        }
    }
}
impl Message {
    fn valid(&self) -> bool {
        !matches!(self,Self::Response{exchange, ..} if *exchange>=4)
    }
}

// Serde structs may also decode positional sequences. Require the named JSON form
// recursively while allowing omission of defaulted members.
fn named(input: &Value, typed: &Value) -> bool {
    match (input, typed) {
        (Value::Object(a), Value::Object(b)) => {
            a.iter().all(|(k, v)| b.get(k).is_some_and(|t| named(v, t)))
        }
        (Value::Array(a), Value::Array(b)) => {
            a.len() == b.len() && a.iter().zip(b).all(|(v, t)| named(v, t))
        }
        _ => input == typed,
    }
}

pub fn parse(raw: &[u8]) -> Result<Declarations> {
    let v = object(raw)?;
    let d: Declarations = serde_json::from_value(v.clone()).context("invalid declarations")?;
    ensure!(
        d.schema == "kaivo.plugin.declarations.v1" && named(&v, &serde_json::to_value(&d)?),
        "invalid declarations version or shape"
    );
    if let Some(events) = &d.events {
        ensure!(
            !events.evidence.trim().is_empty(),
            "events.evidence requires a protocol reference"
        );
    }
    for f in &d.fields {
        ensure!(
            !f.fixture.trim().is_empty() && f.message.valid() && f.selector.valid(),
            "invalid field declaration"
        );
    }
    for c in d.query.iter().chain(&d.callback) {
        let statuses = c.statuses.as_deref().unwrap_or_default();
        let unique = statuses.iter().collect::<BTreeSet<_>>();
        ensure!(
            (c.statuses.is_some() || c.payee_on_wire.is_some())
                && c.statuses.as_ref().is_none_or(|s| !s.is_empty())
                && unique.len() == statuses.len()
                && statuses
                    .iter()
                    .all(|s| PAYMENT_STATUSES.contains(&s.as_str()))
                && c.payee_on_wire != Some(true)
                && !c.evidence.trim().is_empty(),
            "invalid message facts declaration"
        );
    }
    for u in &d.unsigned_messages {
        ensure!(
            !u.operation.is_empty() && !u.evidence.trim().is_empty() && u.message.valid(),
            "invalid unsigned message"
        );
    }
    for r in &d.routes {
        ensure!(
            r.path.split('/').all(|segment| matches!(
                segment,
                "{order_wire_id}" | "{refund_wire_id}"
            ) || !segment.contains(['{', '}'])),
            "route path placeholders must be whole {{order_wire_id}} or {{refund_wire_id}} segments"
        );
        ensure!(
            !r.endpoint.is_empty()
                && !r.method.is_empty()
                && r.method.bytes().all(|b| b.is_ascii_uppercase())
                && r.path.starts_with('/')
                && r.action.as_ref().is_none_or(|a| a.selector.valid())
                && (matches!(r.usage, Usage::None) == r.credential.is_none()),
            "invalid route declaration"
        );
    }
    let mut credentials = BTreeSet::new();
    for a in &d.credential_authority {
        ensure!(
            !a.credential.is_empty()
                && !a.evidence.trim().is_empty()
                && a.exception.as_ref().is_none_or(|s| !s.trim().is_empty())
                && credentials.insert(&a.credential),
            "invalid or duplicate authority declaration"
        );
    }
    Ok(d)
}

pub(crate) fn read(
    dir: &Path,
    explicit: Option<&Path>,
    manifest: &Manifest,
) -> Result<Option<(Declarations, String)>> {
    let path = match explicit {
        Some(p) => entry_path(p)?,
        None => {
            let p = dir.join("conformance.json");
            safe_path(dir, &p)?;
            if !p.try_exists()? {
                return Ok(None);
            }
            p
        }
    };
    let bytes = file(
        path.parent().context("declarations parent")?,
        &path,
        plugin_package::MANIFEST_BYTES,
    )?;
    let d = parse(&bytes)?;
    ensure!(
        d.refunds.is_none() || manifest.operations.iter().any(|op| op == "create_refund"),
        "refunds declaration requires the create_refund operation"
    );
    if d.events.as_ref().is_some_and(|e| e.per_order.get() == 1) {
        ensure!(
            manifest
                .callback
                .as_ref()
                .is_none_or(|c| c.events.len() <= 1),
            "events.per_order = 1 contradicts multiple manifest callback event kinds"
        );
    }
    ensure!(
        d.query.is_none() || manifest.operations.iter().any(|op| op == "query_payment"),
        "query declaration requires the query_payment operation"
    );
    ensure!(
        d.callback.is_none() || manifest.operations.iter().any(|op| op == "callback"),
        "callback declaration requires the callback operation"
    );
    for u in &d.unsigned_messages {
        let (operation, callback) = match u.operation.as_str() {
            "route_callback" | "verify_callback" => ("callback", true),
            "callback" => anyhow::bail!("name the callback operation"),
            op => (op, false),
        };
        ensure!(
            manifest.operations.iter().any(|op| op == operation)
                && callback == matches!(u.message, Message::Callback { .. }),
            "unsigned message references an undeclared operation or wrong message type"
        );
    }
    for r in &d.routes {
        ensure!(
            manifest.endpoints.contains_key(&r.endpoint)
                && r.credential
                    .as_ref()
                    .is_none_or(|c| manifest.credentials.contains_key(c)),
            "route references unknown endpoint or credential"
        );
    }
    ensure!(
        d.credential_authority
            .iter()
            .all(|a| manifest.credentials.contains_key(&a.credential)),
        "authority references unknown credential"
    );
    Ok(Some((d, digest(&bytes))))
}
