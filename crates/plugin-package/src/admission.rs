use crate::{
    CallbackBody, Manifest, Placement, Registry, Risk, Tier,
    manifest::{manifest_object, requirement},
    registry::capability_name,
};
use anyhow::{Result, anyhow, ensure};
use serde::Serialize;
use serde_json::Value;
use std::collections::BTreeSet;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Production,
    Development,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Code {
    ManifestInvalid,
    AbiNotFrozen,
    CapabilityUndeclared,
    CapabilityUnknown,
    CapabilityMissing,
    CapabilityNotImplemented,
    CapabilityNotEnabled,
}
impl Code {
    pub const ALL: [Self; 7] = [
        Self::ManifestInvalid,
        Self::AbiNotFrozen,
        Self::CapabilityUndeclared,
        Self::CapabilityUnknown,
        Self::CapabilityMissing,
        Self::CapabilityNotImplemented,
        Self::CapabilityNotEnabled,
    ];
}

#[derive(Debug, PartialEq, Eq)]
pub struct Rejection {
    pub code: Code,
    pub names: Vec<String>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Enabled(BTreeSet<String>);

impl Enabled {
    pub fn default_for(r: &Registry) -> Self {
        Self(
            r.capabilities()
                .values()
                .filter(|c| {
                    c.tier == Tier::Implemented && c.cleared() && (c.risk != Risk::R2 || c.frozen())
                })
                .map(|c| c.name.clone())
                .collect(),
        )
    }

    pub fn explicit(r: &Registry, names: &[String], mode: Mode) -> Result<Self> {
        let mut enabled = BTreeSet::new();
        for name in names {
            ensure!(capability_name(name), "invalid capability name");
            let cap = r
                .capabilities()
                .get(name)
                .ok_or_else(|| anyhow!("unknown capability {name}"))?;
            ensure!(
                cap.tier == Tier::Implemented,
                "capability not implemented: {name}"
            );
            ensure!(
                mode == Mode::Development || cap.cleared(),
                "unreviewed capability: {name}"
            );
            ensure!(enabled.insert(name.clone()), "duplicate capability: {name}");
        }
        Ok(Self(enabled))
    }
}

fn implied(m: &Manifest) -> BTreeSet<String> {
    let mut used = BTreeSet::new();
    for placement in &m.secret_placements {
        used.insert(
            match placement {
                Placement::Header { .. } => "http.secret-header@1",
                Placement::Query { .. } => "http.secret-query@1",
                Placement::Form { .. } => "http.secret-form@1",
                Placement::Json { .. } => "http.secret-json@1",
            }
            .into(),
        );
    }
    used.extend(
        m.instructions
            .iter()
            .map(|s| format!("instruction.{}@1", s.replace('_', "-"))),
    );
    if let Some(cb) = &m.callback {
        used.insert(format!("callback.route-{}@1", cb.routing));
        used.extend(cb.events.iter().map(|s| format!("callback.event-{s}@1")));
        let common = |m: &String| matches!(m.as_str(), "GET" | "POST");
        for (present, name) in [
            (!cb.methods.iter().all(common), "callback.any-method@1"),
            (
                matches!(&cb.body, CallbackBody::Mode(s) if s == "any"),
                "callback.any-body@1",
            ),
            (
                cb.acks.values().any(|a| a.status > 299),
                "callback.any-ack-status@1",
            ),
        ] {
            if present {
                used.insert(name.into());
            }
        }
    }
    let creates = m.operations.iter().any(|op| op == "create_payment");
    for (present, name) in [
        (creates && m.instructions.is_empty(), "create.deferred@1"),
        (m.offline_operations.is_some(), "create.offline@1"),
        (m.lazy_create.is_some(), "query.inferred-close@1"),
        (m.state.is_some(), "order.state@1"),
        (m.resource_class == "large", "resource.large@1"),
    ] {
        if present {
            used.insert(name.into());
        }
    }
    used
}

/// The three members that name capabilities. A malformed or repeated entry in any of them
/// rejects the manifest, so a capability error always describes well-formed declarations.
fn declared(raw: &Value) -> Option<BTreeSet<String>> {
    let mut names = BTreeSet::new();
    for op in raw["operations"].as_array()? {
        let name = format!("op.{}@1", op.as_str()?);
        if !capability_name(&name) || !names.insert(name) {
            return None;
        }
    }
    for name in raw["requires"].as_array()? {
        let name = name.as_str()?;
        if !requirement(name) || !names.insert(name.to_owned()) {
            return None;
        }
    }
    let package_type = raw["type"].as_str()?;
    if !matches!(package_type, "payment" | "verification") {
        let name = format!("type.{package_type}@1");
        if !capability_name(&name) {
            return None;
        }
        names.insert(name);
    }
    Some(names)
}

pub fn admit(bytes: &[u8], r: &Registry, e: &Enabled, mode: Mode) -> Result<Manifest, Rejection> {
    let invalid = |_| Rejection {
        code: Code::ManifestInvalid,
        names: vec![],
    };
    let raw = manifest_object(bytes).map_err(invalid)?;
    if mode == Mode::Production {
        return Err(Rejection {
            code: Code::AbiNotFrozen,
            names: vec![],
        });
    }

    // A package built for a newer host can carry members this host does not know. Report what
    // it needs before parsing the rest. Nothing is admitted without the full parse below.
    let declared = declared(&raw).ok_or(Rejection {
        code: Code::ManifestInvalid,
        names: vec![],
    })?;
    let mut unknown = Vec::new();
    let mut missing = Vec::new();
    let mut unimplemented = Vec::new();
    for name in &declared {
        match r.capabilities().get(name) {
            None => {
                let (base, _) = name.split_once('@').expect("validated capability name");
                let prefix = format!("{base}@");
                if r.capabilities()
                    .range(prefix.clone()..)
                    .next()
                    .is_some_and(|(k, _)| k.starts_with(&prefix))
                {
                    missing.push(name.clone());
                } else {
                    unknown.push(name.clone());
                }
            }
            Some(c) if c.tier != Tier::Implemented => unimplemented.push(name.clone()),
            Some(_) => (),
        }
    }
    for (code, names) in [
        (Code::CapabilityUnknown, unknown),
        (Code::CapabilityMissing, missing),
        (Code::CapabilityNotImplemented, unimplemented),
    ] {
        if !names.is_empty() {
            return Err(Rejection { code, names });
        }
    }
    let manifest = Manifest::from_object(bytes, raw).map_err(invalid)?;
    let undeclared: Vec<_> = implied(&manifest).difference(&declared).cloned().collect();
    if !undeclared.is_empty() {
        return Err(Rejection {
            code: Code::CapabilityUndeclared,
            names: undeclared,
        });
    }
    let disabled: Vec<_> = declared.difference(&e.0).cloned().collect();
    if !disabled.is_empty() {
        return Err(Rejection {
            code: Code::CapabilityNotEnabled,
            names: disabled,
        });
    }
    Ok(manifest)
}
