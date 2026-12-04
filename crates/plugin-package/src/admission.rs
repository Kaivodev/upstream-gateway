use crate::{
    CallbackBody, Capability, Manifest, Registry, Risk, Tier,
    manifest::{manifest_object, requirement},
    registry::capability_name,
};
use anyhow::{Result, anyhow, ensure};
use serde::Serialize;
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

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
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ManifestInvalid => "manifest_invalid",
            Self::AbiNotFrozen => "abi_not_frozen",
            Self::CapabilityUndeclared => "capability_undeclared",
            Self::CapabilityUnknown => "capability_unknown",
            Self::CapabilityMissing => "capability_missing",
            Self::CapabilityNotImplemented => "capability_not_implemented",
            Self::CapabilityNotEnabled => "capability_not_enabled",
        }
    }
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

impl Rejection {
    /// Format an inactive-capability refusal using only names and estimates from this registry.
    pub fn promotion_message(&self, registry: &Registry) -> Option<String> {
        if self.code != Code::CapabilityNotImplemented {
            return None;
        }
        let mut rejected = self
            .names
            .iter()
            .map(|name| registry.capabilities().get(name))
            .collect::<Option<Vec<_>>>()?;
        rejected.sort_unstable_by_key(|c| &c.name);
        let mut groups: BTreeMap<Option<&str>, Vec<&Capability>> = BTreeMap::new();
        for &c in &rejected {
            groups
                .entry(c.promotion.as_ref().map(|p| p.work.as_str()))
                .or_default()
                .push(c);
        }
        let names = |group: &[&Capability]| {
            group
                .iter()
                .map(|c| c.name.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        };
        let mut groups: Vec<_> = groups.into_values().collect();
        groups.sort_unstable_by_key(|group| &group[0].name);
        let parts: Vec<_> = groups
            .iter()
            .map(|group| {
                let names = names(group);
                match &group[0].promotion {
                    Some(p) => format!("{names} {p}"),
                    None => format!("{names} reserved without a draft"),
                }
            })
            .collect();
        Some(format!(
            "{}: {} (promotion: {})",
            self.code.as_str(),
            names(&rejected),
            parts.join("; ")
        ))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Enabled(BTreeSet<String>);

impl Enabled {
    /// Narrow an instance policy when its storage cannot provide a capability.
    pub fn disable(&mut self, name: &str) {
        self.0.remove(name);
    }

    pub fn contains(&self, name: &str) -> bool {
        self.0.contains(name)
    }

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
        for (index, name) in names.iter().enumerate() {
            if !capability_name(name) {
                // Keep multiline or oversized configuration values out of startup logs.
                if (1..=64).contains(&name.len()) && name.bytes().all(|b| b.is_ascii_graphic()) {
                    anyhow::bail!("invalid capability name: {name}");
                }
                anyhow::bail!("invalid capability name at entry {}", index + 1);
            }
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
        used.insert(placement.capability().into());
        if placement.credential().transform.is_some() {
            used.insert("crypto.digest@1".into());
        }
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

/// A fully validated manifest and the exact bytes covered by package approval.
#[derive(Debug)]
pub struct Admitted {
    manifest: Arc<Manifest>,
    bytes: Box<[u8]>,
}

impl Admitted {
    pub fn manifest(&self) -> &Arc<Manifest> {
        &self.manifest
    }
    pub fn original_bytes(&self) -> &[u8] {
        &self.bytes
    }
}

pub fn admit(bytes: &[u8], r: &Registry, e: &Enabled, mode: Mode) -> Result<Admitted, Rejection> {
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
    Ok(Admitted {
        manifest: Arc::new(manifest),
        bytes: bytes.into(),
    })
}
