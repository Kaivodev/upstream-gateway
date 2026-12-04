use anyhow::{Context, Result, ensure};
use plugin_package::{Enabled, Promotion, Registry, ReviewKind, Tier, json::object};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
};

/// Flip when the S7 phase-two fixtures land. Missing mappings then fail CI.
pub const REQUIRE_ALL_IMPLEMENTED_SIMULATOR_COVERAGE: bool = false;
const REGISTRY: &str = include_str!("../registry/simulator-coverage.json");

#[derive(Debug, Deserialize, Serialize, Ord, PartialOrd, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
enum Status {
    Planned,
    Exercised,
}
#[derive(Debug, Deserialize, Serialize, Ord, PartialOrd, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Evidence {
    style: String,
    status: Status,
    reference: String,
}

impl Evidence {
    fn valid_path(&self) -> bool {
        let parts = self.reference.split('/').collect::<Vec<_>>();
        let style = self.style.as_str();
        if style.is_empty()
            || !style
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            || !self
                .reference
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"/-_.".contains(&b))
            || parts.iter().any(|s| matches!(*s, "" | "." | ".."))
        {
            return false;
        }
        match parts.as_slice() {
            ["testdata", "corpus", "packages", name] => name
                .strip_suffix(".json")
                .is_some_and(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())),
            ["plugins", family, rest @ ..]
                if *family == style || family.strip_prefix("sim-") == Some(style) =>
            {
                match rest {
                    ["trade" | "verify", "fixtures", tail @ ..] => {
                        tail.last().is_some_and(|p| p.ends_with(".json"))
                    }
                    ["README.md"] | ["record", _] => self.status == Status::Planned,
                    _ => false,
                }
            }
            _ => false,
        }
    }
}
pub struct Coverage {
    entries: BTreeMap<String, Vec<Evidence>>,
    pub missing: Vec<String>,
}

pub fn join(
    registry: &Registry,
    source: &str,
    strict: bool,
    exists: impl Fn(&str) -> bool,
) -> Result<Coverage> {
    let raw = object(source.as_bytes())?;
    let entries: BTreeMap<String, Vec<Evidence>> = serde_json::from_value(raw.clone())?;
    ensure!(
        raw == serde_json::to_value(&entries)?,
        "expected named coverage members"
    );
    for (name, rows) in &entries {
        ensure!(
            registry
                .capabilities()
                .get(name)
                .is_some_and(|c| c.tier == Tier::Implemented),
            "unknown or unimplemented coverage name {name}"
        );
        ensure!(!rows.is_empty(), "no simulator styles for {name}");
        ensure!(
            rows.iter().collect::<BTreeSet<_>>().len() == rows.len(),
            "duplicate simulator evidence for {name}"
        );
        for r in rows {
            ensure!(
                r.valid_path() && exists(&r.reference),
                "invalid or stale simulator evidence for {name}: {}",
                r.reference
            );
        }
    }
    let mut missing = vec![];
    for c in registry
        .capabilities()
        .values()
        .filter(|c| c.tier == Tier::Implemented)
    {
        let rows = entries.get(&c.name);
        let Some(rows) = rows else {
            missing.push(c.name.clone());
            continue;
        };
        ensure!(
            c.review.is_none() || rows.iter().any(|r| r.status == Status::Exercised),
            "review lacks exercised simulator evidence for {}",
            c.name
        );
    }
    ensure!(
        !strict || missing.is_empty(),
        "missing simulator coverage: {}",
        missing.join(", ")
    );
    Ok(Coverage { entries, missing })
}
pub fn checkout(explicit: Option<&Path>) -> Result<Option<PathBuf>> {
    let dir = match explicit {
        Some(path) => path.canonicalize()?,
        None => std::env::current_dir()?,
    };
    if dir
        .join("crates/plugin-package/registry/capabilities.json")
        .is_file()
        && dir.join("Cargo.toml").is_file()
    {
        return Ok(Some(dir));
    }
    ensure!(
        explicit.is_none(),
        "--repo must name the gateway repository root"
    );
    Ok(None)
}
pub fn reference_status(repo: Option<&Path>) -> &'static str {
    if repo.is_some() {
        "checked"
    } else {
        "unchecked"
    }
}
pub fn embedded(repo: Option<&Path>) -> Result<Coverage> {
    checkout_join(REGISTRY, repo)
}

fn checkout_join(source: &str, repo: Option<&Path>) -> Result<Coverage> {
    join(
        Registry::host(),
        source,
        REQUIRE_ALL_IMPLEMENTED_SIMULATOR_COVERAGE,
        |r| {
            repo.is_none_or(|root| {
                let path = root.join(r);
                path.canonicalize().is_ok_and(|p| p == path && p.is_file())
            })
        },
    )
}
pub fn tier(t: Tier) -> &'static str {
    match t {
        Tier::Implemented => "implemented",
        Tier::Reserved => "reserved",
        Tier::Stub => "stub",
    }
}

pub fn listing(
    t: Option<&str>,
    risk: Option<&str>,
    reviewer: Option<&str>,
    unreviewed: bool,
    repo: Option<&Path>,
) -> Result<Value> {
    let coverage = embedded(repo)?;
    let registry = Registry::host();
    let enabled = Enabled::default_for(registry);
    let mut rows = vec![];
    for c in registry.capabilities().values() {
        let risk_name = format!("{:?}", c.risk);
        if t.is_some_and(|v| v != tier(c.tier))
            || risk.is_some_and(|v| v != risk_name)
            || reviewer.is_some_and(|v| c.review.as_ref().is_none_or(|r| r.reviewer != v))
            || unreviewed && c.review.is_some()
        {
            continue;
        }
        let review=c.review.as_ref().map(|r|json!({"id":r.id,"reviewer":r.reviewer,"date":r.date,
            "commit":r.commit,"text":r.text,"kind":match r.kind{ReviewKind::Human=>"human",ReviewKind::Session=>"session"}}));
        rows.push(json!({"name":c.name,"tier":tier(c.tier),"risk":risk_name,"summary":c.summary,
            "host_supported":c.tier==Tier::Implemented,"enabled_by_default":enabled.contains(&c.name),
            "frozen_generation":c.frozen_generation.unwrap_or(false),"review":review,"promotion":c.promotion,
            "simulator_coverage":coverage.entries.get(&c.name).map(Vec::as_slice).unwrap_or_default()}));
    }
    Ok(
        json!({"schema":"kaivo.plugin.capabilities.v1","rows":rows,"coverage_references":reference_status(repo),"missing_coverage":coverage.missing}),
    )
}

pub fn human(v: &Value) -> Result<String> {
    let mut s = String::new();
    use std::fmt::Write;
    for r in v["rows"].as_array().context("rows")? {
        writeln!(
            s,
            "{}  {}  {}  supported={}  default={}  frozen={}  {}",
            r["name"].as_str().unwrap(),
            r["tier"].as_str().unwrap(),
            r["risk"].as_str().unwrap(),
            r["host_supported"],
            r["enabled_by_default"],
            r["frozen_generation"],
            r["summary"].as_str().unwrap()
        )?;
        if !r["promotion"].is_null() {
            let promotion: Promotion = serde_json::from_value(r["promotion"].clone())?;
            writeln!(s, "  promotion: {promotion}")?;
        }
        writeln!(
            s,
            "  review {}  simulator evidence {}",
            r["review"], r["simulator_coverage"]
        )?;
    }
    writeln!(s, "Coverage references {}", v["coverage_references"])?;
    writeln!(s, "Missing simulator coverage {}", v["missing_coverage"])?;
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runtime_checkout_checks_missing_files_and_symlinks() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .canonicalize()
            .unwrap();
        let reference = "plugins/sim-form-md5/trade/fixtures/query_payment_success.json";
        let evidence = |path: &str| {
            json!({"op.query_payment@1":[{"style":"form-md5","status":"exercised","reference":path}]}).to_string()
        };
        assert!(checkout_join(&evidence(reference), Some(&root)).is_ok());
        assert!(
            checkout_join(
                &evidence("plugins/sim-form-md5/trade/fixtures/missing.json"),
                Some(&root)
            )
            .is_err()
        );
        assert!(
            checkout_join(
                &evidence("plugins/sim-form-md5/trade/fixtures/missing.json"),
                None
            )
            .is_ok()
        );
        #[cfg(unix)]
        {
            let temp =
                std::env::temp_dir().join(format!("kaivo-reference-test-{}", std::process::id()));
            std::fs::create_dir(&temp).unwrap();
            std::os::unix::fs::symlink(root.join("plugins"), temp.join("plugins")).unwrap();
            let checked = checkout_join(&evidence(reference), Some(&temp));
            std::fs::remove_dir_all(temp).unwrap();
            assert!(checked.is_err());
        }
    }
}
