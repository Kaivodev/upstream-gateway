use crate::{Finding, diff, material};
use anyhow::Result;
use serde_json::{Value, json};
use std::{cmp::Ordering, path::Path};

fn number(a: &str, b: &str) -> Ordering {
    a.len().cmp(&b.len()).then_with(|| a.cmp(b))
}
// Only called with admitted SemVer. Numeric identifiers have unbounded width.
fn parts(v: &str) -> (&str, Option<&str>) {
    let release = v.split('+').next().unwrap();
    release
        .split_once('-')
        .map_or((release, None), |(core, pre)| (core, Some(pre)))
}
fn precedence(a: &str, b: &str) -> Ordering {
    let ((a, pre), (b, other)) = (parts(a), parts(b));
    for (a, b) in a.split('.').zip(b.split('.')) {
        let ord = number(a, b);
        if ord != Ordering::Equal {
            return ord;
        }
    }
    let (Some(a), Some(b)) = (pre, other) else {
        return other.is_some().cmp(&pre.is_some());
    };
    let mut other = b.split('.');
    for a in a.split('.') {
        let Some(b) = other.next() else {
            return Ordering::Greater;
        };
        let numeric = |s: &str| s.bytes().all(|n| n.is_ascii_digit());
        let ord = match (numeric(a), numeric(b)) {
            (true, true) => number(a, b),
            (true, false) => Ordering::Less,
            (false, true) => Ordering::Greater,
            _ => a.cmp(b),
        };
        if ord != Ordering::Equal {
            return ord;
        }
    }
    if other.next().is_some() {
        Ordering::Less
    } else {
        Ordering::Equal
    }
}

pub fn compatibility(previous: &Value, current: &Value) -> Vec<Finding> {
    let mut findings = vec![];
    for d in diff::changes(previous, current) {
        findings.push(Finding {
            severity: "review",
            path: d.path,
            message: format!("{} {} -> {}", d.op, d.before, d.after),
        })
    }
    for key in ["code", "type"] {
        if previous[key] != current[key] {
            findings.push(Finding::error(
                &format!("/{key}"),
                "previous role identity differs",
            ))
        }
    }
    let (old, new) = (
        previous["version"].as_str().unwrap(),
        current["version"].as_str().unwrap(),
    );
    if precedence(new, old) != Ordering::Greater {
        findings.push(Finding::error(
            "/version",
            "SemVer precedence must increase",
        ))
    }
    if parts(old)
        .0
        .split('.')
        .take(2)
        .eq(parts(new).0.split('.').take(2))
    {
        for key in ["config", "attributes", "credentials"] {
            for (name, field) in current[key].as_object().unwrap() {
                let prior = previous[key].get(name);
                if (key == "credentials" && prior.is_none())
                    || (field["required"] == true && !prior.is_some_and(|f| f["required"] == true))
                {
                    findings.push(Finding::error(
                        &format!("/{key}/{}", diff::escape(name)),
                        "new required input needs at least a minor bump",
                    ));
                }
            }
        }
    }
    findings.sort_by(|a, b| (&a.path, a.severity).cmp(&(&b.path, b.severity)));
    findings
}

pub fn run(dir: &Path, source: bool, previous: Option<&Path>) -> Result<Value> {
    let mut current = if source {
        material::source(dir)?
    } else {
        let p = material::Material::read(dir)?;
        p.structure()?;
        p.value()?
    };
    current.as_object_mut().unwrap().remove("build");
    let findings = previous
        .map(|p| material::previous(p).map(|old| compatibility(&old, &current)))
        .transpose()?
        .unwrap_or_default();
    Ok(
        json!({"schema":"kaivo.plugin.lint.v1","code":current["code"],"version":current["version"],
        "passed":!findings.iter().any(|f|f.severity=="error"),"compatibility":if previous.is_some(){"checked"}else{"not_checked"},"findings":findings}),
    )
}
