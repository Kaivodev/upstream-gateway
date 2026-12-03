//! Shared dispatch and exit conventions for offline approval commands.
use anyhow::{Context, Result, bail, ensure};
use plugin_package::json::canonical;
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    ffi::OsString,
    io::{self, Write},
    path::{Path, PathBuf},
};

pub(super) struct Options {
    values: BTreeMap<String, String>,
    pub repo: Option<PathBuf>,
}
impl Options {
    pub fn get(&self, key: &str) -> Option<&str> {
        self.values.get(key).map(String::as_str)
    }
    pub fn path(&self, key: &str) -> Option<&Path> {
        self.get(key).map(Path::new)
    }
    fn parse(name: &str, argv: impl Iterator<Item = OsString>) -> Result<Self> {
        let keys: &[&str] = match name {
            "lint" => &["--plugin", "--dir", "--previous"],
            "inspect" => &[
                "--dir",
                "--previous",
                "--declarations",
                "--previous-declarations",
            ],
            "conformance" => &[
                "--dir",
                "--recipe",
                "--declarations",
                "--repo",
                "--allow-pending",
            ],
            _ => &["--tier", "--risk", "--reviewer", "--unreviewed", "--repo"],
        };
        let mut argv = argv.map(|s| {
            s.into_string()
                .map_err(|_| anyhow::anyhow!("invalid UTF-8 argument"))
        });
        let mut opts = BTreeMap::new();
        while let Some(k) = argv.next().transpose()? {
            ensure!(
                k == "--format" || keys.contains(&k.as_str()),
                "unknown option"
            );
            let v = if k == "--unreviewed" {
                String::new()
            } else {
                let v = argv.next().transpose()?.context("missing option value")?;
                ensure!(
                    !v.is_empty() && !v.starts_with("--"),
                    "missing option value"
                );
                v
            };
            ensure!(opts.insert(k, v).is_none(), "duplicate option");
        }
        let repo = if matches!(name, "conformance" | "capabilities") {
            plugin_conformance::coverage::checkout(opts.get("--repo").map(Path::new))?
        } else {
            None
        };
        let opts = Self { values: opts, repo };
        ensure!(
            matches!(
                opts.get("--allow-pending"),
                None | Some("mutations,identity_binding")
            ),
            "expected --allow-pending mutations,identity_binding"
        );
        ensure!(
            matches!(opts.get("--format"), None | Some("human" | "json")),
            "expected --format human|json"
        );
        match name {
            "lint" => ensure!(
                opts.path("--plugin").is_some() != opts.path("--dir").is_some(),
                "expected exactly one of --plugin and --dir"
            ),
            "capabilities" => {
                ensure!(
                    matches!(
                        opts.get("--tier"),
                        None | Some("implemented" | "stub" | "reserved")
                    ),
                    "invalid tier"
                );
                ensure!(
                    matches!(opts.get("--risk"), None | Some("R0" | "R1" | "R2" | "R3")),
                    "invalid risk"
                );
            }
            _ => {
                ensure!(opts.path("--dir").is_some(), "missing --dir");
                ensure!(
                    opts.path("--previous-declarations").is_none()
                        || opts.path("--previous").is_some(),
                    "previous declarations require --previous"
                );
            }
        }
        Ok(opts)
    }
}
fn command(name: &str, opts: &Options) -> Result<Value> {
    match name {
        "lint" => super::lint::run(opts),
        "inspect" => super::inspect::run(opts),
        "capabilities" => super::capabilities::run(opts),
        "conformance" => plugin_conformance::report::run(
            opts.path("--dir").unwrap(),
            opts.path("--declarations"),
            opts.path("--recipe"),
            opts.repo.as_deref(),
        ),
        _ => bail!("unknown command"),
    }
}
fn human(name: &str, v: &Value) -> Result<String> {
    use std::fmt::Write;
    let mut out = String::new();
    if v["passed"] != false {
        match name {
            "inspect" => return plugin_conformance::inspect::human(v),
            "capabilities" => return plugin_conformance::coverage::human(v),
            _ => (),
        }
    }
    if name == "conformance" && v["checks"].is_object() {
        writeln!(out, "Conformance  {} {}", v["code"], v["version"])?;
        for (item, status) in v["checks"].as_object().unwrap() {
            writeln!(out, "  {item}  {}", status.as_str().unwrap())?
        }
        for key in [
            "refunds",
            "baseline",
            "declarations_sha256",
            "recipe_sha256",
            "resource_peaks",
            "resource_probes",
            "coverage_references",
            "verification_access",
            "mutations",
            "scenarios",
            "missing_coverage",
        ] {
            writeln!(out, "  {key}  {}", v[key])?;
        }
    } else if name == "lint" {
        writeln!(
            out,
            "Lint  {} {}  passed={}  compatibility={}",
            v["code"], v["version"], v["passed"], v["compatibility"]
        )?;
    }
    for f in v["findings"].as_array().into_iter().flatten() {
        writeln!(
            out,
            "  {} {}  {}",
            f["severity"].as_str().unwrap(),
            f["path"].as_str().unwrap(),
            f["message"].as_str().unwrap()
        )?;
    }
    Ok(out)
}
fn conformance_failed(value: &Value, allow_pending: bool) -> bool {
    !value["checks"].as_object().is_some_and(|checks| {
        !checks.is_empty()
            && checks.iter().all(|(name, status)| {
                status == "passed"
                    || status == "not_applicable"
                    || (status == "pending"
                        && allow_pending
                        && matches!(name.as_str(), "mutations" | "identity_binding"))
            })
    })
}
fn run(name: &str, argv: impl Iterator<Item = OsString>) -> Result<i32> {
    let opts = Options::parse(name, argv)?;
    let value = match command(name, &opts) {
        Ok(v) => v,
        Err(e) if plugin_conformance::is_fault(&e) => return Err(e),
        Err(e) => {
            let f = plugin_conformance::finding(&e);
            eprintln!("pluginctl {name}: {f}");
            json!({"schema":format!("kaivo.plugin.{name}.v1"),"passed":false,"findings":[f]})
        }
    };
    let failed = value["passed"] == false
        || name == "conformance"
            && conformance_failed(&value, opts.get("--allow-pending").is_some());
    let mut stdout = io::stdout().lock();
    if opts.get("--format") == Some("json") {
        stdout.write_all(&canonical(&value))?;
        stdout.write_all(b"\n")?;
    } else {
        stdout.write_all(human(name, &value)?.as_bytes())?;
    }
    stdout.flush()?;
    Ok(i32::from(failed))
}
pub fn dispatch(name: &str, argv: impl Iterator<Item = OsString>) -> i32 {
    run(name, argv).unwrap_or_else(|e| {
        eprintln!("pluginctl {name}: {e:#}");
        2
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_named_pending_checks_can_change_the_exit() {
        let mut report = json!({"checks":{"resources":"passed","state":"not_applicable","mutations":"pending","identity_binding":"pending"}});
        assert!(conformance_failed(&report, false));
        assert!(!conformance_failed(&report, true));
        for failure in ["failed", "pending", "uncovered", "awaiting_fixtures"] {
            report["checks"]["resources"] = failure.into();
            assert!(conformance_failed(&report, true));
        }
        report["checks"]["resources"] = "passed".into();
        report["checks"]["mutations"] = "failed".into();
        assert!(conformance_failed(&report, true));
    }
}
