//! Versioned approval report. Only a matched pair of passing, fresh-key S3g
//! reports can populate baseline. Pending obligations keep the CLI exit at 1.
use crate::{Finding, Internal, coverage, declarations, finding, is_fault, material::Material};
use anyhow::{Context, Result, ensure};
use plugin_host::{
    abi::v4::replay::Digests,
    engine::Host,
    package::{Fixtures, digest, entry_path, file},
};
use plugin_package::json::object;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{collections::BTreeMap, path::Path};

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Baseline {
    pub package_sha256: String,
    pub fixtures_sha256: String,
    pub regression_sha256: String,
}
impl From<Digests> for Baseline {
    fn from(d: Digests) -> Self {
        Self {
            package_sha256: d.package,
            fixtures_sha256: d.fixtures,
            regression_sha256: d.report,
        }
    }
}
pub fn agree(a: &[u8], ad: Option<&Baseline>, b: &[u8], bd: Option<&Baseline>) -> bool {
    ad.is_some() && ad == bd && a == b
}
#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Label {
    Authentication,
    GuestRefusal,
    HostContainment,
    ObservedDowngrade,
    /// An unrelated field changed and the completed outcome stayed byte-identical.
    UnchangedOutput,
    /// An ambiguous native status completed as `unknown`, without a paid time or movements.
    StatusUnknown,
    /// A declared paid time was removed and only `paid_at` left the outcome.
    PaidAtDropped,
}
#[derive(Debug, Deserialize, Serialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub enum Mutation {
    Passed {
        field: String,
        label: Label,
    },
    Failed {
        field: String,
        reason: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        label: Option<Label>,
    },
    NoEffect {
        field: String,
        reason: String,
    },
    NotApplicable {
        field: String,
        reason: String,
    },
    Uncovered {
        field: String,
        reason: String,
    },
    Pending {
        field: String,
        reason: String,
    },
}
#[derive(Debug, Serialize)]
pub struct MutationCase {
    pub fixture: String,
    pub operator: String,
    pub verdict: Mutation,
}
#[derive(Debug, Serialize)]
pub struct Scenario {
    pub operation: String,
    pub name: String,
    pub status: ScenarioStatus,
    pub reason: String,
}
#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ScenarioStatus {
    NotApplicable,
    Passed,
    Failed,
    Pending,
    Uncovered,
}

#[derive(Debug, Clone, Serialize)]
pub struct Peak {
    pub fixture: String,
    pub variant: String,
    pub step: u32,
    pub value: u64,
}
#[derive(Debug, Serialize)]
pub struct ResourcePeaks {
    pub fuel_per_step: Peak,
    pub memory_bytes: Peak,
}
#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Pending,
    Passed,
    Failed,
    NotApplicable,
    AwaitingFixtures,
    Uncovered,
}
#[derive(Serialize)]
pub struct Report {
    schema: &'static str,
    pub(crate) checks: BTreeMap<&'static str, Status>,
    code: Option<String>,
    version: Option<String>,
    baseline: Option<Baseline>,
    declarations_sha256: Option<String>,
    pub(crate) refunds: Option<declarations::Refunds>,
    /// Declared protocol facts per message class, shown beside the verdicts they affect.
    message_facts: Value,
    recipe_sha256: Option<String>,
    #[serde(skip)]
    pub(crate) recipe: Option<Value>,
    #[serde(skip)]
    pub(crate) declarations: Option<declarations::Declarations>,
    pub(crate) coverage_references: &'static str,
    pub(crate) resource_probes: Vec<crate::resources::Probe>,
    pub(crate) verification_access: Option<Value>,
    mutations: Vec<MutationCase>,
    pub(crate) scenarios: Vec<Scenario>,
    missing_coverage: Vec<String>,
    findings: Vec<Finding>,
    pub(crate) resource_peaks: Option<ResourcePeaks>,
}
impl Report {
    pub(crate) fn new() -> Self {
        Self {
            schema: "kaivo.plugin.conformance.v1",
            checks: [
                "structure",
                "replay",
                "mutations",
                "resources",
                "scenarios",
                "identity_binding",
                "state",
                "coverage",
                "verification_only",
            ]
            .into_iter()
            .map(|s| (s, Status::Pending))
            .collect(),
            code: None,
            version: None,
            baseline: None,
            declarations_sha256: None,
            refunds: None,
            message_facts: serde_json::json!({"query": null, "callback": null}),
            recipe_sha256: None,
            recipe: None,
            declarations: None,
            resource_probes: vec![],
            verification_access: None,
            coverage_references: "unchecked",
            mutations: vec![],
            scenarios: vec![],
            missing_coverage: vec![],
            findings: vec![],
            resource_peaks: None,
        }
    }
    pub(crate) fn review(&mut self, path: String, message: String) {
        self.findings.push(Finding {
            severity: "review",
            path,
            message,
        });
    }

    pub(crate) fn issue(
        &mut self,
        check: &'static str,
        case: &str,
        status: Status,
        reason: impl Into<String>,
    ) {
        if !matches!(self.checks.get(check), Some(Status::Failed)) {
            self.checks.insert(check, status);
        }
        self.findings
            .push(Finding::error(&format!("/checks/{check}/{case}"), reason));
    }
    /// A harness failure rather than a family finding. It fails the check, and the
    /// repository gate treats every finding outside `/checks/` as a tooling error.
    pub(crate) fn tooling(&mut self, check: &'static str, case: &str, reason: impl Into<String>) {
        self.checks.insert(check, Status::Failed);
        self.findings
            .push(Finding::error(&format!("/tooling/{check}/{case}"), reason));
    }
    /// Sets a check's status unless an issue already decided it.
    pub(crate) fn settle(&mut self, check: &'static str, status: Status) {
        if matches!(self.checks.get(check), Some(Status::Pending)) {
            self.checks.insert(check, status);
        }
    }
    pub(crate) fn mutation(&mut self, case: MutationCase) {
        self.mutations.push(case);
    }
    fn failed(&mut self, key: &'static str, e: anyhow::Error) -> Result<()> {
        if is_fault(&e) {
            return Err(e);
        }
        self.checks.insert(key, Status::Failed);
        self.findings.push(finding(&e));
        Ok(())
    }
    fn inspect_structure(
        &mut self,
        dir: &Path,
        declaration: Option<&Path>,
        recipe: Option<&Path>,
    ) -> Result<(Material, Host, Option<Fixtures>)> {
        let p = Material::read(dir)?;
        let m = p.admitted.manifest();
        self.code = Some(m.code.clone());
        self.version = Some(m.version.clone());
        let host = p.structure()?;
        if let Some((d, hash)) = declarations::read(&p.dir, declaration, m)? {
            self.refunds = d.refunds;
            self.message_facts = serde_json::json!({"query": d.query, "callback": d.callback});
            self.declarations = Some(d);
            self.declarations_sha256 = Some(hash);
        }
        self.verification_access =
            crate::verification::declared_access(m, self.declarations.as_ref());
        if let Some(path) = recipe {
            let path = entry_path(path)?;
            let bytes = file(path.parent().context("recipe parent")?, &path, 1 << 20)?;
            let recipe = object(&bytes)?;
            let role = if m.r#type == "verification" {
                "verify"
            } else {
                "trade"
            };
            ensure!(
                recipe["version"] == 1 && recipe["role"] == role,
                "wrong recipe version or role"
            );
            self.recipe_sha256 = Some(digest(&bytes));
            self.recipe = Some(recipe);
        }
        let fixtures = p.fixtures()?;
        if !m.operations.iter().any(|op| op == "create_refund") {
            self.scenarios.push(Scenario {
                operation: "create_refund".into(),
                name: "partial_refunds".into(),
                status: ScenarioStatus::NotApplicable,
                reason: "role has no create_refund operation".into(),
            });
        }
        self.checks.insert("structure", Status::Passed);
        Ok((p, host, fixtures))
    }
    fn replay(&mut self, p: &Material, host: Host, fixtures: Option<&Fixtures>) -> Result<()> {
        let Some(fixtures) = fixtures else {
            self.checks.insert("replay", Status::AwaitingFixtures);
            return Ok(());
        };
        let replay = p.replay(host, fixtures)?;
        // S3g rejects host-originated faults before producing an actual or digest.
        // Guest refusal strings are never inspected to classify a host fault.
        let run = || {
            replay.run().map_err(|e| {
                if e.root_cause()
                    .to_string()
                    .starts_with("replay host failure: ")
                {
                    e.context(Internal)
                } else {
                    e
                }
            })
        };
        let first = run()?;
        let second = run()?;
        for r in [&first, &second] {
            if !r.passed() {
                let v: Value = serde_json::from_slice(r.bytes()).context(Internal)?;
                for case in v["cases"].as_array().context(Internal)? {
                    if case["passed"] != true {
                        self.findings.push(Finding::error(
                            "/fixtures",
                            format!("baseline mismatch in {}", case["path"]),
                        ));
                    }
                }
                break;
            }
        }
        let a = first.digests().map(Baseline::from);
        let b = second.digests().map(Baseline::from);
        ensure!(
            agree(first.bytes(), a.as_ref(), second.bytes(), b.as_ref()),
            "baseline replays must pass and match in bytes and all digests"
        );
        self.baseline = a;
        self.checks.insert("replay", Status::Passed);
        crate::probes::run(
            self,
            p.admitted.manifest(),
            &replay,
            fixtures,
            first.bytes(),
        )
        .context(Internal)
    }
}
pub fn run(
    dir: &Path,
    declaration: Option<&Path>,
    recipe: Option<&Path>,
    repo: Option<&Path>,
) -> Result<Value> {
    let mut report = Report::new();
    report.coverage_references = coverage::reference_status(repo);
    match coverage::embedded(repo) {
        Ok(c) => {
            report.missing_coverage = c.missing;
            report.checks.insert("coverage", Status::Passed);
        }
        Err(e) => report.failed("coverage", e)?,
    }
    match report.inspect_structure(dir, declaration, recipe) {
        Ok((p, host, fixtures)) => {
            if let Err(e) = report.replay(&p, host, fixtures.as_ref()) {
                report.failed("replay", e)?
            }
        }
        Err(e) => report.failed("structure", e)?,
    }
    Ok(serde_json::to_value(report)?)
}
