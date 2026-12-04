//! A probe starts from an independently passing, byte-identical replay pair.
use crate::{Internal, report::Report, resources, scenarios, state, verification};
use anyhow::{Context, Result, ensure};
use plugin_host::{abi::v4::replay::Replay, package::Fixtures};
use plugin_package::{Manifest, json::canonical};
use serde_json::Value;

#[derive(Clone)]
pub(crate) struct Case {
    pub path: String,
    pub sample: Value,
    pub actual: Value,
}
impl Case {
    pub fn name(&self) -> &str {
        self.sample["name"].as_str().unwrap()
    }
    pub fn operation(&self) -> &str {
        self.sample["operation"].as_str().unwrap()
    }
    pub fn order(&self) -> &Value {
        let input = &self.sample["input"];
        input.get("order").unwrap_or(input)
    }
}
pub(crate) struct Observation {
    pub actual: Value,
    pub matched: bool,
    pub steps: Vec<(u64, usize)>,
    pub descriptors: Vec<Option<usize>>,
    pub lengths: Vec<Option<usize>>,
}
pub(crate) type Run<'a> = dyn FnMut(&Value) -> Result<Observation> + 'a;

pub(crate) fn run(
    report: &mut Report,
    manifest: &Manifest,
    replay: &Replay,
    fixtures: &Fixtures,
    baseline: &[u8],
) -> Result<()> {
    let doc: Value = serde_json::from_slice(baseline).context(Internal)?;
    let cases = doc["cases"]
        .as_array()
        .context(Internal)?
        .iter()
        .map(|row| {
            let path = row["path"].as_str().context(Internal)?.to_owned();
            let sample =
                serde_json::from_slice(fixtures.get(&path).context(Internal)?).context(Internal)?;
            Ok(Case {
                path,
                sample,
                actual: row["actual"].clone(),
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let mut observe = replay.observe_fixtures();
    let mut run = |sample: &Value| {
        let result = observe(&canonical(sample)).map_err(|e| {
            if e.root_cause()
                .to_string()
                .starts_with("replay host failure: ")
                || e.to_string() == "replay transport deadline"
            {
                e.context(Internal)
            } else {
                e
            }
        })?;
        Ok(Observation {
            actual: result.actual,
            matched: result.matched,
            steps: result.steps,
            descriptors: result.matched_descriptors,
            lengths: result.response_bytes,
        })
    };
    resources::check(report, manifest, &cases, &mut run)?;
    state::check(report, manifest, &cases, &mut run)?;
    // Route placeholders use the host's own identifier mapping.
    let wire_ids = |sample: &Value| {
        let ids = replay.wire_ids(sample);
        verification::WireIds {
            order: ids.order,
            refund: ids.refund,
        }
    };
    scenarios::check(report, manifest, &cases, &mut run, &wire_ids)?;
    verification::check(report, manifest, &cases, &wire_ids)?;
    crate::mutations::check(report, manifest, replay, &cases, &mut run)?;
    Ok(())
}

pub(crate) fn control(case: &Case, run: &mut Run) -> Result<Observation> {
    let o = run(&case.sample)?;
    ensure!(
        o.matched && o.actual == case.actual,
        "unchanged probe diverged from strict replay"
    );
    Ok(o)
}
