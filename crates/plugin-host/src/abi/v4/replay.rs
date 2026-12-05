//! Offline S3g registration evidence. The only transport is the sample recorder.
use super::{
    Config, Loaded,
    execute::{Completed, Execution, Outcome},
    scan::Scanner,
    state::State,
    step::Input,
    types,
};
use crate::{
    engine::{Host, Options},
    package::{digest, hex},
};
use anyhow::{Context, Result, bail, ensure};
use base64::prelude::*;
use codec::Codec;
use plugin_package::{Admitted, Manifest, fixtures_sha256, json::canonical};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};
/// A sample's slots may take at most this many input bytes and produce at most this many output
/// bytes in total, and expanding their markers may write at most this many bytes in total.
pub(super) const SLOT_BYTES: usize = 1 << 20;

mod codec;
mod keys;
mod record;
#[cfg(feature = "reflection")]
mod reflection;
#[cfg(feature = "reflection")]
pub use reflection::Reflection;
mod sample;
mod signature;
mod slots;
mod spelling;
pub(super) use record::Recorder;

const REFLECTION_MARKER: &[u8] = b"TEST_REFLECTED_CREDENTIAL";

fn has_reflection_marker(bytes: &[u8]) -> bool {
    memchr::memmem::find(bytes, REFLECTION_MARKER).is_some()
}

fn contains_marker(b: &[u8]) -> bool {
    memchr::memmem::find(b, b"{{slot:").is_some()
}

pub struct Replay {
    #[cfg(test)]
    configure_state: Option<fn(&mut State)>,
    host: Host,
    loaded: Arc<Loaded>,
    fixtures: String,
    cases: BTreeMap<String, (String, sample::Sample)>,
}
pub struct Report {
    bytes: Vec<u8>,
    passed: bool,
    package: String,
    fixtures: String,
}
pub struct Digests {
    pub package: String,
    pub fixtures: String,
    pub report: String,
}
impl Report {
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
    pub fn passed(&self) -> bool {
        self.passed
    }
    pub fn digests(&self) -> Option<Digests> {
        self.passed.then(|| Digests {
            package: self.package.clone(),
            fixtures: self.fixtures.clone(),
            report: digest(&self.bytes),
        })
    }
}
impl Replay {
    pub fn new(
        admitted: &Admitted,
        wasm: &[u8],
        samples: &BTreeMap<String, Vec<u8>>,
    ) -> Result<Self> {
        let host = Host::new(Options::replay(&admitted.manifest().r#type))?;
        Self::with_host(host, admitted, wasm, samples)
    }

    pub fn with_host(
        host: Host,
        admitted: &Admitted,
        wasm: &[u8],
        samples: &BTreeMap<String, Vec<u8>>,
    ) -> Result<Self> {
        let loaded = host.load_v4(admitted, wasm)?;
        let manifest = admitted.manifest();
        let mut cases = BTreeMap::new();
        let mut names = BTreeSet::new();
        for (path, raw) in samples {
            ensure!(
                !contains_marker(path.as_bytes()) && !has_reflection_marker(path.as_bytes()),
                "slot marker in sample path"
            );
            let f = sample::Sample::parse(raw, manifest)
                .with_context(|| format!("invalid sample {path}"))?;
            ensure!(names.insert(f.name.clone()), "duplicate sample name");
            cases.insert(path.clone(), (digest(raw), f));
        }
        for (op, scenarios) in sample::operations(manifest) {
            for s in scenarios {
                ensure!(
                    names.contains(&format!("{op}/{s}")),
                    "missing required case {op}/{s}"
                );
            }
        }
        Ok(Self {
            #[cfg(test)]
            configure_state: None,
            host,
            loaded,
            fixtures: hex(&fixtures_sha256(samples)),
            cases,
        })
    }
    pub fn run(&self) -> Result<Report> {
        let mut keys = keys::RunKeys::default();
        let mut cases = Vec::new();
        let mut passed = true;
        for (path, (fixture, f)) in &self.cases {
            let (actual, matched) = self
                .case(f, &mut keys)
                .with_context(|| format!("replay failed at {path}"))?;
            let ok = matched && actual == serde_json::to_value(&f.expected)?;
            passed &= ok;
            cases.push(json!({"path":path,"fixture_sha256":fixture,"actual":actual,"passed":ok}));
        }
        let package = hex(&self.loaded.digest());
        let bytes =
            canonical(&json!({"version":4,"package_sha256":package,"passed":passed,"cases":cases}));
        Ok(Report {
            bytes,
            passed,
            package,
            fixtures: self.fixtures.clone(),
        })
    }
    fn case(&self, f: &sample::Sample, run: &mut keys::RunKeys) -> Result<(Value, bool)> {
        let m = self.loaded.manifest();
        let keys = run.case(m, &f.credentials)?;
        let (input, recorder, mut protected) = Self::prepare_case(f, keys)?;
        let mut exec = self.execute_case(input, &recorder, recorder.clone());
        recorder.check_transport(&exec.result)?;
        recorder.project_instruction(m, &f.operation, &mut exec)?;
        let actual = project(exec)?;
        recorder.scan(&mut protected)?;
        ensure!(
            !protected.value(&actual),
            "secret_leak: regenerated value in actual"
        );
        Ok((actual, recorder.matched()))
    }
    fn prepare_case(
        f: &sample::Sample,
        mut keys: keys::Keys,
    ) -> Result<(Input, Arc<Recorder>, Scanner)> {
        let mut slots = Vec::new();
        let mut protected = Scanner::default();
        let mut fixed = Vec::new();
        for slot in &f.slots {
            slot.prepare_keys(&f.credentials, &mut keys)?;
            let value = slot.compute(&keys, &slots)?;
            fixed.push(slot.fixed(&fixed));
            if !fixed[slots.len()] {
                protected.add(&value);
            }
            slots.push(value);
        }
        let (input, exchanges) = f.materialize(&slots)?;
        let recorder = Arc::new(Recorder::new(f, exchanges, keys));
        Ok((input, recorder, protected))
    }

    fn execute_case(
        &self,
        input: Input,
        recorder: &Arc<Recorder>,
        env: Arc<dyn crate::environment::Environment>,
    ) -> Execution {
        let mut state = State::new(&self.loaded, env, Default::default(), &[]);
        state.replay = Some(recorder.clone());
        #[cfg(test)]
        if let Some(configure) = self.configure_state {
            configure(&mut state);
        }
        self.host
            .run_operation(&self.loaded, input, state, self.loaded.class())
    }
}
fn offline_create(m: &Manifest, op: &str, requests: usize) -> bool {
    op == "create_payment"
        && requests == 0
        && m.offline_operations
            .as_ref()
            .is_some_and(|ops| ops.iter().any(|s| s == op))
        && m.requires.iter().any(|cap| cap == "create.offline@1")
}

// Both fixture admission and outcome projection use precisely these ranges.
fn instruction_fields(
    i: &mut types::Instruction,
    mut field: impl FnMut(&str, bool) -> Result<Option<String>>,
) -> Result<()> {
    match i.kind.as_str() {
        "redirect" => {
            // A validated redirect has no fragment. Never treat one in an expectation as query.
            let before_fragment = i.value.split('#').next().unwrap();
            if let Some((path, query)) = before_fragment.split_once('?')
                && let Some(value) = field(query, true)?
            {
                i.value
                    .replace_range(path.len() + 1..before_fragment.len(), &value);
            }
        }
        "form_post" => {
            for f in &mut i.fields {
                if let Some(value) = field(&f.value, false)? {
                    f.value = value;
                }
            }
        }
        _ => (),
    }
    Ok(())
}

fn project(e: Execution) -> Result<Value> {
    if let Outcome::Unknown { code, .. } | Outcome::NotSent { code, .. } = &e.result {
        check_host_code(code)?;
    }
    Ok(serde_json::to_value(project_fields(e))?)
}

fn project_fields(e: Execution) -> sample::Expected {
    let mut actual = sample::Expected {
        category: String::new(),
        code: None,
        diagnostic: None,
        requests: e.requests,
        responses: e.responses,
        result: None,
    };
    let (category, code, diagnostic) = match e.result {
        Outcome::Completed(c) => {
            actual.result = Some(match c {
                Completed::Payment(p) => codec::PaymentOutput {
                    payment: *p.payment,
                    code: p.code,
                    state: p.state,
                }
                .write(),
                Completed::Refund { refund, extra } => codec::RefundOutput {
                    refund: *refund,
                    code: extra.code,
                    state: extra.state,
                }
                .write(),
                Completed::Route { subjects, ack } => codec::Route { subjects, ack }.write(),
                Completed::Verify { events, ack } => codec::Verify { events, ack }.write(),
            });
            ("completed", None, None)
        }
        Outcome::Rejected { code, diagnostic } => ("rejected", Some(code), diagnostic),
        Outcome::Unknown { code, diagnostic } => ("unknown", Some(code.into()), diagnostic),
        Outcome::NotSent { code, diagnostic } => ("not_sent", Some(code.into()), diagnostic),
    };
    actual.category = category.into();
    actual.code = code;
    actual.diagnostic = diagnostic;
    actual
}
fn check_host_code(code: &str) -> Result<()> {
    ensure!(
        !matches!(
            code,
            "sandbox_timeout"
                | "host_busy"
                | "cancelled"
                | "host_service"
                | "credential_unavailable"
                | "transport_unavailable"
        ),
        "replay host failure: {code}"
    );
    Ok(())
}

#[cfg(test)]
mod boundaries;
#[cfg(test)]
mod tests;
