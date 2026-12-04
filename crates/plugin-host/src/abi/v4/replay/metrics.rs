//! Scoped observations of the synchronous replay case. Only counters, descriptor counts and
//! materialized body lengths cross this boundary alongside the scanned projection.
use super::*;
use crate::abi::v4::step::Metric;
use std::cell::RefCell;

#[derive(Default)]
struct Counters {
    steps: Vec<(u64, usize)>,
    // Number of replay-matched descriptors at each step. A mismatch is sticky.
    descriptors: Vec<Option<usize>>,
    body_lengths: Option<Vec<Option<usize>>>,
}
thread_local! {
    static ACTIVE: RefCell<Option<Counters>> = const { RefCell::new(None) };
}
struct Scope;
impl Drop for Scope {
    fn drop(&mut self) {
        ACTIVE.take();
    }
}
impl Recorder {
    pub(in crate::abi::v4) fn observe_metric(&self, metric: &Metric) {
        ACTIVE.with_borrow_mut(|active| {
            if let Some(counters) = active {
                counters.steps.push((metric.fuel, metric.memory));
                let sig = self.signatures.lock().unwrap();
                counters
                    .descriptors
                    .push((!sig.mismatch).then_some(sig.values.len()));
                drop(sig);
                counters.body_lengths.get_or_insert_with(|| {
                    self.exchanges
                        .iter()
                        .map(|x| {
                            let body = x.response.as_ref()?.get("body")?.as_str()?;
                            // Materialization already validated canonical padded base64.
                            Some(
                                body.len() / 4 * 3
                                    - body.bytes().rev().take_while(|b| *b == b'=').count(),
                            )
                        })
                        .collect()
                });
            }
        });
    }
}
pub struct ObservedCase {
    pub actual: Value,
    pub matched: bool,
    pub steps: Vec<(u64, usize)>,
    pub matched_descriptors: Vec<Option<usize>>,
    pub response_bytes: Vec<Option<usize>>,
}
impl Replay {
    /// An independent offline session with fresh keys. Each call uses the
    /// ordinary strict case runner, including descriptor matching and scanning.
    pub fn observe_fixtures(&self) -> impl FnMut(&[u8]) -> Result<ObservedCase> + '_ {
        let mut keys = keys::RunKeys::default();
        move |raw| {
            let sample = sample::Sample::parse(raw, self.loaded.manifest())?;
            ensure!(
                ACTIVE.with_borrow(Option::is_none),
                "nested replay observer"
            );
            ACTIVE.replace(Some(Counters::default()));
            let _scope = Scope;
            let (actual, matched) = self.case(&sample, &mut keys)?;
            let counters = ACTIVE.take().expect("active measurement scope");
            Ok(ObservedCase {
                actual,
                matched,
                steps: counters.steps,
                matched_descriptors: counters.descriptors,
                response_bytes: counters.body_lengths.unwrap_or_default(),
            })
        }
    }
}

/// Host-mapped wire identifiers of a fixture, for conformance locators. Read-only:
/// it applies the manifest's identifier rules to the fixture's own input and config.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct WireIds {
    pub order: Option<String>,
    pub refund: Option<String>,
}
impl Replay {
    pub fn wire_ids(&self, sample: &Value) -> WireIds {
        use crate::abi::v4::identifiers;
        let default = identifiers::identity();
        let (order_rule, refund_rule) = identifiers::rules(self.loaded.manifest(), &default);
        let config: crate::abi::v4::Config = sample["config"]
            .as_object()
            .into_iter()
            .flatten()
            .filter_map(|(k, v)| Some((k.clone(), v.as_str()?.to_owned())))
            .collect();
        let input = &sample["input"];
        let subject = &input["subject"];
        let order = subject["wire_id"].as_str().map(str::to_owned).or_else(|| {
            let id = input["order"]["order_id"]
                .as_str()
                .or(input["order_id"].as_str())?;
            identifiers::wire(id, order_rule, &config).ok()
        });
        let refund = subject["wire_refund_id"]
            .as_str()
            .map(str::to_owned)
            .or_else(|| {
                let id = input["refund_id"].as_str()?;
                identifiers::wire(id, refund_rule, &config).ok()
            });
        WireIds { order, refund }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::abi::v4::{
        replay::tests::{config_manifest, fixture},
        tests::{admitted, crypto_probe},
    };

    #[test]
    fn observed_signed_two_exchange_case_has_three_real_steps_and_preserves_replay() {
        let f = fixture("query_payment", "success");
        let raw = canonical(&f);
        let m = admitted(config_manifest()).unwrap();
        let host = Host::new(Options::replay("payment")).unwrap();
        let loaded = host.load_v4(&m, crypto_probe()).unwrap();
        let sample = sample::Sample::parse(&raw, loaded.manifest()).unwrap();
        let replay = Replay {
            configure_state: None,
            host,
            loaded,
            fixtures: "synthetic".into(),
            cases: BTreeMap::from([("query.json".into(), (digest(&raw), sample))]),
        };
        let before = replay.run().unwrap();
        assert!(before.passed());
        let mut run = replay.observe_fixtures();
        let o = run(&raw).unwrap();
        assert!(o.matched);
        assert_eq!(o.actual, f["expected"]);
        assert_eq!(o.steps.len(), 3);
        assert!(o.steps.iter().all(
            |&(fuel, mem)| fuel > 0 && (1..crate::abi::v4::Limits::MEMORY_BYTES).contains(&mem)
        ));
        let mut bad = f.clone();
        bad["signatures"][0]["parts"][0]["sha256"] = "0".repeat(64).into();
        let changed = run(&canonical(&bad)).unwrap();
        assert!(!changed.matched);
        assert!(changed.matched_descriptors.contains(&None));
        assert!(o.matched_descriptors.iter().all(Option::is_some));
        assert_eq!(before.bytes(), replay.run().unwrap().bytes());
    }
}
