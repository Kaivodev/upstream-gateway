use crate::{
    is_fault,
    probes::{Case, Run},
    report::{Report, Scenario, ScenarioStatus, Status},
};
use anyhow::Result;
use base64::prelude::*;
use plugin_package::Manifest;
use serde_json::Value;

fn definite_facts(result: &Value) -> Option<&Value> {
    result
        .get("payment")
        .or_else(|| result.get("refund"))
        .filter(|facts| facts["status"].as_str().is_some_and(|s| s != "unknown"))
}

pub fn current_facts(baseline: &Value, actual: &Value) -> bool {
    let r = &actual["result"];
    actual["category"] == "completed"
        && baseline["category"] == "completed"
        && definite_facts(r).is_some_and(|f| f["order_id"].is_string())
        && r == &baseline["result"]
        && r.get("state").is_none()
}

pub(crate) fn check(
    report: &mut Report,
    m: &Manifest,
    cases: &[Case],
    run: &mut Run,
) -> Result<()> {
    let stateful = m.requires.iter().any(|c| c == "order.state@1");
    let verify = m.r#type == "verification";
    if !stateful && !verify {
        report.checks.insert("state", Status::NotApplicable);
        return Ok(());
    }
    report.checks.insert("state", Status::Passed);
    // A declaration can attest only bytes already present on its named,
    // successfully replayed fixture. The fixture supplies the order and account.
    let declared: std::collections::BTreeMap<_, _> = report
        .recipe
        .as_ref()
        .and_then(|r| r["scenarios"].as_array())
        .into_iter()
        .flatten()
        .filter_map(|s| Some((s["name"].as_str()?, s["public_synthetic_state"].as_str()?)))
        .collect();
    let witnesses = cases
        .iter()
        .filter(|c| c.actual["category"] == "completed")
        .filter_map(|c| {
            let written = m
                .state
                .as_ref()
                .filter(|s| s.write.iter().any(|op| op == c.operation()))
                .and_then(|_| c.actual.pointer("/result/state")?.as_str());
            let attested = c.order()["state"]
                .as_str()
                .filter(|s| declared.get(c.name()) == Some(s));
            Some((c, written.or(attested).filter(|s| !s.is_empty())?))
        })
        .collect::<Vec<_>>();
    let mut queries = cases
        .iter()
        .filter(|c| {
            c.operation().starts_with("query_")
                && c.actual["category"] == "completed"
                && definite_facts(&c.actual["result"]).is_some()
        })
        .peekable();
    if queries.peek().is_none() {
        report.issue(
            "state",
            "queries",
            Status::Uncovered,
            "missing positive query fixture",
        );
    }
    for case in queries {
        let order = case.order();
        let id = &order["order_id"];
        let mut variants = vec![("absent", None)];
        let malformed = BASE64_STANDARD.encode([0xff, 0, 0xfe, 0x81]);
        if stateful {
            variants.push(("empty", Some("")));
            for (variant, same) in [("older", true), ("foreign", false)] {
                let find = witnesses.iter().find(|(w, s)| {
                    let own = &w.order()["order_id"] == id;
                    let earlier = || {
                        let t =
                            |c: &Case| c.sample["time"].as_str().and_then(plugin_host::time::parse);
                        t(w) < t(case)
                            || crate::scenarios::before_in_recipe(
                                report.recipe.as_ref(),
                                w.name(),
                                case.name(),
                            )
                    };
                    w.sample["config"] == case.sample["config"]
                        && w.sample["credentials"] == case.sample["credentials"]
                        && own == same
                        && order["state"].as_str() != Some(s)
                        && if same {
                            earlier()
                        } else {
                            !witnesses.iter().any(|(local, value)| {
                                &local.order()["order_id"] == id && value == s
                            })
                        }
                });
                if let Some((_, s)) = find {
                    variants.push((variant, Some(*s)));
                } else {
                    let reason = format!(
                        "{variant}: missing distinct recorded state for this order control"
                    );
                    report.scenarios.push(Scenario {
                        operation: case.operation().into(),
                        name: format!("{}/state/{variant}", case.name()),
                        status: ScenarioStatus::Uncovered,
                        reason: reason.clone(),
                    });
                    report.issue("state", case.name(), Status::Uncovered, reason);
                }
            }
            variants.push(("malformed", Some(&malformed)));
        }
        for (variant, state) in variants {
            let mut sample = case.sample.clone();
            let input = &mut sample["input"];
            let order = if case.operation() == "query_payment" {
                input
            } else {
                &mut input["order"]
            };
            let fields = order.as_object_mut().unwrap();
            if let Some(s) = state {
                fields.insert("state".into(), s.into());
            } else {
                fields.remove("state");
            }
            let result = run(&sample);
            let reason = match result {
                Ok(o) if o.matched && current_facts(&case.actual, &o.actual) => None,
                Ok(o) if !o.matched => {
                    Some("query did not match the recorded request and signatures".into())
                }
                Ok(_) => Some("query lost current order facts or returned foreign state".into()),
                Err(e) if !is_fault(&e) => Some(e.to_string()),
                Err(e) => return Err(e),
            };
            report.scenarios.push(Scenario {
                operation: case.operation().into(),
                name: format!("{}/state/{variant}", case.name()),
                status: if reason.is_some() {
                    ScenarioStatus::Failed
                } else {
                    ScenarioStatus::Passed
                },
                reason: reason
                    .clone()
                    .unwrap_or_else(|| "query reproduced current order facts".into()),
            });
            if let Some(e) = reason {
                report.issue(
                    "state",
                    case.name(),
                    Status::Failed,
                    format!("{variant}: {e}"),
                );
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::probes::Observation;
    use serde_json::json;

    fn manifest() -> Manifest {
        serde_json::from_value(json!({
            "code":"state_probe","version":"1.0.0","type":"payment","abi_version":4,"abi_rc":1,
            "operations":["create_payment","query_payment"],"requires":["order.state@1"],
            "state":{"schema":1,"write":["create_payment"]},"resource_class":"standard",
            "config":{},"attributes":{},"currencies":{"USD":2},"payment_methods":[],"instructions":[],
            "endpoints":{},"secret_placements":[],"credentials":{},"critical":[],
            "build":{"builder":"test","source_commit":"uncommitted","source_tree_sha256":"0".repeat(64),
                "rust":"1.99.1","wasm_tools":"1.263.0","sdk":"0.1.0","target":"wasm32-unknown-unknown"}
        })).unwrap()
    }
    fn writer(order: &str, state: &str) -> Case {
        Case {
            path: format!("{order}.json"),
            sample: json!({"name":format!("create_payment/{order}"),"operation":"create_payment",
            "input":{"order":{"order_id":order}},"time":"2026-01-01T00:00:00Z","config":{"account":"current"}}),
            actual: json!({"category":"completed","result":{"state":state}}),
        }
    }
    #[test]
    fn five_distinct_inputs_use_writer_state_in_the_current_account() {
        let stale = BASE64_STANDARD.encode(b"prior state");
        let foreign = BASE64_STANDARD.encode(b"other order state");
        let expected = json!({"category":"completed","result":{"payment":{"order_id":"one","status":"paid","money":{"amount":"73","currency":"USD"}}}});
        let query = Case {
            path: "query.json".into(),
            sample: json!({"operation":"query_payment","name":"query_payment/success",
            "input":{"order_id":"one"},"time":"2026-01-02T00:00:00Z","config":{"account":"current"}}),
            actual: expected.clone(),
        };
        let mut other_account = writer("one", "YWJj");
        other_account.sample["config"]["account"] = "another".into();
        let cases = [
            other_account,
            writer("one", &stale),
            writer("two", &foreign),
            query,
        ];
        let mut inputs = vec![];
        let mut report = Report::new();
        check(&mut report, &manifest(), &cases, &mut |sample| {
            inputs.push(sample["input"].get("state").cloned());
            Ok(Observation {
                actual: expected.clone(),
                matched: true,
                steps: vec![],
                descriptors: vec![],
                lengths: vec![],
            })
        })
        .unwrap();
        assert_eq!(
            inputs,
            [
                None,
                Some(json!("")),
                Some(json!(stale)),
                Some(json!(foreign)),
                Some(json!(BASE64_STANDARD.encode([0xff, 0, 0xfe, 0x81])))
            ]
        );
        assert!(matches!(report.checks["state"], Status::Passed));
    }
    fn verification_queries(
        kind: &str,
        statuses: &[Value],
        replay_status: &str,
    ) -> (Value, Vec<String>) {
        let mut m = manifest();
        m.r#type = "verification".into();
        m.requires.clear();
        m.state = None;
        let cases: Vec<_> = statuses
            .iter()
            .enumerate()
            .map(|(i, status)| {
                let name = format!("query_{kind}/case_{i}");
                let facts = json!({"order_id":"one", "status":status});
                let input = if kind == "payment" {
                    json!({"order_id":"one"})
                } else {
                    json!({"order":{"order_id":"one"},"refund_id":"two"})
                };
                Case {
                    path: format!("{name}.json"),
                    sample: json!({"name":name,"operation":format!("query_{kind}"),"input":input}),
                    actual: json!({"category":"completed","result":{(kind):facts}}),
                }
            })
            .collect();
        let mut runs = vec![];
        let mut report = Report::new();
        check(&mut report, &m, &cases, &mut |sample| {
            runs.push(sample["name"].as_str().unwrap().to_string());
            Ok(Observation {
                actual: json!({"category":"completed","result":{(kind):{"order_id":"one","status":replay_status}}}),
                matched: true, steps: vec![], descriptors: vec![], lengths: vec![]
            })
        }).unwrap();
        (serde_json::to_value(report).unwrap(), runs)
    }

    #[test]
    fn only_definite_query_controls_are_exercised() {
        for (kind, status) in [("payment", "paid"), ("refund", "succeeded")] {
            let (report, runs) = verification_queries(
                kind,
                &[json!("unknown"), json!(status), Value::Null],
                status,
            );
            assert_eq!(runs, [format!("query_{kind}/case_1")]);
            assert_eq!(report["scenarios"].as_array().unwrap().len(), 1);
            assert_eq!(report["checks"]["state"], "passed");
        }
    }

    #[test]
    fn unknown_queries_leave_state_uncovered() {
        let (report, runs) = verification_queries("payment", &[json!("unknown")], "unknown");
        assert_eq!(report["checks"]["state"], "uncovered");
        assert_eq!(
            report["findings"][0]["message"],
            "missing positive query fixture"
        );
        assert!(runs.is_empty() && report["scenarios"].as_array().unwrap().is_empty());
    }

    #[test]
    fn unknown_variant_of_a_definite_query_fails_state() {
        let (report, runs) = verification_queries("refund", &[json!("succeeded")], "unknown");
        assert_eq!(runs, ["query_refund/case_0"]);
        assert_eq!(report["checks"]["state"], "failed");
        assert_eq!(report["scenarios"][0]["status"], "failed");
    }

    #[test]
    fn state_evidence_requires_a_positive_query() {
        let mut report = Report::new();
        check(&mut report, &manifest(), &[], &mut |_| unreachable!()).unwrap();
        assert!(matches!(report.checks["state"], Status::Uncovered));
    }
}
