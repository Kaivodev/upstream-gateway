mod refunds;

use crate::{
    is_fault,
    probes::{Case, Run, control},
    report::{Report, Scenario, ScenarioStatus, Status},
};
use anyhow::{Context, Result, ensure};
use plugin_package::Manifest;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

pub fn same_delivery(expected: &Value, actual: &Value) -> bool {
    expected.as_array().is_some_and(|events| {
        !events.is_empty()
            && events
                .iter()
                .all(|e| e["event_id"].is_string() && e["body"].is_object())
    }) && expected == actual
}
pub fn refund_matches(input: &Value, refund: &Value) -> bool {
    refund.is_object()
        && input["order"]["order_id"] == refund["order_id"]
        && ["refund_id", "money", "total"]
            .iter()
            .all(|k| !input[k].is_null() && input[k] == refund[k])
}
pub fn query_followups<'a>(
    order: &str,
    refund: &str,
    ops: impl IntoIterator<Item = (&'a str, &'a str, &'a str)>,
) -> bool {
    let mut ops = ops.into_iter().peekable();
    ops.peek().is_some() && ops.all(|row| row == ("query_refund", order, refund))
}

// Recorder scenarios name the terminal operation; preceding actions have indexed driver names.
fn sequences(recipe: Option<&Value>) -> Vec<Vec<String>> {
    let mut out = vec![];
    for (i, s) in recipe
        .and_then(|r| r["scenarios"].as_array())
        .into_iter()
        .flatten()
        .enumerate()
    {
        let mut names = s["actions"]
            .as_array()
            .into_iter()
            .flatten()
            .enumerate()
            .filter_map(|(j, a)| {
                let op = a["run"]
                    .as_str()
                    .or_else(|| a.get("verify").map(|_| "verify_callback"))
                    .or_else(|| a.get("route").map(|_| "route_callback"))?;
                Some(format!("{op}/driver_{i}_{j}"))
            })
            .collect::<Vec<_>>();
        if let (Some(last), Some(name)) = (names.last_mut(), s["name"].as_str()) {
            *last = name.into();
            out.push(names);
        }
    }
    out
}
pub(crate) fn before_in_recipe(recipe: Option<&Value>, first: &str, second: &str) -> bool {
    sequences(recipe).iter().any(|s| {
        s.iter()
            .position(|n| n == first)
            .zip(s.iter().position(|n| n == second))
            .is_some_and(|(a, b)| a < b)
    })
}

fn record(
    report: &mut Report,
    op: &str,
    name: &str,
    gap: &str,
    result: Result<Option<String>>,
) -> Result<()> {
    let (status, reason) = match result {
        Ok(Some(note)) => (ScenarioStatus::Passed, note),
        Ok(None) => {
            let reason = gap;
            report.issue("scenarios", name, Status::Uncovered, reason);
            (ScenarioStatus::Uncovered, reason.into())
        }
        Err(e) if is_fault(&e) => return Err(e),
        Err(e) => {
            report.issue("scenarios", name, Status::Failed, e.to_string());
            (ScenarioStatus::Failed, e.to_string())
        }
    };
    report.scenarios.push(Scenario {
        operation: op.into(),
        name: name.into(),
        status,
        reason,
    });
    Ok(())
}
fn callbacks(report: &mut Report, cases: &[Case], run: &mut Run) -> Result<()> {
    let callbacks = cases
        .iter()
        .filter(|c| c.operation() == "verify_callback" && c.actual["category"] == "completed")
        .collect::<Vec<_>>();
    let events = |c: &Case| c.actual["result"]["events"].clone();
    let duplicate = (|| {
        let mut count = 0;
        for (i, c) in callbacks.iter().enumerate() {
            let expected = events(c);
            if expected.as_array().is_none_or(Vec::is_empty) {
                continue;
            }
            let second = control(c, run)?;
            ensure!(
                same_delivery(&expected, &second.actual["result"]["events"]),
                "{} duplicate changed event ID or facts",
                c.name()
            );
            for peer in &callbacks[..i] {
                if c.sample["input"]["raw"] == peer.sample["input"]["raw"]
                    && c.order()["order_id"] == peer.order()["order_id"]
                    && c.sample["config"] == peer.sample["config"]
                {
                    ensure!(
                        same_delivery(&expected, &events(peer)),
                        "duplicate fixtures {} and {} disagree",
                        c.name(),
                        peer.name()
                    );
                }
            }
            count += 1;
        }
        Ok((count > 0).then(|| format!("repeated {count} event deliveries")))
    })();
    record(
        report,
        "verify_callback",
        "duplicate_events",
        "no completed callback containing an event",
        duplicate,
    )?;
    let event_declaration = report.declarations.as_ref().and_then(|d| d.events.as_ref());
    let event_limit = event_declaration.map(|e| e.per_order.get());
    let reordered = (|| {
        let mut groups: BTreeMap<_, Vec<&Case>> = BTreeMap::new();
        for c in callbacks {
            if let Some(limit) = event_limit {
                let count = c.actual["result"]["events"]
                    .as_array()
                    .context("missing callback events")?
                    .len();
                ensure!(
                    count as u64 <= limit,
                    "{} delivered {count} events for one order, contradicting events.per_order = {limit}",
                    c.name()
                );
            }
            if let Some(order) = c.order()["order_id"].as_str() {
                groups
                    .entry((order, c.sample["config"].to_string()))
                    .or_default()
                    .push(c);
            }
        }
        let mut tested = 0;
        for group in groups.values() {
            let mut ids = BTreeMap::new();
            for c in group {
                for e in c.actual["result"]["events"]
                    .as_array()
                    .into_iter()
                    .flatten()
                {
                    let prev = ids.insert(e["event_id"].as_str().unwrap(), e);
                    ensure!(
                        prev.is_none_or(|prev| prev == e),
                        "{} reused an event ID with different facts",
                        c.name()
                    );
                }
            }
            ensure!(
                event_limit != Some(1) || ids.len() <= 1,
                "events.per_order = 1 contradicted by distinct event IDs from callbacks for the same order and config: {}",
                group
                    .iter()
                    .map(|c| c.name())
                    .collect::<Vec<_>>()
                    .join(", ")
            );
            let distinct = group
                .iter()
                .map(|c| events(c).to_string())
                .collect::<BTreeSet<_>>()
                .len();
            if distinct < 2 || ids.len() < 2 {
                continue;
            }
            for c in group.iter().rev() {
                let o = control(c, run)?;
                ensure!(
                    same_delivery(&events(c), &o.actual["result"]["events"]),
                    "{} reordered event changed ID or facts",
                    c.name()
                );
            }
            tested += 1;
        }
        Ok((tested > 0).then(|| format!("reversed deliveries for {tested} orders")))
    })();
    if let Some(events) = event_declaration.filter(|e| e.per_order.get() == 1)
        && reordered.is_ok()
    {
        report.scenarios.push(Scenario {
            operation: "verify_callback".into(),
            name: "reordered_events".into(),
            status: ScenarioStatus::NotApplicable,
            reason: format!(
                "events.per_order = 1 permits one event per order ({})",
                events.evidence
            ),
        });
        return Ok(());
    }
    record(
        report,
        "verify_callback",
        "reordered_events",
        "need two distinct successful event deliveries for the same order",
        reordered,
    )
}

fn partials(cases: &[Case]) -> Result<Option<String>> {
    let mut refunds = BTreeMap::new();
    let mut groups = BTreeMap::new();
    for c in cases
        .iter()
        .filter(|c| c.operation().ends_with("_refund") && c.actual["category"] == "completed")
    {
        let input = &c.sample["input"];
        let refund = &c.actual["result"]["refund"];
        ensure!(
            refund_matches(input, refund),
            "{} changed refund number, order, individual money or total",
            c.name()
        );
        if refund["status"] == "failed" || input["money"] == c.order()["money"] {
            continue;
        }
        let subject = (
            c.sample["config"].to_string(),
            c.order()["order_id"].as_str().unwrap(),
        );
        let key = (subject.clone(), input["refund_id"].as_str().unwrap());
        if let Some(prior) = refunds.insert(key, refund) {
            ensure!(
                ["money", "total"].iter().all(|k| prior[k] == refund[k]),
                "{} disagrees with earlier partial refund",
                c.name()
            );
        }
        groups.entry(subject).or_insert_with(BTreeSet::new).insert((
            input["refund_id"].as_str().unwrap(),
            c.operation(),
            refund["status"].as_str().unwrap(),
        ));
    }
    Ok(groups.values().any(|observations|observations.len()>=2).then(||"linked partial refunds retained their individual amount, total, currency and refund number".into()))
}
fn route_key(request: &Value) -> (&str, &str) {
    let url = request["url"].as_str().unwrap_or("");
    (
        request["method"].as_str().unwrap_or(""),
        url.split('?').next().unwrap_or(""),
    )
}
fn unknown_dispatch(
    report: &Report,
    endpoints: &Value,
    wire_ids: &dyn Fn(&Value) -> crate::verification::WireIds,
    cases: &[Case],
    run: &mut Run,
) -> Result<Option<String>> {
    let sequences = sequences(report.recipe.as_ref());
    let routes = report
        .declarations
        .as_ref()
        .map(|d| d.routes.as_slice())
        .unwrap_or_default();
    let read_only = |case: &Case, request: &Value| {
        crate::verification::classify(
            endpoints,
            &wire_ids(&case.sample),
            &case.sample,
            request,
            routes,
        )
        .is_ok()
    };
    let requests = |c: &Case| {
        c.sample["exchanges"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x["request"].clone())
            .collect::<Vec<_>>()
    };
    let mut tested = 0;
    let mut missing_query = false;
    for create in cases.iter().filter(|c| {
        c.operation() == "create_refund"
            && c.actual["category"] == "unknown"
            && c.actual["requests"].as_u64().unwrap_or(0) > 0
    }) {
        let input = &create.sample["input"];
        let same = |c: &&Case| {
            c.order()["order_id"] == create.order()["order_id"]
                && c.sample["input"]["refund_id"] == input["refund_id"]
                && c.sample["config"] == create.sample["config"]
        };
        let position = sequences
            .iter()
            .find_map(|s| Some((s, s.iter().position(|n| n == create.name())?)));
        let following = if let Some((s, pos)) = position {
            if pos + 1 == s.len() {
                continue;
            }
            s[pos + 1..]
                .iter()
                .map(|n| {
                    cases
                        .iter()
                        .find(|c| c.name() == n)
                        .ok_or_else(|| anyhow::anyhow!("missing recipe action {n}"))
                })
                .collect::<Result<Vec<_>>>()?
        } else {
            cases
                .iter()
                .filter(same)
                .filter(|c| c.name() != create.name())
                .collect()
        };
        if following.is_empty() {
            missing_query = true;
            continue;
        }
        ensure!(
            following
                .iter()
                .all(|c| c.sample["config"] == create.sample["config"]
                    && c.sample["credentials"] == create.sample["credentials"])
                && query_followups(
                    create.order()["order_id"].as_str().unwrap(),
                    input["refund_id"].as_str().unwrap(),
                    following.iter().map(|c| (
                        c.operation(),
                        c.order()["order_id"].as_str().unwrap_or(""),
                        c.sample["input"]["refund_id"].as_str().unwrap_or("")
                    ))
                ),
            "{} followed by an operation other than a query of the same refund",
            create.name()
        );
        control(create, run)?;
        // A shared multiplexed route needs independent action evidence before
        // its HTTP trace can demonstrate that the query did not initiate a refund.
        let creates = cases
            .iter()
            .filter(|c| c.operation() == "create_refund")
            .flat_map(requests)
            .collect::<Vec<_>>();
        let queries = cases
            .iter()
            .filter(|c| c.operation() == "query_refund" && c.actual["category"] == "completed")
            .flat_map(requests)
            .collect::<Vec<_>>();
        let dispatched = create.sample["exchanges"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|x| x["error"] != "connect");
        ensure!(
            dispatched
                .filter(|x| !read_only(create, &x["request"]))
                .count()
                == 1,
            "{} trace does not isolate a single refund create",
            create.name()
        );
        for c in following {
            control(c, run)?;
            ensure!(
                c.actual["requests"].as_u64().unwrap_or(0) > 0,
                "{} did not dispatch a query",
                c.name()
            );
            for req in requests(c) {
                ensure!(
                    read_only(c, &req)
                        || (queries.iter().any(|q| route_key(q) == route_key(&req))
                            && !creates.iter().any(|q| route_key(q) == route_key(&req))),
                    "{} follow-up route is shared, unclassified or initiates a refund",
                    c.name()
                );
            }
        }
        // Keep the existing cross-fixture checks for unlisted creates. Only a
        // witnessed sequence can establish coverage when a recipe was supplied.
        if report.recipe.is_none() || position.is_some() {
            tested += 1;
        }
    }
    Ok((tested > 0 && !missing_query)
        .then(|| format!("{tested} unknown dispatch sequences contained only subsequent queries")))
}
pub(crate) fn check(
    report: &mut Report,
    m: &Manifest,
    cases: &[Case],
    run: &mut Run,
    wire_ids: &dyn Fn(&Value) -> crate::verification::WireIds,
) -> Result<()> {
    report.checks.insert("scenarios", Status::Passed);
    if m.operations.iter().any(|op| op == "callback") {
        callbacks(report, cases, run)?;
    }
    if m.operations.iter().any(|op| op == "create_refund") {
        refunds::check(report, cases)?;
        let result = unknown_dispatch(
            report,
            &serde_json::to_value(&m.endpoints)?,
            wire_ids,
            cases,
            run,
        );
        record(
            report,
            "create_refund",
            "unknown_dispatch_queries",
            "missing query follow-up for the same order and refund after an unknown create dispatch",
            result,
        )?;
    } else if !m.operations.iter().any(|op| op == "callback") {
        report.checks.insert("scenarios", Status::NotApplicable);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn no_ids(_: &Value) -> crate::verification::WireIds {
        crate::verification::WireIds::default()
    }
    use crate::probes::Observation;
    use serde_json::json;

    fn case(name: &str, input: Value, actual: Value, route: &str) -> Case {
        Case {
            path: format!("{name}.json"),
            sample: json!({"name":name,"operation":name.split('/').next().unwrap(),
            "input":input,"expected":actual,"exchanges":[{"request":{"url":format!("https://example.com/{route}"),"method":"POST","headers":{},"body":""}}]}),
            actual,
        }
    }
    fn replay(sample: &Value) -> Result<Observation> {
        Ok(Observation {
            actual: sample["expected"].clone(),
            matched: true,
            steps: vec![],
            descriptors: vec![],
            lengths: vec![],
        })
    }
    #[test]
    fn driver_reverses_linked_callbacks_and_detects_duplicate_id_drift() {
        let event = |name: &str, delivery: &str, id: &str| {
            case(
                name,
                json!({"order":{"order_id":"one"},"raw":{"body":delivery}}),
                json!({"category":"completed","result":{"events":[{"event_id":id,"body":{"payment":{"order_id":"one","status":delivery}}}]}}),
                "",
            )
        };
        let mut cases = [
            event("verify_callback/a", "pending", "a"),
            event("verify_callback/b", "paid", "b"),
        ];
        let mut order = vec![];
        let mut report = Report::new();
        callbacks(&mut report, &cases, &mut |f| {
            order.push(f["name"].clone());
            replay(f)
        })
        .unwrap();
        assert_eq!(
            order,
            json!([
                "verify_callback/a",
                "verify_callback/b",
                "verify_callback/b",
                "verify_callback/a"
            ])
            .as_array()
            .unwrap()
            .clone()
        );
        cases[1].sample["input"]["raw"] = cases[0].sample["input"]["raw"].clone();
        callbacks(&mut report, &cases, &mut replay).unwrap();
        assert!(matches!(report.checks["scenarios"], Status::Failed));
    }
    #[test]
    fn partial_refunds_need_distinct_linked_observations() {
        let money = |n: &str| json!({"amount":n,"currency":"USD"});
        let input = json!({"order":{"order_id":"one","money":money("100")},"money":money("20"),
            "total":money("37"),"refund_id":"refund-2"});
        let actual = json!({"category":"completed","result":{"refund":{"order_id":"one","status":"succeeded",
            "refund_id":"refund-2","money":money("20"),"total":money("37")}}});
        let mut linked = [
            case(
                "query_refund/first",
                input.clone(),
                actual.clone(),
                "lookup",
            ),
            case("query_refund/copy", input.clone(), actual.clone(), "lookup"),
        ];
        assert!(
            partials(&linked).unwrap().is_none(),
            "a renamed copy is one observation"
        );
        linked[0] = case("create_refund/partial", input, actual, "refund");
        assert!(partials(&linked).unwrap().is_some());
    }

    #[test]
    fn unknown_refund_checks_the_action_of_every_followup_exchange() {
        let input = json!({"order":{"order_id":"one"},"refund_id":"r"});
        let mut cases = [
            case(
                "create_refund/timeout",
                input.clone(),
                json!({"category":"unknown","requests":1}),
                "refund?act=create",
            ),
            case(
                "query_refund/success",
                input,
                json!({"category":"completed","requests":1}),
                "refund?act=query",
            ),
        ];
        let endpoints = json!({"api":{"fixed":"https://example.com"}});
        let mut report = Report::new();
        let route = |action: &str, scope: &str| {
            json!({"endpoint":"api","method":"POST","path":"/refund",
            "action":{"selector":{"kind":"query","name":"act","occurrence":0},"value":action},
            "credential":null,"use":"none","authority":scope})
        };
        report.declarations=Some(crate::declarations::parse(&serde_json::to_vec(&json!({
            "schema":"kaivo.plugin.declarations.v1","routes":[route("query","read_only"),route("create","money_moving")]
        })).unwrap()).unwrap());
        assert!(
            unknown_dispatch(&report, &endpoints, &no_ids, &cases, &mut replay)
                .unwrap()
                .is_some()
        );
        let second = cases[0].sample["exchanges"][0].clone();
        cases[1].sample["exchanges"]
            .as_array_mut()
            .unwrap()
            .push(second);
        cases[1].actual["requests"] = 2.into();
        cases[1].sample["expected"] = cases[1].actual.clone();
        assert!(unknown_dispatch(&report, &endpoints, &no_ids, &cases, &mut replay).is_err());
    }

    #[test]
    fn missing_query_does_not_hide_a_second_create_in_a_different_sequence() {
        let subject = |id: &str| json!({"order":{"order_id":id},"refund_id":"r"});
        let unknown = json!({"category":"unknown","requests":1});
        let cases = [
            case(
                "create_refund/missing",
                subject("one"),
                unknown.clone(),
                "refund",
            ),
            case("create_refund/timeout", subject("two"), unknown, "refund"),
            case(
                "create_refund/retry",
                subject("two"),
                json!({"category":"completed"}),
                "refund",
            ),
        ];
        assert!(
            unknown_dispatch(&Report::new(), &json!({}), &no_ids, &cases, &mut replay).is_err()
        );
    }

    #[test]
    fn recipe_requires_a_witness_and_checks_all_of_its_followups() {
        let input = json!({"order":{"order_id":"one"},"refund_id":"r"});
        let unknown = json!({"category":"unknown","requests":1});
        let mut report = Report::new();
        let terminal = json!({"name":"create_refund/timeout","actions":[{"run":"create_refund"}]});
        let mut cases = vec![case(
            "create_refund/timeout",
            input.clone(),
            unknown.clone(),
            "create",
        )];
        report.recipe = Some(json!({"scenarios":[terminal]}));
        let check =
            |r: &Report, cs: &[Case]| unknown_dispatch(r, &json!({}), &no_ids, cs, &mut replay);
        assert!(check(&report, &cases).unwrap().is_none());

        cases.push(case(
            "create_refund/driver_1_0",
            input.clone(),
            unknown,
            "create",
        ));
        cases.push(case(
            "query_refund/after_unknown_create",
            input,
            json!({"category":"completed","requests":1}),
            "lookup",
        ));
        let sequence = json!({"name":cases[2].name(),"actions":[{"run":"create_refund"},{"run":"query_refund"}]});
        report.recipe = Some(json!({"scenarios":[terminal,sequence]}));
        assert!(
            check(&report, &cases).unwrap().is_some(),
            "terminal unknown masked the witnessed query"
        );
        let original = cases[2].sample.clone();
        for (key, change) in [
            (
                "input",
                json!({"order":{"order_id":"one"},"refund_id":"other"}),
            ),
            ("config", json!({"account":"other"})),
            ("credentials", json!({"profile":"other"})),
        ] {
            cases[2].sample[key] = change;
            assert!(check(&report, &cases).is_err(), "{key}");
            cases[2].sample = original.clone();
        }
        cases[2].sample["operation"] = "create_refund".into();
        cases[2].sample["name"] = "create_refund/retry".into();
        let scenario = &mut report.recipe.as_mut().unwrap()["scenarios"][1];
        scenario["name"] = cases[2].name().into();
        scenario["actions"][1]["run"] = "create_refund".into();
        assert!(check(&report, &cases).is_err());
    }

    #[test]
    fn declared_event_count_is_checked_before_excusing_reorder() {
        let event = |id: &str| json!({"event_id":id,"body":{"payment":{"order_id":"one"}}});
        let callback = |id: &str| {
            case(
                &format!("verify_callback/{id}"),
                json!({"order":{"order_id":"one"},"raw":{"body":id}}),
                json!({"category":"completed","result":{"events":[event(id)]}}),
                "",
            )
        };
        let check = |limit: Option<u64>, cases: &[Case]| {
            let mut report = Report::new();
            if let Some(n) = limit {
                report.declarations = Some(crate::declarations::parse(&serde_json::to_vec(&json!({
                    "schema":"kaivo.plugin.declarations.v1","events":{"per_order":n,"evidence":"Synthetic protocol section 2"}
                })).unwrap()).unwrap());
            }
            callbacks(&mut report, cases, &mut replay).unwrap();
            let rows = serde_json::to_value(&report.scenarios).unwrap();
            assert_eq!(rows[0]["name"], "duplicate_events");
            assert_eq!(rows[0]["status"], "passed");
            rows[1].clone()
        };
        let mut cases = [callback("a"), callback("b")];
        assert_eq!(check(None, &cases[..1])["status"], "uncovered");
        let row = check(Some(1), &cases[..1]);
        assert_eq!(row["status"], "not_applicable");
        assert!(row["reason"].as_str().unwrap().contains("events.per_order"));
        assert_eq!(check(Some(2), &cases[..1])["status"], "uncovered");
        assert_eq!(check(Some(2), &cases)["status"], "passed");
        let row = check(Some(1), &cases);
        assert_eq!(row["status"], "failed");
        assert!(row["reason"].as_str().unwrap().contains("distinct event"));
        cases[1].sample["config"] = json!({"account":"another"});
        assert_eq!(check(Some(1), &cases)["status"], "not_applicable");
        cases[1].actual["result"]["events"] = json!([event("b"), event("c"), event("d")]);
        cases[1].sample["expected"] = cases[1].actual.clone();
        for limit in [1, 2] {
            let row = check(Some(limit), &cases);
            assert_eq!(row["status"], "failed");
            assert!(row["reason"].as_str().unwrap().contains("3 events"));
        }
    }
}
