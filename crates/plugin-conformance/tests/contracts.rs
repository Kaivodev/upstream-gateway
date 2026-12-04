use plugin_conformance::{coverage, declarations, lint, report};
use plugin_package::Registry;
use serde_json::{Value, json};

#[test]
fn coverage_join_validates_both_directions_before_filtering() {
    let r = Registry::host();
    let reference = "plugins/sim-form-md5/trade/fixtures/query_payment_success.json";
    let evidence = json!([{"style":"form-md5","status":"exercised","reference":reference}]);
    let join =
        |rows: Value, strict| coverage::join(r, &rows.to_string(), strict, |s| s == reference);
    let valid = join(json!({"op.query_payment@1": evidence}), false).unwrap();
    assert!(!valid.missing.contains(&"op.query_payment@1".to_string()));
    for cap in r
        .capabilities()
        .values()
        .filter(|c| c.tier == plugin_package::Tier::Implemented && c.name != "op.query_payment@1")
    {
        assert!(valid.missing.contains(&cap.name));
    }
    assert!(join(json!({}), true).is_err());
    for name in [
        "unknown.name@1",
        "callback.dynamic-ack@1",
        "crypto.aes-cbc@1",
    ] {
        assert!(join(json!({name:evidence}), false).is_err());
    }
    for status in ["planned", "exercised"] {
        assert!(join(json!({"op.query_payment@1":[{"style":"form-md5","reference":"plugins/sim-form-md5/trade/fixtures/removed.json","status":status}]}), false).is_err());
    }
    for invalid in [
        json!([]),
        json!([evidence[0], evidence[0]]),
        json!([{"style":"","status":"exercised","reference":reference}]),
    ] {
        assert!(join(json!({"op.query_payment@1":invalid}), false).is_err());
    }
    assert!(coverage::join(r, r#"{"abi.v3@1":[],"abi.v3@1":[]}"#, false, |_| true).is_err());
}

#[test]
fn reviewed_mappings_need_exercised_evidence() {
    let r = Registry::parse(&json!({"capabilities":[{"name":"op.query_payment@1","summary":"Query","tier":"implemented","risk":"R0",
        "review":{"id":"review","reviewer":"owner","kind":"human","date":"2026-12-01","commit":"a".repeat(40),"text":"review record","files":["src/test.rs"]}}]}).to_string()).unwrap();
    // The transitional reverse-join rule also applies to a newly reviewed name.
    assert!(coverage::join(&r, "{}", false, |_| true).is_ok());
    let planned = json!({"op.query_payment@1":[{"style":"form-md5","status":"planned","reference":"plugins/sim-form-md5/README.md"}]});
    assert!(coverage::join(&r, &planned.to_string(), false, |_| true).is_err());
}

#[test]
fn declarations_are_closed_at_every_level() {
    let field = json!({"fixture":"query_payment/success","message":{"exchange":0},
        "selector":{"kind":"json","pointer":"/payee"},"class":"identity"});
    let v = json!({"schema":"kaivo.plugin.declarations.v1","fields":[field]});
    assert!(declarations::parse(&serde_json::to_vec(&v).unwrap()).is_ok());
    for pointer in ["", "/fields/0", "/fields/0/message", "/fields/0/selector"] {
        let mut changed = v.clone();
        changed.pointer_mut(pointer).unwrap()["pass"] = true.into();
        assert!(declarations::parse(&serde_json::to_vec(&changed).unwrap()).is_err());
    }
    for invalid in [
        br#"{"schema":"kaivo.plugin.declarations.v1","schema":"kaivo.plugin.declarations.v1"}"#
            .as_slice(),
        br#"{"schema":"kaivo.plugin.declarations.v1","fields":null}"#,
    ] {
        assert!(declarations::parse(invalid).is_err());
    }
}

#[test]
fn mutation_results_require_field_reason_and_typed_evidence() {
    for label in [
        "authentication",
        "guest_refusal",
        "host_containment",
        "observed_downgrade",
    ] {
        let case = json!({"field":"/amount", "status":"passed", "label":label});
        assert!(serde_json::from_value::<report::Mutation>(case).is_ok());
        let failed = json!({"field":"/amount","status":"failed","reason":"unexpected outcome","label":label});
        assert!(serde_json::from_value::<report::Mutation>(failed).is_ok());
    }
    for status in ["no_effect", "not_applicable", "uncovered", "pending"] {
        let case = json!({"field":"/reference","status":status,"reason":"synthetic observation"});
        assert!(serde_json::from_value::<report::Mutation>(case).is_ok());
    }
    for case in [
        json!({"status":"not_applicable","reason":"missing"}),
        json!({"status":"not_applicable","field":"/id"}),
        json!({"status":"passed","field":"/id","label":"skipped"}),
    ] {
        assert!(serde_json::from_value::<report::Mutation>(case).is_err());
    }
}

#[test]
fn compare_versions_and_required_transitions() {
    let previous = json!({"code":"demo","type":"payment","version":"1.2.3-alpha.9","config":{"x":{"required":false}},"attributes":{},"credentials":{}});
    for (version, fails) in [
        ("1.2.3-alpha.10", false),
        ("1.2.3-alpha", true),
        ("1.2.3-alpha.9+build", true),
        ("1.2.3", false),
        ("18446744073709551616.0.0", false),
    ] {
        let mut next = previous.clone();
        next["version"] = version.into();
        assert_eq!(
            lint::compatibility(&previous, &next)
                .iter()
                .any(|f| f.severity == "error"),
            fails
        );
    }
    for (section, key, value) in [
        ("config", "x", json!({"required":true})),
        ("attributes", "x", json!({"required":true})),
        ("credentials", "x", json!("shared")),
    ] {
        let mut next = previous.clone();
        next["version"] = "1.2.4".into();
        next[section][key] = value;
        assert!(
            lint::compatibility(&previous, &next)
                .iter()
                .any(|f| f.severity == "error")
        );
    }
    for (key, val) in [("code", "other"), ("type", "verification")] {
        let mut next = previous.clone();
        next["version"] = "2.0.0".into();
        next[key] = val.into();
        assert!(
            lint::compatibility(&previous, &next)
                .iter()
                .any(|f| f.severity == "error")
        );
    }
}

#[test]
fn baseline_requires_two_passes_identical_bytes_and_all_three_digests() {
    let a = report::Baseline {
        package_sha256: "a".into(),
        fixtures_sha256: "b".into(),
        regression_sha256: "c".into(),
    };
    assert!(report::agree(b"x", Some(&a), b"x", Some(&a)));
    assert!(!report::agree(b"x", Some(&a), b"y", Some(&a)));
    assert!(!report::agree(b"x", None, b"x", None));
    for i in 0..3 {
        let mut b = a.clone();
        match i {
            0 => b.package_sha256.clear(),
            1 => b.fixtures_sha256.clear(),
            _ => b.regression_sha256.clear(),
        }
        assert!(!report::agree(b"x", Some(&a), b"x", Some(&b)));
    }
}

#[test]
fn observer_budget_accepts_exact_limits_and_rejects_the_next_unit() {
    use plugin_conformance::resources::within_budget;
    assert!(within_budget(25_000_000, 32 << 20, 50_000_000));
    assert!(!within_budget(25_000_001, 1, 50_000_000));
    assert!(!within_budget(0, (32 << 20) + 1, 50_000_000));
    assert!(!within_budget(u64::MAX, 0, 50_000_000));
}

#[test]
fn state_controls_require_current_facts_and_reject_foreign_writes() {
    use plugin_conformance::state::current_facts;
    let actual = json!({"category":"completed","result":{"payment":{"order_id":"one","status":"paid","upstream_id":"current"}}});
    assert!(current_facts(&actual, &actual));
    for changed in [
        json!({"category":"unknown"}),
        json!({"category":"completed","result":{"payment":{"order_id":"one","status":"unknown"}}}),
    ] {
        assert!(!current_facts(&actual, &changed));
    }
    let mut changed = actual.clone();
    changed["result"]["state"] = "b3RoZXI=".into();
    assert!(!current_facts(&actual, &changed));
    assert!(!current_facts(&changed, &changed));
}

#[test]
fn event_sequences_compare_every_id_and_body_in_delivery_order() {
    use plugin_conformance::scenarios::same_delivery;
    let a = json!([{"event_id":"a","body":{"payment":{"status":"paid"}}}]);
    let b = json!([{"event_id":"b","body":{"payment":{"status":"closed"}}}]);
    assert!(same_delivery(&a, &a));
    assert!(!same_delivery(&a, &b));
    let mut edited = a.clone();
    edited[0]["body"] = b[0]["body"].clone();
    assert!(!same_delivery(&a, &edited));
    assert!(!same_delivery(&json!([]), &json!([])));
}

#[test]
fn refund_sequence_rejects_a_second_create_and_wrong_subject() {
    use plugin_conformance::scenarios::query_followups;
    assert!(query_followups("a", "r", [("query_refund", "a", "r")]));
    assert!(!query_followups(
        "a",
        "r",
        [("query_refund", "a", "r"), ("create_refund", "a", "r")]
    ));
    assert!(!query_followups("a", "r", [("query_refund", "b", "r")]));
    assert!(!query_followups("a", "r", []));
}

#[test]
fn partial_refund_uses_individual_and_cumulative_money_and_number() {
    use plugin_conformance::scenarios::refund_matches;
    let input = json!({"order":{"order_id":"one","money":{"currency":"USD","amount":"99"}},"money":{"currency":"USD","amount":"20"},"total":{"currency":"USD","amount":"37"},"refund_id":"r2"});
    let refund =
        json!({"order_id":"one","money":input["money"],"total":input["total"],"refund_id":"r2"});
    assert!(refund_matches(&input, &refund));
    for key in ["order_id", "money", "total", "refund_id"] {
        let mut changed = refund.clone();
        changed[key] = Value::Null;
        assert!(!refund_matches(&input, &changed));
    }
}

#[test]
fn verify_exports_are_query_only() {
    use plugin_conformance::verification::query_exports;
    assert!(query_exports(&["query_payment".into()]));
    assert!(query_exports(&[
        "query_refund".into(),
        "query_payment".into()
    ]));
    assert!(!query_exports(&["query_refund".into()]));
    assert!(!query_exports(&[
        "query_payment".into(),
        "create_refund".into()
    ]));
}

#[test]
fn resource_boundaries_are_maximal_and_parse_refusal_is_visible() {
    use plugin_conformance::resources::{maximum, outcome};
    for (rule, bytes) in [
        (json!({"type":"digits","required":true,"max":12}), 12),
        (json!({"type":"token","required":true,"max":16}), 16),
        (json!({"type":"text","required":true,"max":9}), 36),
        (json!({"type":"https_url","required":true,"max":32}), 32),
        (
            json!({"type":"enum","required":true,"values":["a","longest"]}),
            7,
        ),
    ] {
        assert_eq!(
            maximum(&serde_json::from_value(rule).unwrap())
                .unwrap()
                .len(),
            bytes
        );
    }
    assert_eq!(
        outcome(
            &json!({"category":"unknown","code":"upstream_unknown","diagnostic":"invalid_response"})
        ),
        "early_parse_refusal"
    );
}

#[test]
fn route_checks_match_action_endpoint_and_observed_signing_credential() {
    use plugin_conformance::verification::classify;
    let fixture = json!({"config":{},"signatures":[{"parts":[{"secret":"query_key"}]}]});
    let endpoints = json!({"api":{"fixed":"https://example.com/base"}});
    let req = json!({"method":"POST","url":"https://example.com/base/orders?act=query",
        "headers":{"X-Sig":["TEST_SIGNATURE_REGENERATED_AT_REPLAY_1"]},"body":""});
    let route = json!({"endpoint":"api","method":"POST","path":"/orders","action":{
        "selector":{"kind":"query","name":"act","occurrence":0},"value":"query"},
        "credential":"query_key","use":"signing","authority":"read_only"});
    let run = |r: Value, req: &Value| {
        let decl = declarations::parse(
            &serde_json::to_vec(&json!({"schema":"kaivo.plugin.declarations.v1","routes":[r]}))
                .unwrap(),
        )
        .unwrap();
        classify(&endpoints, &Default::default(), &fixture, req, &decl.routes).is_ok()
    };
    assert!(run(route.clone(), &req));
    for (key, v) in [
        ("credential", "other"),
        ("use", "placement"),
        ("authority", "money_moving"),
        ("endpoint", "other"),
        ("method", "GET"),
    ] {
        let mut wrong = route.clone();
        wrong[key] = v.into();
        assert!(!run(wrong, &req));
    }
    let mut wrong = req.clone();
    wrong["url"] = "https://example.com/base/orders?act=refund".into();
    assert!(!run(route, &wrong));
}

#[test]
fn shortest_admissible_https_url_is_exercised() {
    let rule = serde_json::from_value(json!({"type":"https_url","required":true,"max":9})).unwrap();
    assert_eq!(
        plugin_conformance::resources::maximum(&rule).unwrap().len(),
        9
    );
}

#[test]
fn declarations_cannot_hide_unknown_multiplexed_actions() {
    let endpoints = json!({"api":{"fixed":"https://example.com"}});
    let request = json!({"method":"POST","url":"https://example.com/api?act=transfer","headers":{},"body":""});
    let mut route = json!({"endpoint":"api","method":"POST","path":"/api","credential":null,"use":"none","authority":"read_only"});
    let broad = route.clone();
    route["action"] =
        json!({"selector":{"kind":"query","name":"act","occurrence":0},"value":"query"});
    let decl = declarations::parse(
        &serde_json::to_vec(
            &json!({"schema":"kaivo.plugin.declarations.v1","routes":[broad,route]}),
        )
        .unwrap(),
    )
    .unwrap();
    assert!(
        plugin_conformance::verification::classify(
            &endpoints,
            &Default::default(),
            &json!({}),
            &request,
            &decl.routes
        )
        .is_err()
    );
}

#[test]
fn route_selectors_resolve_nested_and_repeated_fields_on_the_exercised_request() {
    use base64::prelude::*;
    let endpoints = json!({"api":{"fixed":"https://example.com"}});
    for (selector, body) in [
        (
            json!({"kind":"json","pointer":"/action"}),
            r#"{"action":"query"}"#,
        ),
        (
            json!({"kind":"form","name":"act","occurrence":1,"pointer":"/kind"}),
            "act=other&act=%7B%22kind%22%3A%22query%22%7D",
        ),
        (
            json!({"kind":"header","name":"X-Action","occurrence":1}),
            "",
        ),
        (
            json!({"kind":"delimited","delimiter":"|","index":1}),
            "call|query",
        ),
    ] {
        let req = json!({"url":"https://example.com/api","method":"POST","body":BASE64_STANDARD.encode(body),
            "headers":{"Content-Type":["application/x-www-form-urlencoded"],"x-action":["other","query"]}});
        for (action, pass) in [("query", true), ("create", false)] {
            let d=declarations::parse(&serde_json::to_vec(&json!({"schema":"kaivo.plugin.declarations.v1","routes":[{
                "method":"POST","endpoint":"api","path":"/api","credential":null,"use":"none","authority":"read_only",
                "action":{"selector":selector,"value":action}}]})).unwrap()).unwrap();
            assert_eq!(
                plugin_conformance::verification::classify(
                    &endpoints,
                    &Default::default(),
                    &json!({}),
                    &req,
                    &d.routes
                )
                .is_ok(),
                pass
            );
        }
    }
}

#[test]
fn refund_shape_is_strict_and_the_limit_is_optional() {
    let parse = |shape: Value| {
        declarations::parse(
            &serde_json::to_vec(&json!({
                "schema":"kaivo.plugin.declarations.v1", "refunds":shape
            }))
            .unwrap(),
        )
    };
    for shape in [
        json!({"partial":false}),
        json!({"partial":true,"per_order":3}),
    ] {
        assert_eq!(
            serde_json::to_value(parse(shape.clone()).unwrap()).unwrap()["refunds"],
            shape
        );
    }
    for shape in [
        Value::Null,
        json!({}),
        json!([false, 1]),
        json!({"per_order":1}),
        json!({"partial":0}),
        json!({"partial":true,"extra":1}),
    ] {
        assert!(parse(shape).is_err());
    }
    for limit in [
        Value::Null,
        json!(false),
        json!("1"),
        json!(0),
        json!(-1),
        json!(1.5),
    ] {
        assert!(parse(json!({"partial":true,"per_order":limit})).is_err());
    }
}

#[test]
fn route_placeholders_are_named_whole_segments() {
    let parse_path = |path: &str| {
        declarations::parse(&serde_json::to_vec(&json!({"schema":"kaivo.plugin.declarations.v1",
            "routes":[{"endpoint":"api","method":"GET","path":path,"use":"none","authority":"read_only"}]})).unwrap())
    };
    assert!(parse_path("/orders/{order_wire_id}/refunds/{refund_wire_id}").is_ok());
    for invalid in [
        "/x/prefix-{order_wire_id}",
        "/x/{other}",
        "/x/{refund_wire_id",
        "/x/}",
    ] {
        assert!(parse_path(invalid).is_err(), "{invalid}");
    }
}

#[test]
fn event_limit_requires_a_positive_count_and_protocol_evidence() {
    let parse = |events: Value| {
        declarations::parse(
            &serde_json::to_vec(&json!({
                "schema":"kaivo.plugin.declarations.v1", "events":events
            }))
            .unwrap(),
        )
    };
    assert!(parse(json!({"per_order":2,"evidence":"Synthetic notification protocol"})).is_ok());
    for invalid in [
        Value::Null,
        json!({}),
        json!({"per_order":1}),
        json!({"evidence":"section 3"}),
        json!({"per_order":0,"evidence":"section 3"}),
        json!({"per_order":1,"evidence":"  "}),
        json!({"per_order":true,"evidence":"section 3"}),
        json!({"per_order":1,"evidence":"section 3","skip":true}),
    ] {
        assert!(parse(invalid).is_err());
    }
}
