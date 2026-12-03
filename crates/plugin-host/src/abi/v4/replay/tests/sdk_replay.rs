use super::*;
use crate::abi::v4::tests::sdk::example;

fn single(m: Manifest, features: &str, f: &Value) -> Result<Report> {
    let host = Host::new(Options::replay(&m.r#type))?;
    let bytes = canonical(f);
    let case = sample::Sample::parse(&bytes, &m)?;
    let loaded = host.load_v4(&admitted(m)?, &example(features))?;
    Replay {
        host,
        loaded,
        fixtures: "test".into(),
        configure_state: None,
        cases: BTreeMap::from([("test.json".into(), (digest(&bytes), case))]),
    }
    .run()
}
fn create_manifest(offline: bool, form: bool) -> Manifest {
    let mut m = json!(manifest("payment", &["create_payment"], "standard"));
    m["credentials"] = json!({"shared":"shared"});
    let caps = m["requires"].as_array_mut().unwrap();
    caps.push("crypto.hmac@1".into());
    if offline {
        caps.push("create.offline@1".into());
    }
    if form {
        caps.push("instruction.form-post@1".into());
        m["instructions"] = json!(["redirect", "form_post"]);
    }
    if offline {
        m["offline_operations"] = json!(["create_payment"]);
    }
    Manifest::parse(&canonical(&m)).unwrap()
}
fn create(mode: &str) -> Value {
    let mut f = fixture("query_payment", "success");
    f["name"] = json!("create_payment/success");
    f["operation"] = json!("create_payment");
    f["credentials"] = json!({});
    f["input"] = json!({"order":raw_order(),"intent":"sale","method":"card","attributes":[]});
    f["config"]["mode"] = json!(mode);
    f["signatures"] = json!([recorded_hmac()]);
    f["exchanges"] = json!([]);
    let mut p = payment("pending", "unused");
    p.as_object_mut().unwrap().remove("upstream_id");
    p["binding"] = "none".into();
    let marker = format!("{MARK}_1");
    let url = "https://api.example.com/pay";
    p["instruction"] = match mode {
        "form" | "other_field" => {
            json!({"kind":"form_post","value":url,"fields":[{"name":if mode == "form" {"signature"} else {"other"},"value":marker}]})
        }
        "encoded" => {
            json!({"kind":"redirect","value":format!("{url}?s={marker}_PCT_ALL"),"fields":[]})
        }
        _ => {
            json!({"kind":"redirect","value":format!("{url}?s={marker}&again={marker}"),"fields":[]})
        }
    };
    f["expected"] = expected("completed", None, 0, 0, Some(json!({"payment":p})));
    f
}
const CREATE: &str = "create-payment,host-crypto";

#[test]
fn offline_redirect_literal_pct_suffix_fails_replay() {
    let mut f = create("redirect_suffix:_PCT");
    f["expected"]["result"]["payment"]["instruction"]["value"] =
        format!("https://api.example.com/pay?s={MARK}_1_PCT").into();
    let report = single(create_manifest(true, false), CREATE, &f).unwrap();
    let case = &plugin_package::json::object(report.bytes()).unwrap()["cases"][0];
    assert_eq!(case["actual"], f["expected"]);
    assert!(
        !report.passed(),
        "raw signature plus literal _PCT passed replay"
    );
}

#[test]
fn offline_instruction_literal_suffixes_rejected_at_admission() {
    for (placement, suffix, reason) in [
        ("redirect", "2", "missing signature descriptor"),
        ("form", "2", "missing signature descriptor"),
        ("form", "_PCT", "encoded marker in form instruction"),
    ] {
        let form = placement == "form";
        let mut f = create(placement);
        f["config"]["mode"] = format!("{placement}_suffix:{suffix}").into();

        // Replay an admitted fixture to see what the guest's literal suffix projects to.
        let report = single(create_manifest(true, form), CREATE, &f).unwrap();
        assert!(!report.passed());
        let marker = format!("{MARK}_1{suffix}");
        let instruction = &mut f["expected"]["result"]["payment"]["instruction"];
        if form {
            instruction["fields"][0]["value"] = marker.into();
        } else {
            instruction["value"] = format!("https://api.example.com/pay?s={marker}").into();
        }
        let case = &plugin_package::json::object(report.bytes()).unwrap()["cases"][0];
        assert_eq!(case["actual"], f["expected"]);

        let err = sample::Sample::parse(&canonical(&f), &create_manifest(true, form))
            .err()
            .expect("ambiguous projected marker must fail fixture admission");
        assert_eq!(err.to_string(), reason, "{placement} suffix {suffix}");
    }
}

#[test]
// Redirect queries use exactly the S3g request-query rules, including percent spellings.
fn offline_signed_instructions_replay_with_fresh_keys() {
    for mode in ["redirect", "encoded", "form", "other_field"] {
        let run = || {
            single(
                create_manifest(true, matches!(mode, "form" | "other_field")),
                CREATE,
                &create(mode),
            )
            .unwrap()
        };
        let a = run();
        assert!(a.passed(), "{mode}");
        assert!(a.bytes() == run().bytes());
    }
}
#[test]
fn offline_instruction_markers_check_occurrences_spelling_and_exact_bytes() {
    for (mode, location) in [
        ("redirect", "/expected/result/payment/instruction/value"),
        (
            "form",
            "/expected/result/payment/instruction/fields/0/value",
        ),
    ] {
        let mut f = create(mode);
        let value = f.pointer_mut(location).unwrap();
        *value = value.as_str().unwrap().replace("_1", "_2").into();
        let error = sample::Sample::parse(&canonical(&f), &create_manifest(true, mode == "form"))
            .err()
            .expect("unknown instruction signature number");
        assert!(format!("{error:#}").contains("missing signature descriptor"));
    }
    let mut f = create("redirect");
    f["unplaced_signatures"] = json!([1]);
    assert!(sample::Sample::parse(&canonical(&f), &create_manifest(true, false)).is_err());
    f.as_object_mut().unwrap().remove("unplaced_signatures");
    let path = "/expected/result/payment/instruction/value";
    let original = f.pointer(path).unwrap().as_str().unwrap().to_owned();
    for value in [
        original.replace("&again=", "&Again="),
        original.split('&').next().unwrap().to_owned(),
        original.replace("_1", "_1_PCT"),
    ] {
        *f.pointer_mut(path).unwrap() = value.into();
        assert!(
            !single(create_manifest(true, false), CREATE, &f)
                .unwrap()
                .passed()
        );
    }
    let mut f = create("redirect");
    f["signatures"][0]["parts"] = json!([{"sha256":digest(b"different")}]);
    let error = single(create_manifest(true, false), CREATE, &f)
        .err()
        .expect("unmatched descriptor must abort");
    assert!(format!("{error:#}").contains("secret_leak"));
}
#[test]
fn offline_query_and_form_values_without_any_descriptor_abort() {
    for mode in ["redirect", "form"] {
        let mut f = create(mode);
        f["signatures"] = json!([]);
        let i = f
            .pointer_mut("/expected/result/payment/instruction")
            .unwrap();
        i["value"] = "https://api.example.com/pay".into();
        for field in i["fields"].as_array_mut().unwrap() {
            field["value"] = "public".into();
        }
        let err = single(create_manifest(true, mode == "form"), CREATE, &f)
            .err()
            .unwrap();
        assert!(format!("{err:#}").contains("secret_leak"));
    }
}
#[test]
fn signatures_in_other_result_fields_abort_even_if_validation_drops_them() {
    for (offline, mode) in [
        (true, "upstream_id"),
        (true, "path"),
        (true, "host"),
        (true, "field_name"),
        (true, "form_target"),
        (true, "form_encoded"),
        (false, "redirect"),
    ] {
        let mut f = create(mode);
        f["unplaced_signatures"] = json!([1]);
        *f.pointer_mut("/expected/result/payment/instruction/value")
            .unwrap() = "https://api.example.com/pay".into();
        let error = single(
            create_manifest(
                offline,
                matches!(mode, "field_name" | "form_target" | "form_encoded"),
            ),
            CREATE,
            &f,
        )
        .err()
        .expect("leak must abort the run");
        assert!(
            format!("{error:#}").contains("secret_leak: regenerated value"),
            "{mode}: {error:#}"
        );
    }
}
#[test]
fn form_markers_accept_only_raw_spelling() {
    let m = create_manifest(true, true);
    let mut f = create("form");
    *f.pointer_mut("/expected/result/payment/instruction/fields/0/value")
        .unwrap() = format!("{MARK}_1_PCT_ALL").into();
    assert!(sample::Sample::parse(&canonical(&f), &m).is_err());
}
fn query_sample(echo: bool) -> (Manifest, Value) {
    let mut m = manifest("payment", &["query_payment"], "standard");
    m.credentials = BTreeMap::from([
        ("shared".into(), "shared".into()),
        ("other".into(), "shared".into()),
    ]);
    m.requires = vec!["crypto.hmac@1".into(), "crypto.aead-open@1".into()];
    let mut f = fixture("query_payment", "success");
    f["credentials"] = json!({"shared":{"format":"hex","bytes":32}});
    f["exchanges"] = json!([{"request":{"method":"POST","url":"https://api.example.com/query","headers":{},"body":b64("order-id")},"response":{"status":200,"headers":{},"body":b64("{{slot:0}}")}}]);
    let mut p = payment("pending", "txn");
    p["binding"] = "none".into();
    f["expected"] = expected("completed", None, 1, 1, Some(json!({"payment":p})));
    if echo {
        f["config"]["mode"] = "echo".into();
        f["signatures"] = json!([]);
        f["slots"] = json!([{"op":"aead-seal","algorithm":"aes-256-gcm","key":{"secret":"other"},"nonce":b64([7;12]),"aad":b64("receipt"),"parts":[{"secret":"shared","decode":"hex"}],"encoding":"raw"}]);
    } else {
        f["config"]["mode"] = "verify".into();
        let mut descriptor = recorded_hmac();
        descriptor["prefix"] =
            json!([{"op":"decode","algorithm":"","parts":[{"secret":"shared"}],"encoding":"hex"}]);
        descriptor["key"] = json!({"node":0});
        f["signatures"] = json!([descriptor]);
        f["unplaced_signatures"] = json!([1]);
        let mut slot = hmac();
        slot["key"] = json!({"secret":"shared","decode":"hex"});
        f["slots"] = json!([slot]);
    }
    (m, f)
}
#[test]
fn rsa_set_without_id_replays_a_response_signed_by_the_second_key() {
    let (mut m, mut f) = query_sample(false);
    m.credentials = BTreeMap::from([("verify".into(), "rsa-public-set".into())]);
    m.requires = vec!["crypto.rsa-verify@1".into()];
    f["config"]["mode"] = "rsa-verify-set".into();
    f["credentials"] = json!({"verify":{"ids":["a","b"]}});
    f["slots"] = json!([rsa(json!([{"data":b64("order-id")}]))]);
    f["slots"][0]["key_id"] = "b".into();
    // Verify consumes the regenerated slot and produces a bool, never a compute result.
    f["signatures"] = json!([]);
    f["unplaced_signatures"] = json!([]);
    assert!(single(m, "query-payment,host-crypto", &f).unwrap().passed());
}

#[test]
fn hmac_with_decoded_slot_key_replays() {
    let (m, f) = query_sample(false);
    assert!(single(m, "query-payment,host-crypto", &f).unwrap().passed());
}
#[test]
fn echo_of_decoded_key_aborts_replay() {
    let (m, f) = query_sample(true);
    let err = single(m, "query-payment,host-crypto", &f)
        .err()
        .expect("decoded key must abort the run");
    assert!(format!("{err:#}").contains("regenerated value"), "{err:#}");
}

#[test]
fn a_request_or_a_second_result_field_keeps_the_signature_protected() {
    use crate::abi::v4::{
        common::kaivo::crypto::crypto::{Node, Operand},
        results::PaymentResult,
    };
    let m = create_manifest(true, false);
    let fixture = create("redirect");
    let f = sample::Sample::parse(&canonical(&fixture), &m).unwrap();
    let recorder = Recorder::new(&f, vec![], keys::Keys::default());
    let mut entropy = [0; 32];
    getrandom::fill(&mut entropy).unwrap();
    let value = hex(&entropy);
    recorder.observe_compute(
        &[Node {
            op: "hmac".into(),
            algorithm: "sha256".into(),
            encoding: "hex".into(),
            key: Some(Operand::Secret("shared".into())),
            operands: vec![Operand::Data(b"order-id".to_vec())],
        }],
        true,
        value.as_bytes(),
    );
    let mut scan = Scanner::default();
    recorder.scan(&mut scan).unwrap();
    for (requests, second_placement, leaks) in
        [(0, false, false), (1, false, true), (0, true, true)]
    {
        let mut p = types::Payment::read(&fixture["expected"]["result"]["payment"]).unwrap();
        p.instruction.as_mut().unwrap().value = format!("https://api.example.com/pay?s={value}");
        let mut exec = Execution {
            requests,
            responses: requests,
            steps: requests + 1,
            result: Outcome::Completed(Completed::Payment(PaymentResult {
                payment: Box::new(p),
                code: second_placement.then(|| value.clone()),
                state: None,
            })),
        };
        recorder
            .project_instruction(&m, "create_payment", &mut exec)
            .unwrap();
        assert_eq!(scan.value(&project(exec).unwrap()), leaks);
    }
}

#[test]
fn credential_spellings_in_offline_instructions_are_secret_leak_live_and_in_replay() {
    for placement in ["form", "redirect"] {
        let m = create_manifest(true, placement == "form");
        let mut run = keys::RunKeys::default();
        let mut f = sample::Sample::parse(&canonical(&create(placement)), &m).unwrap();
        let generated = run.case(&m, &f.credentials).unwrap();
        let secret = &generated.secrets["shared"];
        let host = Host::new(Options::replay("payment")).unwrap();
        let loaded = host
            .load_v4(&admitted(m).unwrap(), &example(CREATE))
            .unwrap();
        let replay = Replay {
            host,
            loaded,
            fixtures: String::new(),
            cases: BTreeMap::new(),
            configure_state: None,
        };
        for value in [
            String::from_utf8(secret.to_vec()).unwrap(),
            hex(secret),
            b64(secret),
        ] {
            // Split the in-memory test vector so preparation cannot reject the configuration
            // before the guest returns the credential in the specified result field.
            let (left, right) = value.split_at(value.len() / 2);
            f.config
                .insert("mode".into(), format!("echo-{placement}:{left}:{right}"));
            let (input, xs) = f.materialize(&[]).unwrap();
            let env = Arc::new(Recorder::new(
                &f,
                xs,
                run.case(replay.loaded.manifest(), &f.credentials).unwrap(),
            ));
            let live = replay
                .host
                .execute_v4(&replay.loaded, input, env, Default::default());
            assert_eq!(live.steps, 1);
            assert!(matches!(
                live.result,
                Outcome::NotSent {
                    code: "secret_leak",
                    ..
                }
            ));
            let (actual, _) = replay.case(&f, &mut run).unwrap();
            assert_eq!(actual["code"], "secret_leak");
        }
    }
}

fn literal_instruction_marker(form: bool) {
    let mode = if form { "form" } else { "redirect" };
    let mut fixture = create(mode);
    // The guest computes the normal HMAC, then joins two public config fragments.
    fixture["config"]["mode"] =
        format!("echo-{mode}:TEST_SIGNATURE_:REGENERATED_AT_REPLAY_1").into();
    let instruction = &mut fixture["expected"]["result"]["payment"]["instruction"];
    if form {
        instruction["fields"][0]["name"] = "anything".into();
    } else {
        instruction["value"] = format!("https://api.example.com/pay?value={MARK}_1").into();
    }
    match single(create_manifest(true, form), CREATE, &fixture) {
        Ok(report) => assert!(
            !report.passed(),
            "fresh-key replay accepted the guest's literal marker"
        ),
        Err(error) => assert!(
            format!("{error:#}").contains("literal signature marker in instruction"),
            "{error:#}"
        ),
    }
}

#[test]
fn literal_marker_in_redirect_query_fails_replay() {
    literal_instruction_marker(false);
}

#[test]
fn literal_marker_in_form_post_field_fails_replay() {
    literal_instruction_marker(true);
}
