//! The exact stdout/stderr allowlist also rejects every encoding of the random wire canaries.
use super::*;
use base64::prelude::*;

#[test]
fn diagnostic_failure_matrix_preserves_legacy_output_and_discloses_only_coordinates() -> Result<()>
{
    let tmp = tempfile::tempdir()?;
    let repo = tmp.path();
    setup(repo)?;
    let manifest = repo.join(ROLE).join("manifest.json");
    let mut m: Value = serde_json::from_slice(&fs::read(&manifest)?)?;
    m["config"]["merchant"] = json!({"type":"string","max":80,"required":false});
    fs::write(manifest, serde_json::to_vec(&m)?)?;
    build_trade(repo)?;
    let original: Value = serde_json::from_slice(&fs::read(repo.join(RECIPE))?)?;
    let parent = repo.join("published");
    fs::create_dir(&parent)?;
    let buyer = key();
    let signature = plugin_host::package::hex(&mac(&key(), buyer.as_bytes()));
    let tries = Arc::new(AtomicUsize::default());
    let race = Arc::new(AtomicBool::default());
    let mut peer = Peer::with_reply(parent, false, {
        let (buyer, signature, tries, race) = (
            buyer.clone(),
            signature.clone(),
            tries.clone(),
            race.clone(),
        );
        let destination = repo.join("output");
        move |reply| {
            // All cases, even pre-action failures, receive credentials, a signature and buyer data.
            reply["sibling"]["signature"] = json!(signature);
            reply["sibling"]["buyer"] = json!(buyer);
            tries.fetch_add(1, Ordering::Relaxed);
            if race.load(Ordering::Acquire) {
                fs::create_dir(&destination).unwrap();
            }
        }
    })?;
    let mut failures = Vec::new();
    for (case, coordinates, legacy) in [
        ("category", "0 action=1 check=category", "scenario 0"),
        ("count", "0 action=1 check=count", "scenario 0"),
        ("code", "1 action=1 check=code", "scenario 1"),
        ("diagnostic", "1 action=1 check=diagnostic", "scenario 1"),
        ("result", "0 action=1 check=result", "scenario 0"),
        (
            "header",
            "1 action=1 check=shape header=x-reviewed",
            "unresolved slot",
        ),
        (
            "undeclared",
            "1 action=1 check=shape undeclared-header=0",
            "unresolved slot",
        ),
        (
            "body",
            "0 action=1 check=shape body-offset=9",
            "unresolved slot",
        ),
        (
            "slot",
            "1 action=1 check=slot path=scenarios[1].actions[1].response_shape.slots[0].parts_from[1]",
            "scenario 1 action 1 response 0 slot 0",
        ),
        (
            "framing",
            "1 action=1 check=shape undeclared-header=0",
            "unresolved slot",
        ),
        ("identity", "- action=- check=identity", "capture failed"),
        ("config", "1 action=- check=config", "capture failed"),
        ("scan", "1 action=1 check=scan", "scan failed"),
        ("replay", "1 action=1 check=replay", "replay failed"),
        ("publish", "- action=- check=publish", "publication failed"),
    ] {
        let mut r = original.clone();
        let mut reflection = None;
        match case {
            "category" => {
                r["scenarios"][0]["actions"][0]["control"]["json"]["case"] = json!("rejected")
            }
            "count" => r["scenarios"][0]["actions"][1]["expect"]["requests"] = json!(2),
            "code" => r["scenarios"][1]["actions"][1]["expect"]["code"] = json!("another_code"),
            "diagnostic" => {
                r["scenarios"][1]["actions"][1]["expect"]["diagnostic"] = json!("different")
            }
            "result" => {
                r["scenarios"][0]["actions"][1]["expect"]["result"]["payment"]["upstream_id"] =
                    json!("other")
            }
            "header" => {
                r["scenarios"][1]["actions"][1]["response_shape"]["headers"] =
                    json!({"x-reviewed":["public"]});
                reflection = Some(Reflection::NamedHeader("X-Reviewed".into(), key()));
            }
            "undeclared" => {
                reflection = Some(Reflection::NamedHeader(format!("X-{}", key()), key()))
            }
            "body" => {
                r["scenarios"][0]["actions"][1]["response_shape"]["body"] =
                    json!(BASE64_STANDARD.encode("order-id|xx"))
            }
            "slot" => {
                let shape = &mut r["scenarios"][1]["actions"][1]["response_shape"];
                shape["headers"] = json!({"x-reviewed":["public"],"x-signature":["{{slot:0}}"]});
                *shape = json!({"wire":shape,"slots":[{"at":{"header":"x-signature"},"op":"digest","algorithm":"sha256","encoding":"hex",
                    "parts_from":[{"body":true},{"header":"x-reviewed"}]}]});
                reflection = Some(Reflection::NamedHeader(
                    "X-Signature".into(),
                    signature.clone(),
                ));
            }
            "framing" => reflection = Some(Reflection::NamedHeader("Connection".into(), key())),
            "identity" => r["public_identities"] = json!({"pid":{"expected":"other-merchant"}}),
            "config" => r["scenarios"][1]["config"] = json!({"merchant":buyer}),
            "scan" => reflection = Some(Reflection::NamedHeader("X-Ignored".into(), buyer.clone())),
            "replay" => {
                r["scenarios"][1]["actions"][0]["control"]["json"]["case"] = json!("replay_fault");
                r["scenarios"][1]["actions"][1]["response_shape"]["body"] =
                    json!(BASE64_STANDARD.encode("{{slot:9}}"));
            }
            "publish" => race.store(true, Ordering::Release),
            _ => unreachable!(),
        }
        *peer.reflection.lock().unwrap() = reflection;
        fs::write(repo.join(RECIPE), serde_json::to_vec(&r)?)?;
        for diagnose in [false, true] {
            let before = tries.load(Ordering::Relaxed);
            let mut cmd = rules::record_command_to(repo, &peer, "output");
            if diagnose {
                cmd.arg("--diagnose");
            }
            let o = cmd.output()?;
            let mut allowed = String::new();
            if diagnose {
                allowed = format!("record: diagnose scenario={coordinates}\n");
            }
            allowed.push_str(&format!("pluginctl: record: {legacy}\n"));
            if o.status.success()
                || !o.stdout.is_empty()
                || o.stderr != allowed.as_bytes()
                || tries.load(Ordering::Relaxed) != before + 1
            {
                // Never echo rejected output, even in a failing canary test.
                failures.push((case, diagnose));
            }
            if case == "publish" && repo.join("output").exists() {
                fs::remove_dir(repo.join("output"))?;
            }
        }
    }
    peer.close()?;
    ensure!(
        failures.is_empty(),
        "unexpected output or missing wire exchange for {failures:?}"
    );
    Ok(())
}

#[test]
fn offline_diagnosis_locates_ambiguous_callback_and_array_selectors() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let repo = tmp.path();
    setup(repo)?;
    let original: Value = serde_json::from_slice(&fs::read(repo.join(RECIPE))?)?;
    let check = || {
        command(
            repo,
            &[
                "record",
                "--plugin",
                ROLE,
                "--recipe",
                RECIPE,
                "--check-recipe",
                "--diagnose",
            ],
            "",
        )
        .output()
    };
    let success = check()?;
    ensure!(
        success.status.success() && success.stdout.is_empty() && success.stderr.is_empty(),
        "successful recipe check"
    );
    let wire_value = key();
    let slot = json!({"op":"digest","algorithm":"sha256","at":{"header":"x-signature"},"encoding":"hex","parts_from":[{"header":"x-repeat"}]});
    for (callback, path, legacy) in [
        (
            false,
            "response_shape[0].slots[0].parts_from[0]",
            "response 0 slot 0",
        ),
        (
            true,
            "wait_callback.shape.slots[0].parts_from[0]",
            "callback slot 0",
        ),
    ] {
        let mut r = original.clone();
        let actions = r["scenarios"][1]["actions"].as_array_mut().unwrap();
        let mut wire = if callback {
            json!({"method":"POST","path_suffix":"","raw_query":"","body":""})
        } else {
            actions[1]["response_shape"].clone()
        };
        wire["headers"] = json!({"x-signature":["{{slot:0}}"], "x-repeat":[wire_value,wire_value]});
        let spec = json!({"wire":wire, "slots":[slot]});
        if callback {
            actions.insert(1, json!({"wait_callback":{"path":"/callback","shape":spec,"ack":{"status":200,"body":"ok"}}}));
        } else {
            actions[1]["response_shape"] = json!([spec]);
        }
        fs::write(repo.join(RECIPE), serde_json::to_vec(&r)?)?;
        let o = check()?;
        let expected = format!(
            "record: diagnose scenario=1 action=1 check=slot path=scenarios[1].actions[1].{path}\npluginctl: record: scenario 1 action 1 {legacy}\n"
        );
        ensure!(
            !o.status.success() && o.stdout.is_empty() && o.stderr == expected.as_bytes(),
            "ambiguous selector diagnostic"
        );
    }
    Ok(())
}
