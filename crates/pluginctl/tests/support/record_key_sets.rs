use super::*;
use base64::prelude::*;
use rsa::{
    PrivateKey,
    pkcs8::{EncodePrivateKey, EncodePublicKey, LineEnding},
};

const SERIAL: &str = "PUB_KEY_ID_0001";
const SHAPE: &str = "/scenarios/1/actions/1/response_shape";

fn key_role(repo: &Path, kind: &str) -> Result<Value> {
    setup(repo)?;
    let path = repo.join(ROLE).join("manifest.json");
    let mut manifest: Value = serde_json::from_slice(&fs::read(&path)?)?;
    manifest["credentials"]["platform"] = json!(kind);
    fs::write(path, serde_json::to_vec(&manifest)?)?;
    Ok(serde_json::from_slice(&fs::read(repo.join(RECIPE))?)?)
}

fn stored(set: &Value) -> String {
    String::from_utf8(plugin_package::json::canonical(set)).unwrap()
}

fn pem() -> Result<String> {
    Ok(PrivateKey::new(&mut getrandom::SysRng, 2048)?
        .to_public_key()
        .to_public_key_pem(LineEnding::LF)?)
}

#[test]
fn sibling_registration_precedes_overlap_checks_for_each_declaration() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let repo = tmp.path();
    let mut original = key_role(repo, "rsa-public-set")?;
    let manifest_path = repo.join(ROLE).join("manifest.json");
    let mut manifest: Value = serde_json::from_slice(&fs::read(&manifest_path)?)?;
    manifest["config"]["region"] = json!({"type":"string","max":80,"required":false});
    fs::write(manifest_path, serde_json::to_vec(&manifest)?)?;
    original["credentials"]["platform"] = json!({"env":"KAIVO_RECORD_PUBLIC_SET"});
    rules::mark_final_request(&mut original);
    build_trade(repo)?;
    let pem = pem()?;
    let mut failures = Vec::new();
    for field in ["config", "scenario", "label", "set", "identity"] {
        for (case, sibling, literal, admitted) in [
            ("seven equal", "Q-X7_W9", "Q-X7_W9", true),
            ("seven contained", "Q-X7_W9", "pre-Q-X7_W9", true),
            ("eight contained", "Q-X7_W90", "pre-Q-X7_W90", true),
            ("reverse at eight", "Q-X7_W90", "Q-X7", true),
            ("fifteen equal", "Q-X7_W90-Q6_X3_", "Q-X7_W90-Q6_X3_", true),
            (
                "sixteen contained",
                "Q-X7_W90-Q6_X3_W",
                "pre-Q-X7_W90-Q6_X3_W",
                false,
            ),
            ("reverse at sixteen", "Q-X7_W90-Q6_X3_W", "Q-X7", false),
        ] {
            let mut recipe = original.clone();
            let parent_name = format!("{field}-{case}");
            let parent = repo.join(&parent_name);
            fs::create_dir(&parent)?;
            let mut peer = Peer::with_reply(parent.clone(), false, move |reply| {
                reply["sibling"]["metadata"] = json!(sibling);
                if field == "identity" {
                    reply["demo-pay"]["mchid"] = json!(literal);
                }
            })?;
            let mut set_id = SERIAL;
            match field {
                "identity" => recipe["public_identities"] = json!({"mchid":{"expected":literal}}),
                "config" => {
                    recipe["config"] = json!({"region":literal});
                    // The default is reviewed, but is absent from every fixture.
                    for scenario in recipe["scenarios"].as_array_mut().unwrap() {
                        scenario["config"] = json!({"region":"public-region"});
                    }
                }
                "scenario" => recipe["scenarios"][0]["config"] = json!({"region":literal}),
                "label" => {
                    let form = format!("sign_type={literal}").into_bytes();
                    recipe.pointer_mut(SHAPE).unwrap()["body"] =
                        json!(BASE64_STANDARD.encode(&form));
                    *peer.reflection.lock().unwrap() = Some(Reflection::Body(form));
                }
                "set" => {
                    set_id = literal;
                    recipe["credential_specs"]["platform"] = json!({"ids":[literal]});
                }
                _ => unreachable!(),
            }
            fs::write(repo.join(RECIPE), serde_json::to_vec(&recipe)?)?;
            let o = rules::record_command_to(repo, &peer, &format!("{parent_name}/set"))
                .arg("--diagnose")
                .env("KAIVO_RECORD_PUBLIC_SET", stored(&json!({set_id:pem})))
                .output()?;
            let requests = peer.requests.load(Ordering::Relaxed);
            peer.close()?;
            let published = parent.join("set").is_dir();
            let passed = if admitted {
                requests > 1 && o.status.success() && published
            } else {
                requests == 1
                    && o.stderr.ends_with(b"pluginctl: record: capture failed\n")
                    && !published
            };
            if !passed {
                failures.push((field, case));
            }
        }
    }
    ensure!(
        failures.is_empty(),
        "unexpected overlap decisions: {failures:?}"
    );
    Ok(())
}

#[test]
fn stored_public_set_publishes_declared_wechat_serial() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let repo = tmp.path();
    let mut recipe = key_role(repo, "rsa-public-set")?;
    build_trade(repo)?;
    recipe["public_identities"] = json!({"upstream_serial_no":{"expected":SERIAL}});
    recipe.pointer_mut(SHAPE).unwrap()["headers"]["wechatpay-serial"] =
        json!(["{{identity:upstream_serial_no}}"]);
    let set = json!({SERIAL:pem()?});
    for source in ["env", "sim_object", "sim_string"] {
        let parent = repo.join(source);
        fs::create_dir(&parent)?;
        let value = set.clone();
        let mut peer = Peer::with_reply(parent.clone(), false, move |reply| {
            let account = &mut reply["demo-pay"];
            account["upstream_serial_no"] = json!(SERIAL);
            match source {
                "sim_object" => account["platform"] = value.clone(),
                "sim_string" => account["platform"] = json!(stored(&value)),
                _ => (),
            }
        })?;
        recipe["credentials"]["platform"] = if source == "env" {
            json!({"env":"KAIVO_RECORD_PUBLIC_SET"})
        } else {
            json!({"sim":"platform"})
        };
        *peer.reflection.lock().unwrap() = Some(Reflection::Serial(SERIAL.into()));
        fs::write(repo.join(RECIPE), serde_json::to_vec(&recipe)?)?;
        let o = rules::record_command_to(repo, &peer, &format!("{source}/set"))
            .env("KAIVO_RECORD_PUBLIC_SET", stored(&set))
            .output()?;
        ensure!(
            o.status.success(),
            "{source}: {}",
            String::from_utf8_lossy(&o.stderr)
        );
        let fixture: Value =
            serde_json::from_slice(&fs::read(parent.join("set/query_payment_rejected.json"))?)?;
        ensure!(
            fixture["exchanges"][0]["response"]["headers"]["wechatpay-serial"] == json!([SERIAL])
                && fixture["credentials"]["platform"]["ids"] == json!([SERIAL])
        );
        peer.close()?;
    }
    Ok(())
}

#[test]
fn public_keys_refuse_reflected_pem_der_base64_and_fragments() -> Result<()> {
    let pem = pem()?;
    let b64 = pem
        .lines()
        .filter(|s| !s.starts_with("-----"))
        .collect::<String>();
    let mut missed = Vec::new();
    for kind in ["rsa-public-set", "rsa-public"] {
        let tmp = tempfile::tempdir()?;
        let repo = tmp.path();
        let mut recipe = key_role(repo, kind)?;
        build_trade(repo)?;
        recipe["credentials"]["platform"] = json!({"env":"KAIVO_RECORD_KEY"});
        fs::write(repo.join(RECIPE), serde_json::to_vec(&recipe)?)?;
        let parent = repo.join("published");
        fs::create_dir(&parent)?;
        let mut peer = Peer::start(parent.clone(), false)?;
        let value = if kind == "rsa-public" {
            pem.clone()
        } else {
            stored(&json!({SERIAL:pem}))
        };
        let ignored = |s: &str| serde_json::to_vec(&json!({"ignored":s}));
        // Shift the DER inside the body so the fixture's Base64 encoding
        // cannot match the registered PEM body or its aligned blocks.
        let mut framed_der = vec![0];
        BASE64_STANDARD.decode_vec(&b64, &mut framed_der)?;
        for (name, bytes) in [
            ("pem", ignored(&pem)?),
            ("der", BASE64_STANDARD.decode(&b64)?),
            ("framed DER", framed_der),
            ("base64", ignored(&b64)?),
            ("base64 slice", ignored(&b64[53..93])?),
        ] {
            *peer.reflection.lock().unwrap() = Some(Reflection::Body(bytes));
            let o = rules::record_command(repo, &peer)
                .env("KAIVO_RECORD_KEY", &value)
                .output()?;
            if o.status.success()
                || o.stderr != b"pluginctl: record: scan failed\n"
                || !o.stdout.is_empty()
            {
                missed.push((kind, name));
            }
            ensure!(parent.read_dir()?.next().is_none());
        }
        peer.close()?;
    }
    ensure!(missed.is_empty(), "whole-set scanner missed {missed:?}");
    Ok(())
}

#[test]
fn sibling_pem_keys_protect_reflected_encodings_and_derived_public_der() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let repo = tmp.path();
    setup(repo)?;
    build_trade(repo)?;
    let parent = repo.join("published");
    fs::create_dir(&parent)?;
    let private = PrivateKey::new(&mut getrandom::SysRng, 2048)?;
    let public_pem = pem()?;
    for (kind, pem) in [
        ("private", private.to_pkcs8_pem(LineEnding::LF)?.to_string()),
        ("public", public_pem),
    ] {
        let der = BASE64_STANDARD.decode(
            pem.lines()
                .filter(|l| !l.starts_with("-----"))
                .collect::<String>(),
        )?;
        let mut reflections = vec![
            ("PEM", pem.clone()),
            ("DER hex", plugin_host::package::hex(&der)),
            ("base64", BASE64_STANDARD.encode(&der)),
        ];
        if kind == "private" {
            let derived = private.to_public_key().to_public_key_der()?;
            reflections.push((
                "derived public DER hex",
                plugin_host::package::hex(derived.as_bytes()),
            ));
        }
        let mut peer = Peer::with_reply(parent.clone(), false, move |reply| {
            reply["sibling"]["metadata"] = json!(pem);
        })?;
        for (encoding, value) in reflections {
            *peer.reflection.lock().unwrap() = Some(Reflection::Body(serde_json::to_vec(
                &json!({"ignored":value}),
            )?));
            let o = rules::record_command(repo, &peer).output()?;
            ensure!(
                !o.status.success()
                    && o.stderr == b"pluginctl: record: scan failed\n"
                    && o.stdout.is_empty()
                    && parent.read_dir()?.next().is_none(),
                "{kind} {encoding} missed the fixture scan"
            );
        }
        peer.close()?;
    }
    Ok(())
}

#[test]
fn account_reflections_keep_selected_short_values_and_sibling_credentials() -> Result<()> {
    use rsa::{
        pkcs1::{RsaPublicKeyRef, UintRef},
        pkcs8::der::Encode,
    };
    let tmp = tempfile::tempdir()?;
    let repo = tmp.path();
    setup(repo)?;
    build_trade(repo)?;
    let parent = repo.join("published");
    fs::create_dir(&parent)?;
    // A toy PKCS#1 key has a short, UTF-8 representable DER encoding.
    let der = RsaPublicKeyRef {
        modulus: UintRef::new(&[55])?,
        public_exponent: UintRef::new(&[3])?,
    }
    .to_der()?;
    for (case, account, value) in [
        ("selected short", "demo-pay", format!("Q-{}", &key()[..4])),
        ("sibling boundary", "sibling", format!("é{}", &key()[..14])),
        ("sibling long", "sibling", key()),
        ("sibling short DER", "sibling", String::from_utf8(der)?),
    ] {
        let body = format!("wire:{value}").into_bytes();
        let mut peer = Peer::with_reply(parent.clone(), false, move |reply| {
            reply[account]["metadata"] = json!(value);
        })?;
        *peer.reflection.lock().unwrap() = Some(Reflection::Body(body));
        let o = rules::record_command(repo, &peer).output()?;
        ensure!(
            !o.status.success()
                && o.stderr == b"pluginctl: record: scan failed\n"
                && o.stdout.is_empty()
                && parent.read_dir()?.next().is_none(),
            "{case} missed the fixture scan"
        );
        peer.close()?;
    }
    Ok(())
}

#[test]
fn stored_set_id_overlap_is_checked_after_all_credentials() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let repo = tmp.path();
    let mut recipe = key_role(repo, "rsa-public-set")?;
    build_trade(repo)?;
    let parent = repo.join("published");
    fs::create_dir(&parent)?;
    let mut peer = Peer::start(parent.clone(), false)?;
    recipe["credentials"]["platform"] = json!({"env":"KAIVO_RECORD_PUBLIC_SET"});
    recipe["credentials"]["trade_token"] = json!({"env":"KAIVO_RECORD_TRADE_TOKEN"});
    fs::write(repo.join(RECIPE), serde_json::to_vec(&recipe)?)?;
    let pem = pem()?;
    let b64 = pem
        .lines()
        .filter(|s| !s.starts_with("-----"))
        .collect::<String>();
    for (case, id) in [
        ("contains credential", format!("id-{}-end", peer.values[0])),
        ("contained in key", b64[55..80].to_string()),
        // Cross the PEM line break at 64 and the inventory block boundary
        // at 60. Only the unwrapped Base64 body contains this entire ID.
        ("contained in unwrapped base64", b64[55..70].to_string()),
    ] {
        let before = peer.requests.load(Ordering::Relaxed);
        let o = rules::record_command(repo, &peer)
            .env("KAIVO_RECORD_PUBLIC_SET", stored(&json!({id:pem})))
            .env("KAIVO_RECORD_TRADE_TOKEN", &peer.values[0])
            .output()?;
        ensure!(
            !o.status.success()
                && o.stderr == b"pluginctl: record: capture failed\n"
                && o.stdout.is_empty()
                && before == peer.requests.load(Ordering::Relaxed)
                && parent.read_dir()?.next().is_none(),
            "{case} reached scenario actions"
        );
    }
    peer.close()
}

#[test]
fn sim_set_checks_the_resolved_selectors_offline() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let repo = tmp.path();
    let mut recipe = key_role(repo, "rsa-public-set")?;
    recipe["public_identities"] = json!({"upstream_serial_no":{"expected":SERIAL}});
    let mut failures = Vec::new();
    for (case, source, valid) in [
        (
            "literal and reference",
            json!({"sim_set":{"other":"p","{{identity:upstream_serial_no}}":"q"}}),
            true,
        ),
        (
            "visible ascii",
            json!({"sim_set":{"k:@/~+!":"p","K".repeat(128):"q"}}),
            true,
        ),
        (
            "resolved duplicate",
            json!({"sim_set":{SERIAL:"p","{{identity:upstream_serial_no}}":"q"}}),
            false,
        ),
        (
            "undeclared identity",
            json!({"sim_set":{"{{identity:unknown}}":"p"}}),
            false,
        ),
        (
            "five",
            json!({"sim_set":{"a":"a","b":"b","c":"c","d":"d","e":"e"}}),
            false,
        ),
        ("empty", json!({"sim_set":{}}), false),
        ("empty id", json!({"sim_set":{"":"p"}}), false),
        ("whitespace", json!({"sim_set":{"bad id":"p"}}), false),
        ("oversize", json!({"sim_set":{"K".repeat(129):"p"}}), false),
        ("foreign path", json!({"sim_set":{"id":"sibling/p"}}), false),
        (
            "identity as key field",
            json!({"sim_set":{"id":"upstream_serial_no"}}),
            false,
        ),
        (
            "mixed sources",
            json!({"env":"KAIVO_RECORD_SET","sim_set":{"id":"p"}}),
            false,
        ),
    ] {
        recipe["credentials"]["platform"] = source;
        if check_recipe(repo, &recipe)?.status.success() != valid {
            failures.push(case);
        }
    }
    recipe["credentials"]["platform"] = json!({"env":"KAIVO_RECORD_SET"});
    recipe["credentials"]["trade_token"] = json!({"sim_set":{"id":"p"}});
    if check_recipe(repo, &recipe)?.status.success() {
        failures.push("shared credential");
    }
    ensure!(
        failures.is_empty(),
        "unexpected offline decisions: {failures:?}"
    );
    Ok(())
}

#[test]
fn sim_set_reads_only_valid_keys_from_the_selected_account() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let repo = tmp.path();
    let mut recipe = key_role(repo, "rsa-public-set")?;
    build_trade(repo)?;
    let parent = repo.join("published");
    fs::create_dir(&parent)?;
    let selected = pem()?;
    let foreign = pem()?;
    let mut peer = Peer::with_reply(parent.clone(), false, move |reply| {
        reply["demo-pay"]["primary"] = json!(selected);
        reply["sibling"]["foreign"] = json!(foreign);
    })?;
    recipe["credentials"]["trade_token"] = json!({"env":"KAIVO_RECORD_TRADE_TOKEN"});
    for scenario in recipe["scenarios"].as_array_mut().unwrap() {
        scenario["actions"]
            .as_array_mut()
            .unwrap()
            .retain(|a| a.get("control").is_none());
    }
    recipe["credentials"]["platform"] = json!({"sim_set":{SERIAL:"primary"}});
    fs::write(repo.join(RECIPE), serde_json::to_vec(&recipe)?)?;
    let missing_token = rules::record_command(repo, &peer)
        .env_remove("UPSTREAM_SIM_CONTROL_TOKEN")
        .env("KAIVO_RECORD_TRADE_TOKEN", &peer.values[0])
        .output()?;
    ensure!(
        !missing_token.status.success()
            && missing_token.stderr == b"pluginctl: record: capture failed\n"
            && peer.requests.load(Ordering::Relaxed) == 0
            && parent.read_dir()?.next().is_none()
    );
    for field in ["foreign", "pid"] {
        recipe["credentials"]["platform"] =
            json!({"sim_set":{SERIAL:"primary","SECOND_KEY":field}});
        fs::write(repo.join(RECIPE), serde_json::to_vec(&recipe)?)?;
        let before = peer.requests.load(Ordering::Relaxed);
        let o = rules::record_command(repo, &peer)
            .env("KAIVO_RECORD_TRADE_TOKEN", &peer.values[0])
            .output()?;
        ensure!(
            !o.status.success()
                && o.stderr == b"pluginctl: record: capture failed\n"
                && o.stdout.is_empty()
                && peer.requests.load(Ordering::Relaxed) == before + 1
                && parent.read_dir()?.next().is_none(),
            "{field} should fail during credential acquisition"
        );
    }
    peer.close()
}
