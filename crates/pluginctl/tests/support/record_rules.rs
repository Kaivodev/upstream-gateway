//! Regression tests for recorder admission, disclosure boundaries and output confinement.
use super::*;

pub(super) fn record_command(repo: &Path, peer: &Peer) -> Command {
    record_command_to(repo, peer, "published/set")
}

pub(super) fn record_command_to(repo: &Path, peer: &Peer, out: &str) -> Command {
    command(
        repo,
        &[
            "record",
            "--plugin",
            ROLE,
            "--recipe",
            RECIPE,
            "--sim",
            &peer.origin,
            "--out",
            out,
            "--allow-uncommitted",
        ],
        &peer.token,
    )
}

fn setup_merchant(repo: &Path) -> Result<()> {
    setup(repo)?;
    let path = repo.join(ROLE).join("manifest.json");
    let mut manifest: Value = serde_json::from_slice(&fs::read(&path)?)?;
    manifest["config"]["merchant"] = json!({"type":"string","max":80,"required":false});
    fs::write(path, serde_json::to_vec(&manifest)?)?;
    Ok(())
}

// The peer watches the output directory until it receives "last-order".
// A signature-error response has no order ID in its body to update.
pub(super) fn mark_final_request(recipe: &mut Value) {
    let scenarios = recipe["scenarios"].as_array_mut().unwrap();
    let index = scenarios
        .iter()
        .position(|s| s["name"] == "query_payment/signature_error")
        .unwrap();
    let mut last = scenarios.remove(index);
    last["actions"][1]["input"]["order_id"] = json!("last-order");
    scenarios.push(last);
}

#[test]
fn sibling_scheme_allows_sim_argument_and_publishes_https_fixture() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let repo = tmp.path();
    setup_merchant(repo)?;
    build_trade(repo)?;
    let path = repo.join(RECIPE);
    let mut recipe: Value = serde_json::from_slice(&fs::read(&path)?)?;
    mark_final_request(&mut recipe);
    let mut failures = Vec::new();
    for (name, value) in [
        ("argument", None),
        ("exact", Some("http")),
        ("gateway", Some("https://epay.example.com")),
    ] {
        let parent = repo.join(name);
        fs::create_dir(&parent)?;
        let mut peer = Peer::with_reply(parent.clone(), false, |reply| {
            reply["sibling"]["code_url_scheme"] = json!("http");
        })?;
        recipe["config"] = value.map_or(json!({}), |v| json!({"merchant":v}));
        fs::write(&path, serde_json::to_vec(&recipe)?)?;
        let o = record_command_to(repo, &peer, &format!("{name}/set"))
            .arg("--diagnose")
            .output()?;
        peer.close()?;
        if !o.status.success() {
            failures.push((name, String::from_utf8(o.stderr)?));
            continue;
        }
        let fixture: Value =
            serde_json::from_slice(&fs::read(parent.join("set/query_payment_success.json"))?)?;
        ensure!(fixture["config"] == recipe["config"]);
    }
    ensure!(failures.is_empty(), "publication failed: {failures:?}");
    Ok(())
}

#[test]
fn registered_values_use_eight_byte_disjointness_threshold() -> Result<()> {
    use plugin_host::abi::v4::replay::Replay;
    for (value, short) in [("Q-X7_W9", true), ("Q-X7_W90", false)] {
        let inventory = Replay::recording_inventory();
        inventory.protect(value.as_bytes())?;
        ensure!(!inventory.disjoint_identity(value.as_bytes()));
        ensure!(inventory.disjoint_identity(format!("pre-{value}").as_bytes()) == short);
        ensure!(inventory.disjoint_identity(b"Q-X7") == short);
    }
    Ok(())
}

#[test]
fn registered_short_values_still_match_argument_and_fixture_urls() -> Result<()> {
    use plugin_host::abi::v4::replay::Replay;
    let inventory = Replay::recording_inventory();
    inventory.credential("http")?;
    let args = json!({"arguments":["record","--sim","http://127.0.0.1:12345"]});
    ensure!(
        inventory
            .check("arguments", &serde_json::to_vec(&args)?)
            .is_err()
    );
    let scan = inventory.finish()?;
    ensure!(
        Replay::check_recording_document(
            &scan,
            "fixture.json",
            &serde_json::to_vec(&json!({"config":{"gateway":"https://epay.example.com"}}))?
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn declared_public_identity_cannot_release_a_sibling_credential() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let repo = tmp.path();
    setup_merchant(repo)?;
    build_trade(repo)?;
    let path = repo.join(RECIPE);
    let mut r: Value = serde_json::from_slice(&fs::read(&path)?)?;
    let parent = repo.join("published");
    fs::create_dir(&parent)?;
    for field in ["read_token", "request_mac"] {
        let mut peer = Peer::start(parent.clone(), false)?;
        r["public_identities"] = json!({field:{"expected":"public-207","config":"merchant"}});
        fs::write(&path, serde_json::to_vec(&r)?)?;
        let output = record_command(repo, &peer).output()?;
        ensure!(
            !output.status.success()
                && output.stderr == b"pluginctl: record: invalid recipe\n"
                && peer.requests.load(Ordering::Relaxed) == 0
                && parent.read_dir()?.next().is_none(),
            "{field} released"
        );
        peer.close()?;
    }
    Ok(())
}

#[test]
fn public_identity_values_are_bounded_and_disjoint_across_accounts() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let repo = tmp.path();
    setup(repo)?;
    let manifest_path = repo.join(ROLE).join("manifest.json");
    let mut m: Value = serde_json::from_slice(&fs::read(&manifest_path)?)?;
    for name in ["merchant", "serial", "reference"] {
        m["config"][name] = json!({"type":"string", "max":100, "required":false});
    }
    fs::write(manifest_path, serde_json::to_vec(&m)?)?;
    build_trade(repo)?;
    let path = repo.join(RECIPE);
    let mut r: Value = serde_json::from_slice(&fs::read(&path)?)?;
    mark_final_request(&mut r);
    let serial = "0123456789ABCDEF0123456789ABCDEF01234567";
    let protected = key();
    for (id, sibling, allowed) in [
        (
            "prefix-merchant-zone-207",
            "merchant-zone-207".into(),
            false,
        ),
        ("prefix-public-207", "public-207".into(), true),
        ("public-207", "prefix-public-207".into(), false),
        ("ID-Q_73", "ID-Q_73".into(), true),
        ("prefix-short6", "short6".into(), true),
        ("merchant-zone-207", "merchant-zone-207".into(), false),
        ("1234567890", protected, true),
    ] {
        let parent = repo.join(id);
        fs::create_dir(&parent)?;
        r["public_identities"] = json!({
            "mchid":{"expected":id,"config":"merchant"},
            "merchant_serial_no":{"expected":serial,"config":"serial"},
            "acquirer_ref":{"expected":"REF_207","config":"reference"}
        });
        fs::write(&path, serde_json::to_vec(&r)?)?;
        let mut peer = Peer::with_reply(parent.clone(), false, move |v| {
            v["demo-pay"]["pid"] = json!("independent-merchant");
            v["demo-pay"]["mchid"] = json!(id);
            v["demo-pay"]["merchant_serial_no"] = json!(serial);
            v["demo-pay"]["acquirer_ref"] = json!("REF_207");
            v["sibling"]["nested"] = json!({"other":sibling});
        })?;
        let output = record_command_to(repo, &peer, &format!("{id}/set")).output()?;
        peer.close()?;
        ensure!(
            output.status.success() == allowed && parent.join("set").exists() == allowed,
            "identity decision differs, expected allowed={allowed}"
        );
        if allowed {
            let f: Value =
                serde_json::from_slice(&fs::read(parent.join("set/query_payment_success.json"))?)?;
            ensure!(
                f["config"]["merchant"] == id
                    && f["config"]["serial"] == serial
                    && f["config"]["reference"] == "REF_207"
            );
        } else {
            ensure!(output.stderr == b"pluginctl: record: capture failed\n");
        }
    }
    Ok(())
}

#[test]
fn credential_source_names_and_public_field_names_are_checked_offline() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let repo = tmp.path();
    setup(repo)?;
    let path = repo.join(RECIPE);
    let mut r: Value = serde_json::from_slice(&fs::read(&path)?)?;
    let check = |recipe: &Value| -> Result<bool> {
        fs::write(&path, serde_json::to_vec(recipe)?)?;
        Ok(ctl(
            repo,
            &[
                "record",
                "--plugin",
                ROLE,
                "--recipe",
                RECIPE,
                "--check-recipe",
            ],
            "",
        )?
        .status
        .success())
    };
    for (name, allowed) in [
        ("GITHUB_TOKEN".into(), false),
        ("KAIVO_RECORD_".into(), false),
        ("KAIVO_RECORD_a".into(), false),
        ("KAIVO_RECORD_A-B".into(), false),
        (format!("KAIVO_RECORD_{}", "A".repeat(65)), false),
        (format!("KAIVO_RECORD_{}", "9".repeat(64)), true),
        ("KAIVO_RECORD__".into(), true),
    ] {
        r["credentials"]["trade_token"] = json!({"env":name});
        ensure!(
            check(&r)? == allowed,
            "unexpected source decision for {name}"
        );
    }
    for word in [
        "kEy",
        "Token",
        "SECRET",
        "pRivate",
        "PassWord",
        "Passwd",
        "MaC",
        "Pem",
        "Signature",
    ] {
        r["public_identities"] = json!({format!("x_{word}_id"):{"expected":"public-207"}});
        ensure!(!check(&r)?, "credential-like name accepted");
    }
    Ok(())
}

#[test]
fn control_token_is_never_a_recipe_env_source() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let repo = tmp.path();
    setup(repo)?;
    let path = repo.join(RECIPE);
    let mut r: Value = serde_json::from_slice(&fs::read(&path)?)?;
    r["credentials"]["trade_token"] = json!({"env":"UPSTREAM_SIM_CONTROL_TOKEN"});
    fs::write(path, serde_json::to_vec(&r)?)?;
    ensure!(
        !ctl(
            repo,
            &[
                "record",
                "--plugin",
                ROLE,
                "--recipe",
                RECIPE,
                "--check-recipe"
            ],
            ""
        )?
        .status
        .success()
    );
    Ok(())
}

#[test]
fn credentials_endpoint_is_reserved_for_acquisition() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let repo = tmp.path();
    setup(repo)?;
    let path = repo.join(RECIPE);
    let mut r: Value = serde_json::from_slice(&fs::read(&path)?)?;
    r["scenarios"][0]["actions"][0]["control"] =
        json!({"method":"GET","path":"/__test/credentials"});
    fs::write(path, serde_json::to_vec(&r)?)?;
    ensure!(
        !ctl(
            repo,
            &[
                "record",
                "--plugin",
                ROLE,
                "--recipe",
                RECIPE,
                "--check-recipe"
            ],
            ""
        )?
        .status
        .success()
    );
    Ok(())
}

#[test]
fn underlying_recipe_errors_are_absent_from_both_output_channels() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let repo = tmp.path();
    setup(repo)?;
    let path = repo.join(RECIPE);
    let mut r: Value = serde_json::from_slice(&fs::read(&path)?)?;
    let canary = key();
    r[&canary] = Value::Bool(true); // serde's unknown-field error includes the member name.
    fs::write(path, serde_json::to_vec(&r)?)?;
    let output = ctl(
        repo,
        &[
            "record",
            "--plugin",
            ROLE,
            "--recipe",
            RECIPE,
            "--check-recipe",
        ],
        "",
    )?;
    ensure!(!output.status.success());
    for bytes in [&output.stdout, &output.stderr] {
        ensure!(
            !String::from_utf8_lossy(bytes).contains(&canary),
            "underlying error disclosed"
        );
    }
    ensure!(output.stdout.is_empty() && output.stderr == b"pluginctl: record: invalid recipe\n");
    Ok(())
}

#[test]
fn env_only_credentials_are_protected_through_report_scan() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let repo = tmp.path();
    setup(repo)?;
    let manifest = repo.join(ROLE).join("manifest.json");
    let mut m: Value = serde_json::from_slice(&fs::read(&manifest)?)?;
    m["credentials"]["unused"] = "shared".into();
    fs::write(manifest, serde_json::to_vec(&m)?)?;
    let path = repo.join(RECIPE);
    let mut r: Value = serde_json::from_slice(&fs::read(&path)?)?;
    const ENV: &str = "KAIVO_RECORD_UNUSED";
    r["credentials"]["unused"] = json!({"env":ENV});
    fs::write(path, serde_json::to_vec(&r)?)?;
    build_trade(repo)?;
    let parent = repo.join("published");
    fs::create_dir(&parent)?;
    let mut peer = Peer::start(parent.clone(), false)?;
    // Obtain the report-only package digest from an otherwise identical successful capture.
    let baseline = record_command(repo, &peer).env(ENV, key()).output()?;
    ensure!(baseline.status.success(), "baseline capture failed");
    let digest = String::from_utf8(baseline.stdout)?
        .lines()
        .next()
        .unwrap()
        .strip_prefix("package_sha256 ")
        .unwrap()
        .to_owned();
    drop(peer);
    fs::remove_dir_all(parent.join("set"))?;
    peer = Peer::start(parent.clone(), false)?;
    for (value, expected) in [
        (digest, "report scan failed"),
        (format!("prefix{}suffix", peer.token), "capture failed"),
    ] {
        let output = record_command(repo, &peer).env(ENV, value).output()?;
        ensure!(
            !output.status.success()
                && output.stdout.is_empty()
                && output.stderr == format!("pluginctl: record: {expected}\n").as_bytes()
                && parent.read_dir()?.next().is_none(),
            "expected {expected}"
        );
    }
    // Collision checks also run for declared identities with no config or wire use.
    let pid = "merchant-public-207";
    r["public_identities"] = json!({"pid":{"expected":pid}});
    fs::write(repo.join(RECIPE), serde_json::to_vec(&r)?)?;
    for value in [pid.to_owned(), format!("prefix{pid}suffix")] {
        let output = record_command(repo, &peer).env(ENV, value).output()?;
        ensure!(
            !output.status.success()
                && output.stderr == b"pluginctl: record: capture failed\n"
                && parent.read_dir()?.next().is_none(),
            "identity bound before env acquisition"
        );
    }
    peer.close()
}

/// Exercise alternate spellings of one generated credential against the whole-run inventory.
#[test]
fn scanner_spelling_table() -> Result<()> {
    use base64::prelude::*;
    use plugin_host::abi::v4::replay::Replay;
    let raw = {
        let mut b = [0u8; 24];
        getrandom::fill(&mut b).unwrap();
        b
    };
    let text = plugin_host::package::hex(&raw);
    let inv = Replay::recording_inventory();
    inv.credential(&text)?;
    let upper = text.to_ascii_uppercase();
    let pct = |s: &str, lower: bool| -> String {
        s.bytes()
            .map(|b| {
                if lower {
                    format!("%{b:02x}")
                } else {
                    format!("%{b:02X}")
                }
            })
            .collect()
    };
    let uni: String = text
        .chars()
        .map(|c| format!("\\u{:04x}", c as u32))
        .collect();
    let b64s = |x: &[u8]| BASE64_STANDARD.encode(x);
    let doc = |v: Value| serde_json::to_vec(&v).unwrap();
    let mut samples = vec![
        ("text-value", doc(json!({"a": text}))),
        ("upper-value", doc(json!({"a": upper}))),
        ("text-key", doc(json!({ text.clone(): 1 }))),
        ("raw-b64-value", doc(json!({"a": b64s(&raw)}))),
        ("text-b64-value", doc(json!({"a": b64s(text.as_bytes())}))),
    ];
    for pad in ["x", "xx", "xxx"] {
        samples.push((
            "b64-offset",
            doc(json!({"a": b64s(format!("{pad}{text}").as_bytes())})),
        ));
        samples.push((
            "b64-raw-offset",
            doc(json!({"a": b64s(&[pad.as_bytes(), &raw].concat())})),
        ));
        samples.push((
            "b64url-offset",
            doc(json!({"a": BASE64_URL_SAFE_NO_PAD.encode([pad.as_bytes(), &raw].concat())})),
        ));
    }
    samples.push(("pct-upper", doc(json!({"a": pct(&text, false)}))));
    samples.push(("pct-lower", doc(json!({"a": pct(&text, true)}))));
    samples.push((
        "pct-mixed",
        doc(json!({"a": format!("{}{}", pct(&text[..10], false), pct(&text[10..], true))})),
    ));
    samples.push((
        "form-value",
        doc(json!({"body": b64s(format!("k={text}").as_bytes())})),
    ));
    samples.push((
        "form-pct",
        doc(json!({"body": b64s(format!("k={}", pct(&text, false)).as_bytes())})),
    ));
    samples.push((
        "json-unicode-escape-in-body",
        doc(json!({"body": b64s(format!("{{\"k\":\"{uni}\"}}").as_bytes())})),
    ));
    samples.push((
        "escaped-member-name",
        doc(json!({"body": b64s(format!("{{\"{uni}\":1}}").as_bytes())})),
    ));
    samples.push((
        "double-b64",
        doc(json!({"body": b64s(b64s(text.as_bytes()).as_bytes())})),
    ));
    samples.push((
        "triple-b64",
        doc(json!({"body": b64s(b64s(b64s(text.as_bytes()).as_bytes()).as_bytes())})),
    ));
    let (h1, h2) = text.split_at(20);
    samples.push((
        "repeated-header-split",
        doc(json!({"request":{"headers":{"x-a":[h1,h2]}}})),
    ));
    samples.push((
        "slot-parts-split",
        doc(json!({"slots":[{"parts":[{"data":b64s(h1.as_bytes())},{"data":b64s(h2.as_bytes())}]}]})),
    ));
    samples.push((
        "nested-json-in-form-in-b64",
        doc(json!({"body": b64s(
            format!("n={}", plugin_host::form::query_escape(format!("{{\"b\":\"{text}\"}}").as_bytes())).as_bytes()
        )})),
    ));
    samples.push(("array-element", doc(json!({"a": [1, [text.clone()]]}))));
    samples.push((
        "lower-hex-of-raw-in-typed-bytes",
        doc(json!({"slots":[{"nonce": b64s(text.as_bytes())}]})),
    ));
    let mut missed = vec![];
    for (name, bytes) in &samples {
        if inv.check("fixtures/x.json", bytes).is_ok() {
            missed.push(*name);
        }
    }
    // The member-name scan applies to the path too.
    ensure!(
        inv.check(&format!("fixtures/{text}.json"), &doc(json!({})))
            .is_err(),
        "path not scanned"
    );
    ensure!(missed.is_empty(), "scanner missed spellings: {missed:?}");
    Ok(())
}

/// Separate members have independent byte provenance. Repeated values of the
/// same header are covered by scanner_spelling_table.
#[test]
fn scanner_split_across_members_is_a_known_limit() -> Result<()> {
    use plugin_host::abi::v4::replay::Replay;
    let inv = Replay::recording_inventory();
    let canary = key();
    inv.protect(canary.as_bytes())?;
    let (left, right) = canary.split_at(canary.len() / 2);
    ensure!(
        inv.check("request", &serde_json::to_vec(&json!({"a":canary}))?)
            .is_err()
    );
    for (kind, request) in [
        ("members", json!({"a":left,"b":right})),
        (
            "header names",
            json!({"headers":{"x-a":[left],"x-b":[right]}}),
        ),
    ] {
        let detected = inv
            .check("request", &serde_json::to_vec(&request)?)
            .is_err();
        eprintln!("split across {kind} detected = {detected}");
    }
    Ok(())
}

/// Run the recorder inside a macOS Seatbelt profile that denies reads and
/// writes under /Users, process exec and fork, and every non-loopback outbound connection.
/// A full capture, replay and publication must still succeed, and the proxy trap must stay idle.
#[cfg(target_os = "macos")]
#[test]
fn record_runs_under_a_deny_profile_and_touches_nothing_else() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let repo = tmp.path().canonicalize()?;
    setup(&repo)?;
    fs::create_dir_all(repo.join(".local"))?;
    ensure!(
        Command::new("mkfifo")
            .arg(repo.join(".local/secrets"))
            .status()?
            .success()
    );
    build_trade(&repo)?;
    let parent = repo.join("published");
    fs::create_dir(&parent)?;
    let peer = Peer::start(parent.clone(), false)?;
    let trap = TcpListener::bind(("127.0.0.1", 0))?;
    trap.set_nonblocking(true)?;
    // A normal developer checkout and its build outputs can be inside a home
    // directory. Put the one permitted executable next to the temporary role.
    let binary = repo.join("pluginctl");
    fs::copy(env!("CARGO_BIN_EXE_pluginctl"), &binary)?;
    let home = std::env::home_dir().ok_or_else(|| anyhow::anyhow!("home directory"))?;
    let homes = home.parent().unwrap_or(&home);
    let profile = r#"(version 1)
(allow default)
(deny file-read* file-write* (subpath (param "HOMES")))
(deny process-fork)
(deny process-exec*)
(allow process-exec* (literal (param "BIN")))
(deny network-outbound)
(allow network-outbound (remote ip "localhost:*"))
"#;
    let sandbox = |executable: &Path| {
        let mut cmd = Command::new("sandbox-exec");
        cmd.arg("-D")
            .arg(format!("HOMES={}", homes.display()))
            .arg("-D")
            .arg(format!("BIN={}", executable.display()))
            .arg("-p")
            .arg(profile)
            .arg(executable);
        cmd
    };
    // The probe may execute ls, so a rejected stat actually exercises the file rule.
    let probe = sandbox(Path::new("/bin/ls"))
        .arg("-d")
        .arg(&home)
        .output()?;
    ensure!(
        !probe.status.success() && String::from_utf8_lossy(&probe.stderr).contains("ls:"),
        "Seatbelt file probe unavailable: {}",
        String::from_utf8_lossy(&probe.stderr)
    );
    let args = [
        "record",
        "--plugin",
        ROLE,
        "--recipe",
        RECIPE,
        "--sim",
        &peer.origin,
        "--out",
        "published/set",
        "--allow-uncommitted",
    ];
    let proxy = format!("http://{}", trap.local_addr()?);
    let o = sandbox(&binary)
        .args(args)
        .current_dir(&repo)
        .env("UPSTREAM_SIM_CONTROL_TOKEN", &peer.token)
        .env("HOME", &home)
        .env("http_proxy", &proxy)
        .env("HTTPS_PROXY", &proxy)
        .env("ALL_PROXY", &proxy)
        .output()?;
    let report = String::from_utf8_lossy(&o.stderr).into_owned();
    ensure!(o.status.success(), "sandboxed record failed: {report}");
    ensure!(trap.accept().is_err(), "proxy was contacted");
    ensure!(parent.join("set").is_dir());
    let names: Vec<_> = fs::read_dir(&parent)?
        .map(|e| e.unwrap().file_name())
        .collect();
    ensure!(
        names == [std::ffi::OsString::from("set")],
        "stray entries: {names:?}"
    );
    drop(peer);
    Ok(())
}

/// A symlinked `record/` directory (or family directory) must not be followed.
#[test]
fn symlinked_record_directory_is_refused() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let repo = tmp.path();
    setup(repo)?;
    let record = repo.join("plugins/demo-pay/record");
    let moved = repo.join("elsewhere");
    fs::rename(&record, &moved)?;
    std::os::unix::fs::symlink(&moved, &record)?;
    let o = ctl(
        repo,
        &[
            "record",
            "--plugin",
            ROLE,
            "--recipe",
            RECIPE,
            "--check-recipe",
        ],
        "",
    )?;
    ensure!(!o.status.success(), "symlinked record directory accepted");
    Ok(())
}

#[test]
fn public_identity_requires_a_valid_expected_literal_at_recipe_check() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let repo = tmp.path();
    setup_merchant(repo)?;
    let path = repo.join(RECIPE);
    let mut recipe: Value = serde_json::from_slice(&fs::read(&path)?)?;
    let mut admitted = Vec::new();
    for (declaration, valid) in [
        (json!({}), false),
        (json!({"config":"merchant"}), false),
        (json!({"expected":null}), false),
        (json!({"expected":207}), false),
        (json!({"expected":""}), false),
        (json!({"expected":"invalid.value"}), false),
        (json!({"expected":"é"}), false),
        (json!({"expected":"-----BEGIN-PEM-----"}), false),
        (json!({"expected":"7".repeat(65)}), false),
        (json!({"expected":"0"}), true),
        (
            json!({"expected":"Ab_9-207".repeat(8),"config":"merchant"}),
            true,
        ),
    ] {
        recipe["public_identities"] = json!({"pid":declaration});
        fs::write(&path, serde_json::to_vec(&recipe)?)?;
        let o = ctl(
            repo,
            &[
                "record",
                "--plugin",
                ROLE,
                "--recipe",
                RECIPE,
                "--check-recipe",
            ],
            "",
        )?;
        if valid {
            ensure!(o.status.success(), "valid literal refused");
        } else if o.status.success() {
            admitted.push(declaration);
        } else {
            ensure!(o.stdout.is_empty() && o.stderr == b"pluginctl: record: invalid recipe\n");
        }
    }
    ensure!(
        admitted.is_empty(),
        "invalid public declarations accepted: {admitted:?}"
    );
    Ok(())
}

#[test]
fn unlisted_secret_field_names_cannot_be_declared_public() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let repo = tmp.path();
    setup_merchant(repo)?;
    build_trade(repo)?;
    let path = repo.join(RECIPE);
    let mut recipe: Value = serde_json::from_slice(&fs::read(&path)?)?;
    let mut failures = Vec::new();
    for field in [
        "passphrase",
        "bearer",
        "credential",
        "auth",
        "salt",
        "seed",
        "pwd",
        "signing_material",
    ] {
        for with_literal in [false, true] {
            let dir = format!("{field}-{with_literal}");
            let parent = repo.join(&dir);
            fs::create_dir(&parent)?;
            let secret = key();
            let mut peer = Peer::with_reply(parent.clone(), false, move |reply| {
                reply["demo-pay"][field] = json!(secret);
            })?;
            let mut declaration = json!({"config":"merchant"});
            let error = if with_literal {
                declaration["expected"] = "public-207".into();
                b"pluginctl: record: capture failed\n".as_slice()
            } else {
                b"pluginctl: record: invalid recipe\n".as_slice()
            };
            recipe["public_identities"] = json!({field:declaration});
            fs::write(&path, serde_json::to_vec(&recipe)?)?;
            let o = record_command_to(repo, &peer, &format!("{dir}/set")).output()?;
            let monitored = peer.close();
            if monitored.is_err()
                || o.status.success()
                || !o.stdout.is_empty()
                || o.stderr != error
                || peer.requests.load(Ordering::Relaxed) != usize::from(with_literal)
                || parent.read_dir()?.next().is_some()
            {
                failures.push((field, with_literal, parent.join("set").exists()));
            }
        }
    }
    ensure!(
        failures.is_empty(),
        "public identity refusal failed (field, with_literal, published): {failures:?}"
    );
    Ok(())
}

#[test]
fn expected_identity_literal_is_enforced() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let repo = tmp.path();
    setup_merchant(repo)?;
    build_trade(repo)?;
    let parent = repo.join("published");
    fs::create_dir(&parent)?;
    let mut peer = Peer::start(parent.clone(), false)?;
    let path = repo.join(RECIPE);
    let mut recipe: Value = serde_json::from_slice(&fs::read(&path)?)?;
    // Even an exact name on the allowlist must match the literal byte for byte.
    recipe["public_identities"] =
        json!({"pid":{"config":"merchant","expected":"Merchant-public-207"}});
    fs::write(path, serde_json::to_vec(&recipe)?)?;
    let o = record_command(repo, &peer).output()?;
    peer.close()?;
    ensure!(
        peer.requests.load(Ordering::Relaxed) == 1,
        "scenario request after identity mismatch"
    );
    ensure!(
        !o.status.success()
            && o.stdout.is_empty()
            && o.stderr == b"pluginctl: record: capture failed\n"
    );
    ensure!(parent.read_dir()?.next().is_none());
    Ok(())
}

#[test]
fn scenario_config_check_recipe_validates_the_merged_map_without_credentials() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let repo = tmp.path();
    setup_merchant(repo)?;
    let manifest_path = repo.join(ROLE).join("manifest.json");
    let mut manifest: Value = serde_json::from_slice(&fs::read(&manifest_path)?)?;
    manifest["config"]["create_mode"] =
        json!({"type":"enum","values":["precreate","page_pay"],"required":true});
    fs::write(manifest_path, serde_json::to_vec(&manifest)?)?;
    let path = repo.join(RECIPE);
    let mut recipe: Value = serde_json::from_slice(&fs::read(&path)?)?;
    recipe["config"] = json!({"create_mode":"precreate"});
    recipe["public_identities"] =
        json!({"pid":{"expected":"merchant-public-207","config":"merchant"}});
    let check = |r: &Value| -> Result<Output> {
        fs::write(&path, serde_json::to_vec(r)?)?;
        ctl(
            repo,
            &[
                "record",
                "--plugin",
                ROLE,
                "--recipe",
                RECIPE,
                "--check-recipe",
            ],
            "",
        )
    };
    let mut failures = Vec::new();
    for (case, overrides, accepted) in [
        ("override", json!({"create_mode":"page_pay"}), true),
        ("inherit required key", json!({}), true),
        ("undeclared key", json!({"other":"page_pay"}), false),
        (
            "bound identity",
            json!({"merchant":"another-merchant"}),
            false,
        ),
        (
            "same bound identity",
            json!({"merchant":"merchant-public-207"}),
            false,
        ),
        ("invalid enum", json!({"create_mode":"other"}), false),
        ("key removal", json!({"create_mode":null}), false),
        ("non-string value", json!({"create_mode":1}), false),
        ("non-object config", json!([]), false),
    ] {
        recipe["scenarios"][1]["config"] = overrides;
        let output = check(&recipe)?;
        if output.status.success() != accepted
            || (!accepted && output.stderr != b"pluginctl: record: invalid recipe\n")
        {
            failures.push(case);
        }
    }
    recipe["scenarios"][1]["config"] = json!({"create_mode":"page_pay"});
    recipe["config"] = json!({});
    if check(&recipe)?.status.success() {
        failures.push("missing required key in another scenario");
    }
    for scenario in recipe["scenarios"].as_array_mut().unwrap() {
        scenario["config"] = json!({"create_mode":"page_pay"});
    }
    if !check(&recipe)?.status.success() {
        failures.push("required key supplied in every scenario");
    }
    ensure!(
        failures.is_empty(),
        "unexpected recipe-check results for {failures:?}"
    );
    Ok(())
}

#[test]
fn scenario_config_drives_each_operation_and_replays_offline() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let repo = tmp.path();
    setup_merchant(repo)?;
    let manifest_path = repo.join(ROLE).join("manifest.json");
    let mut manifest: Value = serde_json::from_slice(&fs::read(&manifest_path)?)?;
    manifest["config"]["base"] = json!({"type":"base_url","required":true});
    manifest["config"]["region"] = json!({"type":"string","max":12,"required":true});
    manifest["endpoints"]["api"] =
        json!({"config":"base","hosts":["api.example.com","page.example.com"]});
    fs::write(manifest_path, serde_json::to_vec(&manifest)?)?;
    build_trade(repo)?;

    let path = repo.join(RECIPE);
    let mut recipe: Value = serde_json::from_slice(&fs::read(&path)?)?;
    let default_base = "https://api.example.com";
    let scenario_base = "https://page.example.com";
    let merchant = "merchant-public-207";
    recipe["config"] = json!({"base":default_base,"region":"test"});
    recipe["public_identities"] = json!({"pid":{"expected":merchant,"config":"merchant"}});
    let scenario = &mut recipe["scenarios"][0];
    scenario["config"] = json!({"base":scenario_base});
    let actions = scenario["actions"].as_array_mut().unwrap();
    actions.push(actions[1].clone());
    // The peer watches the output directory until it receives this last order.
    let scenarios = recipe["scenarios"].as_array_mut().unwrap();
    let mut rejected = scenarios.remove(1);
    rejected["actions"][1]["input"]["order_id"] = "last-order".into();
    scenarios.push(rejected);
    fs::write(path, serde_json::to_vec(&recipe)?)?;

    let parent = repo.join("published");
    fs::create_dir(&parent)?;
    let mut peer = Peer::start(parent.clone(), false)?;
    let output = record_command(repo, &peer).output()?;
    ensure!(
        output.status.success(),
        "record failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    peer.close()?;
    let fixtures = parent.join("set");
    for (case, base) in [
        ("driver_0_1", scenario_base),
        ("success", scenario_base),
        ("rejected", default_base),
        ("timeout", default_base),
        ("signature_error", default_base),
        ("amount_mismatch", default_base),
    ] {
        let fixture: Value = serde_json::from_slice(&fs::read(
            fixtures.join(format!("query_payment_{case}.json")),
        )?)?;
        ensure!(
            fixture["config"] == json!({"base":base,"region":"test","merchant":merchant}),
            "fixture config for {case}"
        );
        ensure!(
            fixture["exchanges"][0]["request"]["url"] == format!("{base}/lookup"),
            "live config for {case}"
        );
    }
    let package = "dist/build/demo_pay";
    let destination = repo.join(package).join("fixtures");
    fs::remove_dir_all(&destination)?;
    fs::rename(fixtures, destination)?;
    let replay = ctl(
        repo,
        &["replay", "--dir", package, "--out", "report.json"],
        "",
    )?;
    ensure!(replay.status.success());
    let report: Value = serde_json::from_slice(&fs::read(repo.join("report.json"))?)?;
    ensure!(report["passed"] == true);
    Ok(())
}

#[test]
fn scenario_config_refuses_protected_values_before_any_action() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let repo = tmp.path();
    setup_merchant(repo)?;
    build_trade(repo)?;
    let path = repo.join(RECIPE);
    let mut recipe: Value = serde_json::from_slice(&fs::read(&path)?)?;
    let parent = repo.join("published");
    fs::create_dir(&parent)?;
    let mut peer = Peer::start(parent.clone(), false)?;
    let initial = parent.metadata()?.modified()?;
    for value in [
        peer.values[0].clone(),
        format!("prefix-{}-suffix", peer.values[2]),
    ] {
        recipe["scenarios"][1]["config"] = json!({"merchant":value});
        fs::write(&path, serde_json::to_vec(&recipe)?)?;
        let before = peer.requests.load(Ordering::Relaxed);
        let output = record_command(repo, &peer).output()?;
        ensure!(!output.status.success() && output.stdout.is_empty());
        ensure!(
            output.stderr == b"pluginctl: record: capture failed\n",
            "expected fixed capture error"
        );
        ensure!(
            peer.requests.load(Ordering::Relaxed) == before + 1,
            "expected only credential acquisition"
        );
        ensure!(parent.metadata()?.modified()? == initial && parent.read_dir()?.next().is_none());
    }
    peer.close()
}

#[test]
fn config_refuses_embedded_scanner_spellings_at_both_levels() -> Result<()> {
    use base64::prelude::*;
    let tmp = tempfile::tempdir()?;
    let repo = tmp.path();
    setup_merchant(repo)?;
    build_trade(repo)?;
    let path = repo.join(RECIPE);
    let original: Value = serde_json::from_slice(&fs::read(&path)?)?;
    let parent = repo.join("published");
    fs::create_dir(&parent)?;
    let protected = key()[..16].to_owned();
    let spellings = [
        ("hex", plugin_host::package::hex(protected.as_bytes())),
        ("base64", BASE64_STANDARD.encode(&protected)),
        (
            "percent",
            protected.bytes().map(|b| format!("%{b:02x}")).collect(),
        ),
    ];
    let mut peer = Peer::with_reply(parent.clone(), false, move |reply| {
        reply["sibling"]["read_token"] = json!(protected);
    })?;
    for pointer in ["/config", "/scenarios/1/config"] {
        for (name, spelling) in &spellings {
            let mut recipe = original.clone();
            let config = json!({"merchant":format!("before-{spelling}-after")});
            if pointer == "/config" {
                recipe["config"] = config;
            } else {
                recipe["scenarios"][1]["config"] = config;
            }
            fs::write(&path, serde_json::to_vec(&recipe)?)?;
            let before = peer.requests.load(Ordering::Relaxed);
            let o = record_command(repo, &peer).output()?;
            ensure!(
                !o.status.success()
                    && o.stderr == b"pluginctl: record: capture failed\n"
                    && o.stdout.is_empty()
                    && peer.requests.load(Ordering::Relaxed) == before + 1
                    && parent.read_dir()?.next().is_none(),
                "{pointer} accepted {name} or failed at the wrong stage"
            );
        }
    }
    peer.close()
}

#[test]
fn algorithm_labels_must_be_fixed_literals_in_form_query_and_json() -> Result<()> {
    use base64::prelude::*;
    let tmp = tempfile::tempdir()?;
    let repo = tmp.path();
    setup(repo)?;
    let path = repo.join(RECIPE);
    let original: Value = serde_json::from_slice(&fs::read(&path)?)?;
    let mut failures = Vec::new();
    for location in ["form", "query", "json"] {
        for (name, value, slot, accepted) in [
            ("sign_type", "RSA", false, true),
            ("SIGN_METHOD", "RSA2", false, true),
            ("SIGN-METHOD", "RSA2", false, true),
            ("sign_alg", "RSA", false, true),
            (
                "sign_algorithm",
                "123456789012345-12345678901234-X",
                false,
                true,
            ),
            (
                "sign_type",
                "123456789012345-12345678901234-XY",
                false,
                false,
            ),
            ("sign_type", "", false, false),
            ("sign_type", "RSA\n", false, false),
            ("sign_type", "{{identity:pid}}", false, false),
            ("sign_type", "marker", true, false),
            ("sign", "RSA", false, false),
            ("signature", "RSA", false, false),
            ("sign", "marker", true, true),
            ("sign_type", "test-buyer", false, false),
        ] {
            let mut recipe = original.clone();
            let query = location == "query";
            let json_body = location == "json";
            let literal = if slot {
                if json_body {
                    "{{slot:0:json}}"
                } else {
                    "{{slot:0:query}}"
                }
            } else {
                value
            };
            let (bytes, at) = if json_body {
                (
                    serde_json::to_vec(&json!({name:literal}))?,
                    json!({"json":format!("/{name}")}),
                )
            } else {
                (
                    format!("{name}={literal}").into_bytes(),
                    json!({"form":name,"query":query}),
                )
            };
            let mut wire = if query {
                json!({"method":"GET","path_suffix":"test","raw_query":"","headers":{},"body":""})
            } else {
                json!({"status":403,"headers":{},"body":""})
            };
            wire[if query { "raw_query" } else { "body" }] = json!(BASE64_STANDARD.encode(bytes));
            let shape = if slot {
                json!({"wire":wire,"slots":[{"at":at,"op":"digest","encoding":"hex","algorithm":"sha256","parts_from":[{"literal":"eA=="}]}]})
            } else if value == "test-buyer" {
                json!({"wire":wire,"buyer_fields":[{"at":at,"generator":"text"}]})
            } else {
                wire
            };
            if query {
                recipe["scenarios"][1]["actions"].as_array_mut().unwrap().insert(0,
                    json!({"wait_callback":{"path":"/callback/test","shape":shape,"ack":{"status":200,"body":"ok"}}}));
            } else {
                recipe["scenarios"][1]["actions"][1]["response_shape"] = shape;
            }
            let o = check_recipe(repo, &recipe)?;
            if o.status.success() != accepted {
                failures.push(format!("{location}/{name}/{value}"));
            }
        }
    }
    let mut nested = original;
    nested["scenarios"][1]["actions"][1]["response_shape"] = json!({
        "wire":{"status":403,"headers":{},"body":BASE64_STANDARD.encode(r#"sign_type={"v":"test-buyer"}"#)},
        "buyer_fields":[{"at":{"form":"sign_type","json":"/v"},"generator":"text"}]
    });
    if check_recipe(repo, &nested)?.status.success() {
        failures.push("buyer substitution inside a form label".into());
    }
    ensure!(
        failures.is_empty(),
        "unexpected label decisions: {failures:?}"
    );
    Ok(())
}

#[test]
fn algorithm_labels_refuse_signature_sized_runs() -> Result<()> {
    use base64::prelude::*;
    let tmp = tempfile::tempdir()?;
    let repo = tmp.path();
    setup(repo)?;
    let mut recipe: Value = serde_json::from_slice(&fs::read(repo.join(RECIPE))?)?;
    let mut failures = Vec::new();
    for (name, literal, accepted) in [
        ("sign_type", "RSA", true),
        ("sign_type", "RSA2", true),
        ("sign_type", "MD5", true),
        ("sign_type", "HMAC-SHA256", true),
        ("sign_type", "SHA256withRSA", true),
        ("signature_method", "WECHATPAY2-SHA256-RSA2048", true),
        ("sign_type", "123456789012345", true),
        ("sign_type", "12345678_12345678.1234 5678", true),
        ("sign_type", "RSA-1234567890123456", false),
        ("sign_type", "0123456789abcdef0123456789abcdef", false),
        (
            "signature_method",
            "0123456789abcdef0123456789abcdef",
            false,
        ),
        ("encrypted_alg", "QUJD+EVG/0hJSktMTU5PUA==", false),
        ("sign_type", "1234567+89/0123=", false),
        ("sign_type", "12345678:12345678", false),
    ] {
        recipe["scenarios"][1]["actions"][1]["response_shape"]["body"] =
            json!(BASE64_STANDARD.encode(serde_json::to_vec(&json!({name:literal}))?));
        let o = check_recipe(repo, &recipe)?;
        if o.status.success() != accepted
            || (!accepted && o.stderr != b"pluginctl: record: unresolved slot\n")
        {
            failures.push((name, literal));
        }
    }
    ensure!(
        failures.is_empty(),
        "unexpected label decisions: {failures:?}"
    );
    Ok(())
}

#[test]
fn algorithm_label_wire_drift_and_protected_literals_refuse_publication() -> Result<()> {
    use base64::prelude::*;
    let tmp = tempfile::tempdir()?;
    let repo = tmp.path();
    setup(repo)?;
    build_trade(repo)?;
    let parent = repo.join("published");
    fs::create_dir(&parent)?;
    let protected = format!("{}-{}", &key()[..7], &key()[..8]);
    let secret = protected.clone();
    let mut peer = Peer::with_reply(parent.clone(), false, move |reply| {
        reply["sibling"]["secret"] = json!(secret);
    })?;
    let path = repo.join(RECIPE);
    let mut recipe: Value = serde_json::from_slice(&fs::read(&path)?)?;
    for (label, error) in [
        ("RSA", "unresolved slot"),
        (protected.as_str(), "capture failed"),
    ] {
        recipe["scenarios"][1]["actions"][1]["response_shape"]["body"] =
            json!(BASE64_STANDARD.encode(format!("sign_type={label}")));
        let check = check_recipe(repo, &recipe)?;
        ensure!(check.status.success(), "reviewed literal refused offline");
        *peer.reflection.lock().unwrap() = Some(Reflection::Body(b"sign_type=RSA2".to_vec()));
        let o = record_command(repo, &peer).output()?;
        ensure!(
            !o.status.success()
                && o.stderr == format!("pluginctl: record: {error}\n").as_bytes()
                && o.stdout.is_empty()
                && parent.read_dir()?.next().is_none(),
            "wrong rejection stage"
        );
    }
    peer.close()
}

#[test]
fn wechat_signature_type_requires_an_exact_reviewed_header() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let repo = tmp.path();
    setup(repo)?;
    let mut recipe: Value = serde_json::from_slice(&fs::read(repo.join(RECIPE))?)?;
    let literal = "WECHATPAY2-SHA256-RSA2048";
    for (name, accepted) in [
        ("wechatpay-signature", false),
        ("wechatpay-signature-method", true),
        ("wechatpay-signature-alg", true),
        ("wechatpay-signature-algorithm", true),
        ("wechatpay-signature-type", true),
    ] {
        recipe["scenarios"][1]["actions"][1]["response_shape"]["headers"] = json!({name:[literal]});
        ensure!(
            check_recipe(repo, &recipe)?.status.success() == accepted,
            "header rule for {name}"
        );
    }
    build_trade(repo)?;
    let parent = repo.join("published");
    fs::create_dir(&parent)?;
    let mut peer = Peer::start(parent, false)?;
    *peer.reflection.lock().unwrap() = Some(Reflection::NamedHeader(
        "Wechatpay-Signature-Type".into(),
        "OTHER".into(),
    ));
    let o = record_command(repo, &peer).output()?;
    ensure!(!o.status.success() && o.stderr == b"pluginctl: record: unresolved slot\n");
    *peer.reflection.lock().unwrap() = Some(Reflection::NamedHeader(
        "Wechatpay-Signature-Type".into(),
        literal.into(),
    ));
    ensure!(
        record_command_to(repo, &peer, "verified")
            .output()?
            .status
            .success()
    );
    let recorded: Value = serde_json::from_slice(&fs::read(
        repo.join("verified/query_payment_rejected.json"),
    )?)?;
    ensure!(
        recorded["exchanges"][0]["response"]["headers"]["wechatpay-signature-type"]
            == json!([literal])
    );
    peer.close()
}
