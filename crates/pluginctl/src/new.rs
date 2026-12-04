use anyhow::{Context, Result, ensure};
use base64::prelude::*;
use plugin_host::package::{file, safe_path};
use plugin_package::json::{canonical, object};
use rustix::fs::{CWD, FlockOperation, RenameFlags, flock, renameat_with};
use serde_json::{Value, json};
use std::{fs, os::unix::fs::PermissionsExt, path::Path, process::Command};

pub(super) fn codes(family: &str) -> Result<(String, String)> {
    let trade = family.replace('-', "_");
    let verify = format!("{trade}_verify");
    ensure!(
        (2..=32).contains(&trade.len())
            && verify.len() <= 32
            && family.as_bytes()[0].is_ascii_lowercase()
            && family.split('-').all(|s| !s.is_empty()
                && s.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())),
        "invalid family name"
    );
    Ok((trade, verify))
}

fn sample(case: &str, token: &str) -> Value {
    let b64 = |s: &str| BASE64_STANDARD.encode(s);
    let money = json!({"amount":"73","currency":"USD"});
    let time = "2026-01-01T00:00:00Z";
    let request = json!({"method":"POST","url":"https://api.example.com/lookup",
        "headers":{"Authorization":[format!("Bearer {{{{secret:{token}}}}}")]}, "body":b64("order-id")});
    let mut exchange = json!({"request":request});
    let mut expected = json!({"requests":1,"responses":1});
    let status = match case {
        "rejected" => 403,
        "signature_error" => 401,
        _ => 200,
    };
    if case == "timeout" {
        exchange["error"] = "no_response".into();
        expected["responses"] = 0.into();
    } else {
        let body = match case {
            "success" => "order-id|73|USD|txn",
            "amount_mismatch" => "order-id|74|USD|txn",
            // Authenticated semantic control: a lookup without the order number.
            "missing_order_id" => "|73|USD|txn",
            _ => "",
        };
        exchange["response"] = json!({"status":status,"headers":{},"body":b64(body)});
    }
    expected["category"] = match case {
        "success" => "completed",
        "rejected" => "rejected",
        _ => "unknown",
    }
    .into();
    match case {
        "success" => {
            expected["result"] = json!({"payment":{"order_id":"order-id","money":money,
            "upstream_id":"txn","status":"pending","binding":"order-id","references":[],"facts":[],"movements":[]}})
        }
        "signature_error" => {
            expected["code"] = "upstream_unknown".into();
            expected["diagnostic"] = "signature_error".into();
        }
        "amount_mismatch" => expected["code"] = "amount_mismatch".into(),
        "missing_order_id" => {
            expected["code"] = "upstream_unknown".into();
            expected["diagnostic"] = "invalid_response".into();
        }
        "timeout" => expected["code"] = "transport_response".into(),
        "rejected" => expected["code"] = "declined".into(),
        _ => unreachable!(),
    }
    json!({"name":format!("query_payment/{case}"),"source":"synthetic","operation":"query_payment",
        "time":time,"random_seed":BASE64_STANDARD.encode([1;32]),"config":{},"signatures":[],
        "input":{"order_id":"order-id","money":money,"created_at":time,"references":[],"facts":[]},
        "exchanges":[exchange],"expected":expected})
}

pub fn create(root: &Path, family: &str) -> Result<()> {
    let (trade, verify) = codes(family)?;
    let root = root.canonicalize()?;
    let plugins = root.join("plugins");
    safe_path(&root, &plugins)?;
    fs::create_dir_all(&plugins)?;
    let lock = fs::File::open(&plugins)?;
    flock(&lock, FlockOperation::LockExclusive)?;
    ensure!(!plugins.join(family).try_exists()?, "family exists");
    for entry in fs::read_dir(&plugins)? {
        let entry = entry?;
        ensure!(entry.file_type()?.is_dir(), "unexpected family entry");
        let existing = entry
            .file_name()
            .into_string()
            .map_err(|_| anyhow::anyhow!("invalid family name"))?;
        let (t, v) = codes(&existing)?;
        for code in [t, v] {
            ensure!(code != trade && code != verify, "family code collision");
        }
        for role in ["trade", "verify"] {
            let path = entry.path().join(role).join("manifest.json");
            let other = object(&file(&root, &path, 65536)?)?;
            ensure!(
                other["code"] != trade && other["code"] != verify,
                "family code collision"
            );
        }
    }
    let tmp = tempfile::tempdir_in(&plugins)?;
    let stage = tmp.path();
    let write = |p: &str, bytes: &[u8]| -> Result<()> {
        let dest = stage.join(p);
        fs::create_dir_all(dest.parent().unwrap())?;
        fs::write(dest, bytes)?;
        Ok(())
    };
    macro_rules! template {
        ($name:literal) => {
            include_str!(concat!("../templates/payment/", $name))
        };
    }
    write("Cargo.toml", template!("Cargo.toml").as_bytes())?;
    write(
        ".cargo/config.toml",
        include_bytes!("../../../sdk/rust/.cargo/config.toml"),
    )?;
    write(
        "protocol/Cargo.toml",
        template!("protocol.toml")
            .replace("@family@", family)
            .as_bytes(),
    )?;
    write("protocol/src/lib.rs", template!("protocol.rs").as_bytes())?;
    write("record/README.md", template!("record.md").as_bytes())?;
    write(
        "ci/check.sh",
        template!("check.sh").replace("@family@", family).as_bytes(),
    )?;
    fs::set_permissions(stage.join("ci/check.sh"), fs::Permissions::from_mode(0o755))?;
    let pins = object(include_bytes!("../../../build-config.json"))?;
    write(
        "dependencies.json",
        &canonical(&json!({"wit-bindgen":pins["registry_crates"]["wit-bindgen"]})),
    )?;
    let deny = include_str!("../../../sdk/rust/deny.toml").replace(
        "allow = [\"wit-bindgen@",
        "allow = [\"kaivo-upstream-sdk@=0.1.0\", \"wit-bindgen@",
    );
    write("deny.toml", deny.as_bytes())?;
    write(
        "supply-chain/config.toml",
        template!("supply-chain/config.toml").as_bytes(),
    )?;
    write(
        "supply-chain/imports.lock",
        template!("supply-chain/imports.lock").as_bytes(),
    )?;
    write(
        "supply-chain/audits.toml",
        template!("supply-chain/audits.toml").as_bytes(),
    )?;
    for (role, kind, code) in [
        ("trade", "payment", trade),
        ("verify", "verification", verify),
    ] {
        let token = format!("{role}_token");
        write(
            &format!("{role}/Cargo.toml"),
            template!("role.toml")
                .replace("@family@", family)
                .replace("@role@", role)
                .as_bytes(),
        )?;
        write(
            &format!("{role}/src/lib.rs"),
            template!("role.rs").replace("@token@", &token).as_bytes(),
        )?;
        let m = json!({"type":kind,"code":code,"version":"0.1.0","abi_version":4,"abi_rc":plugin_package::ABI_RC,
            "operations":["query_payment"],"requires":["http.secret-header@1"],"endpoints":{"api":{"fixed":"https://api.example.com"}},
            "credentials":{(token.clone()):"shared"},"secret_placements":[{"in":"header","name":"authorization","credential":token}],
            "config":{},"attributes":{},"payment_methods":[],"currencies":{"USD":2},"instructions":[],"resource_class":"standard","critical":[]});
        write(&format!("{role}/manifest.json"), &canonical(&m))?;
        let mut scenarios = Vec::new();
        for case in [
            "success",
            "rejected",
            "timeout",
            "signature_error",
            "amount_mismatch",
            "missing_order_id",
        ] {
            let fixture = sample(case, &token);
            let shape = fixture["exchanges"][0].get("response");
            let mut run = json!({"run":"query_payment","input":fixture["input"],"expect":fixture["expected"]});
            if let Some(shape) = shape {
                run["response_shape"] = shape.clone();
            }
            scenarios.push(
                json!({"name":fixture["name"],"clock":fixture["time"],"actions":[
                {"control":{"method":"PUT","path":format!("/__test/scenarios/{family}/order-id"),
                "json":{"case":case}}},run]}),
            );
            write(
                &format!("{role}/fixtures/query_payment_{case}.json"),
                &canonical(&sample(case, &token)),
            )?;
        }
        // The synthetic lookup carries neither a status nor a payee: it cannot express a closed
        // payment, and the merchant's own bearer token binds each response to the merchant.
        let mut sidecar = json!({"schema":"kaivo.plugin.declarations.v1",
            "query":{"statuses":["pending"],"payee_on_wire":false,
                "evidence":"The synthetic lookup response carries no payment status and no payee. The starter reports every match as pending. Each merchant account has its own shared bearer token, sent in the Authorization header, which binds the response to that merchant."}});
        if role == "verify" {
            sidecar["routes"] = json!([{"endpoint":"api","method":"POST","path":"/lookup","credential":token,"use":"placement","authority":"read_only"}]);
            sidecar["credential_authority"] = json!([{"credential":token,"scope":"read_only","evidence":"Synthetic starter lookup credential"}]);
        }
        write(&format!("{role}/conformance.json"), &canonical(&sidecar))?;
        let recipe = json!({"version":1,"role":role,"account":family,"endpoints":{"api":"sim"},
            "credentials":{(token):{"sim":if role=="verify" {"read_token"} else {"trade_token"}}},
            "scenarios":scenarios});
        write(&format!("record/{role}.json"), &canonical(&recipe))?;
    }
    for parent in stage.ancestors().skip(1) {
        for name in [".cargo/config", ".cargo/config.toml"] {
            ensure!(
                fs::symlink_metadata(parent.join(name)).is_err(),
                "ambient Cargo configuration"
            );
        }
    }
    let pin = pins["rust_version"].as_str().unwrap();
    let bin =
        super::build::checked(Command::new("rustup").args(["which", "--toolchain", pin, "cargo"]))?
            .stdout;
    let cargo = Path::new(std::str::from_utf8(&bin)?.trim());
    let home = tempfile::tempdir_in(stage)?;
    let path = std::env::join_paths(
        std::iter::once(cargo.parent().context("cargo directory")?)
            .chain([Path::new("/usr/bin"), Path::new("/bin")]),
    )?;
    super::build::checked(
        Command::new(cargo)
            .current_dir(stage)
            .env_clear()
            .env("CARGO_HOME", home.path())
            .env("HOME", home.path())
            .env("PATH", path)
            .args(["generate-lockfile", "--offline"]),
    )?;
    home.close()?;
    renameat_with(
        CWD,
        stage,
        CWD,
        plugins.join(family),
        RenameFlags::NOREPLACE,
    )?;
    Ok(())
}
