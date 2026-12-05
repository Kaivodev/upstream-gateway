use anyhow::{Result, ensure};
use ring::hmac;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::{TcpListener, TcpStream},
    path::{Path, PathBuf},
    process::{Command, Output},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread,
    time::Duration,
};

fn copy(src: &Path, dst: &Path) -> Result<()> {
    if src.is_dir() {
        fs::create_dir_all(dst)?;
        for e in fs::read_dir(src)? {
            let e = e?;
            if e.file_name() != "target" {
                copy(&e.path(), &dst.join(e.file_name()))?;
            }
        }
    } else {
        fs::copy(src, dst)?;
    }
    Ok(())
}
fn ctl(repo: &Path, args: &[&str], token: &str) -> Result<Output> {
    Ok(command(repo, args, token).output()?)
}
fn command(repo: &Path, args: &[&str], token: &str) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_pluginctl"));
    cmd.current_dir(repo)
        .args(args)
        .env("UPSTREAM_SIM_CONTROL_TOKEN", token)
        .env("http_proxy", "http://127.0.0.1:1")
        .env("HTTPS_PROXY", "http://127.0.0.1:1")
        .env("HTTP_PROXY", "http://127.0.0.1:1")
        .env("ALL_PROXY", "http://127.0.0.1:1")
        .env("NO_PROXY", "")
        .env("no_proxy", "")
        .env("CARGO_NET_OFFLINE", "true");
    cmd
}
fn check_recipe(repo: &Path, recipe: &Value) -> Result<Output> {
    fs::write(repo.join(RECIPE), serde_json::to_vec(recipe)?)?;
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
}

fn documented_shape(index: usize) -> Result<Value> {
    let doc = include_str!("../templates/payment/record.md");
    let block = doc
        .split("```json\n")
        .nth(index + 1)
        .unwrap()
        .split("```")
        .next()
        .unwrap();
    Ok(serde_json::from_str(block)?)
}
fn setup(repo: &Path) -> Result<()> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    for p in [
        "sdk/rust",
        "third_party/cargo",
        "wit/v4",
        "guest/supply-chain",
        "rust-toolchain.toml",
        "build-config.json",
        ".gitignore",
        "scripts/generate-v4-sdk.sh",
        "scripts/build-v4.py",
    ] {
        let dest = repo.join(p);
        fs::create_dir_all(dest.parent().unwrap())?;
        copy(&root.join(p), &dest)?;
    }
    ensure!(
        Command::new("git")
            .current_dir(repo)
            .args(["init", "-q"])
            .status()?
            .success()
    );
    ensure!(
        ctl(
            repo,
            &["new", "--family", "demo-pay", "--type", "payment"],
            ""
        )?
        .status
        .success()
    );
    Ok(())
}
const ROLE: &str = "plugins/demo-pay/trade";
const RECIPE: &str = "plugins/demo-pay/record/trade.json";
#[test]
fn recipe_validation_needs_only_source_and_confines_paths() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let repo = tmp.path();
    setup(repo)?;
    let path = repo.join(RECIPE);
    let valid = fs::read(&path)?;
    let check = |p: &str| {
        ctl(
            repo,
            &["record", "--plugin", ROLE, "--recipe", p, "--check-recipe"],
            "",
        )
    };
    ensure!(check(RECIPE)?.status.success());
    let trap = TcpListener::bind(("127.0.0.1", 0))?;
    trap.set_nonblocking(true)?;
    let origin = format!("http://{}", trap.local_addr()?);
    ensure!(
        ctl(
            repo,
            &[
                "record",
                "--plugin",
                ROLE,
                "--recipe",
                RECIPE,
                "--check-recipe",
                "--sim",
                &origin,
                "--out",
                "unused"
            ],
            ""
        )?
        .status
        .success()
    );
    ensure!(trap.accept().is_err() && !repo.join("unused").exists());

    for variant in [
        "unknown",
        "duplicate",
        "escape",
        "control",
        "source",
        "missing",
        "slot",
        "signature",
        "ciphertext",
        "duplicate_envelope",
        "classification",
        "positional",
    ] {
        let mut v: Value = serde_json::from_slice(&valid)?;
        match variant {
            "signature" => {
                v["scenarios"][0]["actions"][1]["response_shape"]["headers"]["x-upstream-signature"] =
                    json!(["synthetic-placeholder"])
            }
            "duplicate_envelope" => {
                use base64::prelude::*;
                v["scenarios"][0]["actions"][1]["response_shape"]["body"] = BASE64_STANDARD
                    .encode(br#"{"r":{"ciphertext":"synthetic-placeholder"},"r":{}}"#)
                    .into();
            }
            "ciphertext" => {
                use base64::prelude::*;
                v["scenarios"][0]["actions"][1]["response_shape"]["body"] = BASE64_STANDARD
                    .encode(br#"{"resource":{"ciphertext":"synthetic-placeholder"}}"#)
                    .into();
            }
            "classification" => {
                v["scenarios"][0]["actions"][1]["expect"]["category"] = "rejected".into()
            }
            "positional" => {
                v["scenarios"][0]["actions"][0]["control"] =
                    json!(["PUT", "/__test/scenarios/demo-pay", {}])
            }
            "unknown" => v["unexpected"] = true.into(),
            "escape" => v["shapes"] = json!({"foreign":"../trade/manifest.json"}),
            "control" => v["scenarios"][0]["actions"][0]["control"]["path"] = "/lookup".into(),
            "source" => v["credentials"]["trade_token"] = json!({"value":"private"}),
            // Drop a required case; the trailing semantic control is an optional extra.
            "missing" => v["scenarios"]
                .as_array_mut()
                .unwrap()
                .retain(|s| s["name"] != "query_payment/amount_mismatch"),
            "slot" => v["scenarios"][0]["slots"] = json!([{"op":"hmac"}]),
            _ => (),
        }
        let mut data = serde_json::to_vec(&v)?;
        if variant == "duplicate" {
            data.splice(1..1, br#""version":1,"#.iter().copied());
        }
        fs::write(&path, data)?;
        let output = check(RECIPE)?;
        ensure!(!output.status.success(), "{variant} accepted");
        if matches!(
            variant,
            "slot" | "signature" | "ciphertext" | "duplicate_envelope"
        ) {
            ensure!(output.stderr == b"pluginctl: record: unresolved slot\n");
        }
    }
    let mut recipe: Value = serde_json::from_slice(&valid)?;
    let run = &mut recipe["scenarios"][0]["actions"][1];
    let mut wire = run["response_shape"].take();
    wire["headers"]["x-signature"] = json!(["{{slot:0}}"]);
    run["response_shape"] = "signed".into();
    recipe["shapes"] = json!({"signed":"signed.json"});
    fs::write(&path, serde_json::to_vec(&recipe)?)?;
    let file = path.parent().unwrap().join("signed.json");
    let mut plan = json!({"wire":wire,"slots":[{"at":{"header":"x-signature"},"op":"digest","algorithm":"sha256","encoding":"hex","parts_from":[{"body":true}]}]});
    fs::write(&file, serde_json::to_vec(&plan)?)?;
    ensure!(check(RECIPE)?.status.success());
    plan["slots"][0]["defect"] = "wrong-message".into();
    fs::write(&file, serde_json::to_vec(&plan)?)?;
    ensure!(
        !check(RECIPE)?.status.success(),
        "positive case accepted a defect declaration"
    );
    plan["slots"][0]["defect"] = Value::Null;
    fs::write(&file, serde_json::to_vec(&plan)?)?;
    ensure!(
        !check(RECIPE)?.status.success(),
        "referenced shape accepted explicit null"
    );
    fs::write(repo.join("outside.json"), &valid)?;
    ensure!(!check("outside.json")?.status.success());
    fs::remove_file(&path)?;
    std::os::unix::fs::symlink(repo.join("outside.json"), &path)?;
    ensure!(!check(RECIPE)?.status.success());
    Ok(())
}

fn key() -> String {
    let mut bytes = [0; 24];
    getrandom::fill(&mut bytes).unwrap();
    plugin_host::package::hex(&bytes)
}
#[derive(Clone)]
enum Reflection {
    Signed(Vec<u8>, String),
    Rotated(Arc<rsa::PrivateKey>, String),
    Serial(String),
    Repeated(String, String),
    Redirect(String),
    Header(String),
    NamedHeader(String, String),
    Body(Vec<u8>),
    Late(String),
}
fn decode(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}
fn mac(key: &str, body: &[u8]) -> Vec<u8> {
    hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, &decode(key)), body)
        .as_ref()
        .to_vec()
}
struct Peer {
    origin: String,
    token: String,
    values: Vec<String>,
    reflection: Arc<Mutex<Option<Reflection>>>,
    late: Arc<AtomicBool>,
    cashier_seen: Arc<AtomicBool>,
    requests: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    worker: Option<thread::JoinHandle<Result<()>>>,
    watcher: Option<thread::JoinHandle<Result<()>>>,
}
impl Peer {
    fn start(parent: PathBuf, signed: bool) -> Result<Self> {
        Self::with_reply(parent, signed, |_| {})
    }
    fn with_reply(
        parent: PathBuf,
        signed: bool,
        customize: impl Fn(&mut Value) + Send + 'static,
    ) -> Result<Self> {
        let listener = TcpListener::bind(("127.0.0.1", 0))?;
        listener.set_nonblocking(true)?;
        let origin = format!("http://{}", listener.local_addr()?);
        let token = key();
        let values = vec![key(), key(), key(), key()];
        let reflection = Arc::new(Mutex::new(None::<Reflection>));
        let stop = Arc::new(AtomicBool::default());
        let (done, reflect, secret, keys) = (
            stop.clone(),
            reflection.clone(),
            token.clone(),
            values.clone(),
        );
        let late = Arc::new(AtomicBool::default());
        let reached = late.clone();
        let cashier_seen = Arc::new(AtomicBool::default());
        let cashier = cashier_seen.clone();
        let requests = Arc::new(AtomicUsize::new(0));
        let received = requests.clone();
        // Directory mtime detects a create/unlink pair between observations.
        // Opening the FIFO's write end succeeds only if a reader has opened it.
        let active = Arc::new(AtomicBool::new(true));
        let monitor = active.clone();
        let until = stop.clone();
        let path = parent.clone();
        let initial = parent.metadata()?.modified()?;
        let watcher = thread::spawn(move || -> Result<()> {
            let fifo = path.parent().unwrap().join(".local/secrets");
            let mut saw_reader = false;
            while !until.load(Ordering::Acquire) {
                if rustix::fs::open(
                    &fifo,
                    rustix::fs::OFlags::WRONLY | rustix::fs::OFlags::NONBLOCK,
                    rustix::fs::Mode::empty(),
                )
                .is_ok()
                {
                    saw_reader = true;
                }
                let changed = path.metadata()?.modified()? != initial;
                ensure!(
                    !monitor.load(Ordering::Acquire) || !changed,
                    "output parent changed during live capture"
                );
                thread::sleep(Duration::from_millis(1));
            }
            ensure!(!saw_reader, "recorder opened the FIFO");
            Ok(())
        });
        let worker = thread::spawn(move || -> Result<()> {
            let mut case = String::new();
            let mut listener = Some(listener);
            while !done.load(Ordering::Acquire) {
                let (mut stream, _) = match listener.as_ref().unwrap().accept() {
                    Ok(s) => s,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(2));
                        continue;
                    }
                    Err(e) => return Err(e.into()),
                };
                stream.set_nonblocking(false)?;
                let (target, headers, body) = request(&stream)?;
                received.fetch_add(1, Ordering::Relaxed);
                let bearer = headers
                    .get("authorization")
                    .and_then(|s| s.strip_prefix("Bearer "))
                    .unwrap_or("");
                ensure!(fs::read_dir(&parent)?.next().is_none(), "early output");
                let (mut status, response) = if target == "/__test/credentials" && bearer == secret
                {
                    active.store(true, Ordering::Release);
                    let mut reply = json!({"demo-pay":{"pid":"merchant-public-207","trade_token":keys[0],"read_token":keys[1],"request_mac":keys[3]},"sibling":{"trade_token":keys[2]}});
                    if signed {
                        reply["sibling"]["control_echo"] = secret.clone().into();
                    }
                    customize(&mut reply);
                    (200, reply.to_string())
                } else if target.starts_with("/__test/scenarios/") && bearer == secret {
                    case = serde_json::from_slice::<Value>(&body)?["case"]
                        .as_str()
                        .unwrap()
                        .to_owned();
                    if case == "refuse" {
                        active.store(false, Ordering::Release);
                        drop(listener.take());
                    }
                    (200, "{}".into())
                } else if target == "/cashier-observed" {
                    ensure!(bearer.is_empty());
                    cashier.store(true, Ordering::Release);
                    (403, String::new())
                } else if target == "/lookup"
                    && bearer == keys[0]
                    && (body == b"order-id" || body == b"last-order")
                {
                    if signed {
                        ensure!(
                            headers.get("x-auth")
                                == Some(&plugin_host::package::hex(&mac(&keys[3], &body))),
                            "request signature"
                        );
                        let first = plugin_host::package::hex(&Sha256::digest(keys[0].as_bytes()));
                        ensure!(
                            headers.get("x-proof")
                                == Some(&plugin_host::package::hex(&Sha256::digest(
                                    first.as_bytes()
                                ))),
                            "placement"
                        );
                    }
                    if body == b"last-order" {
                        reached.store(true, Ordering::Release);
                        active.store(false, Ordering::Release);
                    }

                    match case.as_str() {
                        "timeout" => continue,
                        "truncated" => {
                            stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nx")?;
                            continue;
                        }
                        "redirect" => (302, String::new()),
                        "success" => (200, "order-id|73|USD|txn".into()),
                        "amount_mismatch" => (200, "order-id|74|USD|txn".into()),
                        "missing_order_id" => (200, "|73|USD|txn".into()),
                        "replay_fault" => (403, "{{slot:9}}".into()),
                        "rejected" => (403, String::new()),
                        "signature_error" => (401, String::new()),
                        _ => (500, String::new()),
                    }
                } else {
                    (403, String::new())
                };
                let mut response = response.into_bytes();
                let mut extra = String::new();
                if target == "/lookup" {
                    match &*reflect.lock().unwrap() {
                        Some(Reflection::Redirect(url)) if case == "rejected" => {
                            status = 302;
                            extra = format!("Location: {url}\r\n");
                        }
                        Some(Reflection::Serial(id)) if case == "rejected" => {
                            extra = format!("Wechatpay-Serial: {id}\r\n");
                        }
                        Some(Reflection::Repeated(a, b)) if case == "rejected" => {
                            extra = format!("X-Trace: {a}\r\nX-Trace: {b}\r\n");
                        }
                        Some(Reflection::Rotated(signer, buyer)) if case == "rejected" => {
                            use base64::prelude::*;
                            let node = format!(r#"{{ "buyer":"{buyer}", "order":"order-id" }}"#);
                            let sig = BASE64_STANDARD
                                .encode(signer.pkcs1v15_sign::<Sha256>(node.as_bytes())?);
                            response = format!(
                                "receipt={}&sign={}",
                                plugin_host::form::query_escape(node.as_bytes()),
                                plugin_host::form::query_escape(sig.as_bytes())
                            )
                            .into_bytes();
                        }
                        Some(Reflection::Signed(b, sig)) if case == "rejected" => {
                            response = b.clone();
                            extra = format!("X-Signature: {sig}\r\n");
                        }
                        Some(Reflection::NamedHeader(name, value)) if case == "rejected" => {
                            extra = format!("{name}: {value}\r\n");
                        }
                        Some(Reflection::Header(value)) => {
                            extra = format!("X-Ignored: {value}\r\n")
                        }
                        Some(Reflection::Body(b)) if case == "rejected" => response = b.clone(),
                        Some(Reflection::Late(value)) if case == "success" => {
                            extra = format!("X-Ignored: {value}\r\n")
                        }
                        _ => (),
                    }
                    if case == "signature_error"
                        && matches!(
                            &*reflect.lock().unwrap(),
                            Some(
                                Reflection::Signed(..)
                                    | Reflection::Rotated(..)
                                    | Reflection::Serial(_)
                            )
                        )
                    {
                        active.store(false, Ordering::Release);
                    }
                    if case == "redirect" {
                        extra = "Location: /__test/credentials\r\n".into();
                    }
                }
                write!(
                    stream,
                    "HTTP/1.1 {status} Test\r\nContent-Length: {}\r\n{extra}\r\n",
                    response.len()
                )?;
                stream.write_all(&response)?;
                if listener.is_none() {
                    break;
                }
            }
            Ok(())
        });
        Ok(Self {
            origin,
            token,
            values,
            reflection,
            cashier_seen,
            requests,
            late,
            stop,
            worker: Some(worker),
            watcher: Some(watcher),
        })
    }
    fn close(&mut self) -> Result<()> {
        self.stop.store(true, Ordering::Release);
        self.watcher.take().unwrap().join().unwrap()?;
        self.worker.take().unwrap().join().unwrap()
    }
}
impl Drop for Peer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(w) = self.watcher.take() {
            let _ = w.join();
        }
        if let Some(w) = self.worker.take() {
            let _ = w.join();
        }
    }
}
fn request(
    stream: &TcpStream,
) -> Result<(String, std::collections::BTreeMap<String, String>, Vec<u8>)> {
    stream.set_read_timeout(Some(Duration::from_secs(2)))?;
    let mut r = BufReader::new(stream);
    let mut line = String::new();
    r.read_line(&mut line)?;
    let path = line.split_whitespace().nth(1).unwrap_or("").to_owned();
    let mut len = 0;
    let mut headers = std::collections::BTreeMap::new();
    loop {
        line.clear();
        ensure!(r.read_line(&mut line)? > 0);
        if line == "\r\n" {
            break;
        }
        let (k, v) = line.split_once(':').unwrap();
        if k.eq_ignore_ascii_case("content-length") {
            len = v.trim().parse()?;
        }
        headers.insert(k.to_ascii_lowercase(), v.trim().into());
    }
    ensure!(len <= 65536);
    let mut body = vec![0; len];
    r.read_exact(&mut body)?;
    Ok((path, headers, body))
}
#[test]
fn capture_gate_and_two_offline_reports() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let repo = tmp.path();
    setup(repo)?;
    fs::create_dir_all(repo.join(".local"))?;
    ensure!(
        Command::new("mkfifo")
            .arg(repo.join(".local/secrets"))
            .status()?
            .success()
    );
    let build = ctl(
        repo,
        &[
            "build",
            "--plugin",
            ROLE,
            "--out",
            "dist/build/demo_pay",
            "--allow-uncommitted",
        ],
        "",
    )?;
    ensure!(build.status.success(), "build failed");
    let parent = repo.join("published");
    fs::create_dir(&parent)?;
    let mut peer = Peer::start(parent.clone(), false)?;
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
    let secrets: Vec<_> = peer.values.iter().chain([&peer.token]).cloned().collect();
    let clean = |o: &Output| {
        secrets.iter().all(|s| {
            [&o.stdout, &o.stderr]
                .iter()
                .all(|b| !String::from_utf8_lossy(b).contains(s))
        })
    };
    let touched = parent.metadata()?.modified()?;
    for secret in &secrets {
        *peer.reflection.lock().unwrap() = Some(Reflection::Header(secret.clone()));
        let o = ctl(repo, &args, &peer.token)?;
        ensure!(
            !o.status.success() && clean(&o) && parent.read_dir()?.next().is_none(),
            "canary gate"
        );
        if secret != &peer.values[0] {
            ensure!(
                String::from_utf8_lossy(&o.stderr).contains("scan failed"),
                "whole-set inventory missed credential"
            );
        }
        ensure!(
            parent.metadata()?.modified()? == touched,
            "output parent changed"
        );
    }
    *peer.reflection.lock().unwrap() = None;
    let recipe_path = repo.join(RECIPE);
    let original = fs::read(&recipe_path)?;
    let mut invalid: Value = serde_json::from_slice(&original)?;
    let rejected = &mut invalid["scenarios"][1]["actions"];
    rejected[0]["control"]["json"]["case"] = "replay_fault".into();
    rejected[1]["response_shape"]["body"] = "e3tzbG90Ojl9fQ==".into();
    fs::write(&recipe_path, serde_json::to_vec(&invalid)?)?;
    let failed = ctl(repo, &args, &peer.token)?;
    ensure!(
        clean(&failed)
            && String::from_utf8_lossy(&failed.stderr).contains("replay failed")
            && parent.metadata()?.modified()? == touched
    );
    let mut final_recipe: Value = serde_json::from_slice(&original)?;
    let setup_run = final_recipe["scenarios"][0]["actions"][1].clone();
    final_recipe["scenarios"][0]["actions"]
        .as_array_mut()
        .unwrap()
        .push(setup_run);
    let mut refused = final_recipe["scenarios"][1].clone();
    refused["name"] = "query_payment/connect_refused".into();
    refused["actions"][0]["control"]["json"]["case"] = "refuse".into();
    let run = &mut refused["actions"][1];
    run.as_object_mut().unwrap().remove("response_shape");
    run["expect"] =
        json!({"category":"not_sent","code":"transport_connect","requests":0,"responses":0});
    final_recipe["scenarios"]
        .as_array_mut()
        .unwrap()
        .push(refused);
    final_recipe["credentials"]["trade_token"] = json!({"env":"KAIVO_RECORD_ROLE_TEST_TOKEN"});
    fs::write(&recipe_path, serde_json::to_vec(&final_recipe)?)?;
    let o = command(repo, &args, &peer.token)
        .env("KAIVO_RECORD_ROLE_TEST_TOKEN", &peer.values[0])
        .output()?;
    ensure!(o.status.success() && clean(&o), "capture failed");
    ensure!(
        parent.join("set/query_payment_driver_0_1.json").is_file(),
        "missing setup operation"
    );
    let refused: Value = serde_json::from_slice(&fs::read(
        parent.join("set/query_payment_connect_refused.json"),
    )?)?;
    ensure!(refused["expected"]["requests"] == 0 && refused["exchanges"][0]["error"] == "connect");
    let again = ctl(repo, &args, &peer.token)?;
    ensure!(!again.status.success() && clean(&again));
    peer.close()?;
    let package = repo.join("dist/build/demo_pay");
    fs::remove_dir_all(package.join("fixtures"))?;
    fs::rename(parent.join("set"), package.join("fixtures"))?;
    for out in ["a.json", "b.json"] {
        ensure!(
            ctl(
                repo,
                &["replay", "--dir", "dist/build/demo_pay", "--out", out],
                ""
            )?
            .status
            .success()
        );
    }
    let report = fs::read(repo.join("a.json"))?;
    ensure!(
        report == fs::read(repo.join("b.json"))?
            && serde_json::from_slice::<Value>(&report)?["passed"] == true
    );
    ensure!(String::from_utf8(o.stdout)?.contains(&plugin_host::package::digest(&report)));
    Ok(())
}

#[test]
fn whole_run_inventory_checks_early_bytes_after_late_discovery() -> Result<()> {
    use base64::prelude::*;
    use plugin_host::abi::v4::replay::Replay;
    let raw = b"late/secret bytes";
    let quoted = format!(r#"{{"{}":"unused"}}"#, r#"late\u002fsecret bytes"#);
    let wrapped = BASE64_STANDARD.encode(format!("x{quoted}"));
    let cases = [
        json!({"body":wrapped}),
        json!({"late%2fsecret+bytes":"early"}),
        json!({"input":{"state":BASE64_STANDARD.encode(raw)}}),
    ];
    let inventory = Replay::recording_inventory();
    inventory.protect(raw)?;
    for c in cases {
        ensure!(
            inventory
                .check("case.json", &serde_json::to_vec(&c)?)
                .is_err()
        );
    }
    ensure!(
        inventory
            .check("late/secret bytes", &serde_json::to_vec(&json!({}))?)
            .is_err()
    );
    inventory.check("public", &serde_json::to_vec(&json!({"body":"YWJj"}))?)?;
    Ok(())
}

#[test]
fn loopback_origins_and_control_paths_are_strict() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    setup(tmp.path())?;
    for sim in [
        "http://localhost:9080",
        "http://127.0.0.1",
        "http://127.0.0.1:9080/path",
        "https://127.0.0.1:9080",
        "http://127.0.0.1:9080?x",
        "http://user@127.0.0.1:9080",
        "http://8.8.8.8:80",
    ] {
        let o = ctl(
            tmp.path(),
            &[
                "record", "--plugin", ROLE, "--recipe", RECIPE, "--sim", sim, "--out", "set",
            ],
            "",
        )?;
        ensure!(
            !o.status.success()
                && String::from_utf8(o.stderr)?.contains("invalid simulator origin")
        );
    }
    Ok(())
}

#[test]
fn capture_scan_decodes_nested_and_literal_plus_percent_spellings() -> Result<()> {
    use base64::prelude::*;
    use plugin_host::abi::v4::replay::Replay;
    let inv = Replay::recording_inventory();
    inv.protect(b"private+value/test")?;
    for value in [
        "private+value%2ftest".into(),
        BASE64_STANDARD.encode(format!(
            r#"{{"ignored":"{}","ignored":"public"}}"#,
            BASE64_STANDARD.encode(r#"{"x":"private\u002bvalue/test"}"#)
        )),
        BASE64_STANDARD.encode(BASE64_STANDARD.encode(r#"{"x":"private\u002bvalue/test"}"#)),
    ] {
        ensure!(
            inv.check("sample", &serde_json::to_vec(&json!({"body":value}))?)
                .is_err(),
            "missed spelling"
        );
    }
    Ok(())
}

fn signed_role(repo: &Path) -> Result<()> {
    let role = repo.join(ROLE);
    let manifest = role.join("manifest.json");
    let mut m: Value = serde_json::from_slice(&fs::read(&manifest)?)?;
    m["requires"]
        .as_array_mut()
        .unwrap()
        .extend([json!("crypto.hmac@1"), json!("crypto.digest@1")]);
    m["credentials"]["mac"] = "shared".into();
    m["secret_placements"].as_array_mut().unwrap().push(json!({"in":"header","name":"x-proof","credential":"trade_token","transform":[{"digest":"sha256","encoding":"hex"},{"digest":"sha256","encoding":"hex"}]}));
    fs::write(manifest, plugin_package::json::canonical(&m))?;
    let guest = role.join("src/lib.rs");
    let source=fs::read_to_string(&guest)?.replace("request.body = order.wire_id.into_bytes();",r#"
        use kaivo_upstream_sdk::graph::*;
        let mut g=Graph::default();
        let key=g.decode(SecretName::new("mac").unwrap(),Decode::Hex).unwrap();
        g.hmac(Hash::Sha256,key,vec![data(order.wire_id.as_bytes())],Encoding::Hex).unwrap();
        request.headers.push(("X-Auth".into(),vec![String::from_utf8(g.compute().unwrap()).unwrap()]));
        header_secret(&mut request,"X-Proof","",SecretName::new("trade_token").unwrap(),"");
        request.body=order.wire_id.into_bytes();"#);
    let source = source
        .replace(
            "if let Some(response) = responses.first() {",
            r#"
        use kaivo_upstream_sdk::services;
        if let Some(response) = responses.first() {
            use kaivo_upstream_sdk::{graph::*,request::SecretName};
            let mut public = services::random(9).unwrap();
            let time = services::now();
            public.extend_from_slice(&time.seconds.to_be_bytes());
            public.extend_from_slice(&time.nanos.to_be_bytes());
            let mut unused = Graph::default();
            unused.hmac(Hash::Sha256, secret(SecretName::new("mac").unwrap()),
                vec![data(&public)], Encoding::Hex).unwrap();
            let _ = unused.compute().unwrap();
        "#,
        )
        .replace(
            "let mut request = http(",
            "let _ = services::random(3).unwrap(); let mut request = http(",
        );
    fs::write(guest, source)?;
    let recipe = repo.join(RECIPE);
    let mut r: Value = serde_json::from_slice(&fs::read(&recipe)?)?;
    r["credentials"]["mac"] = json!({"sim":"request_mac"});
    use base64::prelude::*;
    r["scenarios"][0]["random_seed"] = BASE64_STANDARD.encode([11; 32]).into();
    let rejected = r["scenarios"][1].clone();
    for case in ["redirect", "truncated", "late"] {
        let mut s = rejected.clone();
        s["name"] = format!("query_payment/{case}").into();
        let control = &mut s["actions"][0]["control"];
        control["json"]["case"] = if case == "late" { "rejected" } else { case }.into();
        let run = &mut s["actions"][1];
        if case == "late" {
            run["input"]["order_id"] = "last-order".into();
        } else {
            run["expect"] = json!({"category":"unknown","requests":1,"responses":0,"code":if case=="redirect"{"redirect_forbidden"}else{"transport_error"}});
            if case == "redirect" {
                run["response_shape"] =
                    json!({"status":302,"headers":{"location":["/__test/credentials"]},"body":""});
            } else {
                run.as_object_mut().unwrap().remove("response_shape");
            }
        }
        r["scenarios"].as_array_mut().unwrap().push(s);
    }
    fs::write(recipe, serde_json::to_vec(&r)?)?;
    Ok(())
}
#[test]
fn signed_wire_faults_and_derived_canaries() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let repo = tmp.path();
    setup(repo)?;
    signed_role(repo)?;
    let build = ctl(
        repo,
        &[
            "build",
            "--plugin",
            ROLE,
            "--out",
            "dist/build/demo_pay",
            "--allow-uncommitted",
        ],
        "",
    )?;
    ensure!(
        build.status.success(),
        "signed build failed: {}",
        String::from_utf8_lossy(&build.stderr)
    );
    let parent = repo.join("published");
    fs::create_dir(&parent)?;
    let mut peer = Peer::start(parent.clone(), true)?;
    let args = [
        "record",
        "--plugin",
        ROLE,
        "--recipe",
        RECIPE,
        "--out",
        "published/set",
        "--sim",
        &peer.origin,
        "--allow-uncommitted",
    ];
    let derived = mac(&peer.values[3], b"order-id");
    use base64::prelude::*;
    let late = mac(&peer.values[3], b"last-order");
    for leak in [
        Reflection::Body(decode(&peer.values[3])),
        Reflection::Body(Sha256::digest(peer.values[0].as_bytes()).to_vec()),
        Reflection::Header(plugin_host::package::hex(&derived)),
        Reflection::Body(derived.clone()),
        Reflection::Late(plugin_host::package::hex(&late)),
        // The first response precedes the final HMAC. Its raw bytes must reach
        // the whole-set inventory even though the guest receives hex.
        Reflection::Late(BASE64_STANDARD.encode(&late)),
    ] {
        let is_late = matches!(leak, Reflection::Late(_));
        let bytes = match &leak {
            Reflection::Header(s) | Reflection::Late(s) => s.as_bytes().to_vec(),
            Reflection::Body(b) | Reflection::Signed(b, _) => b.clone(),
            _ => unreachable!(),
        };
        *peer.reflection.lock().unwrap() = Some(leak);
        peer.late.store(false, Ordering::Release);
        let o = ctl(repo, &args, &peer.token)?;
        ensure!(!o.status.success() && parent.read_dir()?.next().is_none());
        for b in [&o.stdout, &o.stderr] {
            ensure!(!b.windows(bytes.len()).any(|s| s == bytes));
        }
        if peer.worker.as_ref().unwrap().is_finished() {
            peer.close()?;
            anyhow::bail!("peer stopped");
        }
        if is_late {
            ensure!(peer.late.load(Ordering::Acquire), "late scenario never ran");
            ensure!(String::from_utf8(o.stderr)?.contains("scan failed"));
        }
    }
    *peer.reflection.lock().unwrap() = None;
    let o = ctl(repo, &args, &peer.token)?;
    ensure!(o.status.success(), "signed capture failed");
    peer.close()?;
    let success: Value =
        serde_json::from_slice(&fs::read(parent.join("set/query_payment_success.json"))?)?;
    let mut random = [0; 12];
    plugin_host::replay::SeedStream::new([11; 32]).fill(&mut random);
    let (seconds, nanos) = plugin_host::time::parse("2026-01-01T00:00:00Z").unwrap();
    let public = [&random[3..], &seconds.to_be_bytes(), &nanos.to_be_bytes()].concat();
    ensure!(
        success["unplaced_signatures"] == json!([2])
            && success["signatures"][1]["parts"]
                == json!([{"sha256":plugin_host::package::digest(&public)}]),
        "clock, seed or unplaced numbering"
    );
    ensure!(
        success["signatures"][0]["prefix"][0]["op"] == "decode"
            && success["exchanges"][0]["request"]["headers"]["X-Auth"][0]
                == "TEST_SIGNATURE_REGENERATED_AT_REPLAY_1"
    );
    Ok(())
}

#[test]
fn independent_signed_response_and_public_identity_gate() -> Result<()> {
    use base64::prelude::*;
    let tmp = tempfile::tempdir()?;
    let repo = tmp.path();
    setup(repo)?;
    let parent = repo.join("published");
    fs::create_dir(&parent)?;
    let mut peer = Peer::start(parent.clone(), false)?;
    let mpath = repo.join(ROLE).join("manifest.json");
    let mut manifest: Value = serde_json::from_slice(&fs::read(&mpath)?)?;
    manifest["config"]["merchant"] = json!({"type":"string","max":80,"required":false});
    manifest["credentials"]["mac"] = "shared".into();
    manifest["requires"]
        .as_array_mut()
        .unwrap()
        .push(json!("crypto.hmac@1"));
    let guest = repo.join(ROLE).join("src/lib.rs");
    fs::write(&guest,fs::read_to_string(&guest)?.replace("return match protocol::classify",r#"
        if response.status==403 && response.headers.iter().any(|(k,_)|k.eq_ignore_ascii_case("x-signature")) {
            use kaivo_upstream_sdk::{graph::*,request::SecretName};
            let mut g=Graph::default();
            let key=g.decode(SecretName::new("mac").unwrap(),Decode::Hex).unwrap();
            g.hmac(Hash::Sha256,key,vec![data(&response.body)],Encoding::Hex).unwrap();
            let expected=g.compute().unwrap();
            // The negative capture deliberately ignores the comparison outcome.
            let got=&response.headers.iter().find(|(k,_)|k.eq_ignore_ascii_case("x-signature")).unwrap().1[0];
            let _=equal(&expected,got.as_bytes());
        }
        return match protocol::classify"#))?;
    fs::write(mpath, serde_json::to_vec(&manifest)?)?;
    ensure!(
        ctl(
            repo,
            &[
                "build",
                "--plugin",
                ROLE,
                "--out",
                "dist/build/demo_pay",
                "--allow-uncommitted"
            ],
            ""
        )?
        .status
        .success()
    );
    let mut r: Value = serde_json::from_slice(&fs::read(repo.join(RECIPE))?)?;
    r["credentials"]["mac"] = json!({"sim":"request_mac"});
    let literal_recipe = r.clone();
    let id = "merchant-public-207";
    let case = &mut r["scenarios"][1];
    let shape = &mut case["actions"][1]["response_shape"];
    let body = format!(r#"{{"pid":"{id}","buyer":"test-buyer"}}"#);
    shape["body"] = BASE64_STANDARD.encode(body).into();
    shape["headers"]["x-signature"] = json!(["{{slot:0}}"]);
    *shape = json!({"wire":shape,"buyer_fields":[{"at":{"json":"/buyer"},"generator":"text"}],
        "slots":[{"at":{"header":"x-signature"},"op":"hmac","algorithm":"sha256","encoding":"hex",
        "key":{"secret":"mac","decode":"hex"},"parts_from":[{"body":true}]}]});
    let buyer = key();
    let raw = format!(r#"{{"pid":"{id}","buyer":"{buyer}"}}"#);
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
    let record = |r: &Value| -> Result<Output> {
        fs::write(repo.join(RECIPE), serde_json::to_vec(r)?)?;
        ctl(repo, &args, &peer.token)
    };
    let touched = parent.metadata()?.modified()?;
    *peer.reflection.lock().unwrap() = Some(Reflection::Header(id.into()));
    ensure!(
        String::from_utf8(record(&literal_recipe)?.stderr)?.contains("scan failed")
            && parent.metadata()?.modified()? == touched
    );
    for (field, cfg) in [
        ("mac", "merchant"),
        ("request_mac", "merchant"),
        ("pid", "trade_token"),
    ] {
        let mut alias = r.clone();
        alias["public_identities"] = json!({field:{"expected":id,"config":cfg}});
        ensure!(String::from_utf8(record(&alias)?.stderr)?.contains("invalid recipe"));
    }
    let sign = |body: &str| plugin_host::package::hex(&mac(&peer.values[3], body.as_bytes()));
    let reflect = |body: &str, sig: String| {
        *peer.reflection.lock().unwrap() = Some(Reflection::Signed(body.as_bytes().to_vec(), sig));
    };
    reflect(&raw, sign(&raw));
    ensure!(!record(&r)?.status.success() && parent.metadata()?.modified()? == touched);
    r["public_identities"] = json!({"pid":{"expected":id,"config":"merchant"}});
    r["scenarios"][1]["actions"][1]["response_shape"]["wire"]["body"] = BASE64_STANDARD
        .encode(r#"{"pid":"{{identity:pid}}","buyer":"test-buyer"}"#)
        .into();
    reflect(&raw, sign("different"));
    let failed = record(&r)?;
    ensure!(
        String::from_utf8(failed.stderr)?.contains("scenario 1 action 1 response 0 slot 0")
            && parent.metadata()?.modified()? == touched,
        "bad ignored signature was not independently diagnosed"
    );
    reflect(&raw, sign(&raw));
    let o = record(&r)?;
    ensure!(
        o.status.success(),
        "signed record: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    let bytes = fs::read(parent.join("set/query_payment_rejected.json"))?;
    let f: Value = serde_json::from_slice(&bytes)?;
    ensure!(
        f["config"]["merchant"] == id
            && f["slots"][0]["parts"][0]["data"] == f["exchanges"][0]["response"]["body"]
    );
    ensure!(
        !String::from_utf8(
            BASE64_STANDARD.decode(f["slots"][0]["parts"][0]["data"].as_str().unwrap())?
        )?
        .contains(&buyer)
    );
    peer.close()
}

#[path = "support/record_rules.rs"]
mod rules;

#[test]
fn header_prefix_in_an_outbound_request_survives_capture_and_replay() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let repo = tmp.path();
    setup(repo)?;
    signed_role(repo)?;
    let guest = repo.join(ROLE).join("src/lib.rs");
    let source = fs::read_to_string(&guest)?.replace(
        "vec![String::from_utf8(g.compute().unwrap()).unwrap()]",
        r#"vec![format!("hmac-sha256={}", String::from_utf8(g.compute().unwrap()).unwrap())]"#,
    );
    fs::write(guest, source)?;
    build_trade(repo)?;
    let parent = repo.join("published");
    fs::create_dir(&parent)?;
    let mut peer = Peer::start(parent.clone(), false)?;
    let o = rules::record_command(repo, &peer).output()?;
    peer.close()?;
    ensure!(o.status.success(), "prefixed outbound capture");
    let f: Value =
        serde_json::from_slice(&fs::read(parent.join("set/query_payment_success.json"))?)?;
    ensure!(
        f["exchanges"][0]["request"]["headers"]["X-Auth"]
            == json!(["hmac-sha256=TEST_SIGNATURE_REGENERATED_AT_REPLAY_1"])
    );
    Ok(())
}

#[path = "support/record_key_sets.rs"]
mod key_sets;

#[path = "support/record_matrix.rs"]
mod matrix;

#[path = "support/record_encrypted.rs"]
mod encrypted;

#[test]
fn signed_form_response_and_provenance_refusals() -> Result<()> {
    use base64::prelude::*;
    use rsa::{
        PrivateKey,
        pkcs8::{EncodePublicKey, LineEnding},
    };
    let tmp = tempfile::tempdir()?;
    let repo = tmp.path();
    setup(repo)?;
    let path = repo.join(ROLE).join("manifest.json");
    let mut m: Value = serde_json::from_slice(&fs::read(&path)?)?;
    m["credentials"]["platform"] = json!("rsa-public-set");
    fs::write(path, serde_json::to_vec(&m)?)?;
    let o = ctl(
        repo,
        &[
            "build",
            "--plugin",
            ROLE,
            "--out",
            "dist/build/demo_pay",
            "--allow-uncommitted",
        ],
        "",
    )?;
    ensure!(o.status.success());
    let parent = repo.join("published");
    fs::create_dir(&parent)?;
    let mut peer = Peer::start(parent.clone(), false)?;
    let first = PrivateKey::new(&mut getrandom::SysRng, 2048)?;
    let second = Arc::new(PrivateKey::new(&mut getrandom::SysRng, 2048)?);
    let set = plugin_package::json::canonical(
        &json!({"retired-key":first.to_public_key().to_public_key_pem(LineEnding::LF)?,"active-key":second.to_public_key().to_public_key_pem(LineEnding::LF)?}),
    );
    let mut recipe: Value = serde_json::from_slice(&fs::read(repo.join(RECIPE))?)?;
    recipe["credentials"]["platform"] = json!({"env":"KAIVO_RECORD_PUBLIC_SET"});
    let trap = TcpListener::bind(("127.0.0.1", 0))?;
    trap.set_nonblocking(true)?;
    let off_origin = format!("http://{}/cashier", trap.local_addr()?);
    let mut documented = recipe.clone();
    documented["scenarios"][0]["actions"][1]["response_shape"] = documented_shape(0)?;
    fs::write(repo.join(RECIPE), serde_json::to_vec(&documented)?)?;
    ensure!(
        ctl(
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
    let record = |r: &Value| -> Result<Output> {
        fs::write(repo.join(RECIPE), serde_json::to_vec(r)?)?;
        Ok(command(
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
                "published/set",
                "--allow-uncommitted",
            ],
            &peer.token,
        )
        .env("http_proxy", &off_origin)
        .env("HTTPS_PROXY", &off_origin)
        .env("ALL_PROXY", &off_origin)
        .env("KAIVO_RECORD_PUBLIC_SET", std::str::from_utf8(&set)?)
        .output()?)
    };
    let canary = key()[..30].to_owned();
    let public_node = br#"{ "buyer":"test-buyer", "order":"order-id" }"#;
    let path = "/scenarios/1/actions/1/response_shape";
    let initial = parent.metadata()?.modified()?;
    let empty_shape = recipe.pointer(path).unwrap().clone();
    let mut unbound = recipe.clone();
    unbound["endpoints"] = json!({});
    ensure!(!record(&unbound)?.status.success());
    *peer.reflection.lock().unwrap() = Some(Reflection::Redirect(off_origin.clone()));
    ensure!(!record(&recipe)?.status.success());
    let mut cashier = recipe.clone();
    let body = serde_json::to_vec(&json!({"cashier":off_origin}))?;
    cashier.pointer_mut(path).unwrap()["body"] = BASE64_STANDARD.encode(&body).into();
    cashier["scenarios"][1]["actions"]
        .as_array_mut()
        .unwrap()
        .push(json!({"cashier":{"method":"GET","pointer":"/cashier"}}));
    *peer.reflection.lock().unwrap() = Some(Reflection::Body(body));
    ensure!(String::from_utf8(record(&cashier)?.stderr)?.contains("scenario 1"));
    ensure!(trap.accept().is_err() && parent.metadata()?.modified()? == initial);
    let mut with_buyer_url = empty_shape.clone();
    with_buyer_url["body"] = BASE64_STANDARD
        .encode(r#"{"cashier":"https://buyer.example.test/"}"#)
        .into();
    *cashier.pointer_mut(path).unwrap() = json!({"wire":with_buyer_url,"buyer_fields":[{"at":{"json":"/cashier"},"generator":"https_url"}]});
    *peer.reflection.lock().unwrap() = Some(Reflection::Body(serde_json::to_vec(
        &json!({"cashier":format!("{}/cashier-observed",peer.origin)}),
    )?));
    ensure!(
        !record(&cashier)?.status.success() && peer.cashier_seen.load(Ordering::Acquire),
        "cashier driver lost the verified wire URL"
    );
    let mut pair = empty_shape.clone();
    pair["headers"] = json!({"x-trace":["public-one","public-two"]});
    *recipe.pointer_mut(path).unwrap() = pair;
    let (a, b) = canary.split_at(canary.len() / 2);
    *peer.reflection.lock().unwrap() = Some(Reflection::Repeated(a.into(), b.into()));
    let o = record(&recipe)?;
    ensure!(
        String::from_utf8(o.stderr)?.contains("unresolved slot")
            && parent.metadata()?.modified()? == initial
    );
    *recipe.pointer_mut(path).unwrap() = empty_shape.clone();
    for body in [
        format!(r#"{{"{canary}":"ok"}}"#),
        format!("reference=order-{canary}-01"),
        format!("ignored={}", u128::from_str_radix(&canary, 16)?),
        format!(
            "node={}",
            plugin_host::form::query_escape(format!(r#"{{"buyer":"{canary}"}}"#).as_bytes())
        ),
    ] {
        *peer.reflection.lock().unwrap() = Some(Reflection::Body(body.into_bytes()));
        let o = record(&recipe)?;
        ensure!(
            String::from_utf8(o.stderr)?.contains("unresolved slot")
                && parent.metadata()?.modified()? == initial
        );
    }
    let mut wire = empty_shape;
    wire["body"] = BASE64_STANDARD
        .encode(format!(
            "receipt={}&sign={{{{slot:0:query}}}}",
            plugin_host::form::query_escape(public_node)
        ))
        .into();
    *recipe.pointer_mut(path).unwrap() = json!({"wire":wire,"buyer_fields":[{"at":{"form":"receipt","json":"/buyer"},"generator":"text"}],
        "slots":[{"op":"rsa-sign","encoding":"base64","algorithm":"rsa-pkcs1-sha256","credential":"platform","key_id":"active-key","at":{"form":"sign"},"parts_from":[{"form":"receipt","json":""}]}]});
    *peer.reflection.lock().unwrap() = Some(Reflection::Rotated(second, canary.clone()));
    let mut wrong = recipe.clone();
    wrong.pointer_mut(path).unwrap()["slots"][0]["key_id"] = "retired-key".into();
    let fail = record(&wrong)?;
    ensure!(
        String::from_utf8(fail.stderr)?.contains("response 0 slot 0")
            && parent.metadata()?.modified()? == initial
    );
    let o = record(&recipe)?;
    ensure!(
        o.status.success(),
        "signed form: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    let f: Value =
        serde_json::from_slice(&fs::read(parent.join("set/query_payment_rejected.json"))?)?;
    ensure!(trap.accept().is_err());
    ensure!(f["slots"][0]["parts"] == json!([{"data":BASE64_STANDARD.encode(public_node)}]));
    peer.close()
}

fn build_trade(repo: &Path) -> Result<()> {
    let o = ctl(
        repo,
        &[
            "build",
            "--plugin",
            ROLE,
            "--out",
            "dist/build/demo_pay",
            "--allow-uncommitted",
        ],
        "",
    )?;
    ensure!(
        o.status.success(),
        "build: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    Ok(())
}

#[path = "support/record_diagnostics.rs"]
mod diagnostics;
