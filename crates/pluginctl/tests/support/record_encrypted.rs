use super::*;
use base64::prelude::*;
use rsa::{
    PrivateKey,
    pkcs8::{EncodePublicKey, LineEnding},
};
use std::net::SocketAddr;

// QueryEscape sorts decoded names: "order" precedes the escaped UTF-8 name.
const FORM_PAIRS: &str = "order=receipt&paid_at=12%3A34%3A56&%C3%A9=paid+in+full";
fn form_body(signature: &str) -> String {
    format!("paid_at=12%3A34%3A56&%73ign={signature}&%C3%A9=paid+in+full&order=receipt")
}

struct Upstream {
    keys: [PrivateKey; 2],
    resource: [u8; 32],
    buyer: String,
    token: String,
}
impl Upstream {
    fn new() -> Result<Self> {
        let mut resource = [0; 32];
        getrandom::fill(&mut resource).unwrap();
        Ok(Self {
            keys: [
                PrivateKey::new(&mut getrandom::SysRng, 2048)?,
                PrivateKey::new(&mut getrandom::SysRng, 2048)?,
            ],
            resource,
            buyer: key(),
            token: key(),
        })
    }
    fn credentials(&self) -> Result<Value> {
        Ok(
            json!({"demo-pay":{"resource":plugin_host::package::hex(&self.resource),"platform":{
                "retired-key":self.keys[0].to_public_key().to_public_key_pem(LineEnding::LF)?,
                "current":self.keys[1].to_public_key().to_public_key_pem(LineEnding::LF)?
            }}}),
        )
    }
    fn send(&self, allowed: SocketAddr, origin: &str, case: &str, fault: &str) -> Result<()> {
        use ring::aead::*;
        let addr = origin
            .strip_prefix("http://")
            .unwrap()
            .parse::<SocketAddr>()?;
        ensure!(addr == allowed && addr.ip().is_loopback());
        if case == "unwaited" {
            let mut conn = TcpStream::connect_timeout(&addr, Duration::from_secs(2))?;
            conn.set_read_timeout(Some(Duration::from_secs(3)))?;
            write!(
                conn,
                "POST /callback/buyer-request HTTP/1.1\r\nHost: {addr}\r\nContent-Length: 0\r\n\r\n"
            )?;
            let mut ack = Vec::new();
            conn.read_to_end(&mut ack)?;
            ensure!(ack.is_empty());
            return Ok(());
        }
        if case == "form" {
            let key = plugin_host::package::hex(&self.resource);
            let signed = [FORM_PAIRS.as_bytes(), b"&key=", key.as_bytes()].concat();
            let signature = plugin_host::package::hex(&md5::Md5::digest(signed));
            let body = form_body(&signature);
            let mut conn = TcpStream::connect_timeout(&addr, Duration::from_secs(2))?;
            conn.set_read_timeout(Some(Duration::from_secs(3)))?;
            write!(
                conn,
                "POST /callback/test HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/x-www-form-urlencoded\r\nX-Buyer: test-buyer\r\nX-Condition: normal\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            )?;
            let mut ack = String::new();
            conn.read_to_string(&mut ack)?;
            ensure!(ack.starts_with("HTTP/1.1 200"));
            return Ok(());
        }
        let (nonce, id) = match case {
            "success" => ("test-nonce-A", "current"),
            "signature_error" => ("test-nonce-B", "retired-key"),
            "rotated" => ("test-nonce-C", "retired-key"),
            _ => anyhow::bail!("unknown callback case"),
        };
        let extra = if fault == "decrypted" {
            r#","ignored":"extra-private""#
        } else {
            ""
        };
        let mut sealed = format!(
            r#"{{ "buyer":"{}", "order":"order-id"{extra} }}"#,
            self.buyer
        )
        .into_bytes();
        LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &self.resource).unwrap())
            .seal_in_place_append_tag(
                Nonce::try_assume_unique_for_key(nonce.as_bytes()).unwrap(),
                Aad::from(b"receipt"),
                &mut sealed,
            )
            .unwrap();
        if fault == "bad-cipher" {
            sealed[0] ^= 1;
        }
        let body = envelope(nonce, &BASE64_STANDARD.encode(&sealed));
        let sign = if case == "signature_error" && fault != "valid-defect" {
            b"deliberately different"
        } else {
            body.as_bytes()
        };
        let sig = self.keys[usize::from(id == "current")].pkcs1v15_sign::<Sha256>(sign)?;
        let query = plugin_host::form::query_escape(&sig);
        let mut conn = TcpStream::connect_timeout(&addr, Duration::from_secs(2))?;
        conn.set_read_timeout(Some(Duration::from_secs(3)))?;
        let buyer = if fault == "short-state" {
            "~Q!"
        } else if fault == "public-reference" {
            "public-receipt-729"
        } else {
            self.buyer.as_str()
        };
        let condition = if fault == "outcome" {
            "reject-substitute"
        } else {
            "normal"
        };
        let ignored = if case == "success" && fault.starts_with("prefix-") {
            let prefix = match fault {
                "prefix-missing" => "",
                "prefix-case" => "HMAC-sha256=",
                _ => "hmac-sha256=",
            };
            format!("Rb-Signature: {prefix}{}\r\n", self.header_mac(nonce))
        } else if fault == "header" {
            "X-Unclassified: extra-private\r\n".into()
        } else {
            String::new()
        };
        write!(
            conn,
            "POST /callback/test?sign={query} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nX-Key-Id: {id}\r\nX-Buyer: {buyer}\r\nX-Condition: {condition}\r\n{ignored}Content-Length: {}\r\n\r\n{body}",
            body.len()
        )?;
        let mut ack = String::new();
        conn.read_to_string(&mut ack)?;
        ensure!(ack.starts_with("HTTP/1.1 200"));
        Ok(())
    }
    fn header_mac(&self, nonce: &str) -> String {
        let key = hmac::Key::new(hmac::HMAC_SHA256, &self.resource);
        plugin_host::package::hex(hmac::sign(&key, nonce.as_bytes()).as_ref())
    }
}
fn envelope(nonce: &str, cipher: &str) -> String {
    format!("{{\n \"resource\" : {{\"nonce\":\"{nonce}\", \"ciphertext\" : \"{cipher}\"}} }}\n")
}

fn recipe() -> Value {
    let order = json!({"order_id":"order-id","money":{"amount":"73","currency":"USD"},"created_at":"2026-01-01T00:00:00Z","references":[],"facts":[]});
    let payment = json!({"order_id":"order-id","money":order["money"],"status":"pending","binding":"none","facts":[],"references":[],"movements":[]});
    let mut created = payment.clone();
    created["instruction"] =
        json!({"kind":"redirect","value":"https://api.example.com/pay","fields":[]});
    let mut verified = payment;
    // The guest verifies the envelope without opening it. The host has no order-ID sighting.
    verified["binding"] = "reference".into();
    verified["upstream_id"] = "up".into();
    let create = json!({"run":"create_payment","input":{"order":order,"attributes":[],"intent":"sale","method":"card","callback_url":"{{callback}}/callback/test"},
        "expect":{"category":"completed","requests":0,"responses":0,"result":{"payment":created}}});
    let mut scenarios = vec![json!({"name":"create_payment/success","actions":[create]})];
    for (case, id, nonce) in [
        ("success", "current", "test-nonce-A"),
        ("signature_error", "retired-key", "test-nonce-B"),
        ("rotated", "retired-key", "test-nonce-C"),
    ] {
        let shape = json!({"method":"POST","path_suffix":"test","raw_query":BASE64_STANDARD.encode("sign={{slot:1:query}}"),
            "headers":{"content-type":["application/json"],"x-key-id":[id],"x-buyer":["test-buyer"],"x-condition":["normal"]},
            "body":BASE64_STANDARD.encode(envelope(nonce,"{{slot:0:json}}"))});
        let seal = json!({"op":"aead-seal","at":{"json":"/resource/ciphertext"},"algorithm":"aes-256-gcm","key":{"secret":"resource","decode":"hex"},"encoding":"base64",
            "nonce_from":{"json_string":"/resource/nonce"},"aad_from":{"literal":BASE64_STANDARD.encode("receipt")},
            "parts_from":[{"literal":BASE64_STANDARD.encode(br#"{ "buyer":"test-buyer", "order":"order-id" }"#)}],
            "plaintext_buyer_fields":[{"at":{"json":"/buyer"},"generator":"text"}]});
        let mut sign = json!({"op":"rsa-sign","at":{"form":"sign","query":true},"algorithm":"rsa-pkcs1-sha256","credential":"platform","key_id":id,
            "encoding":"raw","parts_from":[{"body":true}]});
        let mut expect = json!({"category":"completed","requests":0,"responses":0,"result":{"events":[{"event_id":"receipt","body":{"payment":verified}}],"ack":{"status":200,"body":"ok","content_type":"text/plain"}}});
        if case == "signature_error" {
            sign["defect"] = "wrong-message".into();
            expect = json!({"category":"rejected","requests":0,"responses":0,"code":"callback_invalid","diagnostic":"bad_signature"});
        }
        let plan = json!({"wire":shape,"slots":[seal,sign],"buyer_fields":[{"at":{"header":"x-buyer"},"generator":"text"}]});
        scenarios.push(json!({"name":format!("verify_callback/{case}"),"actions":[
            {"control":{"method":"POST","path":"/__test/deliver","json":{"origin":"{{callback}}","case":case}}},
            {"wait_callback":{"path":"/callback/test","shape":plan,"ack":{"status":200,"body":"ok"}}},
            {"verify":{"order":order,"subject":{"kind":"order"}},"expect":expect}]}));
    }
    let mut buyer_request = create;
    buyer_request["input"]["callback_url"] = "{{callback}}/callback/buyer-request".into();
    buyer_request["input"]["order"]["order_id"] = "wire-buyer".into();
    buyer_request["expect"] =
        json!({"category":"rejected","code":"declined","requests":1,"responses":1});
    buyer_request["response_shape"] = json!({"status":403,"headers":{},"body":""});
    scenarios.push(json!({"name":"create_payment/buyer_request","actions":[buyer_request]}));
    json!({"version":1,"account":"demo-pay","role":"trade","endpoints":{"api":"sim"},"credentials":{"platform":{"sim":"platform"},"resource":{"sim":"resource"}},
        "credential_specs":{"platform":{"ids":["retired-key","current"]}},"scenarios":scenarios})
}

fn setup_callback_role(repo: &Path) -> Result<()> {
    setup(repo)?;
    let role = repo.join(ROLE);
    let path = role.join("Cargo.toml");
    fs::write(
        &path,
        fs::read_to_string(&path)?
            .replace("[\"query-payment\"]", "[\"callback\",\"create-payment\"]"),
    )?;
    fs::write(role.join("src/lib.rs"), include_str!("record_component.rs"))?;
    let path = role.join("manifest.json");
    let mut m: Value = serde_json::from_slice(&fs::read(&path)?)?;
    m["operations"] = json!(["callback", "create_payment"]);
    m["requires"] = json!([
        "create.offline@1",
        "instruction.redirect@1",
        "callback.route-url@1",
        "callback.event-payment@1",
        "crypto.digest@1",
        "crypto.hmac@1",
        "crypto.rsa-verify@1"
    ]);
    m["requires"]
        .as_array_mut()
        .unwrap()
        .push(json!("order.state@1"));
    m["state"] = json!({"schema":1,"write":["create_payment"]});
    m["config"] = json!({"test_reference":{"type":"string","required":false,"max":8}});
    m["attributes"] = json!({"buyer.tag":{"type":"text","required":true,"max":24,"privacy":"buyer"},"buyer.optional":{"type":"ip","required":false,"privacy":"buyer"}});
    m["credentials"] = json!({"platform":"rsa-public-set","resource":"shared"});
    m["payment_methods"] = json!(["card"]);
    m["secret_placements"] = json!([]);
    m["offline_operations"] = json!(["create_payment"]);
    m["instructions"] = json!(["redirect"]);
    m["callback"] = json!({"routing":"url","methods":["POST"],"allow_query":true,"headers":["x-key-id","x-buyer","x-condition","rb-signature"],"events":["payment"],
        "body":{"content_types":["application/json","application/x-www-form-urlencoded"]},"acks":{"ok":{"status":200,"body":"ok","content_type":"text/plain"}}});
    fs::write(path, serde_json::to_vec(&m)?)?;
    build_trade(repo)
}

#[test]
fn encrypted_callback_records_and_replays_both_rotated_keys() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let repo = tmp.path();
    setup_callback_role(repo)?;
    let recipe = recipe();
    let mut documented = recipe.clone();
    documented["scenarios"][1]["actions"][1]["wait_callback"]["shape"] = documented_shape(1)?;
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
    fs::write(repo.join(RECIPE), serde_json::to_vec(&recipe)?)?;
    let mut upstream = Upstream::new()?;
    let outside = TcpListener::bind(("127.0.0.1", 0))?;
    outside.set_nonblocking(true)?;
    let trap = format!("http://{}", outside.local_addr()?);
    fs::create_dir(repo.join("published"))?;
    let initial = repo.join("published").metadata()?.modified()?;
    for fault in [
        "bad-cipher",
        "decrypted",
        "header",
        "valid-defect",
        "outcome",
        "unauthorized",
        "unwaited",
        "short-state",
        "public-reference",
        "",
    ] {
        getrandom::fill(&mut upstream.resource).unwrap();
        let mut run_recipe = recipe.clone();
        if fault == "unwaited" {
            run_recipe["scenarios"][4]["actions"].as_array_mut().unwrap().push(json!({"control":{
                "method":"POST","path":"/__test/deliver","json":{"origin":"{{callback}}","case":"unwaited"}
            }}));
        }
        if fault == "short-state" {
            let state = json!(BASE64_STANDARD.encode("~Q!"));
            let setup = &mut run_recipe["scenarios"][0];
            setup["public_synthetic_state"] = state.clone();
            let mut first = setup["actions"][0].clone();
            first["input"]
                .as_object_mut()
                .unwrap()
                .remove("callback_url");
            first["input"]["order"]["order_id"] = "state-only".into();
            first["expect"]["result"]["payment"]["order_id"] = "state-only".into();
            first["expect"]["result"]["state"] = state;
            setup["actions"].as_array_mut().unwrap().insert(0, first);
        }
        if fault == "public-reference" {
            run_recipe["config"] = json!({"test_reference":"yes"});
            for i in [1, 3] {
                run_recipe["scenarios"][i]["actions"][2]["expect"]["result"]["events"][0]["body"]
                    ["payment"]["references"] =
                    json!([{"name":"receipt","value":"public-receipt-729"}]);
            }
        }
        if fault == "outcome" {
            for i in [1, 2, 3] {
                run_recipe["scenarios"][i]["actions"][1]["wait_callback"]["shape"]["wire"]["headers"]
                    ["x-condition"] = json!(["reject-substitute"]);
            }
        }
        fs::write(repo.join(RECIPE), serde_json::to_vec(&run_recipe)?)?;
        let result = record_callback(repo, &upstream, &trap, fault)?;
        if fault.is_empty() {
            ensure!(
                result.status.success(),
                "callback capture: {}",
                String::from_utf8_lossy(&result.stderr)
            );
        } else {
            ensure!(
                !result.status.success()
                    && repo.join("published").metadata()?.modified()? == initial,
                "{fault} passed or wrote"
            );
        }
        if fault == "unwaited" {
            ensure!(
                result.stderr == b"pluginctl: record: capture failed\n",
                "unconsumed delivery should fail finish"
            );
        }
        if matches!(fault, "short-state" | "public-reference") {
            ensure!(
                String::from_utf8_lossy(&result.stderr).contains("scan failed"),
                "{fault} did not reach whole-set scan: {}",
                String::from_utf8_lossy(&result.stderr)
            );
        }
        if fault == "outcome" {
            ensure!(
                String::from_utf8_lossy(&result.stderr).contains("replay failed"),
                "outcome did not reach sanitized replay: {}",
                String::from_utf8_lossy(&result.stderr)
            );
        }
        ensure!(outside.accept().is_err());
    }
    for (file, id) in [
        ("success", "current"),
        ("signature_error", "retired-key"),
        ("rotated", "retired-key"),
    ] {
        let bytes = fs::read(repo.join(format!("published/set/verify_callback_{file}.json")))?;
        let f: Value = serde_json::from_slice(&bytes)?;
        ensure!(
            f["slots"][1]["key_id"] == id
                && f["slots"][1]["parts"]
                    .as_array()
                    .unwrap()
                    .contains(&json!({"slot":0}))
        );
        ensure!(f["credentials"]["platform"]["ids"] == json!(["retired-key", "current"]));
    }
    Ok(())
}

fn record_callback(repo: &Path, upstream: &Upstream, trap: &str, fault: &str) -> Result<Output> {
    let listener = TcpListener::bind(("127.0.0.1", 0))?;
    let sim = format!("http://{}", listener.local_addr()?);
    thread::scope(|scope| -> Result<Output> {
        listener.set_nonblocking(true)?;
        // A scoped worker finishes after the CLI's last control response.
        let finished = Arc::new(AtomicBool::new(false));
        let done = finished.clone();
        let worker = scope.spawn(move || -> Result<()> {
            while !done.load(Ordering::Acquire) {
                let (mut conn, _) = match listener.accept() {
                    Ok(pair) => pair,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(2));
                        continue;
                    }
                    Err(e) => return Err(e.into()),
                };
                conn.set_nonblocking(false)?;
                let (path, headers, body) = request(&conn)?;
                if path == "/buyer" {
                    ensure!(
                        !headers.contains_key("authorization") && body == b"test-buyer",
                        "first business request missed generated attribute"
                    );
                    conn.write_all(b"HTTP/1.1 403 Test\r\nContent-Length: 0\r\n\r\n")?;
                    continue;
                }
                ensure!(
                    headers.get("authorization") == Some(&format!("Bearer {}", upstream.token))
                );
                let (status, response) = if path == "/__test/credentials" {
                    let mut reply = upstream.credentials()?;
                    if fault == "sim_set" {
                        let account = &mut reply["demo-pay"];
                        let set = account.as_object_mut().unwrap().remove("platform").unwrap();
                        account["upstream_public_key_pem"] = set["retired-key"].clone();
                        account["upstream_secondary_public_key_pem"] = set["current"].clone();
                        account["upstream_serial_no"] = "current".into();
                    }
                    (200, reply.to_string())
                } else {
                    ensure!(path == "/__test/deliver");
                    let v: Value = serde_json::from_slice(&body)?;
                    let bound = v["origin"].as_str().unwrap();
                    let allowed = bound.strip_prefix("http://").unwrap().parse()?;
                    let addr = if fault == "unauthorized" { trap } else { bound };
                    let sent = upstream.send(allowed, addr, v["case"].as_str().unwrap(), fault);
                    if v["case"] == "unwaited" {
                        sent?;
                    } else if fault == "unauthorized" {
                        ensure!(sent.is_err());
                    }
                    // Delivery errors are surfaced by wait_callback with trusted indices.
                    (
                        if fault == "unauthorized" { 403 } else { 200 },
                        String::new(),
                    )
                };
                write!(
                    conn,
                    "HTTP/1.1 {status} Test\r\nContent-Length: {}\r\n\r\n{response}",
                    response.len()
                )?;
            }
            Ok(())
        });
        let o = command(
            repo,
            &[
                "record",
                "--plugin",
                ROLE,
                "--recipe",
                RECIPE,
                "--sim",
                &sim,
                "--out",
                "published/set",
                "--allow-uncommitted",
            ],
            &upstream.token,
        )
        .env("http_proxy", trap)
        .env("ALL_PROXY", trap)
        .output();
        finished.store(true, Ordering::Release);
        worker.join().unwrap()?;
        Ok(o?)
    })
}

#[test]
fn form_md5_callback_records_encoded_pairs_and_replays_with_a_fresh_key() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let repo = tmp.path();
    setup_callback_role(repo)?;
    let upstream = Upstream::new()?;
    let mut r = recipe();
    // Keep the independent negative RSA case required by the manifest.
    let scenario = &mut r["scenarios"][1];
    scenario["actions"][0]["control"]["json"]["case"] = "form".into();
    let shape = &mut scenario["actions"][1]["wait_callback"]["shape"];
    *shape = json!({"wire":{"method":"POST","path_suffix":"test","headers":{
        "content-type":["application/x-www-form-urlencoded"], "x-buyer":["test-buyer"], "x-condition":["normal"]},
        "raw_query":"", "body":BASE64_STANDARD.encode(form_body("{{slot:0:query}}"))},
        "slots":[{"at":{"form":"sign"},"op":"digest","algorithm":"md5","encoding":"hex","parts_from":[
            {"fields":{"source":"body","sort":true,"exclude":["sign"],"separator":"&"}},
            {"literal":BASE64_STANDARD.encode("&key=")},{"secret":"resource"}]}]});
    let parent = repo.join("published");
    fs::create_dir(&parent)?;
    let run = |r: &Value| -> Result<Output> {
        fs::write(repo.join(RECIPE), serde_json::to_vec(r)?)?;
        record_callback(repo, &upstream, "http://127.0.0.1:1", "")
    };
    let decoded = run(&r)?;
    ensure!(
        !decoded.status.success()
            && decoded.stderr == b"pluginctl: record: scenario 1 action 1 callback slot 0\n"
            && parent.read_dir()?.next().is_none(),
        "decoded signature reached the wrong stage"
    );
    r["scenarios"][1]["actions"][1]["wait_callback"]["shape"]["slots"][0]["parts_from"][0]["fields"]
        ["encoded"] = true.into();
    let encoded = run(&r)?;
    ensure!(
        encoded.status.success(),
        "encoded capture: {}",
        String::from_utf8_lossy(&encoded.stderr)
    );
    let f: Value =
        serde_json::from_slice(&fs::read(parent.join("set/verify_callback_success.json"))?)?;
    ensure!(
        f["slots"][0]["parts"]
            == json!([{"data":BASE64_STANDARD.encode(FORM_PAIRS)},
        {"data":BASE64_STANDARD.encode("&key=")},{"secret":"resource"}])
    );
    replay_published(repo, &encoded.stdout)
}

fn replay_published(repo: &Path, recorded_digests: &[u8]) -> Result<()> {
    let fixtures = repo.join("dist/build/demo_pay/fixtures");
    fs::remove_dir_all(&fixtures)?;
    fs::rename(repo.join("published/set"), fixtures)?;
    let replay = ctl(
        repo,
        &[
            "replay",
            "--dir",
            "dist/build/demo_pay",
            "--out",
            "replay.json",
        ],
        "",
    )?;
    ensure!(replay.status.success());
    let report = fs::read(repo.join("replay.json"))?;
    ensure!(
        std::str::from_utf8(recorded_digests)?.contains(&plugin_host::package::digest(&report))
    );
    Ok(())
}

#[test]
fn header_prefix_callback_records_and_replays_with_fresh_keys() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let repo = tmp.path();
    setup_callback_role(repo)?;
    let upstream = Upstream::new()?;
    let mut r = recipe();
    let shape = &mut r["scenarios"][1]["actions"][1]["wait_callback"]["shape"];
    shape["wire"]["headers"]["rb-signature"] = json!(["hmac-sha256={{slot:2}}"]);
    shape["slots"].as_array_mut().unwrap().push(json!({
        "at":{"header":"Rb-Signature","prefix":"hmac-sha256="},
        "op":"hmac","algorithm":"sha256","encoding":"hex","key":{"secret":"resource","decode":"hex"},
        "parts_from":[{"json_string":"/resource/nonce"}]
    }));
    fs::write(repo.join(RECIPE), serde_json::to_vec(&r)?)?;
    let parent = repo.join("published");
    fs::create_dir(&parent)?;
    let run = |fault| record_callback(repo, &upstream, "http://127.0.0.1:1", fault);
    let signature = upstream.header_mac("test-nonce-A");
    let clean = |bytes: &[u8]| {
        !bytes
            .windows(signature.len())
            .any(|v| v == signature.as_bytes())
    };
    let o = run("prefix-match")?;
    ensure!(
        o.status.success() && clean(&o.stdout) && o.stderr.is_empty(),
        "prefixed callback capture"
    );
    for file in parent.join("set").read_dir()? {
        ensure!(clean(&fs::read(file?.path())?));
    }
    let fixture: Value =
        serde_json::from_slice(&fs::read(parent.join("set/verify_callback_success.json"))?)?;
    ensure!(
        fixture["input"]["raw"]["headers"]["rb-signature"] == json!(["hmac-sha256={{slot:2}}"])
    );
    replay_published(repo, &o.stdout)?;
    ensure!(clean(&fs::read(repo.join("replay.json"))?));
    for fault in ["prefix-missing", "prefix-case"] {
        let o = run(fault)?;
        ensure!(!o.status.success() && o.stdout.is_empty() && clean(&o.stderr));
        let error = String::from_utf8(o.stderr)?.to_ascii_lowercase();
        ensure!(
            error.contains("rb-signature") && error.contains("prefix"),
            "{fault} diagnostic"
        );
        ensure!(parent.read_dir()?.next().is_none());
    }
    // A prefix is a public recipe literal: one that reveals protected material is refused
    // before any capture, like config values and label literals.
    let fragment = plugin_host::package::hex(&upstream.resource)[..24].to_owned();
    let mut leaky = r.clone();
    let shape = &mut leaky["scenarios"][1]["actions"][1]["wait_callback"]["shape"];
    shape["wire"]["headers"]["rb-signature"] = json!([format!("{fragment}{{{{slot:2}}}}")]);
    shape["slots"].as_array_mut().unwrap().last_mut().unwrap()["at"]["prefix"] =
        json!(fragment.clone());
    fs::write(repo.join(RECIPE), serde_json::to_vec(&leaky)?)?;
    let o = run("prefix-match")?;
    ensure!(!o.status.success() && o.stdout.is_empty() && clean(&o.stderr));
    ensure!(
        o.stderr == b"pluginctl: record: capture failed\n",
        "leaky prefix: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    ensure!(parent.read_dir()?.next().is_none());
    // The same prefix in a named shape file is refused as well.
    let shape = leaky["scenarios"][1]["actions"][1]["wait_callback"]["shape"].take();
    let file = repo.join(RECIPE).parent().unwrap().join("leaky.json");
    fs::write(&file, serde_json::to_vec(&shape)?)?;
    leaky["scenarios"][1]["actions"][1]["wait_callback"]["shape"] = "leaky".into();
    leaky["shapes"] = json!({"leaky":"leaky.json"});
    fs::write(repo.join(RECIPE), serde_json::to_vec(&leaky)?)?;
    let o = run("prefix-match")?;
    ensure!(!o.status.success() && o.stdout.is_empty() && clean(&o.stderr));
    ensure!(
        o.stderr == b"pluginctl: record: capture failed\n",
        "leaky prefix in a shape file: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    ensure!(parent.read_dir()?.next().is_none());
    Ok(())
}

#[test]
fn sim_set_replays_guest_verification_with_each_id_and_without_a_selector() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let repo = tmp.path();
    setup_callback_role(repo)?;
    let upstream = Upstream::new()?;
    let mut recipe = recipe();
    recipe["credentials"]["platform"] = json!({"sim_set":{
        "retired-key":"upstream_public_key_pem",
        "{{identity:upstream_serial_no}}":"upstream_secondary_public_key_pem"
    }});
    recipe["public_identities"] = json!({"upstream_serial_no":{"expected":"current"}});
    fs::write(repo.join(RECIPE), serde_json::to_vec(&recipe)?)?;
    fs::create_dir(repo.join("published"))?;
    let o = record_callback(repo, &upstream, "http://127.0.0.1:1", "sim_set")?;
    ensure!(
        o.status.success(),
        "record and replay: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    for (case, id) in [("success", "current"), ("rotated", "retired-key")] {
        let fixture: Value = serde_json::from_slice(&fs::read(
            repo.join(format!("published/set/verify_callback_{case}.json")),
        )?)?;
        ensure!(
            fixture["slots"][1]["key_id"] == id
                && fixture["credentials"]["platform"]["ids"] == json!(["retired-key", "current"])
                && fixture["expected"]["category"] == "completed"
        );
    }
    replay_published(repo, &o.stdout)
}
