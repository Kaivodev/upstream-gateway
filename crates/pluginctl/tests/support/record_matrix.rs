//! Exercise the pre-write inventory with the same canonical documents the gate scans.
use super::*;
use base64::prelude::*;
use plugin_host::abi::v4::replay::Replay;

fn nodes(value: &Value, path: &str, out: &mut Vec<(String, bool)>) {
    out.push((path.into(), false));
    if let Some(map) = value.as_object() {
        for (k, v) in map {
            let child = format!("{path}/{}", k.replace('~', "~0").replace('/', "~1"));
            out.push((child.clone(), true));
            nodes(v, &child, out);
        }
    } else if let Some(items) = value.as_array() {
        for (i, v) in items.iter().enumerate() {
            nodes(v, &format!("{path}/{i}"), out);
        }
    }
}
#[test]
fn cartesian_spellings_cover_fixture_members_keys_and_typed_bytes() -> Result<()> {
    let canary = "buyer/é+quartz🙂";
    let inv = Replay::recording_inventory();
    inv.protect(canary.as_bytes())?;
    let spelling = vec![
        canary.to_string(),
        plugin_host::package::hex(canary.as_bytes()),
        plugin_host::package::hex(canary.as_bytes()).to_uppercase(),
        "%XX%62uyer%2f%C3%a9%2Bquartz%F0%9f%99%82%0g".to_owned(),
        BASE64_STANDARD.encode(canary),
        BASE64_STANDARD_NO_PAD.encode(canary),
        BASE64_URL_SAFE.encode(canary),
        BASE64_URL_SAFE_NO_PAD.encode(canary),
        BASE64_STANDARD.encode(r#"{"ignored":"buyer\u002f\u00e9+quartz\ud83d\ude42"}"#),
        r#"{"buyer\/\u00e9+quartz\ud83d\ude42":0}"#.to_owned(),
        BASE64_STANDARD.encode(format!("a{canary}z")),
        BASE64_STANDARD.encode(format!("ab{canary}z")),
    ];
    assert!(
        BASE64_STANDARD.encode(canary).contains('+')
            && BASE64_STANDARD.encode(canary).ends_with("==")
    );
    // Union of the S3g projections. Individual operations exercise the same scan
    // with their admitted subset of these paths in the loopback integration tests.
    let money = json!({"amount":"1","currency":"USD"});
    let attributes = json!([{"name":"ref","value":"v"}]);
    let order = json!({"order_id":"o","upstream_id":"u","money":money,"created_at":"t","pay_before":"t","references":attributes,"facts":attributes,"state":"c3Q="});
    let raw = json!({"method":"POST","path_suffix":"s","raw_query":"","headers":{"x":["one","two"]},"body":"","source_ip":"s"});
    let subject = json!({"kind":"order","wire_id":"w","wire_refund_id":"f","reference":"r"});
    let refund_input =
        json!({"refund_id":"f","upstream_refund_id":"u","money":money,"total":money});
    let mut input = json!({"raw":raw,"order":order,"subject":subject,"refund":refund_input,
        "attributes":attributes,"intent":"i","reason":"r","callback_url":"u"});
    for record in [&order, &raw, &refund_input] {
        input
            .as_object_mut()
            .unwrap()
            .extend(record.as_object().unwrap().clone());
    }
    let movement = json!({"id":"i","kind":"charge","money":money,"final":true,"occurred_at":"t"});
    let payment = json!({"order_id":"o","upstream_id":"u","money":money,"status":"pending","binding":"none",
        "references":attributes,"facts":attributes,"movements":[movement],"paid_at":"t","expires_at":"t",
        "instruction":{"kind":"form_post","value":"u","fields":attributes}});
    let mut refund = refund_input;
    refund.as_object_mut().unwrap().extend(json!({"order_id":"o","status":"pending","binding":"none","succeeded_at":"t","facts":attributes}).as_object().unwrap().clone());
    let mut routed = subject.clone();
    routed["order_id"] = "o".into();
    routed["refund_id"] = "f".into();
    let result = json!({"state":"cw==","code":"c","payment":payment,"refund":refund,"subjects":[routed],
        "events":[{"event_id":"p","occurred_at":"t","body":{"payment":payment}},{"event_id":"r","occurred_at":"t","body":{"refund":refund}}],
        "ack":{"status":200,"body":"ok","content_type":"text/plain"}});
    let atoms =
        json!([{"sha256":"s"},{"node":0},{"value":1},{"secret":"a"},[{"sha256":"s"},{"value":1}]]);
    let node = json!({"op":"hmac","algorithm":"sha256","key":{"secret":"a"},"parts":atoms,"encoding":"hex"});
    let mut descriptor = node.clone();
    descriptor["prefix"] = json!([node]);
    let slot = json!({"op":"aead-seal","encoding":"base64","algorithm":"aes-256-gcm","key":{"secret":"a","decode":"hex"},"nonce":"bg==","aad":"YQ==",
        "parts":[{"data":"Yg=="},{"slot":0},{"secret":"a","decode":"hex"}],"credential":"b","key_id":"one"});
    let sample = json!({"name":"case","source":"test","operation":"verify_callback","time":"t","random_seed":"s","config":{"pid":"test"},
        "credentials":{"a":{"format":"hex","bytes":32},"b":{"ids":["one","two"]}},"input":input,"signatures":[descriptor],"unplaced_signatures":[1],"slots":[slot],
        "exchanges":[{"request":{"method":"POST","url":"u","headers":raw["headers"],"body":""},"response":{"status":200,"headers":raw["headers"],"body":""}},{"error":"connect"}],
        "expected":{"category":"completed","requests":0,"responses":0,"code":"c","diagnostic":"d","result":result}});
    inv.check(
        "fixtures/case.json",
        &plugin_package::json::canonical(&sample),
    )?;
    let mut places = Vec::new();
    nodes(&sample, "", &mut places);
    for (path, key) in places.iter().filter(|(p, _)| !p.is_empty()) {
        for s in &spelling {
            let mut fixture = sample.clone();
            if *key {
                let (parent, name) = path.rsplit_once('/').unwrap();
                let map = fixture
                    .pointer_mut(parent)
                    .unwrap()
                    .as_object_mut()
                    .unwrap();
                let v = map.remove(name).unwrap();
                map.insert(s.clone(), v);
            } else {
                *fixture.pointer_mut(path).unwrap() = s.clone().into();
            }
            ensure!(
                inv.check(
                    "fixtures/case.json",
                    &plugin_package::json::canonical(&fixture)
                )
                .is_err(),
                "unscanned {path}"
            );
        }
    }
    let short = Replay::recording_inventory();
    short.protect(&[0xf1, 0xbe, 0x02])?;
    for field in [
        "data",
        "nonce",
        "aad",
        "state",
        "body",
        "raw_query",
        "random_seed",
    ] {
        for offset in 0..3 {
            let mut bytes = vec![0xaa; offset];
            bytes.extend([0xf1, 0xbe, 0x02, 0xcc]);
            ensure!(
                short
                    .check(
                        "sample",
                        &serde_json::to_vec(&json!({field:BASE64_STANDARD.encode(bytes)}))?
                    )
                    .is_err()
            );
        }
    }
    Ok(())
}

#[test]
fn reconstructed_repeated_values_and_slot_data_are_scanned() -> Result<()> {
    let canary = key();
    let (a, b) = canary.split_at(canary.len() / 2);
    let inv = Replay::recording_inventory();
    inv.protect(canary.as_bytes())?;
    for field in [
        json!({"headers":{"x-joined":[a,b]}}),
        json!({"raw_query":BASE64_STANDARD.encode(format!("r={a}&other=public&r={b}"))}),
        json!({"slots":[{"parts":[{"data":BASE64_STANDARD.encode(a)},{"data":BASE64_STANDARD.encode(b)}]}]}),
    ] {
        ensure!(
            inv.check("sample", &plugin_package::json::canonical(&field))
                .is_err(),
            "logical field escaped the inventory"
        );
    }
    Ok(())
}
