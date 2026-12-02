// Boundary tests from the independent review of the S3g fixes.
use super::tests::{config_manifest, fixture};
use super::*;
use crate::abi::v4::tests::{admitted, crypto_probe};

fn run_with(extra: Vec<(&str, Value)>) -> Result<Report> {
    let mut fs = BTreeMap::new();
    for (op, ss) in [
        (
            "query_payment",
            &[
                "success",
                "rejected",
                "timeout",
                "signature_error",
                "amount_mismatch",
            ][..],
        ),
        ("route_callback", &["success", "malformed"]),
        ("verify_callback", &["success", "signature_error"]),
    ] {
        for s in ss {
            fs.insert(format!("{op}/{s}.json"), canonical(&fixture(op, s)));
        }
    }
    for (label, mut f) in extra {
        f["name"] = format!("{}/{label}", f["operation"].as_str().unwrap()).into();
        fs.insert(format!("{label}.json"), canonical(&f));
    }
    Replay::new(&admitted(config_manifest()).unwrap(), crypto_probe(), &fs)
        .unwrap()
        .run()
}
fn passed(r: &Report, label: &str) -> bool {
    let v = plugin_package::json::object(r.bytes()).unwrap();
    v["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["path"] == format!("{label}.json"))
        .unwrap()["passed"]
        == true
}

// F4 retest: the same amplification must now be refused at parse.
#[test]
fn poc_slot_expansion_total_is_bounded() {
    let mut f = fixture("query_payment", "success");
    let big = BASE64_STANDARD.encode(vec![b'x'; 400 << 10]);
    f["slots"] = json!([{"op":"aead-seal","algorithm":"aes-256-gcm","key":{"data":BASE64_STANDARD.encode([9u8; 32])},"nonce":BASE64_STANDARD.encode([7u8; 12]),"aad":"","parts":[{"data":big}],"encoding":"hex"}]);
    let mut headers = serde_json::Map::new();
    for i in 0..100 {
        headers.insert(format!("H{i}"), json!(["{{slot:0}}"]));
    }
    f["exchanges"][0]["response"]["headers"] = headers.into();
    let e = sample::Sample::parse(&canonical(&f), &config_manifest())
        .err()
        .expect("must be refused");
    eprintln!("refused: {e:#}");
}

// A signature placed in the path: raw spelling passes, percent spelling does not.
fn moved(mode: &str) -> Value {
    let mut f = fixture("query_payment", "success");
    f["config"]["mode"] = mode.into();
    for step in 0..2 {
        let url = format!(
            "https://api.example.com/lookup/{step}{}_1",
            String::from_utf8_lossy(super::spelling::MARK)
        );
        f["exchanges"][step]["request"]["url"] = url.into();
        f["exchanges"][step]["request"]["headers"]["X-Signature"] = json!([""]);
    }
    f["unplaced_signatures"] = json!([]);
    f
}
#[test]
fn poc_percent_spelled_signature_in_the_path() {
    for (mode, want) in [("replay-moved", true), ("replay-moved-percent", false)] {
        let r = run_with(vec![("moved", moved(mode))]);
        match r {
            Ok(r) => {
                eprintln!("{mode}: passed = {}", passed(&r, "moved"));
                assert_eq!(passed(&r, "moved"), want, "{mode}");
            }
            Err(e) => panic!("{mode}: {e:#}"),
        }
    }
}

fn case_passes(f: Value) -> bool {
    let r = run_with(vec![("gap", f)]).unwrap();
    passed(&r, "gap")
}
fn q(mode: &str) -> Value {
    let mut f = fixture("query_payment", "success");
    f["config"]["mode"] = mode.into();
    f
}
fn node(op: &str, alg: &str, enc: &str, parts: Value) -> Value {
    json!({"op":op,"algorithm":alg,"encoding":enc,"parts":parts})
}

#[test]
fn gap_controls_pass() {
    assert!(case_passes(q("replay-signed")));
}
// Kills G07: an extra operand signs other bytes.
#[test]
fn gap_extra_operand_fails() {
    assert!(!case_passes(q("replay-extra-operand")));
}
// Kills D17: bytes after the previous result are part of the message.
#[test]
fn gap_suffix_after_a_value_fails() {
    assert!(!case_passes(q("replay-derived-suffix")));
}
// Kills D08: two values with the same spelling cannot trade places.
#[test]
fn gap_swapped_same_style_values_fail() {
    assert!(!case_passes(q("replay-swap-headers")));
}
// Kills G10: the index of an earlier node is part of the recipe.
#[test]
fn gap_node_index_is_recorded() {
    for (mode, want) in [
        ("replay-three-nodes", true),
        ("replay-three-nodes-swap", false),
    ] {
        let mut f = q(mode);
        let hm = json!({"prefix":[node("digest","sha256","raw",json!([{"sha256":digest(b"first")}])),node("digest","sha256","raw",json!([{"sha256":digest(b"second")}]))],
            "op":"hmac","algorithm":"sha256","encoding":"hex","key":{"secret":"shared"},"parts":[{"node":0},{"node":1}]});
        f["signatures"][0] = hm;
        assert_eq!(case_passes(f), want, "{mode}");
    }
}
// Kills G02: decode and encode of the same credential are different recipes.
#[test]
fn gap_operation_of_a_node_is_recorded() {
    for (mode, want) in [("replay-decode-key", true), ("replay-encode-key", false)] {
        let mut f = q(mode);
        f["signatures"][0] = json!({"prefix":[node("decode","","base64",json!([{"secret":"shared"}]))],
            "op":"hmac","algorithm":"sha256","encoding":"hex","key":{"node":0},"parts":[{"sha256":digest(b"order-id")}]});
        assert_eq!(case_passes(f), want, "{mode}");
    }
}
// Kills D10: a plugin that never verifies does not compute the recorded signature.
#[test]
fn gap_skipped_verification_fails() {
    let mut f = fixture("verify_callback", "success");
    assert!(case_passes(f.clone()));
    f["config"]["mode"] = "callback-replay-skip".into();
    assert!(!case_passes(f));
}
// Kills B05: a secret slot reserves the largest query spelling.
#[test]
fn gap_query_reservation_for_secret_slots() {
    let mut f = fixture("verify_callback", "rsa");
    f["input"]["raw"]["raw_query"] = BASE64_STANDARD
        .encode("{{slot:0:query}}".repeat(2000))
        .into();
    let e = sample::Sample::parse(&canonical(&f), &config_manifest())
        .err()
        .expect("refused");
    assert!(format!("{e:#}").contains("slot expansion limit"), "{e:#}");
}
// Kills B09 and B10.
#[test]
fn gap_signatures_member_is_required_and_strict() {
    let m = config_manifest();
    let mut f = fixture("query_payment", "success");
    assert!(sample::Sample::parse(&canonical(&f), &m).is_ok());
    f.as_object_mut().unwrap().remove("signatures");
    assert!(sample::Sample::parse(&canonical(&f), &m).is_err());
    let mut f = fixture("query_payment", "success");
    f["signatures"][1]["key"] = Value::Null;
    assert!(sample::Sample::parse(&canonical(&f), &m).is_err());
}
// Kills D01: a percent spelling recorded in a path never matches.
#[test]
fn gap_percent_style_recorded_in_a_path() {
    let mut f = fixture("query_payment", "success");
    f["config"]["mode"] = "replay-moved-percent".into();
    for step in 0..2 {
        f["exchanges"][step]["request"]["url"] = format!(
            "https://api.example.com/lookup/{step}{}_1_PCT_ALL",
            String::from_utf8_lossy(super::spelling::MARK)
        )
        .into();
        f["exchanges"][step]["request"]["headers"]["X-Signature"] = json!([""]);
    }
    let r = run_with(vec![("gap", f)]).unwrap();
    eprintln!(
        "percent-in-path actual: {}",
        plugin_package::json::object(r.bytes()).unwrap()["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["path"] == "gap.json")
            .unwrap()["actual"]
    );
    assert!(!passed(&r, "gap"));
}
// Probe D22: the raw bytes of a hex-upper result.
#[test]
fn gap_hex_upper_result_lowered_aborts() {
    let mut f = q("replay-upper-lowered");
    let receipt = json!({"op":"hmac","algorithm":"sha256","key":{"secret":"shared"},"parts":[{"sha256":digest(b"receipt")}],"encoding":"hex-upper"});
    f["signatures"].as_array_mut().unwrap().push(receipt);
    f["unplaced_signatures"] = json!([5]);
    let e = run_with(vec![("gap", f)]).err().expect("must abort");
    assert!(format!("{e:#}").contains("regenerated value"), "{e:#}");
}
