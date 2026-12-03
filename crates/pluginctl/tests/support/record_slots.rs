//! Independent synthetic upstream vectors. Private signing keys never leave this test.
use super::*;
use rsa::{
    PrivateKey,
    pkcs8::{EncodePublicKey, LineEnding},
};
use sha2::Sha256;

#[test]
fn rotated_encrypted_callback_signs_exact_envelope_and_sanitizes_resource() -> Result<()> {
    let make = || PrivateKey::new(&mut getrandom::SysRng, 2048);
    let old = make()?;
    let current = make()?;
    let pem = |key: &PrivateKey| key.to_public_key().to_public_key_pem(LineEnding::LF);
    let mut aes = [0; 32];
    getrandom::fill(&mut aes).unwrap();
    let keys = BTreeMap::from([
        (
            "platform".into(),
            Zeroizing::new(canonical(
                &json!({"old":pem(&old)?,"current":pem(&current)?}),
            )),
        ),
        (
            "resource".into(),
            Zeroizing::new(plugin_host::package::hex(&aes).into_bytes()),
        ),
    ]);
    let plain = br#"{ "buyer":"private-test-buyer", "n": 1 }"#;
    let safe = br#"{ "buyer":"test-buyer", "n": 1 }"#;
    let nonce = *b"public-nonce";
    let mut encrypted = plain.to_vec();
    use ring::aead::*;
    LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &aes).unwrap())
        .seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(b"resource"),
            &mut encrypted,
        )
        .unwrap();
    let prefix = b"{\n \"resource\" : {\"ciphertext\" : \"";
    let suffix = b"\", \"n\":1} }\n";
    let seal = json!({"at":{"json":"/resource/ciphertext"},"op":"aead-seal","algorithm":"aes-256-gcm","encoding":"base64",
        "key":{"secret":"resource","decode":"hex"},"nonce_from":{"literal":BASE64_STANDARD.encode(nonce)},
        "aad_from":{"literal":BASE64_STANDARD.encode("resource")},"parts_from":[{"literal":BASE64_STANDARD.encode(safe)}],
        "plaintext_buyer_fields":[{"at":{"json":"/buyer"},"generator":"text"}]});
    let sign = json!({"at":{"header":"x-signature"},"op":"rsa-sign","algorithm":"rsa-pkcs1-sha256","encoding":"base64",
        "credential":"platform","key_id":"current","parts_from":[{"body":true}]});
    let message = |cipher: &str, sig: &str| {
        json!({"method":"POST","path_suffix":"cb","raw_query":"","headers":{"x-signature":[sig]},
        "body":BASE64_STANDARD.encode([prefix.as_slice(),cipher.as_bytes(),suffix].concat())})
    };
    let signed = |cipher: &[u8], key: &PrivateKey| -> Result<Value> {
        let c = BASE64_STANDARD.encode(cipher);
        let sig =
            key.pkcs1v15_sign::<Sha256>(&[prefix.as_slice(), c.as_bytes(), suffix].concat())?;
        Ok(message(&c, &BASE64_STANDARD.encode(sig)))
    };
    let wire = message("{{slot:0:json}}", "{{slot:1}}");
    let plan = json!({"wire":wire,"slots":[seal,sign]});
    let inv = Replay::recording_inventory();
    let apply = |raw: &Value, plan: &Value| {
        inbound::project(raw, plan, &keys, &|b| inv.protect(b), &[], false)
    };
    let original = signed(&encrypted, &current)?;
    let (_, projected) = apply(&original, &plan)?;
    assert_eq!(projected.wire, wire);
    assert_eq!(
        projected.slots[0]["parts"],
        json!([{"data":BASE64_STANDARD.encode(safe)}])
    );
    assert_eq!(
        projected.slots[1]["parts"],
        json!([{"data":BASE64_STANDARD.encode(prefix)},{"slot":0},{"data":BASE64_STANDARD.encode(suffix)}])
    );
    assert!(apply(&signed(&encrypted, &old)?, &plan).is_err());
    encrypted[0] ^= 1;
    assert!(apply(&signed(&encrypted, &current)?, &plan).is_err());
    let signature = original["headers"]["x-signature"][0].as_str().unwrap();

    for bytes in [b"private-test-buyer".as_slice(), signature.as_bytes()] {
        assert!(
            inv.check(
                "sample",
                &canonical(&json!({"slots":[{"parts":[{"data":BASE64_STANDARD.encode(bytes)}]}]}))
            )
            .is_err()
        );
    }
    Ok(())
}

#[test]
fn nested_form_span_order_and_negative_signature_are_independent() -> Result<()> {
    let keys = transport::Credentials::new();
    let inv = Replay::recording_inventory();
    let public = br#"{ "buyer":"test-buyer","id":"order-1" }"#;
    let private = br#"{ "buyer":"unapproved-buyer-25","id":"order-1" }"#;
    let form = |node: &[u8], sig: &str| {
        format!(
            "x=one&node=%7b%20%22buyer%22%3a%22{}%22%2c%22id%22%3a%22order-1%22%20%7D&x=two&sign={sig}",
            serde_json::from_slice::<Value>(node).unwrap()["buyer"]
                .as_str()
                .unwrap()
        )
    };
    let shape_body = form(public, "{{slot:0:query}}");
    let raw_body = form(
        private,
        "0000000000000000000000000000000000000000000000000000000000000000",
    );
    let msg = |body: &str| json!({"body":BASE64_STANDARD.encode(body),"headers":{},"status":401});
    let selectors = json!([{"form":"node","json":""},{"literal":"Cg=="},{"fields":{"source":"body","exclude":["sign","node"],"separator":"|"}}]);
    let mut plan = json!({"wire":msg(&shape_body),"buyer_fields":[{"at":{"form":"node","json":"/buyer"},"generator":"text"}],"slots":[{
        "at":{"form":"sign"},"op":"digest","algorithm":"sha256","encoding":"hex","parts_from":selectors,"defect":"wrong-message"}]});
    let run = |body: &str, plan: &Value| {
        inbound::project(&msg(body), plan, &keys, &|b| inv.protect(b), &[], true)
    };
    assert!(
        inbound::project(
            &msg(&raw_body),
            &plan,
            &keys,
            &|b| inv.protect(b),
            &[],
            false
        )
        .is_err(),
        "positive case projected a captured bad signature"
    );
    let (matched, p) = run(&raw_body, &plan)?;
    assert!(matched);
    assert_eq!(
        p.slots[0]["parts"],
        json!([{"data":BASE64_STANDARD.encode(b"synthetic wrong message\0")},{"data":BASE64_STANDARD.encode(public)},{"data":"Cg=="},{"data":BASE64_STANDARD.encode("x=one|x=two")}])
    );
    let digest = plugin_host::package::digest(&[private.as_slice(), b"\nx=one|x=two"].concat());
    let valid = form(private, &digest);
    assert!(run(&valid, &plan).is_err());
    plan["slots"][0].as_object_mut().unwrap().remove("defect");
    assert!(run(&raw_body, &plan).is_err());
    assert!(run(&valid, &plan)?.0);
    assert!(run(&format!("{valid}&node=duplicate"), &plan).is_err());
    Ok(())
}

#[test]
fn decoded_secret_operand_prior_output_and_exact_decimal_span() -> Result<()> {
    use sha2::Digest;
    let id = "shared";
    let mut key = [0; 32];
    getrandom::fill(&mut key).unwrap();
    let keys = BTreeMap::from([(
        id.into(),
        Zeroizing::new(BASE64_STANDARD.encode(key).into_bytes()),
    )]);
    let span = br#"{ "price":7.300e1, "word":"a\u0062" }"#;
    let json = [br#"{"signed": "#.as_slice(), span, b"}"].concat();
    let first = plugin_host::package::hex(&Sha256::digest([span, key.as_slice()].concat()));
    let second = plugin_host::package::digest(&[b"prefix".as_slice(), first.as_bytes()].concat());
    let raw = json!({"status":200,"headers":{"x-a":[first],"x-b":[second],"x-input":["prefix","tail"]},"body":BASE64_STANDARD.encode(json)});
    let mut wire = raw.clone();
    wire["headers"]["x-a"][0] = "{{slot:0}}".into();
    wire["headers"]["x-b"][0] = "{{slot:1}}".into();
    let mut plan = json!({"wire":wire,"slots":[
        {"op":"digest","algorithm":"sha256","encoding":"hex","at":{"header":"x-a"},"parts_from":[{"json":"/signed"},{"secret":id,"decode":"base64"}]},
        {"op":"digest","algorithm":"sha256","encoding":"hex","at":{"header":"x-b"},"parts_from":[{"header":"x-input","index":0},{"slot":0}]}]});
    let inv = Replay::recording_inventory();
    let run = |p: &Value| inbound::project(&raw, p, &keys, &|b| inv.protect(b), &[], false);
    let (matched, p) = run(&plan)?;
    assert!(matched);
    assert_eq!(
        p.slots[0]["parts"],
        json!([{"data":BASE64_STANDARD.encode(span)},{"secret":id,"decode":"base64"}])
    );
    assert_eq!(p.slots[1]["parts"][1], json!({"slot":0}));
    plan["slots"][1]["parts_from"][0]
        .as_object_mut()
        .unwrap()
        .remove("index");
    assert_eq!(run(&plan).err().unwrap().to_string(), "slot 1");
    Ok(())
}
