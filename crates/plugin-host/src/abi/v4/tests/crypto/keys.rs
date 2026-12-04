use super::*;
use ring::aead;
use sha2::Sha512;

#[test]
fn rsa_sign_and_verify_use_standard_pkcs1v15() {
    let env = Arc::new(Env::rsa());
    let key = env.private.as_ref().unwrap();
    let public = PublicKey::from(&**key);
    let mut s = setup(env.clone());
    for alg in ["rsa-pkcs1-sha1", RSA, "rsa-pkcs1-sha512"] {
        let parts = || vec![data(b"a=1&key="), secret("shared")];
        let msg = [&b"a=1&key="[..], &env.shared].concat();
        let sig = s
            .compute(vec![node(
                "sign",
                alg,
                Some(secret("sign")),
                parts(),
                "raw",
            )])
            .unwrap();
        macro_rules! reference {
            ($d:ty) => {{
                public.pkcs1v15_verify::<$d>(&msg, &sig).unwrap();
                key.pkcs1v15_sign::<$d>(&msg).unwrap()
            }};
        }
        let signed = match alg {
            "rsa-pkcs1-sha1" => reference!(sha1::Sha1),
            RSA => reference!(Sha256),
            _ => reference!(Sha512),
        };
        assert!(
            s.verify(alg.into(), "verify".into(), None, parts(), signed)
                .unwrap()
        );
        for bad in [
            vec![],
            sig[..sig.len() - 1].to_vec(),
            [sig.as_slice(), &[0]].concat(),
            vec![0xff; sig.len()],
        ] {
            assert!(
                !s.verify(alg.into(), "verify".into(), None, parts(), bad)
                    .unwrap()
            );
        }
        assert!(
            !s.verify(
                alg.into(),
                "verify".into(),
                None,
                vec![data(b"another")],
                sig
            )
            .unwrap()
        );
    }
    assert_eq!(env.reads.load(Ordering::Relaxed), 1);
}

fn canonical_text(value: Value) -> String {
    String::from_utf8(canonical(&value)).unwrap()
}

#[test]
fn rotated_keys_are_parsed_once_and_only_the_selected_key_verifies() {
    let first = test_key();
    let second = PrivateKey::new(&mut getrandom::SysRng, 2048).unwrap();
    let pem = |k: &PrivateKey| {
        PublicKey::from(k)
            .to_public_key_pem(LineEnding::LF)
            .unwrap()
    };
    let id = "~".repeat(128);
    let env = Arc::new(Env {
        pem: canonical_text(
            json!({"!":pem(&first),"two":pem(&second),"three":pem(&second),id.clone():pem(&first)}),
        ),
        ..Env::default()
    });
    let msg = b"canonical";
    let sig = first.pkcs1v15_sign::<Sha256>(msg).unwrap();
    for operation in 1..=2 {
        let mut s = setup(env.clone());
        for (id, expected) in [
            ("!", true),
            (id.as_str(), true),
            ("two", false),
            ("unknown", false),
            ("", false),
        ] {
            assert_eq!(
                s.verify(
                    RSA.into(),
                    "set".into(),
                    Some(id.into()),
                    vec![data(msg)],
                    sig.clone()
                )
                .unwrap(),
                expected
            );
        }
        assert_eq!(env.reads.load(Ordering::Relaxed), operation);
    }
    let env = Arc::new(Env {
        pem: canonical_text(json!({"only":pem(&second)})),
        ..Env::default()
    });
    assert!(
        !setup(env)
            .verify(
                RSA.into(),
                "set".into(),
                Some("only".into()),
                vec![data(msg)],
                sig
            )
            .unwrap()
    );
}

#[test]
fn rsa_set_without_id_accepts_either_key_and_rejects_mismatch() {
    let first = test_key();
    let second = PrivateKey::new(&mut getrandom::SysRng, 2048).unwrap();
    let pem = |key: &PrivateKey| {
        key.to_public_key()
            .to_public_key_pem(LineEnding::LF)
            .unwrap()
    };
    let env = Arc::new(Env {
        pem: canonical_text(json!({"primary":pem(&first),"secondary":pem(&second)})),
        ..Env::default()
    });
    let mut state = setup(env.clone());
    let msg = b"rotation";
    for (signer, text, id, expected) in [
        (&*first, msg.as_slice(), None, true),
        (&second, msg, None, true),
        (&second, b"other", None, false),
        (&second, msg, Some("unknown"), false),
    ] {
        let signature = signer.pkcs1v15_sign::<Sha256>(text).unwrap();
        assert_eq!(
            state
                .verify(
                    RSA.into(),
                    "set".into(),
                    id.map(str::to_owned),
                    vec![data(msg)],
                    signature
                )
                .unwrap(),
            expected
        );
    }
    assert_eq!(env.reads.load(Ordering::Relaxed), 1);
}

#[test]
fn malformed_credentials_never_turn_into_signature_mismatches() {
    use rsa::pkcs1::EncodeRsaPublicKey;
    let pem = Env::rsa().pem;
    let weak = PublicKey::from(&PrivateKey::new(&mut getrandom::SysRng, 2047).unwrap())
        .to_public_key_pem(LineEnding::LF)
        .unwrap();
    let pkcs1 = PublicKey::from(&*test_key())
        .to_pkcs1_pem(LineEnding::LF)
        .unwrap();
    for (name, text) in [
        ("verify", "no key".into()),
        ("verify", weak.clone()),
        ("verify", pkcs1),
        ("verify", format!("{pem}{pem}")),
        ("set", "[]".into()),
        ("set", "{}".into()),
        ("set", "{".into()),
        (
            "set",
            canonical_text(json!({"a":&pem,"b":&pem,"c":&pem,"d":&pem,"e":&pem})),
        ),
        ("set", canonical_text(json!({"":&pem}))),
        ("set", canonical_text(json!({"x".repeat(129):&pem}))),
        ("set", canonical_text(json!({" ":&pem}))),
        ("set", canonical_text(json!({"\u{7f}":&pem}))),
        ("set", canonical_text(json!({"\u{f1}":&pem}))),
        ("set", canonical_text(json!({"a":3}))),
        ("set", canonical_text(json!({"a":&pem,"b":weak}))),
        ("set", "{\"a\":\"x\",\"a\":\"y\"}".into()),
        ("set", format!(" {}", canonical_text(json!({"a":&pem})))),
        ("set", serde_json::to_string(&json!({"a":&pem})).unwrap()),
    ] {
        let mut s = setup(Arc::new(Env {
            pem: text,
            ..Env::default()
        }));
        let result = s.verify(
            RSA.into(),
            name.into(),
            (name == "set").then(|| "missing".into()),
            vec![],
            vec![],
        );
        fault(&mut s, result, "credential_unavailable");
    }
}

#[test]
fn verify_operand_limits_key_selection_and_capability() {
    let env = Arc::new(Env::rsa());
    let mut s = setup(env.clone());
    for (name, id) in [
        ("verify", Some("one")),
        ("shared", None),
        ("sign", None),
        ("typo", None),
    ] {
        let r = s.verify(
            RSA.into(),
            name.into(),
            id.map(str::to_owned),
            vec![],
            vec![],
        );
        fault(&mut s, r, "crypto_key");
    }
    for (op, code) in [
        (Operand::Node(0), "crypto_graph"),
        (secret("verify"), "crypto_key"),
        (secret("sign"), "crypto_key"),
        (secret("absent"), "crypto_key"),
    ] {
        let r = s.verify(RSA.into(), "verify".into(), None, vec![op], vec![]);
        fault(&mut s, r, code);
    }
    for bad in ["ext:sha256", "sha256"] {
        let r = s.verify(bad.into(), "verify".into(), None, vec![], vec![]);
        fault(&mut s, r, "crypto_algorithm");
    }
    assert_eq!(env.reads.load(Ordering::Relaxed), 0);
    for extra in [0, 1] {
        for parts in [
            vec![data(&[]); 64 + extra],
            vec![secret("shared"), data(&vec![0; LIMIT - 32 + extra])],
        ] {
            let r = s.verify(RSA.into(), "verify".into(), None, parts, vec![]);
            if extra == 0 {
                assert!(!r.unwrap());
            } else {
                fault(&mut s, r, "crypto_graph");
            }
        }
    }
    Arc::get_mut(&mut s.manifest)
        .unwrap()
        .requires
        .retain(|c| c != CAPS[3]);
    let r = s.verify(RSA.into(), "verify".into(), None, vec![], vec![]);
    fault(&mut s, r, "capability_undeclared");
}

#[test]
fn nist_aes256_gcm_examples() {
    // NIST GCM-AES256 examples 1 and 2, full-length tags.
    // https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Standards-and-Guidelines/documents/examples/AES_GCM.pdf
    let key = unhex(&"feffe9928665731c6d6a8f9467308308".repeat(2));
    let nonce = unhex("cafebabefacedbaddecaf888");
    let mut s = fresh();
    for (plain, sealed) in [
        ("", "fd2caa16a5832e76aa132c1453eeda7e"),
        (
            "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255",
            "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662898015adb094dac5d93471bdec1a502270e3cc6c",
        ),
    ] {
        assert!(
            s.open(
                AES.into(),
                vec![],
                data(&key),
                nonce.clone(),
                vec![],
                unhex(sealed)
            )
            .unwrap()
            .unwrap()
                == unhex(plain)
        );
    }
}

fn seal(key: &[u8], aad: &[u8], plain: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let key = aead::LessSafeKey::new(aead::UnboundKey::new(&aead::AES_256_GCM, key).unwrap());
    let nonce: [u8; 12] = random(12).try_into().unwrap();
    let mut sealed = plain.to_vec();
    key.seal_in_place_append_tag(
        aead::Nonce::assume_unique_for_key(nonce),
        aead::Aad::from(aad),
        &mut sealed,
    )
    .unwrap();
    (nonce.to_vec(), sealed)
}

#[test]
fn open_shared_or_derived_keys_ciphertext_failures_and_plaintext_limits() {
    let env = Arc::new(Env::default());
    let mut s = setup(env.clone());
    let derived = s
        .compute(vec![digest(vec![secret("shared"), data(b"context")])])
        .unwrap();
    for (key, bytes) in [
        (data(&derived), derived.as_slice()),
        (secret("shared"), env.shared.as_slice()),
    ] {
        let (nonce, sealed) = seal(bytes, b"aad", b"upstream payload");
        assert!(
            s.open(
                AES.into(),
                vec![],
                key.clone(),
                nonce.clone(),
                b"aad".to_vec(),
                sealed.clone()
            )
            .unwrap()
            .unwrap()
                == b"upstream payload"
        );
        let mut corrupt = sealed.clone();
        *corrupt.last_mut().unwrap() ^= 1;
        for (iv, aad, cipher) in [
            (vec![0; 11], b"aad".as_slice(), sealed.clone()),
            (vec![0; 13], b"aad", sealed.clone()),
            (nonce.clone(), b"wrong", sealed.clone()),
            (nonce.clone(), b"aad", vec![0; 15]),
            (nonce.clone(), b"aad", corrupt),
        ] {
            assert!(
                matches!(s.open(AES.into(), vec![],key.clone(),iv,aad.to_vec(),cipher).unwrap(),Err(e) if e=="open_failed")
            );
        }
    }
    for key in [
        data(&[0; 31]),
        data(&[0; 33]),
        secret("verify"),
        secret("sign"),
        secret("absent"),
        Operand::Node(0),
    ] {
        let code = if matches!(key, Operand::Node(_)) {
            "crypto_graph"
        } else {
            "crypto_key"
        };
        let r = s.open(AES.into(), vec![], key, vec![], vec![], vec![]);
        fault(&mut s, r, code);
    }
    for len in [LIMIT, LIMIT + 1] {
        let (nonce, sealed) = seal(&derived, b"", &vec![1; len]);
        let r = s
            .open(AES.into(), vec![], data(&derived), nonce, vec![], sealed)
            .unwrap();
        if len == LIMIT {
            assert!(r.unwrap().len() == len);
        } else {
            assert!(matches!(r,Err(e) if e=="open_failed"));
        }
    }
    let (nonce, sealed) = seal(&derived, b"", &env.shared);
    let r = s.open(AES.into(), vec![], data(&derived), nonce, vec![], sealed);
    fault(&mut s, r, "secret_leak");
    let r = s.open(
        "ext:aes".into(),
        vec![],
        data(&derived),
        vec![],
        vec![],
        vec![],
    );
    fault(&mut s, r, "crypto_algorithm");
    Arc::get_mut(&mut s.manifest)
        .unwrap()
        .requires
        .retain(|c| c != CAPS[4]);
    let r = s.open(AES.into(), vec![], data(&derived), vec![], vec![], vec![]);
    fault(&mut s, r, "capability_undeclared");
}

#[test]
fn only_a_successful_nonempty_open_suppresses_operation_logs() {
    for (len, authentic) in [(1, true), (8, true), (4097, true), (8, false), (0, true)] {
        let env = Arc::new(Env::default());
        let mut s = setup(env.clone());
        let plain = vec![b'x'; len];
        s.log("info".into(), "before".into(), vec![]).unwrap();
        let (nonce, mut sealed) = seal(&env.shared, b"", &plain);
        if !authentic {
            *sealed.last_mut().unwrap() ^= 1;
        }
        let result = s
            .open(AES.into(), vec![], secret("shared"), nonce, vec![], sealed)
            .unwrap();
        if authentic {
            assert!(result.unwrap() == plain);
        } else {
            assert!(matches!(result, Err(e) if e == "open_failed"));
        }

        // Subsequent empty or failed opens must preserve the operation's log decision.
        let (nonce, sealed) = seal(&env.shared, b"", b"");
        assert!(
            s.open(AES.into(), vec![], secret("shared"), nonce, vec![], sealed)
                .unwrap()
                .unwrap()
                .is_empty()
        );
        assert!(
            s.open(AES.into(), vec![], secret("shared"), vec![], vec![], vec![])
                .unwrap()
                .is_err()
        );
        let message = if len > 4096 { "xxx" } else { "after" };
        s.log("info".into(), message.into(), vec![]).unwrap();
        s.finish();
        let logs = env.logs.lock().unwrap();
        if authentic && len != 0 {
            assert!(logs.is_empty());
        } else {
            assert_eq!(logs.len(), 2);
            assert_eq!(logs[0]["message"], "before");
            assert_eq!(logs[1]["message"], message);
        }
    }
}

#[test]
fn only_final_secret_derived_results_filter_crypto_logs() {
    let env = Arc::new(Env::rsa());
    let mut s = setup(env.clone());
    let literal = random(32);
    let signature = test_key().pkcs1v15_sign::<Sha256>(b"sample").unwrap();
    let intermediate = Sha256::digest(&env.shared);
    let public_result = s.compute(vec![digest(vec![data(&literal)])]).unwrap();
    assert!(
        s.verify(
            RSA.into(),
            "verify".into(),
            None,
            vec![data(b"sample")],
            signature.clone()
        )
        .unwrap()
    );
    assert!(
        s.open(AES.into(), vec![], data(&literal), vec![], vec![], vec![])
            .unwrap()
            .is_err()
    );
    s.compute(vec![
        digest(vec![secret("shared")]),
        node(
            "hmac",
            "sha256",
            Some(data(&literal)),
            vec![Operand::Node(0), data(b"message")],
            "raw",
        ),
    ])
    .unwrap();
    for value in [&literal[..], &signature, &intermediate, &public_result] {
        s.log("info".into(), BASE64_STANDARD.encode(value), vec![])
            .unwrap();
    }
    s.finish();
    assert_eq!(env.logs.lock().unwrap().len(), 4);

    let mut s = setup(env.clone());
    s.log("info".into(), BASE64_STANDARD.encode(signature), vec![])
        .unwrap();
    s.compute(vec![signed(vec![data(b"sample")])]).unwrap();
    s.finish();
    assert_eq!(env.logs.lock().unwrap().len(), 4);
}

#[test]
fn signature_logs_after_the_retention_budget_is_full() {
    for fill in [false, true] {
        let env = Arc::new(Env::rsa());
        let mut s = setup(env.clone());
        if fill {
            let filler = vec![b'f'; (16 << 10) - 32];
            for _ in 0..64 {
                s.compute(vec![
                    node(
                        "hmac",
                        "sha256",
                        Some(secret("shared")),
                        vec![data(b"x")],
                        "raw",
                    ),
                    concat(vec![Operand::Node(0), data(&filler)]),
                ])
                .unwrap();
            }
        }
        let signature = s.compute(vec![signed(vec![data(b"sample")])]).unwrap();
        s.log("info".into(), BASE64_STANDARD.encode(signature), vec![])
            .unwrap();
        s.finish();
        assert!(env.logs.lock().unwrap().is_empty(), "filled budget: {fill}");
    }
}

#[test]
fn oversized_secret_result_withholds_even_unrelated_logs() {
    for extra in [0, 1] {
        let env = Arc::new(Env::default());
        let mut s = setup(env.clone());
        s.log("info".into(), "before".into(), vec![]).unwrap();
        s.compute(vec![
            digest(vec![secret("shared"), data(b"x")]),
            concat(vec![
                Operand::Node(0),
                data(&vec![0; (16 << 10) - 32 + extra]),
            ]),
        ])
        .unwrap();
        s.compute(vec![digest(vec![data(b"public")])]).unwrap();
        s.log("info".into(), "after".into(), vec![]).unwrap();
        s.finish();
        assert_eq!(
            env.logs.lock().unwrap().len(),
            if extra == 0 { 2 } else { 0 }
        );
    }
}

#[test]
fn recorded_results_filter_logs_from_eight_bytes_in_every_scanner_encoding() {
    use crate::abi::v4::scan::encoded;
    for len in [7, 8] {
        let bytes = &b"??? >%\\\""[..len];
        let hex = crate::package::hex(bytes);
        let quoted = serde_json::to_string(std::str::from_utf8(bytes).unwrap()).unwrap();
        let mut forms = vec![
            bytes.to_vec(),
            hex.to_ascii_uppercase().into_bytes(),
            hex.into_bytes(),
            quoted.as_bytes()[1..quoted.len() - 1].to_vec(),
        ];
        for engine in [
            BASE64_STANDARD,
            BASE64_STANDARD_NO_PAD,
            BASE64_URL_SAFE,
            BASE64_URL_SAFE_NO_PAD,
        ] {
            forms.push(engine.encode(bytes).into_bytes());
        }
        for lower in [true, false] {
            for form in [true, false] {
                forms.push(encoded(bytes, form, lower));
            }
        }
        for form in forms {
            let env = Arc::new(Env::default());
            let mut s = setup(env.clone());
            let text = String::from_utf8(form).unwrap();
            s.log("info".into(), text[..3].into(), vec![]).unwrap();
            s.compute_results.push(Zeroizing::new(bytes.to_vec()));
            s.log("info".into(), text[3..].into(), vec![]).unwrap();
            s.finish();
            assert_eq!(env.logs.lock().unwrap().is_empty(), len == 8);
        }
    }
}

#[test]
fn pem_private_key_is_validated_and_scanned() {
    use rsa::pkcs8::EncodePrivateKey;
    struct Pem(Zeroizing<Vec<u8>>);
    impl Environment for Pem {
        fn secret(&self, _: &str, _: &Cancellation) -> anyhow::Result<Zeroizing<Vec<u8>>> {
            Ok(self.0.clone())
        }
    }
    let mut m = manifest("verification", QUERIES, "standard");
    m.credentials.insert("sign".into(), "rsa-private".into());
    m.requires.push("crypto.rsa-sign@1".into());
    let m = Arc::new(m);
    let (_, loaded) = shared("verification");
    let mut cases = vec![
        (b"malformed".to_vec(), false),
        (
            PrivateKey::new(&mut getrandom::SysRng, 2047)
                .unwrap()
                .to_pkcs8_pem(LineEnding::LF)
                .unwrap()
                .as_bytes()
                .to_vec(),
            false,
        ),
        (
            test_key()
                .to_pkcs8_pem(LineEnding::LF)
                .unwrap()
                .as_bytes()
                .to_vec(),
            true,
        ),
    ];
    if !cfg!(debug_assertions) {
        let key = Arc::new(PrivateKey::new(&mut getrandom::SysRng, 8193).unwrap());
        cases.push((
            key.to_pkcs8_pem(LineEnding::LF)
                .unwrap()
                .as_bytes()
                .to_vec(),
            false,
        ));
        let env = Arc::new(Env {
            private: Some(key),
            ..Env::default()
        });
        let mut s = State::new(loaded, env, Default::default(), &[]);
        s.manifest = m.clone();
        assert_eq!(s.prepare(false), Err("credential_unavailable"));
    }
    for (bytes, valid) in cases {
        let credential = Arc::new(Pem(Zeroizing::new(bytes)));
        let mut s = State::new(loaded, credential.clone(), Default::default(), &[]);
        s.manifest = m.clone();
        if valid {
            s.prepare(false).unwrap();
            s.deadline = Instant::now() + Duration::from_secs(30);
            let r = s.compute(vec![signed(vec![data(b"payload")])]).unwrap();
            PublicKey::from(&*test_key())
                .pkcs1v15_verify::<Sha256>(b"payload", &r)
                .unwrap();
            let r = s.equal(credential.0.to_vec(), vec![]);
            fault(&mut s, r, "secret_leak");
        } else {
            assert_eq!(s.prepare(false), Err("credential_unavailable"));
        }
    }
}

#[test]
fn open_rejects_a_shared_key_of_the_wrong_length() {
    for len in [31, 33] {
        let mut s = setup(Arc::new(Env {
            shared: Zeroizing::new(random(len)),
            ..Env::default()
        }));
        let r = s.open(AES.into(), vec![], secret("shared"), vec![], vec![], vec![]);
        fault(&mut s, r, "crypto_key");
    }
}

#[test]
fn shared_credential_size_is_checked_at_both_ends() {
    for (len, expected) in [
        (15, Err("credential_unavailable")),
        (16, Ok(())),
        (16384, Ok(())),
        (16385, Err("credential_unavailable")),
    ] {
        let env = Env {
            shared: Zeroizing::new(random(len)),
            ..Env::default()
        };
        assert_eq!(
            unprepared(Arc::new(env)).prepare(false),
            expected,
            "length {len}"
        );
    }
}

fn prepare_typed(key: PrivateKey) -> Result<(), &'static str> {
    unprepared(Arc::new(Env {
        private: Some(Arc::new(key)),
        ..Env::default()
    }))
    .prepare(false)
}

#[test]
fn typed_rsa_key_must_pass_normal_validation() {
    use rsa::{BoxedUint, traits::PrivateKeyParts};
    let source = test_key();
    // The test-only constructor permits exponent one, which normal RSA validation rejects.
    let key = PrivateKey::from_components_with_large_exponent(
        source.n().as_ref().clone(),
        BoxedUint::one(),
        BoxedUint::one(),
        source.primes().iter().map(|p| p.as_ref().clone()).collect(),
    )
    .unwrap();
    assert_eq!(key.n().bit_width(), 2048);
    assert!(key.validate().is_err());
    assert_eq!(prepare_typed(key), Err("credential_unavailable"));
}

#[test]
fn typed_rsa_key_size_is_checked_at_both_ends() {
    use rsa::{BoxedUint, traits::PrivateKeyParts};
    let small = PrivateKey::new(&mut getrandom::SysRng, 2047).unwrap();
    assert_eq!(small.n().bit_width(), 2047);
    assert!(small.validate().is_ok());
    assert_eq!(prepare_typed(small), Err("credential_unavailable"));

    // Multiprime RSA keeps the oversized-key case fast in debug builds.
    let mut primes = Vec::new();
    for _ in 0..4 {
        let key = PrivateKey::new(&mut getrandom::SysRng, 2048).unwrap();
        primes.extend(key.primes().iter().map(|p| p.as_ref().clone()));
    }
    primes.push(BoxedUint::from(17u32));
    let large = PrivateKey::from_primes(primes, BoxedUint::from(65537u32)).unwrap();
    assert!(large.n().bit_width() > 8192);
    assert!(large.validate().is_ok());
    assert_eq!(prepare_typed(large), Err("credential_unavailable"));
}

#[test]
fn open_graph_key_is_a_terminal_use_with_shared_graph_budgets() {
    let env = Arc::new(Env::default());
    let mut s = setup(env.clone());
    let shared_digest = || digest(vec![secret("shared")]);
    let key = Sha256::digest(&env.shared);
    let (nonce, sealed) = seal(&key, b"aad", b"plaintext");
    let mut open = |nodes, key| {
        s.open(
            AES.into(),
            nodes,
            key,
            nonce.clone(),
            b"aad".to_vec(),
            sealed.clone(),
        )
    };
    assert!(
        open(vec![shared_digest()], Operand::Node(0))
            .unwrap()
            .unwrap()
            == b"plaintext"
    );
    assert!(s.compute_results.is_empty());
    for (nodes, key, code) in [
        (vec![shared_digest()], data(&[7; 32]), "crypto_graph"),
        (vec![shared_digest()], secret("shared"), "crypto_graph"),
        (vec![], Operand::Node(0), "crypto_graph"),
        (vec![shared_digest()], Operand::Node(1), "crypto_graph"),
        (
            vec![shared_digest(), shared_digest()],
            Operand::Node(0),
            "crypto_graph",
        ),
        (
            vec![shared_digest(), shared_digest()],
            Operand::Node(1),
            "crypto_graph",
        ),
        (
            vec![node("digest", "md5", None, vec![secret("shared")], "raw")],
            Operand::Node(0),
            "crypto_key",
        ),
        (
            vec![
                shared_digest(),
                node("encode", "", None, vec![Operand::Node(0)], "raw"),
            ],
            Operand::Node(1),
            "crypto_secret",
        ),
    ] {
        let result = s.open(AES.into(), nodes, key, vec![], vec![], vec![]);
        fault(&mut s, result, code);
    }
    for extra in [0, 1] {
        for nodes in [
            vec![digest(vec![data(b""); 63 + extra])],
            vec![digest(vec![Operand::Data(vec![0; LIMIT - 32 + extra])])],
            (0..16 + extra)
                .map(|i| {
                    digest(if i == 0 {
                        vec![]
                    } else {
                        vec![Operand::Node((i - 1) as u32)]
                    })
                })
                .collect(),
        ] {
            let index = nodes.len() as u32 - 1;
            let r = s.open(
                AES.into(),
                nodes,
                Operand::Node(index),
                vec![],
                vec![],
                vec![],
            );
            if extra == 0 {
                assert!(matches!(r.unwrap(),Err(e) if e=="open_failed"));
            } else {
                fault(&mut s, r, "crypto_graph");
            }
        }
    }
    Arc::get_mut(&mut s.manifest)
        .unwrap()
        .requires
        .retain(|c| c != "crypto.digest@1");
    let r = s.open(
        AES.into(),
        vec![shared_digest()],
        Operand::Node(0),
        vec![],
        vec![],
        vec![],
    );
    fault(&mut s, r, "capability_undeclared");
}

#[test]
fn open_consumes_sensitive_encode_and_hmac_nodes_without_recording_them() {
    let env = Arc::new(Env::default());
    let mut s = setup(env.clone());
    let encoded = node("encode", "", None, vec![secret("shared")], "hex");
    let mac = node(
        "hmac",
        "sha256",
        Some(Operand::Node(0)),
        vec![secret("shared")],
        "raw",
    );
    let key = ring::hmac::Key::new(
        ring::hmac::HMAC_SHA256,
        crate::package::hex(&env.shared).as_bytes(),
    );
    let expected = ring::hmac::sign(&key, &env.shared);
    let (nonce, sealed) = seal(expected.as_ref(), b"aad", b"opened");
    graph_fault(&mut s, vec![encoded.clone(), mac.clone()], "crypto_secret");
    let actual = s
        .open(
            AES.into(),
            vec![encoded, mac],
            Operand::Node(1),
            nonce,
            b"aad".to_vec(),
            sealed,
        )
        .unwrap()
        .unwrap();
    assert!(actual == b"opened" && s.compute_results.is_empty());
}

#[test]
fn verify_accepts_shared_secret_message_parts_in_order() {
    let env = Arc::new(Env::rsa());
    let mut s = setup(env.clone());
    let sign = |message: &[u8]| {
        env.private
            .as_ref()
            .unwrap()
            .pkcs1v15_sign::<Sha256>(message)
            .unwrap()
    };
    let sig = sign(&env.shared);
    assert!(
        s.verify(
            RSA.into(),
            "verify".into(),
            None,
            vec![secret("shared")],
            sig
        )
        .unwrap()
    );
    let sig = sign(&[&b"id=7&key="[..], &env.shared, b"&v=1"].concat());
    let parts = vec![data(b"id=7&key="), secret("shared"), data(b"&v=1")];
    assert!(
        s.verify(RSA.into(), "verify".into(), None, parts, sig.clone())
            .unwrap()
    );
    assert!(
        !s.verify(
            RSA.into(),
            "verify".into(),
            None,
            vec![data(b"id=7&key=&v=1")],
            sig
        )
        .unwrap()
    );
}

#[test]
fn fixed_nonempty_data_allows_the_caller_to_decrypt_with_the_returned_key() {
    let env = Arc::new(Env::default());
    let mut s = setup(env.clone());
    let expected = Sha256::digest([env.shared.as_slice(), b"salt"].concat());
    let (nonce, mut sealed) = seal(&expected, b"aad", b"caller plaintext");
    let returned = s
        .compute(vec![digest(vec![secret("shared"), data(b"salt")])])
        .unwrap();
    assert!(returned == expected.as_slice());
    let caller_key =
        aead::LessSafeKey::new(aead::UnboundKey::new(&aead::AES_256_GCM, &returned).unwrap());
    let plain = caller_key
        .open_in_place(
            aead::Nonce::try_assume_unique_for_key(&nonce).unwrap(),
            aead::Aad::from(b"aad"),
            &mut sealed,
        )
        .unwrap();
    assert!(plain == b"caller plaintext");
}

#[test]
fn binding_observes_only_plaintext_the_plugin_could_not_have_sealed() {
    let env = Arc::new(Env::default());
    let shared = &env.shared;
    let own = random(32);
    let half = random(16);
    let direct = || (vec![], secret("shared"), shared.to_vec());
    for (what, (nodes, key, bytes), plain, authenticated, seen) in [
        ("forged tag", direct(), b"A1".as_slice(), false, false),
        ("longer token", direct(), b"A10", true, false),
        (
            "escaped",
            direct(),
            br#"{"order":"\u0041\u0031"}"#,
            true,
            true,
        ),
        ("plain", direct(), b"A1", true, true),
        ("no id", direct(), b"other", true, false),
        (
            "digest of the secret",
            (
                vec![digest(vec![secret("shared")])],
                Operand::Node(0),
                Sha256::digest(shared.as_slice()).to_vec(),
            ),
            b"A1",
            true,
            true,
        ),
        (
            "secret beside data",
            (
                vec![concat(vec![secret("half"), data(b"0123456789abcdef")])],
                Operand::Node(0),
                [&half[..], b"0123456789abcdef"].concat(),
            ),
            b"A1",
            true,
            true,
        ),
        (
            "public constant",
            (
                vec![digest(vec![])],
                Operand::Node(0),
                Sha256::digest(b"").to_vec(),
            ),
            b"A1",
            true,
            false,
        ),
        // The plugin holds every one of these keys, so it can seal what it likes.
        (
            "own key",
            (vec![], data(&own), own.clone()),
            b"A1",
            true,
            false,
        ),
        (
            "own key through a graph",
            (
                vec![concat(vec![data(&own)])],
                Operand::Node(0),
                own.clone(),
            ),
            b"A1",
            true,
            false,
        ),
        (
            "returnable digest",
            (
                vec![digest(vec![secret("shared"), data(b"salt")])],
                Operand::Node(0),
                Sha256::digest([shared.as_slice(), b"salt"].concat()).to_vec(),
            ),
            b"A1",
            true,
            false,
        ),
        (
            "returnable MAC",
            (
                vec![node(
                    "hmac",
                    "sha256",
                    Some(secret("shared")),
                    vec![data(b"salt")],
                    "raw",
                )],
                Operand::Node(0),
                ring::hmac::sign(
                    &ring::hmac::Key::new(ring::hmac::HMAC_SHA256, shared),
                    b"salt",
                )
                .as_ref()
                .to_vec(),
            ),
            b"A1",
            true,
            false,
        ),
    ] {
        let mut s = setup(env.clone());
        s.wire_id = "A1".into();
        s.secrets
            .shared
            .insert("half".into(), Zeroizing::new(half.clone()));
        // The tag behind the plaintext is not part of it and must not end its last token.
        let (nonce, mut sealed) = loop {
            let sealed = seal(&bytes, b"", plain);
            if sealed.1[plain.len()].is_ascii_alphanumeric() {
                break sealed;
            }
        };
        if !authenticated {
            *sealed.last_mut().unwrap() ^= 1;
        }
        let r = s
            .open(AES.into(), nodes, key, nonce, vec![], sealed)
            .unwrap();
        assert_eq!(r.is_ok(), authenticated, "{what}");
        assert_eq!(s.saw_wire_id, seen, "{what}");
        assert_eq!(s.opened_plaintext, authenticated, "{what}");
        // One sighting lasts for the operation.
        s.open(AES.into(), vec![], secret("shared"), vec![], vec![], vec![])
            .unwrap()
            .unwrap_err();
        assert_eq!(s.saw_wire_id, seen, "{what}");
    }
}
