use super::*;

fn decode(format: &str, operand: Operand) -> Node {
    node("decode", "", None, vec![operand], format)
}

#[test]
fn decode_requires_exactly_one_direct_secret() {
    let mut s = fresh();
    for n in [
        node("decode", "", None, vec![], "hex"),
        node("decode", "", None, vec![data(b"aa"), data(b"bb")], "hex"),
        node(
            "decode",
            "",
            None,
            vec![secret("shared"), secret("shared")],
            "hex",
        ),
        node("decode", "sha256", None, vec![secret("shared")], "hex"),
        node(
            "decode",
            "",
            Some(data(b"k")),
            vec![secret("shared")],
            "hex",
        ),
        decode("hex-upper", secret("shared")),
        decode("raw", secret("shared")),
    ] {
        graph_fault(&mut s, vec![n], "crypto_graph");
    }
    for format in ["hex", "base64", "base64url"] {
        graph_fault(&mut s, vec![decode(format, data(b"4141"))], "crypto_graph");
        graph_fault(
            &mut s,
            vec![decode(format, data(b"not valid!"))],
            "crypto_graph",
        );
        graph_fault(
            &mut s,
            vec![
                concat(vec![data(b"4141")]),
                decode(format, Operand::Node(0)),
            ],
            "crypto_graph",
        );
        graph_fault(
            &mut s,
            vec![
                node(
                    "digest",
                    "sha256",
                    None,
                    vec![secret("shared"), data(b"message")],
                    format,
                ),
                decode(format, Operand::Node(0)),
            ],
            "crypto_graph",
        );
        graph_fault(
            &mut s,
            vec![decode(format, secret("missing"))],
            "crypto_key",
        );
    }
}

#[test]
fn decoded_credentials_remain_sensitive_and_can_open_ciphertext() {
    use ring::aead;
    let binary = random(32);
    let nonce: [u8; 12] = random(12).try_into().unwrap();
    let key = aead::LessSafeKey::new(aead::UnboundKey::new(&aead::AES_256_GCM, &binary).unwrap());
    let mut sealed = b"binary credential".to_vec();
    key.seal_in_place_append_tag(
        aead::Nonce::assume_unique_for_key(nonce),
        aead::Aad::empty(),
        &mut sealed,
    )
    .unwrap();
    for (format, text) in [
        ("hex", crate::package::hex(&binary).to_ascii_uppercase()),
        ("base64", BASE64_STANDARD.encode(&binary)),
        ("base64url", BASE64_URL_SAFE_NO_PAD.encode(&binary)),
    ] {
        let mut s = setup(Arc::new(Env {
            shared: Zeroizing::new(text.into_bytes()),
            ..Env::default()
        }));
        let direct = decode(format, secret("shared"));
        graph_fault(&mut s, vec![direct.clone()], "crypto_secret");
        graph_fault(
            &mut s,
            vec![direct.clone(), digest(vec![Operand::Node(0)])],
            "crypto_secret",
        );
        graph_fault(
            &mut s,
            vec![
                direct.clone(),
                node("encode", "", None, vec![Operand::Node(0)], "hex"),
            ],
            "crypto_secret",
        );
        let nested = vec![
            concat(vec![secret("shared")]),
            decode(format, Operand::Node(0)),
        ];
        let err = s.open(
            AES.into(),
            nested,
            Operand::Node(1),
            nonce.to_vec(),
            vec![],
            sealed.clone(),
        );
        fault(&mut s, err, "crypto_graph");
        assert!(
            s.open(
                AES.into(),
                vec![direct.clone()],
                Operand::Node(0),
                nonce.to_vec(),
                vec![],
                sealed.clone()
            )
            .unwrap()
            .unwrap()
                == b"binary credential"
        );
        let result = s
            .compute(vec![
                direct,
                digest(vec![Operand::Node(0), data(b"message")]),
            ])
            .unwrap();
        assert!(result == Sha256::digest([&binary[..], b"message"].concat()).as_slice());
        assert!(matches!(s.compute_results.as_slice(), [kept] if **kept == result));
    }
    let mut s = setup(Arc::new(Env {
        shared: Zeroizing::new(vec![b'!'; 32]),
        ..Env::default()
    }));
    graph_fault(
        &mut s,
        vec![decode("base64", secret("shared"))],
        "crypto_decode",
    );
}

#[test]
fn node_decode_has_one_fault_for_all_five_endings() {
    for end in b"AQEBd" {
        let mut credential = b"abcdefghijklmnopqrs".to_vec();
        credential.push(*end);
        let mut s = setup(Arc::new(Env {
            shared: Zeroizing::new(credential),
            ..Env::default()
        }));
        for len in 0..4 {
            graph_fault(
                &mut s,
                vec![
                    concat(vec![data(&vec![b'A'; len]), secret("shared")]),
                    decode("base64", Operand::Node(0)),
                    digest(vec![Operand::Node(1), data(b"x")]),
                ],
                "crypto_graph",
            );
        }
    }
}

#[test]
fn padded_secret_decoding_charges_actual_bytes_and_open_requires_32() {
    for len in [31, 32, 33] {
        let text = BASE64_STANDARD.encode(random(len));
        assert_eq!(text.len(), 44);
        let mut s = setup(Arc::new(Env {
            shared: Zeroizing::new(text.into_bytes()),
            ..Env::default()
        }));
        let opened = s.open(
            AES.into(),
            vec![decode("base64", secret("shared"))],
            Operand::Node(0),
            vec![],
            vec![],
            vec![],
        );
        if len == 32 {
            assert!(matches!(opened.unwrap(),Err(e) if e=="open_failed"));
        } else {
            fault(&mut s, opened, "crypto_key");
        }
        for extra in [0, 1] {
            let input = LIMIT - 44 - len + extra;
            let r = s.compute(vec![
                decode("base64", secret("shared")),
                digest(vec![Operand::Node(0), data(&vec![1; input])]),
            ]);
            if extra == 0 {
                assert!(r.is_ok());
            } else {
                fault(&mut s, r, "crypto_graph");
            }
            let available = LIMIT - 44 - (len + 1) * 2 + extra;
            let r = s.compute(vec![
                decode("base64", secret("shared")),
                concat(vec![Operand::Node(0), data(b"x")]),
                digest(vec![Operand::Node(1), data(&vec![1; available])]),
            ]);
            if extra == 0 {
                assert!(r.is_ok());
            } else {
                fault(&mut s, r, "crypto_graph");
            }
        }
    }
}
