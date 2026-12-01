use super::*;

#[test]
fn graph_shapes_references_and_liveness() {
    let mut s = fresh();
    for graph in [
        vec![],
        vec![concat(vec![Operand::Node(0)])],
        vec![digest(vec![Operand::Node(1)]), digest(vec![])],
        vec![digest(vec![]), digest(vec![])],
        vec![concat(vec![secret("shared")]), digest(vec![])],
        vec![node("unknown", "", None, vec![], "raw")],
        vec![node("encode", "sha256", None, vec![], "raw")],
        vec![node("concat", "sha256", None, vec![], "raw")],
        vec![node("concat", "", None, vec![], "hex")],
        vec![node("digest", "sha256", None, vec![], "slice")],
        vec![node("hmac", "sha256", None, vec![], "raw")],
        vec![node("sign", RSA, None, vec![], "raw")],
    ] {
        graph_fault(&mut s, graph, "crypto_graph");
    }
    for op in ["digest", "encode", "concat"] {
        graph_fault(
            &mut s,
            vec![node(
                op,
                if op == "digest" { "md5" } else { "" },
                Some(data(b"key")),
                vec![],
                "raw",
            )],
            "crypto_graph",
        );
    }
    graph_fault(
        &mut s,
        vec![node(
            "hmac",
            "sha256",
            Some(Operand::Node(0)),
            vec![],
            "raw",
        )],
        "crypto_graph",
    );
    graph_fault(
        &mut s,
        vec![node("sign", RSA, Some(Operand::Node(0)), vec![], "raw")],
        "crypto_graph",
    );
    for count in [1, 16, 17] {
        let graph = (0..count)
            .map(|i| {
                digest(if i == 0 {
                    vec![]
                } else {
                    vec![Operand::Node(i - 1)]
                })
            })
            .collect();
        let r = s.compute(graph);
        if count <= 16 {
            assert!(r.is_ok());
        } else {
            fault(&mut s, r, "crypto_graph");
        }
    }
    assert!(s.compute(vec![concat(vec![])]).unwrap().is_empty());
}

#[test]
fn graph_budget_counts_operand_bytes_and_excludes_rsa_key_material() {
    let mut s = setup(Arc::new(Env::rsa()));
    for extra in [0, 1] {
        let r = s.compute(vec![node(
            "hmac",
            "sha256",
            Some(data(&[])),
            vec![data(&[]); 63 + extra],
            "raw",
        )]);
        assert_eq!(
            r.err().map(|e| e.to_string()),
            (extra == 1).then(|| "crypto_graph".into())
        );
        let literal = LIMIT - 32 * 3;
        // Two reads of the shared bytes, one read of the earlier digest as the MAC key.
        let r = s.compute(vec![
            digest(vec![secret("shared")]),
            node(
                "hmac",
                "sha256",
                Some(Operand::Node(0)),
                vec![data(&vec![0; literal + extra]), secret("shared")],
                "raw",
            ),
        ]);
        assert_eq!(
            r.err().map(|e| e.to_string()),
            (extra == 1).then(|| "crypto_graph".into())
        );
        let r = s.compute(vec![digest(vec![data(&vec![0; LIMIT + extra])])]);
        assert_eq!(
            r.err().map(|e| e.to_string()),
            (extra == 1).then(|| "crypto_graph".into())
        );
        let r = s.compute(vec![signed(vec![data(&vec![0; LIMIT + extra])])]);
        assert_eq!(
            r.err().map(|e| e.to_string()),
            (extra == 1).then(|| "crypto_graph".into())
        );
    }
}

#[test]
fn reversible_secret_flow_through_every_encoding_and_position() {
    for enc in ENC {
        let mut s = setup(Arc::new(Env::rsa()));
        for first in [
            concat(vec![secret("shared")]),
            node(
                "encode",
                "",
                None,
                vec![data(b"before"), secret("shared"), data(b"after")],
                enc,
            ),
        ] {
            graph_fault(&mut s, vec![first.clone()], "crypto_secret");
            for depth in [1, 3] {
                let mut chain = vec![first.clone()];
                for i in 1..depth {
                    chain.push(concat(vec![data(b"<"), Operand::Node(i - 1), data(b">")]));
                }
                let last = Operand::Node(depth - 1);
                for position in 0..3 {
                    let mut parts = vec![data(b"part"); 2];
                    parts.insert(position, last.clone());
                    for forbidden in [
                        concat(parts.clone()),
                        node("encode", "", None, parts.clone(), enc),
                    ] {
                        let mut g = chain.clone();
                        g.push(forbidden);
                        graph_fault(&mut s, g, "crypto_secret");
                    }
                    for allowed in [
                        digest(parts.clone()),
                        node("hmac", "sha256", Some(data(b"k")), parts.clone(), enc),
                        signed(parts),
                    ] {
                        let mut g = chain.clone();
                        g.push(allowed);
                        assert!(s.compute(g).is_ok());
                    }
                }
                let mut g = chain.clone();
                g.push(node(
                    "hmac",
                    "sha256",
                    Some(last.clone()),
                    vec![data(b"message")],
                    enc,
                ));
                assert!(s.compute(g).is_ok());
                let mut g = chain.clone();
                g.push(node("sign", RSA, Some(last.clone()), vec![], "raw"));
                graph_fault(&mut s, g, "crypto_secret");
                // Re-encoding is forbidden even when the result would eventually be hashed.
                chain.push(node("encode", "", None, vec![last], enc));
                chain.push(digest(vec![Operand::Node(depth)]));
                graph_fault(&mut s, chain, "crypto_secret");
            }
        }
    }
}

#[test]
fn per_node_capability_registry_and_key_kind() {
    let mut s = setup(Arc::new(Env::rsa()));
    for (op, alg, cap, key) in [
        ("digest", "sha256", CAPS[0], None),
        ("hmac", "sha256", CAPS[1], Some("shared")),
        ("sign", RSA, CAPS[2], Some("sign")),
    ] {
        Arc::get_mut(&mut s.manifest)
            .unwrap()
            .requires
            .retain(|c| c != cap);
        // Even a later node behind a permitted concat must declare its own operation.
        graph_fault(
            &mut s,
            vec![
                concat(vec![]),
                node(op, alg, key.map(secret), vec![Operand::Node(0)], "raw"),
            ],
            "capability_undeclared",
        );
        Arc::get_mut(&mut s.manifest)
            .unwrap()
            .requires
            .push(cap.into());
        for bad in ["ext:custom", "", "sha-256"] {
            graph_fault(
                &mut s,
                vec![node(op, bad, key.map(secret), vec![], "raw")],
                "crypto_algorithm",
            );
        }
    }
    for bad in ["missing", "verify", "set", "sign"] {
        graph_fault(&mut s, vec![digest(vec![secret(bad)])], "crypto_key");
        graph_fault(
            &mut s,
            vec![node("hmac", "sha256", Some(secret(bad)), vec![], "raw")],
            "crypto_key",
        );
    }
    for key in [
        data(b"k"),
        secret("verify"),
        secret("shared"),
        secret("absent"),
        Operand::Node(0),
    ] {
        graph_fault(
            &mut s,
            vec![
                concat(vec![]),
                node("sign", RSA, Some(key), vec![Operand::Node(0)], "raw"),
            ],
            "crypto_key",
        );
    }
    Arc::get_mut(&mut s.manifest).unwrap().requires.clear();
    assert!(
        s.compute(vec![
            concat(vec![]),
            node("encode", "", None, vec![Operand::Node(0)], "hex")
        ])
        .is_ok()
    );
    assert!(s.equal(vec![], vec![]).unwrap());
}

#[test]
fn operands_and_outputs_are_scanned_and_graph_names_have_fixed_faults() {
    let env = Arc::new(Env {
        shared: Zeroizing::new(b"synthetic-credential".to_vec()),
        ..Env::default()
    });
    let mut s = setup(env.clone());
    let b = &env.shared;
    let text = std::str::from_utf8(b).unwrap();
    for field in 0..7 {
        let mut n = digest(vec![]);
        match field {
            0 => n.op = text.into(),
            1 => n.algorithm = text.into(),
            2 => n.encoding = text.into(),
            3 => n.key = Some(data(b)),
            4 => n.key = Some(secret(text)),
            5 => n.operands.push(data(b)),
            _ => n.operands.push(secret(text)),
        }
        let code = match field {
            0 | 2 => "crypto_graph",
            1 => "crypto_algorithm",
            _ => "secret_leak",
        };
        graph_fault(&mut s, vec![n], code);
    }
    for pos in 0..6 {
        let r = s.verify(
            if pos == 0 { text } else { RSA }.into(),
            if pos == 1 { text } else { "verify" }.into(),
            (pos == 2).then(|| text.into()),
            match pos {
                3 => vec![data(b)],
                4 => vec![secret(text)],
                _ => vec![],
            },
            if pos == 5 { b.to_vec() } else { vec![] },
        );
        fault(&mut s, r, "secret_leak");
        let r = s.open(
            if pos == 0 { text } else { AES }.into(),
            vec![],
            match pos {
                1 => data(b),
                2 => secret(text),
                _ => data(&[1; 32]),
            },
            if pos == 3 { b.to_vec() } else { vec![] },
            if pos == 4 { b.to_vec() } else { vec![] },
            if pos == 5 { b.to_vec() } else { vec![] },
        );
        fault(&mut s, r, "secret_leak");
    }
    // All guest operands are scanned even if the requested cipher is unknown.
    for n in [
        digest(vec![data(b)]),
        node("hmac", "md5", Some(data(b)), vec![], "raw"),
    ] {
        let r = s.open(
            "ext:unknown".into(),
            vec![n],
            Operand::Node(0),
            vec![],
            vec![],
            vec![],
        );
        fault(&mut s, r, "secret_leak");
    }
    for (a, b) in [(b.to_vec(), vec![]), (vec![], b.to_vec())] {
        let r = s.equal(a, b);
        fault(&mut s, r, "secret_leak");
    }
    graph_fault(
        &mut s,
        vec![concat(vec![data(&b[..4]), data(&b[4..])])],
        "secret_leak",
    );
    assert!(s.compute_results.is_empty());
}

#[test]
fn four_byte_disjointness_is_not_a_universal_graph_invariant() {
    let env = Arc::new(Env::default());
    let mut s = setup(env.clone());
    let prefix = &env.shared[..4];
    let r = s
        .compute(vec![
            digest(vec![secret("shared"), data(b"message")]),
            concat(vec![Operand::Node(0), data(prefix)]),
        ])
        .unwrap();
    assert!(r.ends_with(prefix));
}

#[test]
fn replay_retains_only_successful_results_in_call_order_up_to_the_shared_limit() {
    let mut s = fresh();
    for i in 0..128u8 {
        let result = s
            .compute(vec![digest(vec![secret("shared"), data(&[i])])])
            .unwrap();
        assert!(s.compute_results[i as usize].as_slice() == result);
    }
    graph_fault(
        &mut s,
        vec![digest(vec![secret("shared")])],
        "host_call_limit",
    );
    assert_eq!(s.compute_results.len(), 128);
}

#[test]
fn byte_budget_charges_encoded_node_bytes_when_reused() {
    let mut s = fresh();
    let hex = |len| {
        node(
            "encode",
            "",
            None,
            vec![Operand::Data(vec![0xfa; len])],
            "hex",
        )
    };
    for extra in [0, 1] {
        let len = LIMIT / 5;
        // Original bytes plus two reads of their two-byte hex representation.
        let tail = Operand::Data(vec![0; LIMIT - len * 5 + extra]);
        let r = s.compute(vec![
            hex(len),
            node(
                "hmac",
                "sha256",
                Some(Operand::Node(0)),
                vec![Operand::Node(0), tail],
                "raw",
            ),
        ]);
        if extra == 0 {
            assert!(r.is_ok());
        } else {
            fault(&mut s, r, "crypto_graph");
        }
    }
}

#[test]
fn encoded_node_limit_includes_intermediate_and_returned_values() {
    for (encoding, raw_len) in [
        ("raw", LIMIT),
        ("hex", LIMIT / 2),
        ("hex-upper", LIMIT / 2),
        ("base64", LIMIT / 4 * 3),
        ("base64url", LIMIT / 4 * 3),
    ] {
        let mut s = fresh();
        let encode = |len| {
            node(
                "encode",
                "",
                None,
                vec![Operand::Data(vec![0; len])],
                encoding,
            )
        };
        assert_eq!(s.compute(vec![encode(raw_len)]).unwrap().len(), LIMIT);
        // One additional input byte produces the first representable oversized output.
        // Check the encoder independently because raw input also exceeds the operand budget.
        let oversized = Zeroizing::new(vec![0; raw_len + 1]);
        assert!(matches!(
            crate::abi::v4::crypto::encode(oversized, encoding),
            Err("crypto_graph")
        ));
        graph_fault(&mut s, vec![encode(raw_len + 1)], "crypto_graph");
        let later = node(
            "digest",
            "unregistered",
            None,
            vec![Operand::Node(0)],
            "raw",
        );
        graph_fault(&mut s, vec![encode(raw_len + 1), later], "crypto_graph");
    }
}

fn derived_output(s: &mut State, raw_len: usize, encoding: &str, marker: u8) -> Vec<u8> {
    let hash = node(
        "digest",
        "sha256",
        None,
        vec![secret("shared"), data(&[marker])],
        "hex",
    );
    let parts = vec![Operand::Node(0), Operand::Data(vec![0; raw_len - 64])];
    s.compute(vec![hash, node("encode", "", None, parts, encoding)])
        .unwrap()
}

#[test]
fn retention_after_128_maximal_calls() {
    for (raw_len, enc, output_len, kept) in [
        (LIMIT / 4 * 3, "base64", LIMIT, 0),
        (16 << 10, "raw", 16 << 10, 64),
    ] {
        let mut s = fresh();
        let mut expected = vec![];
        for i in 0..128 {
            let output = derived_output(&mut s, raw_len, enc, i);
            assert_eq!(output.len(), output_len);
            if expected.len() < kept {
                expected.push(output[..64].to_vec());
            }
        }
        assert_eq!(s.compute_results.len(), kept);
        assert_eq!(
            s.compute_results.iter().map(|r| r.len()).sum::<usize>(),
            kept * output_len
        );
        assert!(
            s.compute_results
                .iter()
                .map(|r| &r[..64])
                .eq(expected.iter().map(Vec::as_slice))
        );
    }
}

#[test]
fn retention_checks_the_candidate_against_each_byte_limit() {
    const ITEM: usize = 16 << 10;
    let mut s = fresh();
    assert_eq!(derived_output(&mut s, ITEM + 1, "raw", 0).len(), ITEM + 1);
    assert!(s.compute_results.is_empty());
    derived_output(&mut s, ITEM - 1, "raw", 0);
    for i in 1..64 {
        derived_output(&mut s, ITEM, "raw", i);
    }
    assert_eq!(derived_output(&mut s, 64, "raw", 64).len(), 64);
    assert_eq!(s.compute_results.len(), 64);
    assert_eq!(
        s.compute_results.iter().map(|r| r.len()).sum::<usize>(),
        LIMIT - 1
    );
}

#[test]
fn secret_only_values_need_nonempty_data_at_an_irreversible_operation() {
    let shared = || secret("shared");
    let previous = || Operand::Node(0);
    for first in [
        concat(vec![shared(), data(b"")]),
        node("encode", "", None, vec![shared()], "base64url"),
        digest(vec![data(b""), shared()]),
        node("hmac", "sha256", Some(shared()), vec![], "hex-upper"),
        node("hmac", "sha256", Some(data(b"")), vec![shared()], "raw"),
        signed(vec![shared()]),
        signed(vec![]),
    ] {
        let mut s = setup(Arc::new(Env::rsa()));
        graph_fault(&mut s, vec![first.clone()], "crypto_secret");
        for terminal in [
            digest(vec![previous(), data(b"")]),
            signed(vec![previous()]),
            node("hmac", "sha256", Some(previous()), vec![data(b"")], "raw"),
            node("hmac", "sha256", Some(shared()), vec![previous()], "raw"),
            node(
                "hmac",
                "sha256",
                Some(data(b"public key")),
                vec![previous()],
                "raw",
            ),
            concat(vec![previous(), data(b"body")]),
        ] {
            graph_fault(&mut s, vec![first.clone(), terminal], "crypto_secret");
        }
        for terminal in [
            digest(vec![previous(), data(b"body")]),
            signed(vec![previous(), data(b"body")]),
            node(
                "hmac",
                "sha256",
                Some(previous()),
                vec![data(b"body")],
                "raw",
            ),
        ] {
            assert!(s.compute(vec![first.clone(), terminal]).is_ok());
        }
        for enc in ENC {
            graph_fault(
                &mut s,
                vec![
                    first.clone(),
                    node("encode", "", None, vec![previous(), data(b"body")], enc),
                    digest(vec![Operand::Node(1), data(b"body")]),
                ],
                "crypto_secret",
            );
        }
    }
    let mut s = fresh();
    for extra in [b"".as_slice(), b"body"] {
        let chain = || {
            vec![
                concat(vec![shared(), data(extra)]),
                concat(vec![previous()]),
            ]
        };
        let mut graph = chain();
        graph.push(digest(vec![Operand::Node(1)]));
        let result = s.compute(graph);
        if extra.is_empty() {
            fault(&mut s, result, "crypto_secret");
        } else {
            assert!(result.is_ok());
        }
        let mut graph = chain();
        graph.push(node(
            "hmac",
            "sha256",
            Some(Operand::Node(1)),
            vec![],
            "raw",
        ));
        graph_fault(&mut s, graph, "crypto_secret");
    }
    // Hashing an empty public operand creates nonempty bytes with no data provenance.
    graph_fault(
        &mut s,
        vec![digest(vec![data(b"")]), digest(vec![previous(), shared()])],
        "crypto_secret",
    );
    assert!(s.compute(vec![digest(vec![data(b"")])]).is_ok());
}

#[test]
fn empty_message_cannot_release_a_mac_under_a_sensitive_node_key() {
    let mut s = fresh();
    graph_fault(
        &mut s,
        vec![
            concat(vec![secret("shared"), data(&[0])]),
            node("hmac", "sha256", Some(Operand::Node(0)), vec![], "raw"),
        ],
        "crypto_secret",
    );
}

#[test]
fn public_zero_key_does_not_declassify_a_secret_message() {
    let mut s = fresh();
    graph_fault(
        &mut s,
        vec![node(
            "hmac",
            "sha256",
            Some(data(&[0])),
            vec![secret("shared")],
            "raw",
        )],
        "crypto_secret",
    );
}

#[test]
fn hmac_key_normalization_preserves_message_policy() {
    use sha2::Sha512;
    for (name, alg, block) in [
        ("sha256", ring::hmac::HMAC_SHA256, 64),
        ("sha512", ring::hmac::HMAC_SHA512, 128),
    ] {
        let short = random(block - 3);
        let mut padded = short.clone();
        padded.resize(block, 0);
        let long = random(block + 1);
        let hashed = if name == "sha256" {
            Sha256::digest(&long).to_vec()
        } else {
            Sha512::digest(&long).to_vec()
        };
        for (first, equivalent) in [(short, padded), (long, hashed)] {
            let message = b"message\0";
            let expected = ring::hmac::sign(&ring::hmac::Key::new(alg, &first), message);
            for key in [first, equivalent] {
                let mut s = setup(Arc::new(Env {
                    shared: Zeroizing::new(key),
                    ..Env::default()
                }));
                let mac = |ops| node("hmac", name, Some(secret("shared")), ops, "raw");
                graph_fault(&mut s, vec![mac(vec![])], "crypto_secret");
                graph_fault(&mut s, vec![mac(vec![data(b"")])], "crypto_secret");
                assert!(s.compute(vec![mac(vec![data(message)])]).unwrap() == expected.as_ref());
            }
        }
    }
}

#[test]
fn data_used_only_in_a_public_hmac_key_is_not_message_evidence_downstream() {
    let mut s = fresh();
    let public_mac = node("hmac", "sha256", Some(data(b"key material")), vec![], "hex");
    let mut graph = vec![public_mac, concat(vec![Operand::Node(0), secret("shared")])];
    graph.push(digest(vec![Operand::Node(1)]));
    graph_fault(&mut s, graph.clone(), "crypto_secret");
    graph[2].operands.push(data(b"message"));
    assert!(s.compute(graph).is_ok());
}
