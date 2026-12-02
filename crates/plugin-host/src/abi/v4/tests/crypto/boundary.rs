use super::*;

fn invoke(s: &mut State, call: &str) -> wasmtime::Result<()> {
    match call {
        "compute" => s
            .compute(vec![digest(vec![secret("shared"), data(b"message")])])
            .map(drop),
        "verify" => s
            .verify(RSA.into(), "verify".into(), None, vec![], vec![])
            .map(drop),
        "equal" => s.equal(vec![], vec![]).map(drop),
        "open" => s
            .open(AES.into(), vec![], data(&[0; 32]), vec![], vec![], vec![])
            .map(drop),
        _ => unreachable!(),
    }
}

#[test]
fn all_imports_count_and_check_route_and_deadlines() {
    use std::cell::Cell;
    thread_local! { static CHECKS_LEFT: Cell<u32> = const {Cell::new(0)}; }
    fn clock() -> Instant {
        let live = CHECKS_LEFT.with(|c| {
            let left = c.get();
            c.set(left.saturating_sub(1));
            left > 0
        });
        Instant::now() + Duration::from_secs(if live { 0 } else { 7200 })
    }
    for call in ["compute", "verify", "equal", "open"] {
        let mut s = setup(Arc::new(Env::rsa()));
        s.route = true;
        let r = invoke(&mut s, call);
        fault(&mut s, r, "route_crypto_forbidden");
        s.route = false;
        s.clock = clock;
        for checks in [
            0,
            if matches!(call, "verify" | "compute") {
                2
            } else {
                1
            },
        ] {
            CHECKS_LEFT.with(|c| c.set(checks));
            let r = invoke(&mut s, call);
            fault(&mut s, r, "sandbox_timeout");
            assert!(s.compute_results.is_empty());
        }
        s.clock = Instant::now;
        s.cancel.flag.store(true, Ordering::Release);
        let r = invoke(&mut s, call);
        fault(&mut s, r, "cancelled");
        s.cancel.flag.store(false, Ordering::Release);
        assert!(s.equal(vec![], vec![]).unwrap());

        let mut s = setup(Arc::new(Env::rsa()));
        for _ in 0..127 {
            s.equal(vec![], vec![]).unwrap();
        }
        invoke(&mut s, call).unwrap();
        let r = invoke(&mut s, call);
        fault(&mut s, r, "host_call_limit");
        assert_eq!(s.compute_results.len(), usize::from(call == "compute"));
    }
}

fn probe_manifest() -> Manifest {
    let mut m = manifest("payment", &["query_payment", "callback"], "large");
    m.requires.extend(CAPS.map(str::to_owned));
    m.credentials = [
        ("sign".into(), "rsa-private".into()),
        ("verify".into(), "rsa-public".into()),
    ]
    .into();
    m
}
fn run_step(
    h: &Host,
    l: &Loaded,
    env: Env,
    input: Input,
    class: Class,
) -> (
    State,
    Result<Step, &'static str>,
    super::super::super::step::Metric,
) {
    let mut state = State::new(l, Arc::new(env), Default::default(), &[]);
    state.prepare(matches!(input, Input::Route(_))).unwrap();
    h.step_with_class(l, state, &input, &[], class)
}

#[test]
fn component_crypto_faults_trap_and_a_fresh_step_succeeds() {
    let h = Host::new(Options::replay("payment")).unwrap();
    let mut m = probe_manifest();
    m.requires.retain(|s| !s.starts_with("crypto."));
    let err = load(&h, m, crypto_probe()).err().unwrap();
    assert_eq!(err.code, "capability_undeclared");
    assert_eq!(err.names, ["kaivo:crypto/crypto@1.0.0-rc.1"]);
    let mut m = probe_manifest();
    m.requires
        .retain(|s| !s.starts_with("crypto.") || s == "crypto.hmac@1");
    let l = load(&h, m, crypto_probe()).unwrap();
    let route = || {
        Input::Route(callback::Inbound {
            method: "POST".into(),
            path_suffix: "p".into(),
            raw_query: vec![],
            headers: vec![],
            body: vec![],
            source_ip: None,
        })
    };
    for mode in [
        "crypto-max:0",
        "crypto-equal",
        "crypto-open",
        "crypto-verify",
    ] {
        let env = || Env {
            mode: mode.into(),
            ..Env::rsa()
        };
        let (s, r, _) = run_step(&h, &l, env(), route(), LARGE);
        assert_eq!(r.err(), Some("route_crypto_forbidden"));
        assert!(s.private_keys.is_empty() && s.public_keys.is_empty());
        if mode != "crypto-equal" {
            let (_, r, _) = run_step(&h, &l, env(), query(), LARGE);
            assert_eq!(r.err(), Some("capability_undeclared"));
        }
        let (_, r, _) = run_step(
            &h,
            &l,
            Env {
                mode: "crypto-equal".into(),
                ..Env::rsa()
            },
            query(),
            LARGE,
        );
        assert!(r.is_ok());
    }
}

#[test]
fn typed_faults_discard_the_step_and_release_its_instance() {
    let h = Host::new(Options::replay("payment")).unwrap();
    let mut m = probe_manifest();
    m.credentials.insert("shared".into(), "shared".into());
    let l = load(&h, m, crypto_probe()).unwrap();
    let value = crate::package::hex(&random(16));
    let split = format!("crypto-fault:{}:{}", &value[..16], &value[16..]);
    for (mode, code) in [
        ("crypto-fault:graph", "crypto_graph"),
        ("crypto-fault:key", "crypto_key"),
        ("crypto-fault:algorithm", "crypto_algorithm"),
        ("crypto-fault:secret", "crypto_secret"),
        (&split, "secret_leak"),
        ("crypto-verify", "credential_unavailable"),
    ] {
        let (s, r, _) = run_step(
            &h,
            &l,
            Env {
                mode: mode.into(),
                shared: Zeroizing::new(value.as_bytes().to_vec()),
                pem: "malformed".into(),
                ..Env::rsa()
            },
            query(),
            LARGE,
        );
        assert_eq!(r.err(), Some(code));
        assert!(s.compute_results.is_empty());
        let (_, r, _) = run_step(
            &h,
            &l,
            Env {
                mode: "crypto-verify".into(),
                ..Env::rsa()
            },
            query(),
            LARGE,
        );
        assert!(r.is_ok());
    }
    let (_, r, _) = run_step(
        &h,
        &l,
        Env {
            mode: "crypto-open".into(),
            ..Env::rsa()
        },
        query(),
        LARGE,
    );
    assert!(r.is_ok());
}

#[test]
fn max_compute_under_component_fuel() {
    let h = Host::new(Options::replay("payment")).unwrap();
    let l = load(&h, probe_manifest(), crypto_probe()).unwrap();
    // Exercise the largest default RSA modulus in optimized builds.
    let key = if cfg!(debug_assertions) {
        test_key()
    } else {
        Arc::new(PrivateKey::new(&mut getrandom::SysRng, PublicKey::MAX_SIZE).unwrap())
    };
    let budget = LIMIT - 15 * key.size();
    let env = |size| Env {
        private: Some(key.clone()),
        mode: format!("crypto-max:{size}"),
        ..Env::default()
    };
    // Keep the normal fuel and host-call budgets. A slow benchmark runner may use more wall time.
    let class = Class {
        wall_clock: Duration::from_secs(60),
        ..LARGE
    };
    let (s, r, metric) = run_step(&h, &l, env(budget), query(), class);
    r.unwrap();
    assert_eq!(s.compute_results.len(), 1);
    assert!(metric.fuel > 0 && metric.fuel <= LARGE.fuel);
    eprintln!(
        "Maximum compute (16 blinded RSA-{} signatures, 64 operands, 1 MiB): {:?} for the Wasm step, {} guest fuel",
        key.n().bit_width(),
        metric.elapsed,
        metric.fuel
    );
    let (s, r, _) = run_step(&h, &l, env(budget + 1), query(), class);
    assert_eq!(r.err(), Some("crypto_graph"));
    assert!(s.compute_results.is_empty());
    let (s, r, _) = run_step(&h, &l, env(budget), query(), Class { fuel: 1, ..LARGE });
    assert_eq!(r.err(), Some("fuel_exhausted"));
    assert!(s.compute_results.is_empty());
}

#[test]
fn component_opens_independently_encrypted_md5_derived_key_vector() {
    let h = Host::new(Options::replay("payment")).unwrap();
    let mut m = probe_manifest();
    m.credentials.insert("shared".into(), "shared".into());
    m.requires.push("http.secret-query@1".into());
    m.secret_placements = serde_json::from_value(json!([
        {"in":"query","name":"password","credential":"shared","transform":[{"digest":"md5","encoding":"hex"}]}
    ]))
    .unwrap();
    let l = load(&h, m, crypto_probe()).unwrap();
    // Independently sealed with Node.js/OpenSSL AES-256-GCM and the ASCII hex MD5 key.
    let response = Response {
        body: unhex("49cc0b0f4217e7d15fb08c282b9474a7a95f4d83a2a7031cc2b1af7a35dbed86af1a"),
        ..response()
    };
    let credential: Vec<u8> = (0..32).collect();
    let key = crate::package::hex(&md5::Md5::digest(&credential));
    for (mode, shared) in [
        ("crypto-open-graph", credential),
        (
            "crypto-open-decoded",
            BASE64_URL_SAFE_NO_PAD.encode(key).into_bytes(),
        ),
    ] {
        let env = Env {
            mode: mode.into(),
            shared: Zeroizing::new(shared),
            ..Env::rsa()
        };
        let mut state = State::new(&l, Arc::new(env), Default::default(), &[]);
        state.prepare(false).unwrap();
        let (s, r, _) = h.step_v4(&l, state, &query(), std::slice::from_ref(&response));
        r.unwrap();
        assert!(s.opened_plaintext && s.compute_results.is_empty());
    }
}

#[test]
fn callback_binding_from_opened_body() {
    use crate::abi::v4::execute::{Completed, Outcome};
    use ring::aead;
    let (h, _) = shared("payment");
    let mut m = manifest("payment", &["query_payment", "callback"], "large");
    m.requires.extend(
        [
            "crypto.aead-open@1",
            "callback.any-body@1",
            "callback.event-refund@1",
        ]
        .map(str::to_owned),
    );
    m.credentials.insert("shared".into(), "shared".into());
    let cb = m.callback.as_mut().unwrap();
    cb.body = plugin_package::CallbackBody::Mode("any".into());
    cb.events.push("refund".into());
    let l = load(h, m, crypto_probe()).unwrap();
    let env = Arc::new(Env {
        mode: "callback-open".into(),
        ..Default::default()
    });
    let key =
        aead::LessSafeKey::new(aead::UnboundKey::new(&aead::AES_256_GCM, &env.shared).unwrap());
    for (refund, plain, expected) in [
        (false, "order-id", "order-id"),
        (false, "similar-order-id", "reference"),
        (false, "ref-id", "reference"),
        (true, "ref-id", "refund-id"),
        (true, "similar-ref-id", "reference"),
        (true, "order-id", "reference"),
    ] {
        let nonce: [u8; 12] = random(12).try_into().unwrap();
        let mut sealed = plain.as_bytes().to_vec();
        key.seal_in_place_append_tag(
            aead::Nonce::assume_unique_for_key(nonce),
            aead::Aad::empty(),
            &mut sealed,
        )
        .unwrap();
        let money = || order().money;
        let input = Input::Verify(callback::Input {
            order: Some(order()),
            refund: refund.then(|| callback::RefundBinding {
                refund_id: "ref-id".into(),
                wire_refund_id: String::new(),
                upstream_refund_id: Some("up".into()),
                total: money(),
                money: money(),
            }),
            subject: callback::Subject {
                kind: if refund { "refund" } else { "order" }.into(),
                wire_id: Some("order-id".into()),
                wire_refund_id: refund.then(|| "ref-id".into()),
                reference: None,
            },
            raw: callback::Inbound {
                method: "POST".into(),
                path_suffix: String::new(),
                headers: vec![],
                raw_query: vec![],
                source_ip: None,
                body: [nonce.as_slice(), &sealed].concat(),
            },
        });
        let mut s = State::new(&l, env.clone(), Default::default(), &[]);
        s.clock = callback_clock;
        let out = h.run_operation(
            &l,
            input,
            s,
            Class {
                wall_clock: Duration::from_secs(3600),
                ..LARGE
            },
        );
        assert_eq!((out.steps, out.requests), (1, 0));
        let Outcome::Completed(Completed::Verify { events, .. }) = out.result else {
            panic!("expected verified callback")
        };
        let binding = match &events[0].body {
            callback::EventBody::Payment(p) => &p.binding,
            callback::EventBody::Refund(r) => &r.binding,
            _ => panic!("expected a payment or a refund"),
        };
        assert_eq!(binding, expected, "{refund} {plain}");
    }
}
