//! Build as a downstream consumer and inspect the resulting component type.
use super::*;

pub(in crate::abi::v4) fn example(features: &str) -> Vec<u8> {
    // A single test process can reuse one immutable component per feature set.
    static CACHE: OnceLock<Mutex<BTreeMap<String, Vec<u8>>>> = OnceLock::new();
    let mut cache = CACHE
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    cache
        .entry(features.into())
        .or_insert_with(|| {
            let sdk = root().join("sdk/rust");
            let tmp = Scratch::new();
            let target = tmp.0.join("target");
            run(Command::new(env!("CARGO"))
                .current_dir(&sdk)
                .args([
                    "build",
                    "--locked",
                    "--offline",
                    "--release",
                    "--lib",
                    "-p",
                    "sdk-component",
                    "--target",
                    "wasm32-unknown-unknown",
                    "--features",
                    features,
                    "--target-dir",
                ])
                .arg(&target));
            let core = target.join("wasm32-unknown-unknown/release/sdk_component.wasm");
            let file = tmp.0.join("component.wasm");
            run(Command::new("wasm-tools")
                .args(["component", "new"])
                .arg(core)
                .arg("-o")
                .arg(&file));
            let stripped = tmp.0.join("stripped.wasm");
            run(Command::new("wasm-tools")
                .args(["strip", "--all"])
                .arg(file)
                .arg("-o")
                .arg(&stripped));
            fs::read(stripped).unwrap()
        })
        .clone()
}

#[test]
#[ignore = "built and measured by make sdk-components"]
fn sdk_component_worlds() {
    for features in [
        "query-payment",
        "create-payment",
        "close-payment",
        "create-refund",
        "query-refund",
        "callback",
        "query-payment,query-refund",
        "create-refund,query-refund",
        "query-payment,host-crypto",
    ] {
        let wasm = example(features);
        let crypto = features.contains("host-crypto");
        let names: Vec<_> = features
            .split(',')
            .filter(|op| *op != "host-crypto")
            .collect();
        let role = if names.contains(&"query-payment") {
            "verification"
        } else {
            "payment"
        };
        let host = Host::new(Options::replay(role)).unwrap();
        let component = wasmtime::component::Component::from_binary(&host.engine, &wasm).unwrap();
        let ty = component.component_type();
        let exports: std::collections::BTreeSet<_> = ty
            .exports(&host.engine)
            .map(|(n, _)| n.to_owned())
            .collect();
        assert_eq!(
            exports,
            names
                .iter()
                .map(|op| format!("kaivo:upstream/{op}@4.0.0-rc.1"))
                .collect(),
            "{features}"
        );
        assert_eq!(
            ty.imports(&host.engine)
                .any(|(n, _)| n.starts_with("kaivo:crypto/")),
            crypto
        );
        let mut ops: Vec<_> = names.iter().map(|s| s.replace('-', "_")).collect();
        if features == "create-refund" {
            ops.push("query_refund".into());
        }
        let mut m = manifest(
            role,
            &ops.iter().map(String::as_str).collect::<Vec<_>>(),
            "standard",
        );
        if crypto {
            m.requires.push("crypto.digest@1".into());
        }
        let loaded = host.load_v4(&admitted(m).unwrap(), &wasm);
        if features == "create-refund" {
            assert_eq!(
                loaded.err().unwrap().names,
                ["kaivo:upstream/query-refund@4.0.0-rc.1"]
            );
        } else {
            let l = loaded.unwrap();
            if features == "query-payment" {
                let mut upstream = response();
                upstream.body = b"wire-id|73|USD|pending|public-txn".to_vec();
                let interim = host
                    .step_v4(
                        &l,
                        state(&l, "lookup"),
                        &query(),
                        std::slice::from_ref(&upstream),
                    )
                    .1
                    .unwrap();
                assert!(matches!(
                    interim,
                    Step::QueryPayment(query_payment::Step::Fail(_))
                ));
                upstream.status = 200;
                let result = host
                    .step_v4(&l, state(&l, "lookup"), &query(), &[upstream])
                    .1
                    .unwrap();
                let Step::QueryPayment(query_payment::Step::Done((payment, _))) = result else {
                    panic!("expected query result")
                };
                assert_eq!(payment.upstream_id.as_deref(), Some("public-txn"));
            }
            if crypto {
                let mut upstream = response();
                upstream.body = br#"{"signed": { "amount" : "73", "id" : "wire-id" }}"#.to_vec();
                let result = host
                    .step_v4(&l, state(&l, "digest"), &query(), &[upstream])
                    .1
                    .unwrap();
                let Step::QueryPayment(query_payment::Step::Request(r)) = result else {
                    panic!("expected digest request")
                };
                assert_eq!(
                    r.body,
                    crate::package::digest(br#"{ "amount" : "73", "id" : "wire-id" }"#).as_bytes()
                );
            }
        }
        eprintln!("SDK {features}: {} stripped bytes", wasm.len());
        if features == "query-payment" {
            assert!(wasm.len() <= 32 * 1024);
        }
    }
}
