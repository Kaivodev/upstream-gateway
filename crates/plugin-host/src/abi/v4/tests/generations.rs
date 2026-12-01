use super::*;
use crate::{
    package,
    replay::{Fixture, Replay},
};

struct RecordedConfig(BTreeMap<String, String>);
impl Environment for RecordedConfig {
    fn config(&self, _: &Cancellation) -> BTreeMap<String, String> {
        self.0.clone()
    }
}

/// One package per plugin code, from the newest tagged release containing it.
pub(super) fn latest_packages() -> &'static BTreeMap<String, (package::Package, Vec<u8>)> {
    static PACKAGES: OnceLock<BTreeMap<String, (package::Package, Vec<u8>)>> = OnceLock::new();
    PACKAGES.get_or_init(|| {
        let corpus = root().join("testdata/corpus");
        let blob = |v: &Value| fs::read(corpus.join("blobs").join(v.as_str().unwrap())).unwrap();

        // Compare numeric release tags; one package can belong to several releases.
        let mut newest = BTreeMap::new();
        for entry in fs::read_dir(corpus.join("packages")).unwrap() {
            let rec: Value =
                serde_json::from_slice(&fs::read(entry.unwrap().path()).unwrap()).unwrap();
            let release = rec["origins"]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(|v| v.as_str().unwrap().strip_prefix('v'))
                .map(|tag| {
                    tag.split('.')
                        .map(|n| n.parse::<u64>().unwrap())
                        .collect::<Vec<_>>()
                })
                .max();
            if let Some(release) = release {
                let code = rec["code"].as_str().unwrap().to_owned();
                if newest
                    .get(&code)
                    .is_none_or(|(previous, _)| previous < &release)
                {
                    newest.insert(code, (release, rec));
                }
            }
        }
        assert_eq!(newest.len(), 6);
        newest
            .into_iter()
            .map(|(code, (_, rec))| {
                let manifest = package::Manifest::parse(&blob(&rec["manifest"])).unwrap();
                let p = package::Package {
                    manifest,
                    wasm: blob(&rec["wasm"]),
                    fixtures: rec["fixtures"]
                        .as_object()
                        .unwrap()
                        .iter()
                        .map(|(k, v)| (k.clone(), blob(v)))
                        .collect(),
                };
                (code, (p, blob(&rec["report"])))
            })
            .collect()
    })
}

pub(super) fn callback_case(h: &Host, loaded: &crate::engine::Loaded) -> Vec<u8> {
    let (p, _) = &latest_packages()["sim_form_md5"];
    let raw = &p.fixtures["fixtures/route_callback_success.json"];
    let fixture = Fixture::decode(raw).unwrap();
    let expected: Value = serde_json::from_slice(raw).unwrap();
    let result = h.execute(
        loaded,
        &fixture.operation,
        &canonical(&fixture.input),
        Arc::new(RecordedConfig(fixture.config.clone())),
        Default::default(),
    );
    assert_eq!(json!(result), expected["expected"]);
    canonical(&json!(result))
}

pub(super) fn callback_plugin(h: &Host) -> Arc<crate::engine::Loaded> {
    h.load(&latest_packages()["sim_form_md5"].0).unwrap()
}

#[test]
fn corpus_and_probe_coexist() {
    let (payment, l) = shared("payment");
    let (verification, verify) = shared("verification");
    let packages = latest_packages();
    // Each role serializes cache misses on its own host.
    std::thread::scope(|scope| {
        for (role, host) in [("payment", payment), ("verification", verification)] {
            scope.spawn(move || {
                for (p, _) in packages.values().filter(|(p, _)| p.manifest.r#type == role) {
                    host.load(p).unwrap();
                }
            });
        }
    });
    let (p, report) = &packages["sim_form_md5"];
    let v3 = callback_plugin(payment);
    let before_case = callback_case(payment, &v3);
    // The frozen full-report API constructs its own role-bound host.
    let replay = Replay::new(p).unwrap();
    assert_eq!(&canonical(&replay.run().unwrap()), report);
    let err = load(payment, manifest("payment", ALL, "standard"), &p.wasm)
        .err()
        .unwrap();
    assert_eq!(
        err,
        LoadError {
            code: "component_import",
            names: vec!["kaivo:upstream/host@3.0.0".into()]
        }
    );
    let foreign = package::Package {
        manifest: p.manifest.clone(),
        wasm: probe().to_vec(),
        fixtures: p.fixtures.clone(),
    };
    assert!(payment.load(&foreign).is_err());
    assert!(Arc::ptr_eq(&payment.load(p).unwrap(), &v3));
    let v4 = payment.step_v4(l, state(l, "ok"), &query(), &[]).1.unwrap();
    assert!(matches!(
        v4,
        Step::QueryPayment(query_payment::Step::Request(_))
    ));
    verification
        .step_v4(verify, state(verify, "ok"), &query(), &[])
        .1
        .unwrap();
    assert_eq!(before_case, callback_case(payment, &v3));
    assert_eq!(&canonical(&replay.run().unwrap()), report);
}
