// Synthetic offline create with a single real v4 operation export.
use crate::api::{PluginFixture, PluginPackage};
use plugin_package::{json::canonical, package_sha256};
use serde_json::json;
use std::{path::Path, process::Command, sync::OnceLock};

pub(crate) const CAPS: &[&str] = &[
    "op.create_payment@1",
    "create.offline@1",
    "instruction.redirect@1",
    "crypto.digest@1",
    "http.secret-query@1",
];

pub(crate) fn package() -> PluginPackage {
    static WASM: OnceLock<Vec<u8>> = OnceLock::new();
    let wasm = WASM.get_or_init(|| {
        let dir = tempfile::tempdir().unwrap();
        let probe = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/v4-probe");
        let built = Command::new(env!("CARGO"))
            .current_dir(probe)
            .args([
                "build",
                "--release",
                "--locked",
                "--offline",
                "--target",
                "wasm32-unknown-unknown",
                "--features",
                "create-payment",
                "--target-dir",
            ])
            .arg(dir.path())
            .status()
            .unwrap();
        assert!(built.success());
        let file = dir.path().join("plugin.wasm");
        assert!(
            Command::new("wasm-tools")
                .args(["component", "new"])
                .arg(
                    dir.path()
                        .join("wasm32-unknown-unknown/release/v4_probe.wasm")
                )
                .arg("-o")
                .arg(&file)
                .status()
                .unwrap()
                .success()
        );
        std::fs::read(file).unwrap()
    });
    let manifest_json = canonical(&json!({
        "abi_version":4,"abi_rc":1,"type":"payment","code":"offline_probe","version":"1.0.0",
        "operations":["create_payment"], "requires":&CAPS[1..],"resource_class":"standard",
        "credentials":{"key":"shared"},"secret_placements":[{"in":"query","name":"token","credential":"key","transform":[{"digest":"sha256","encoding":"hex"}]}],
        "endpoints":{"api":{"fixed":"https://api.example.com"},"other":{"config":"base","hosts":["api.example.com"]}},
        "config":{"mode":{"type":"string","required":false,"max":32},"base":{"type":"base_url","required":false}},
        "attributes":{"buyer.tag":{"type":"token","required":false,"max":32,"privacy":"buyer"}},
        "payment_methods":["card"],"currencies":{"USD":2},"instructions":["redirect"],"offline_operations":["create_payment"],"critical":["offline_operations"],
        "build":{"builder":"probe/1","sdk":"1.0.0","rust":"1.99.1","wasm_tools":"1.263.0","target":"wasm32-unknown-unknown","source_commit":"a".repeat(40),"source_tree_sha256":"b".repeat(64)}
    }));
    let money = json!({"amount":"73","currency":"USD"});
    let time = "2026-01-01T00:00:00Z";
    let sample = json!({"name":"create_payment/success","source":"synthetic","operation":"create_payment","time":time,
    "random_seed":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","config":{"mode":"transport-offline","base":"https://api.example.com"},
    "input":{"method":"card","intent":"sale","attributes":[],"order":{"order_id":"order-id","money":money,"created_at":time,"references":[],"facts":[]}},
    "exchanges":[],"signatures":[],"expected":{"category":"completed","requests":0,"responses":0,"result":{"payment":{
        "order_id":"order-id","money":money,"status":"pending","binding":"none","references":[],"facts":[],"movements":[],
        "instruction":{"kind":"redirect","value":"https://api.example.com/pay","fields":[]}
    }}}});
    PluginPackage {
        package_sha256: package_sha256(&manifest_json, wasm).to_vec(),
        manifest_json,
        plugin_wasm: wasm.clone(),
        fixtures: vec![PluginFixture {
            path: "fixtures/create_payment/success.json".into(),
            content: canonical(&sample),
        }],
    }
}
