// Synthetic offline create with a single real v4 operation export.
use crate::api::{PluginFixture, PluginPackage};
use plugin_package::{PINNED_TOOLCHAIN, json::canonical, package_sha256};
use serde_json::json;
use std::{path::Path, process::Command, sync::OnceLock};

pub(crate) const CAPS: &[&str] = &[
    "op.create_payment@1",
    "create.offline@1",
    "instruction.redirect@1",
    "crypto.digest@1",
    "http.secret-query@1",
];

fn build_probe(features: &str) -> Vec<u8> {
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
            features,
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
}
pub(crate) const HISTORICAL_RUST: &str = "1.98.0";
pub(crate) const HISTORICAL_TOOLCHAIN_CONFIG: &str =
    "v4_toolchains=[{builder='pluginctl/4',sdk='0.1.0',rust='1.98.0',wasm_tools='1.263.0'}]";

pub(crate) fn package() -> PluginPackage {
    package_with_rust(&PINNED_TOOLCHAIN.rust)
}

pub(crate) fn package_with_rust(rust: &str) -> PluginPackage {
    static WASM: OnceLock<Vec<u8>> = OnceLock::new();
    let wasm = WASM.get_or_init(|| build_probe("create-payment"));
    let manifest_json = canonical(&json!({
        "abi_version":4,"abi_rc":1,"type":"payment","code":"offline_probe","version":"1.0.0",
        "operations":["create_payment"], "requires":&CAPS[1..],"resource_class":"standard",
        "credentials":{"key":"shared"},"secret_placements":[{"in":"query","name":"token","credential":"key","transform":[{"digest":"sha256","encoding":"hex"}]}],
        "endpoints":{"api":{"fixed":"https://api.example.com"},"other":{"config":"base","hosts":["api.example.com"]}},
        "config":{"mode":{"type":"string","required":false,"max":32},"base":{"type":"base_url","required":false}},
        "attributes":{"buyer.tag":{"type":"token","required":false,"max":32,"privacy":"buyer"}},
        "payment_methods":["card"],"currencies":{"USD":2},"instructions":["redirect"],"offline_operations":["create_payment"],"critical":["offline_operations"],
        "build":{"builder":PINNED_TOOLCHAIN.builder,"sdk":PINNED_TOOLCHAIN.sdk,"rust":rust,"wasm_tools":PINNED_TOOLCHAIN.wasm_tools,"target":"wasm32-unknown-unknown","source_commit":"a".repeat(40),"source_tree_sha256":"b".repeat(64)}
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

pub(crate) const OPERATIONS: &[&str] = &[
    "create_payment",
    "query_payment",
    "close_payment",
    "create_refund",
    "query_refund",
    "callback",
];
pub(crate) const EXEC_CAPS: &[&str] = &[
    "op.create_payment@1",
    "op.query_payment@1",
    "op.close_payment@1",
    "op.create_refund@1",
    "op.query_refund@1",
    "op.callback@1",
    "callback.route-content@1",
    "callback.route-url@1",
    "callback.event-payment@1",
    "callback.event-refund@1",
    "instruction.redirect@1",
];

// The execution probe exports all six WIT interfaces. Its refund implementation echoes
// amounts, so it cannot supply registration's deliberately mismatched query-refund sample.
pub(crate) fn execution_package(url_routed: bool) -> PluginPackage {
    static WASM: OnceLock<Vec<u8>> = OnceLock::new();
    let wasm = WASM.get_or_init(|| {
        build_probe(
            "create-payment,query-payment,close-payment,create-refund,query-refund,callback",
        )
    });
    let mut config = json!({"base":{"type":"base_url","required":true}});
    for key in [
        "mode",
        "target",
        "transport",
        "endpoint",
        "method",
        "header",
        "value",
        "body",
        "content_type",
        "left",
        "right",
        "prefix",
    ] {
        config[key] = json!({"type":"string","required":false,"max":256});
    }
    let routing = if url_routed { "url" } else { "content" };
    let manifest_json = canonical(&json!({
        "abi_version":4,"abi_rc":1,"type":"payment","code":"execution_probe","version":if url_routed{"2.0.0"}else{"1.0.0"},
        "operations":OPERATIONS,"requires":[format!("callback.route-{routing}@1"),"callback.event-payment@1","callback.event-refund@1","instruction.redirect@1"],
        "endpoints":{"api":{"config":"base","hosts":["api.example.com"]}},"credentials":{"key":"shared"},"secret_placements":[],
        "config":config,"attributes":{"buyer.ip":{"type":"ip","required":false,"privacy":"buyer"}},
        "payment_methods":["card"],"currencies":{"USD":2},"instructions":["redirect"],"resource_class":"standard","critical":[],
        "identifiers":{"order":{"mapping":"identity","charset":"token","max_length":100,"prefix":"prefix"}},
        "callback":{"methods":["POST"],"body":"none","allow_query":false,"headers":[],"routing":routing,"events":["payment","refund"],"acks":{"ok":{"status":200,"body":"ok","content_type":"text/plain"}}},
        "build":{"builder":"probe/1","sdk":"1.0.0","rust":"1.99.1","wasm_tools":"1.263.0","target":"wasm32-unknown-unknown","source_commit":"a".repeat(40),"source_tree_sha256":"b".repeat(64)}
    }));
    PluginPackage {
        package_sha256: package_sha256(&manifest_json, wasm).to_vec(),
        manifest_json,
        plugin_wasm: wasm.clone(),
        fixtures: vec![PluginFixture {
            path: "fixtures/probe.json".into(),
            content: canonical(&json!({"source":"synthetic"})),
        }],
    }
}
