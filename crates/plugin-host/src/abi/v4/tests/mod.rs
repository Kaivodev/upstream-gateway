use super::{
    LoadError, Loaded,
    ops::*,
    state::State,
    step::{Class, Input, LARGE, STANDARD, Step},
    types::*,
};
use crate::{
    engine::{Host, Options},
    environment::{Cancellation, Environment},
};
use plugin_package::{Manifest, json::canonical};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    process::Command,
    sync::{Arc, Mutex, OnceLock},
};

mod admission;
mod concurrency;
mod crypto;
mod execution;
mod generations;
pub(super) mod sdk;

const ALL: &[&str] = &[
    "create_payment",
    "query_payment",
    "close_payment",
    "create_refund",
    "query_refund",
    "callback",
];

struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("kaivo-v4-{:016x}", getrandom::u64().unwrap()));
        fs::create_dir(&dir).unwrap();
        Self(dir)
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run(cmd: &mut Command) {
    let output = cmd.output().unwrap();
    assert!(
        output.status.success(),
        "{cmd:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}
fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}
pub(super) fn probe() -> &'static [u8] {
    static WASM: OnceLock<Vec<u8>> = OnceLock::new();
    WASM.get_or_init(|| {
        build_probe(
            "create-payment,query-payment,close-payment,create-refund,query-refund,callback",
        )
    })
}
pub(super) fn crypto_probe() -> &'static [u8] {
    static WASM: OnceLock<Vec<u8>> = OnceLock::new();
    WASM.get_or_init(|| build_probe("query-payment,callback,crypto-probe"))
}
fn build_probe(features: &str) -> Vec<u8> {
    let tmp = Scratch::new();
    static BUILD: Mutex<()> = Mutex::new(());
    let _build = BUILD.lock().unwrap();
    run(Command::new(env!("CARGO"))
        .current_dir(root().join("testdata/v4-probe"))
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
        .arg(&tmp.0));
    let core = tmp.0.join("wasm32-unknown-unknown/release/v4_probe.wasm");
    component(&tmp.0, &core)
}
fn component(dir: &Path, core: &Path) -> Vec<u8> {
    let dest = dir.join("plugin.wasm");
    run(Command::new("wasm-tools")
        .args(["component", "new"])
        .arg(core)
        .arg("-o")
        .arg(&dest));
    fs::read(dest).unwrap()
}

pub(super) fn manifest(role: &str, ops: &[&str], class: &str) -> Manifest {
    let mut value = json!({
        "type":role,"code":"probe","version":"1.0.0","abi_version":4,"abi_rc":plugin_package::ABI_RC,
        "operations":ops,"requires":[],"endpoints":{"api":{"fixed":"https://api.example.com"}},
        "credentials":{},"secret_placements":[],"config":{"mode":{"type":"string","required":false,"max":256}},
        "attributes":{},"payment_methods":[],"currencies":{"USD":2},"instructions":[],
        "resource_class":class,"critical":[],
        "build":{"builder":"probe/1","sdk":"1.0.0","rust":"1.99.1","wasm_tools":"1.263.0","target":"wasm32-unknown-unknown","source_commit":"a".repeat(40),"source_tree_sha256":"a".repeat(64)}
    });
    if ops.contains(&"create_payment") {
        value["payment_methods"] = json!(["card"]);
        value["instructions"] = json!(["redirect"]);
    }
    if ops.contains(&"callback") {
        value["callback"] = json!({"methods":["POST"],"body":{"content_types":["application/json"]},"allow_query":false,"headers":[],"routing":"content","events":["payment"],"acks":{"ok":{"status":200,"body":"ok","content_type":"text/plain"}}});
    }
    let mut requires = Vec::new();
    if ops.contains(&"create_payment") {
        requires.push("instruction.redirect@1");
    }
    if ops.contains(&"callback") {
        requires.extend(["callback.route-content@1", "callback.event-payment@1"]);
    }
    if class == "large" {
        requires.push("resource.large@1");
    }
    value["requires"] = json!(requires);
    Manifest::parse(&canonical(&value)).unwrap()
}
fn load(host: &Host, m: Manifest, wasm: &[u8]) -> Result<Arc<Loaded>, LoadError> {
    host.load_v4(&admitted(m)?, wasm)
}

pub(super) fn admitted(m: Manifest) -> Result<plugin_package::Admitted, LoadError> {
    use plugin_package::{Code, Enabled, Mode, Registry, admit};
    // Exercise large-step scheduling in isolation with an explicitly enabled test capability.
    static LARGE_REGISTRY: OnceLock<Registry> = OnceLock::new();
    let registry = if m.resource_class == "large" {
        LARGE_REGISTRY.get_or_init(|| {
            let mut rows: Value = serde_json::from_str(include_str!(
                "../../../../../plugin-package/registry/capabilities.json"
            ))
            .unwrap();
            for row in rows["capabilities"].as_array_mut().unwrap() {
                if row["name"] == "resource.large@1" {
                    row["tier"] = json!("implemented");
                    // An implemented row carries no promotion estimate.
                    row.as_object_mut().unwrap().remove("promotion");
                }
            }
            Registry::parse(&rows.to_string()).unwrap()
        })
    } else {
        Registry::host()
    };
    let names = m
        .operations
        .iter()
        .map(|s| format!("op.{s}@1"))
        .chain(m.requires.iter().cloned())
        .collect::<Vec<_>>();
    let enabled = Enabled::explicit(registry, &names, Mode::Development).unwrap();
    admit(&canonical(&json!(m)), registry, &enabled, Mode::Development).map_err(|r| LoadError {
        code: match r.code {
            Code::CapabilityUndeclared => "capability_undeclared",
            Code::ManifestInvalid => "manifest_invalid",
            other => panic!("unexpected test admission error: {other:?}"),
        },
        names: r.names,
    })
}
const QUERIES: &[&str] = &["query_payment", "query_refund"];
const WIT: &str = include_str!("../../../../../../wit/v4/upstream.wit");

/// Both queries call the clock and return the zero-initialized request at address zero.
fn clock_component() -> &'static [u8] {
    static BYTES: OnceLock<Vec<u8>> = OnceLock::new();
    BYTES.get_or_init(|| {
        let tmp = Scratch::new();
        let wit = tmp.0.join("queries.wit");
        let wat = tmp.0.join("clock.wat");
        let core = tmp.0.join("clock.wasm");
        fs::write(&wit, format!("{WIT}\nworld queries {{ import runtime; export query-payment; export query-refund; }}")).unwrap();
        fs::write(&wat, r#"(module
            (import "kaivo:upstream/runtime@4.0.0-rc.1" "now" (func $now (param i32)))
            (memory (export "memory") 1)
            (global $heap (mut i32) (i32.const 1024))
            (func (export "cabi_realloc") (param i32 i32 i32 i32) (result i32)
                global.get $heap
                global.get $heap local.get 3 i32.add i32.const 7 i32.add i32.const -8 i32.and global.set $heap)
            (func (export "kaivo:upstream/query-payment@4.0.0-rc.1#run")
                  (export "kaivo:upstream/query-refund@4.0.0-rc.1#run") (param i32) (result i32)
                i32.const 512 call $now i32.const 0))"#).unwrap();
        run(Command::new("wasm-tools").args(["component", "embed"]).arg(wit).arg(wat).arg("-o").arg(&core));
        component(&tmp.0, &core)
    })
}

fn shared(role: &str) -> &'static (Host, Arc<Loaded>) {
    static PAYMENT: OnceLock<(Host, Arc<Loaded>)> = OnceLock::new();
    static VERIFY: OnceLock<(Host, Arc<Loaded>)> = OnceLock::new();
    let cell = match role {
        "payment" => &PAYMENT,
        "verification" => &VERIFY,
        _ => panic!("unknown role"),
    };
    cell.get_or_init(|| {
        let h = Host::new(Options::production(role)).unwrap();
        let l = if role == "payment" {
            payment_probe(&h, "standard")
        } else {
            load(&h, manifest(role, QUERIES, "standard"), clock_component()).unwrap()
        };
        (h, l)
    })
}

#[derive(Default)]
struct Services {
    mode: String,
    logs: Mutex<Vec<Value>>,
}
impl Environment for Services {
    fn config(&self, _: &Cancellation) -> BTreeMap<String, String> {
        BTreeMap::from([("mode".into(), self.mode.clone())])
    }
    fn log(&self, event: &Value) {
        self.logs.lock().unwrap().push(event.clone());
    }
    fn now(&self, _: std::time::Instant, _: &Cancellation) -> anyhow::Result<(i64, u32)> {
        Ok((123, 456))
    }
    fn random(&self, b: &mut [u8], _: std::time::Instant, _: &Cancellation) -> anyhow::Result<()> {
        b.fill(42);
        Ok(())
    }
}
fn state(l: &Loaded, mode: &str) -> State {
    State::new(
        l,
        Arc::new(Services {
            mode: mode.into(),
            ..Default::default()
        }),
        Default::default(),
        &[],
    )
}
fn order() -> Order {
    Order {
        order_id: "order-id".into(),
        wire_id: "wire-id".into(),
        money: Money {
            amount: "73".into(),
            currency: "USD".into(),
        },
        created_at: UtcTime {
            seconds: 100,
            nanos: 10,
        },
        pay_before: None,
        upstream_id: None,
        references: vec![],
        facts: vec![],
        state: None,
    }
}
fn query() -> Input {
    Input::QueryPayment(order())
}
fn response() -> Response {
    Response {
        transport: "http".into(),
        status: 202,
        headers: vec![],
        body: vec![8, 9],
    }
}
fn payment_probe(host: &Host, class: &str) -> Arc<Loaded> {
    load(host, manifest("payment", ALL, class), probe()).unwrap()
}

mod rules;
mod transport;

pub(super) fn transport_manifest() -> Manifest {
    let mut value = serde_json::to_value(manifest("payment", ALL, "standard")).unwrap();
    value["endpoints"]["api"]["fixed"] = json!("https://api.example.com:8443/base/");
    value["credentials"] = json!({"key":"shared"});
    value["secret_placements"] = json!([
        {"in":"header","name":"authorization","credential":"key"},
        {"in":"query","name":"q","credential":"key"},
        {"in":"form","name":"商 +&=","credential":"key"},
        {"in":"json","pointer":"/data/0/a~1b","credential":"key"}
    ]);
    value["requires"].as_array_mut().unwrap().extend(
        [
            "http.secret-header@1",
            "http.secret-query@1",
            "http.secret-form@1",
            "http.secret-json@1",
        ]
        .map(|s| json!(s)),
    );
    for key in [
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
    ] {
        value["config"][key] = json!({"type":"string","required":false,"max":8192});
    }
    Manifest::parse(&canonical(&value)).unwrap()
}
mod results;

fn callback_clock() -> std::time::Instant {
    static NOW: OnceLock<std::time::Instant> = OnceLock::new();
    *NOW.get_or_init(|| std::time::Instant::now() + std::time::Duration::from_secs(1800))
}
