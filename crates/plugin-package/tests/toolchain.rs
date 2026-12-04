use plugin_package::{Build, PINNED_TOOLCHAIN};
use serde_json::{Value, json};
use std::{fs, path::Path};

#[test]
fn pinned_toolchain_matches_checkout() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let config: Value =
        serde_json::from_slice(&fs::read(root.join("build-config.json")).unwrap()).unwrap();
    let sdk = fs::read_to_string(root.join("sdk/rust/Cargo.toml")).unwrap();
    let version = sdk
        .lines()
        .skip_while(|line| line.trim() != "[package]")
        .skip(1)
        .take_while(|line| !line.trim_start().starts_with('['))
        .find_map(|line| {
            line.split_once('=')
                .filter(|(key, _)| key.trim() == "version")
        })
        .unwrap()
        .1
        .trim();
    let script = fs::read_to_string(root.join("scripts/build-v4.py")).unwrap();
    let builder = script
        .lines()
        .find_map(|line| line.strip_prefix("BUILDER = "))
        .unwrap();
    assert_eq!(
        PINNED_TOOLCHAIN.builder,
        serde_json::from_str::<String>(builder).unwrap()
    );
    assert_eq!(
        PINNED_TOOLCHAIN.sdk,
        serde_json::from_str::<String>(version).unwrap()
    );
    assert_eq!(PINNED_TOOLCHAIN.rust, config["rust_version"]);
    assert_eq!(PINNED_TOOLCHAIN.wasm_tools, config["wasm_tools_version"]);
}

#[test]
fn build_matches_only_an_exact_toolchain() {
    let build = json!({
        "builder": PINNED_TOOLCHAIN.builder, "sdk": PINNED_TOOLCHAIN.sdk,
        "rust": PINNED_TOOLCHAIN.rust, "wasm_tools": PINNED_TOOLCHAIN.wasm_tools,
        "target":"wasm32-unknown-unknown","source_commit":"uncommitted","source_tree_sha256":"a".repeat(64)
    });
    let matches =
        |value| PINNED_TOOLCHAIN.matches(&serde_json::from_value::<Build>(value).unwrap());
    assert!(matches(build.clone()));
    for (field, other) in [
        ("builder", "pluginctl/40"),
        ("sdk", "0.1.0+local"),
        ("rust", "1.99.1-rc.1"),
        ("wasm_tools", "1.263.1"),
    ] {
        let mut changed = build.clone();
        changed[field] = json!(other);
        assert!(!matches(changed), "{field}");
    }
}
