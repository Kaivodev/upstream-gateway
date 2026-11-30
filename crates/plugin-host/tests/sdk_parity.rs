//! The host owns its value helpers. Guests compile the SDK's, so while the v3 SDK is in
//! this repository both must be the same source.
use std::{fs, path::Path};

#[test]
fn host_values_are_the_v3_sdk_sources() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let read = |path: &str| fs::read_to_string(root.join(path)).unwrap();
    for file in ["form.rs", "json.rs", "time.rs"] {
        assert_eq!(
            read(&format!("crates/plugin-host/src/abi/v3/values/{file}")),
            read(&format!("guest/sdk/src/{file}")),
            "{file}"
        );
    }
    let money = |source: String| {
        let start = source.find("pub fn valid_money(").unwrap();
        let end = start + source[start..].find("\n}\n").unwrap();
        source[start..end].to_owned()
    };
    assert_eq!(
        money(read("crates/plugin-host/src/abi/v3/values/mod.rs")),
        money(read("guest/sdk/src/lib.rs"))
    );
}
