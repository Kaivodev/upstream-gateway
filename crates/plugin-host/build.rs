// Materialize the reference component types for structural admission checks.
use std::{env, path::PathBuf, process::Command};
fn main() {
    println!("cargo:rerun-if-changed=../../wit/kaivo-upstream.wit");
    println!("cargo:rerun-if-changed=../../wit/v4");
    for (key, path) in [
        ("UPSTREAM_V3", "../../wit/kaivo-upstream.wit"),
        ("UPSTREAM_V4", "../../wit/v4/upstream.wit"),
        ("CRYPTO_V1", "../../wit/v4/deps/crypto/crypto.wit"),
    ] {
        let wit = std::fs::read_to_string(path).expect("host WIT");
        let package = wit
            .lines()
            .find_map(|line| line.strip_prefix("package ")?.strip_suffix(';'))
            .expect("WIT package declaration");
        println!("cargo:rustc-env={key}={package}");
    }
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    for (wit, world) in [
        ("../../wit", "trade-plugin"),
        ("../../wit", "verification-plugin"),
        ("../../wit/v4", "all-operations"),
    ] {
        let core = out.join("reference.core.wasm");
        let component = out.join(format!("{world}.wasm"));
        assert!(
            Command::new("wasm-tools")
                .args(["component", "embed", wit, "--world", world, "--dummy", "-o"])
                .arg(&core)
                .status()
                .unwrap()
                .success()
        );
        assert!(
            Command::new("wasm-tools")
                .args(["component", "new"])
                .arg(core)
                .arg("-o")
                .arg(component)
                .status()
                .unwrap()
                .success()
        );
    }
}
