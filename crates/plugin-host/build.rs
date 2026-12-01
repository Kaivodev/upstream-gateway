// Materialize the reference component types for structural admission checks.
use std::{env, path::PathBuf, process::Command};
fn main() {
    println!("cargo:rerun-if-changed=../../wit/kaivo-upstream.wit");
    println!("cargo:rerun-if-changed=../../wit/v4");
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
