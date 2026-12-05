"""Pin the Rust-only replay hook to the conformance dependency graph."""
from pathlib import Path
import re
import subprocess

ROOT = Path(__file__).resolve().parents[1]
for package, enabled in (("plugin-conformance", True), ("upstream-gateway", False)):
    tree = subprocess.check_output(
        ["cargo", "tree", "--locked", "--offline", "-p", package, "-e", "features", "--format", "{p}|{f}"],
        cwd=ROOT, text=True)
    features = re.findall(r"\bplugin-host v[^|\n]+\|([^\s]*)", tree)
    if not features or any(("reflection" in row.split(",")) != enabled for row in features):
        raise SystemExit(f"unexpected reflection feature selection for {package}")

for directory in ("upstream-gateway", "pluginctl", "plugin-host"):
    for path in (ROOT / "crates" / directory).rglob("*.rs"):
        if path.relative_to(ROOT).as_posix() in {
            "crates/plugin-host/src/abi/v4/replay/reflection.rs",
            "crates/plugin-host/src/abi/v4/replay/tests.rs",
        }:
            continue
        if "reflect_credential" in path.read_text():
            raise SystemExit(f"reflection entry point outside replay or conformance in {path}")

# Keep the private sentinel out of the public standard, schemas and component ABI.
replay = (ROOT / "crates/plugin-host/src/abi/v4/replay.rs").read_bytes()
marker = re.search(rb'const REFLECTION_MARKER: &\[u8\] = b"([^"]+)";', replay).group(1)
for directory in ("spec", "wit"):
    for path in (ROOT / directory).rglob("*"):
        if path.is_file() and marker in path.read_bytes():
            raise SystemExit(f"private replay marker in {path}")
