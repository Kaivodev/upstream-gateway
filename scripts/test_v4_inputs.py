"""Family review is independent of the frozen v3 allowlist and the SDK lock."""
from pathlib import Path
import json
import runpy
import shutil
import subprocess
import sys
import tempfile
import tomllib
import unittest

ROOT = Path(__file__).resolve().parents[1]
builder = runpy.run_path(str(ROOT / "scripts/build-v4.py"))
cfg = json.loads((ROOT / "build-config.json").read_bytes())
pin = dict(version="0.1.0", features=[], checksum="1" * 64, vendor_index_sha256="2" * 64)


class Review(unittest.TestCase):
    def test_new_family_registry_pin_cannot_authorize_native_compiler_code(self):
        builder["validate_pins"]({"sample": pin})
        for name in ["sample", "wit-bindgen"]:
            with self.assertRaisesRegex(ValueError, "build script"):
                builder["review_target"](name, REGISTRY, ["custom-build"], pin, cfg)
            with self.assertRaisesRegex(ValueError, "proc macro"):
                builder["review_target"](name, REGISTRY, ["proc-macro"], pin, cfg)
        builder["review_target"]("wit-bindgen", REGISTRY, ["custom-build"],
                                 cfg["registry_crates"]["wit-bindgen"], cfg)
        for change in [{"checksum":"short"}, {"version":"../outside"}, {"features":[True]}]:
            with self.assertRaises(ValueError):
                builder["validate_pins"]({"sample":dict(pin, **change)})

    def test_shared_vendor_accepts_family_lock_and_rejects_orphan(self):
        with tempfile.TemporaryDirectory() as scratch:
            repo = Path(scratch)
            for d in ["scripts", "sdk/rust", "plugins/sample"]:
                (repo / d).mkdir(parents=True)
            for rel in ["scripts/check-sdk-inputs.py", "sdk/rust/Cargo.lock"]:
                shutil.copyfile(ROOT / rel, repo / rel)
            for pkg in tomllib.loads((repo / "sdk/rust/Cargo.lock").read_text())["package"]:
                if "source" in pkg:
                    directory = pkg["name"] + "-" + pkg["version"]
                    for dest in ["third_party/cargo", "guest/vendor"]:
                        shutil.copytree(ROOT / "third_party/cargo" / directory, repo / dest / directory)
            (repo / "plugins/sample/Cargo.lock").write_text(
                '[[package]]\nname="sample-dep"\nversion="0.1.0"\nsource="' + REGISTRY + '"\n')
            (repo / "third_party/cargo/sample-dep-0.1.0").mkdir()
            cmd = [sys.executable, "-B", repo / "scripts/check-sdk-inputs.py"]
            subprocess.run(cmd, check=True)
            (repo / "third_party/cargo/orphan").mkdir()
            self.assertNotEqual(subprocess.run(cmd, capture_output=True).returncode, 0)
            (repo / "third_party/cargo/orphan").rmdir()
            lockfile = repo / "plugins/sample/Cargo.lock"
            lockfile.rename(repo / "outside.lock")
            lockfile.symlink_to("../../outside.lock")
            result = subprocess.run(cmd, capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("unsafe family lock", result.stderr)


REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"

if __name__ == "__main__":
    unittest.main()
