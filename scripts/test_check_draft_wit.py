"""Exercise the draft parser and isolation check on a temporary source tree."""
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

SCRIPT = Path(__file__).with_name("check-draft-wit.py")


class DraftWit(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        for tree in ("guest", "sdk", "plugins", "crates/pluginctl/templates", "testdata/corpus",
                     "crates/plugin-host/src"):
            (self.root / tree).mkdir(parents=True)
        self.drafts = self.root / "spec/draft"
        self.drafts.mkdir(parents=True)
        for name in ("upstream-draft", "crypto-draft", "signer"):
            (self.drafts / f"{name}.wit").write_text(f"package kaivo:{name}@0.1.0;\n")
        shutil.copytree(SCRIPT.resolve().parents[1] / "wit/v4", self.root / "wit/v4")

    def check(self):
        return subprocess.run([sys.executable, "-B", SCRIPT, "--root", self.root],
                              capture_output=True, text=True)

    def test_malformed_draft(self):
        self.assertEqual(self.check().returncode, 0)
        for name in ("additional.wit", "signer.wit"):
            file = self.drafts / name
            file.write_text("package kaivo:signer@;")
            with self.subTest(draft=name):
                result = self.check()
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(name, result.stderr)
            file.unlink()

    def test_draft_reference_outside_tests(self):
        for name in ("guest/vendor/dependency.txt", "crates/plugin-host/src/abi/v4/tests/draft.rs"):
            path = self.root / name
            path.parent.mkdir(parents=True)
            path.write_text("kaivo:crypto-draft")
        self.assertEqual(self.check().returncode, 0)
        for name in ("wit/extra.wit", "guest/sdk/src/lib.rs", "sdk/rust/lib.rs", "plugins/sample/tests/a.rs",
                     "crates/pluginctl/templates/example", "testdata/corpus/package.wasm",
                     "crates/plugin-host/src/abi/v4/load.rs"):
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b"\x00kaivo:upstream-draft")
            with self.subTest(path=name):
                result = self.check()
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(name, result.stderr)
            path.unlink()


if __name__ == "__main__":
    unittest.main()
