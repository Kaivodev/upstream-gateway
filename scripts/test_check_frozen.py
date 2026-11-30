"""Tests for check-frozen.py on a small copy of the frozen layout."""
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SCRIPT = Path(__file__).with_name("check-frozen.py")


class CheckFrozen(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        for name in ("crates/plugin-host/src/abi/v3/mod.rs", "guest/sdk/src/lib.rs",
                     "testdata/corpus/corpus.lock", "wit/kaivo-upstream.wit"):
            path = self.root / name
            path.parent.mkdir(parents=True)
            path.write_text(name)
        self.run_script("--update")

    def run_script(self, *args):
        return subprocess.run([sys.executable, "-B", SCRIPT, "--root", self.root, *args],
                              capture_output=True, text=True)

    def assert_rejected(self, path):
        result = self.run_script()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(path, result.stderr)

    def test_unchanged_and_generated_files_pass(self):
        (self.root / "guest/target").mkdir()
        (self.root / "guest/target/output").write_text("built")
        self.assertEqual(self.run_script().returncode, 0)

    def test_changed_added_renamed_and_removed_files_fail(self):
        source = self.root / "crates/plugin-host/src/abi/v3/mod.rs"
        for change in (lambda: source.write_text("changed"),
                       lambda: (source.parent / "new.rs").write_text(""),
                       lambda: source.rename(source.with_name("moved.rs")),
                       lambda: source.with_name("moved.rs").unlink()):
            change()
            self.assert_rejected("crates/plugin-host/src/abi/v3")

    def test_single_files_and_a_missing_lock_line_fail(self):
        for name in ("wit/kaivo-upstream.wit", "testdata/corpus/corpus.lock"):
            self.run_script("--update")
            (self.root / name).write_text("changed")
            self.assert_rejected(name)
        self.run_script("--update")
        lock = self.root / "frozen.lock"
        lock.write_text("".join(lock.read_text().splitlines(keepends=True)[1:]))
        self.assert_rejected("crates/plugin-host/src/abi/v3")

    def test_links_and_missing_paths_fail(self):
        (self.root / "guest/link").symlink_to("sdk")
        self.assertIn("symbolic link", self.run_script().stderr)
        (self.root / "guest/link").unlink()
        (self.root / "wit/kaivo-upstream.wit").unlink()
        self.assert_rejected("wit/kaivo-upstream.wit")


if __name__ == "__main__":
    unittest.main()
