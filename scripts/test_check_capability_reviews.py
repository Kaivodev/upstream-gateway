"""Exercise same-commit capability reviews against local Git histories."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SCRIPT = Path(__file__).with_name("check-capability-reviews.py").resolve()
REGISTRY = Path("crates/plugin-package/registry/capabilities.json")
SOURCE = "src/shared.rs"
CAP = "op.query_payment@1"


class CapabilityReviews(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.repo = Path(scratch.name)
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        self.env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull)
        self.git("init", "-q", "-b", "main", "--template=")
        self.git("config", "user.name", "Review Test")
        self.git("config", "user.email", "review@example.org")
        self.rows = [{"name": CAP, "tier": "implemented", "risk": "R0", "summary": "Query.",
                      "review": {"id": "first", "reviewer": "Test", "kind": "session",
                                 "date": "2026-12-04", "commit": "a" * 40,
                                 "text": "Synthetic review", "files": [SOURCE]}}]
        (self.repo / REGISTRY).parent.mkdir(parents=True)
        self.write_registry()
        self.source = self.repo / SOURCE
        self.source.parent.mkdir()
        self.source.write_text("first\n")
        self.base = self.commit()

    def git(self, *args):
        return subprocess.check_output(
            ["git", *args], cwd=self.repo, env=self.env, text=True
        ).strip()

    def write_registry(self):
        (self.repo / REGISTRY).write_text(json.dumps({"capabilities": self.rows}))

    def commit(self):
        self.git("add", "-A")
        self.git("commit", "-qm", "Review test")
        return self.git("rev-parse", "HEAD")

    def guard(self):
        return subprocess.run(
            [sys.executable, "-B", SCRIPT, "--event", "pull_request", "--before", "",
             "--base-ref", self.base, "--head", "HEAD"],
            cwd=self.repo, env=self.env, capture_output=True, text=True,
        )

    def assert_passes(self, count):
        result = self.guard()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(f"{count} non-merge commit", result.stdout)

    def assert_rejected(self, commit):
        result = self.guard()
        self.assertEqual(result.returncode, 1, result.stderr)
        for detail in (commit, CAP, SOURCE):
            self.assertIn(detail, result.stderr)

    def test_listed_change_requires_its_own_review_in_the_same_commit(self):
        self.source.write_text("changed\n")
        self.rows[0]["summary"] = "Other metadata"
        self.write_registry()
        bad = self.commit()
        self.rows[0]["review"]["id"] = "later"
        self.write_registry()
        self.commit()
        self.assert_rejected(bad)

    def test_updated_review(self):
        self.source.write_text("changed\n")
        self.rows[0]["review"]["id"] = "second"
        self.write_registry()
        self.commit()
        self.assert_passes(1)

    def test_first_review_and_implementation_on_local_branch(self):
        review = self.rows[0].pop("review")
        self.write_registry()
        self.git("update-ref", "refs/remotes/origin/main", self.commit())
        self.git("switch", "-qc", "topic")
        self.source.write_text("reviewed implementation\n")
        self.rows[0]["review"] = review
        self.write_registry()
        self.commit()
        result = subprocess.run([sys.executable, "-B", SCRIPT], cwd=self.repo, env=self.env,
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("1 non-merge commit", result.stdout)

    def test_unlisted_change(self):
        (self.repo / "other").write_text("change\n")
        self.commit()
        self.assert_passes(1)

    def test_rename_out_of_listed_path(self):
        self.source.rename(self.repo / "moved.rs")
        self.assert_rejected(self.commit())

    def test_removed_review(self):
        self.source.write_text("changed\n")
        del self.rows[0]["review"]
        self.write_registry()
        self.commit()
        self.assert_passes(1)

    def test_shared_file_reports_every_stale_review_and_commit(self):
        other = "op.create_payment@1"
        self.rows.append({**self.rows[0], "name": other})
        self.write_registry()
        self.commit()
        self.source.write_text("second\n")
        first = self.commit()
        self.source.write_text("third\n")
        self.rows[0]["review"] = {**self.rows[0]["review"], "id": "updated"}
        self.write_registry()
        second = self.commit()
        result = self.guard()
        self.assertEqual(result.returncode, 1, result.stderr)
        for commit, name in ((first, CAP), (first, other), (second, other)):
            self.assertIn(f"{commit} {name}", result.stderr)
        self.assertNotIn(f"{second} {CAP}", result.stderr)
        self.assertIn(SOURCE, result.stderr)

    def test_second_listed_file_counts(self):
        second = self.repo / "src/second.rs"
        second.write_text("first\n")
        self.rows[0]["review"]["files"] = [SOURCE, "src/second.rs"]
        self.write_registry()
        self.rows[0]["review"]["id"] = "two files"
        self.write_registry()
        self.commit()
        second.write_text("changed\n")
        bad = self.commit()
        result = self.guard()
        self.assertEqual(result.returncode, 1, result.stderr)
        for detail in (bad, CAP, "src/second.rs"):
            self.assertIn(detail, result.stderr)

    def test_moved_registry_is_rejected(self):
        moved = self.repo / "registry.json"
        (self.repo / REGISTRY).rename(moved)
        bad = self.commit()
        self.source.write_text("changed later\n")
        self.commit()
        result = self.guard()
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn(f"{bad} moves or deletes", result.stderr)

    def test_deleted_registry_is_rejected(self):
        (self.repo / REGISTRY).unlink()
        self.source.write_text("changed\n")
        bad = self.commit()
        result = self.guard()
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn(f"{bad} moves or deletes", result.stderr)

    def test_merge_only_change_is_skipped(self):
        self.git("switch", "-qc", "side")
        (self.repo / "other").write_text("side\n")
        self.commit()
        self.git("switch", "-q", "main")
        self.git("merge", "-q", "--no-ff", "--no-commit", "side")
        self.source.write_text("merge resolution\n")
        self.commit()
        self.assert_passes(1)


if __name__ == "__main__":
    unittest.main()
