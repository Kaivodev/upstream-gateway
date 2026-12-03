"""Exercise the plugin commit guard against local Git histories."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().with_name("check-plugin-commits.py")
ZERO = "0" * 40


class PluginCommits(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.repo = Path(scratch.name)
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        self.env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull)
        self.git("init", "-q", "-b", "main", "--template=")
        self.git("config", "user.name", "Guard Test")
        self.git("config", "user.email", "guard@example.org")
        self.base = self.commit("README.md")
        self.git("update-ref", "refs/remotes/origin/main", self.base)

    def git(self, *args):
        return subprocess.check_output(
            ["git", *args], cwd=self.repo, env=self.env, text=True
        ).strip()

    def commit(self, *paths):
        for name in paths:
            path = self.repo / name
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("a") as file:
                file.write("change\n")
        self.git("add", "-A")
        self.git("commit", "-qm", "Test change")
        return self.git("rev-parse", "HEAD")

    def guard(self, *, event="push", before=None, base_ref="refs/heads/main", head="HEAD"):
        return subprocess.run(
            [sys.executable, "-B", SCRIPT, "--event", event,
             "--before", self.base if before is None else before,
             "--base-ref", base_ref, "--head", head],
            cwd=self.repo, env=self.env, capture_output=True, text=True,
        )

    def assert_passes(self, result, count):
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(len(result.stdout.splitlines()), 1)
        self.assertIn(f"{count} non-merge commit", result.stdout)

    def assert_rejected(self, result, commit, *paths):
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn(commit, result.stderr)
        lines = [line.removeprefix("  ") for line in result.stderr.splitlines()]
        for path in paths:
            self.assertIn(path, lines)

    def test_family_creation_edit_deletion_and_host_only(self):
        trade = "plugins/pay-2/trade/src/lib.rs"
        self.commit(trade, "plugins/pay-2/verify/src/lib.rs")
        self.commit(trade)
        self.commit("sdk/src/lib.rs", "third_party/cargo/dependency", "Makefile")
        (self.repo / trade).unlink()
        self.commit()
        self.assert_passes(self.guard(), 4)

    def test_merge_of_two_valid_families(self):
        self.git("switch", "-qc", "side")
        self.commit("plugins/side-pay/trade")
        self.git("switch", "-q", "main")
        self.commit("plugins/main-pay/trade")
        self.git("merge", "-q", "--no-ff", "side", "-m", "Join families")
        self.assert_passes(self.guard(), 2)

    def test_reject_two_families_in_one_commit(self):
        paths = ["plugins/pay/trade", "plugins/pay-extra/trade"]
        commit = self.commit(*paths)
        self.assert_rejected(self.guard(), commit, *paths)

    def test_reject_mixed_root_joined_by_merge(self):
        self.git("switch", "-q", "--orphan", "independent")
        root = self.commit("plugins/pay/trade", "host")
        self.git("switch", "-q", "main")
        self.git("merge", "-q", "--allow-unrelated-histories", "--no-ff",
                 "independent", "-m", "Join histories")
        self.assert_rejected(self.guard(), root, "host")

    def test_reject_paths_outside_family(self):
        for outside in ("third_party/cargo/new-crate/lib.rs", "sdk/src/lib.rs",
                        "crates/host/lib.rs", "wit/plugin.wit", "proto/host.proto",
                        "scripts/build.py", "Makefile", ".github/workflows/ci.yml", "README.md"):
            with self.subTest(outside=outside):
                before = self.git("rev-parse", "HEAD")
                commit = self.commit("plugins/pay/trade", outside)
                self.assert_rejected(self.guard(before=before), commit, outside)

    def test_reject_cross_boundary_renames(self):
        for old, new in (("plugins/first/role", "plugins/second/role"),
                         ("host/source", "plugins/second/new-source")):
            with self.subTest(old=old, new=new):
                before = self.commit(old)
                (self.repo / new).parent.mkdir(parents=True, exist_ok=True)
                (self.repo / old).rename(self.repo / new)
                commit = self.commit()
                self.assert_rejected(self.guard(before=before), commit, old, new)

    def test_reject_invalid_family_names(self):
        for name in ("Upper", "bad_name", "bad--name", "-pay", "pay-", "1pay", "x", "a" * 26):
            with self.subTest(name=name):
                before = self.git("rev-parse", "HEAD")
                path = f"plugins/{name}/trade"
                commit = self.commit(path)
                self.assert_rejected(self.guard(before=before), commit, path)

    def test_family_name_boundaries_and_exact_family_path(self):
        self.commit("plugins/p2")
        self.commit(f"plugins/{'a' * 25}/trade")
        self.assert_passes(self.guard(), 2)

    def test_reject_exact_family_path_plus_host(self):
        commit = self.commit("plugins/pay", "host")
        self.assert_rejected(self.guard(), commit, "host")

    def test_reject_unusual_paths_one_per_line(self):
        name = "outside folder/line\nbreak\t$(echo test)"
        commit = self.commit("plugins/pay/trade", name)
        result = self.guard()
        self.assert_rejected(result, commit, r"outside folder/line\nbreak\t$(echo test)")

    def test_main_starts_after_before(self):
        before = self.commit("plugins/pay/trade", "host")
        self.commit("plugins/pay/trade")
        self.assert_passes(self.guard(before=before), 1)

    def test_reject_zero_or_nonancestor_before_on_main(self):
        self.git("switch", "-qc", "side")
        side = self.commit("side")
        self.git("switch", "-q", "main")
        self.commit("main")
        for before in (ZERO, side):
            with self.subTest(before=before):
                result = self.guard(before=before)
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertIn("main", result.stderr)
                self.assertIn("manual review", result.stderr)

    def test_reject_earlier_branch_commit_since_merge_base(self):
        self.git("switch", "-qc", "topic")
        bad = self.commit("plugins/pay/trade", "host")
        self.commit("plugins/pay/trade")
        head = self.git("rev-parse", "HEAD")
        self.git("switch", "-q", "main")
        main = self.commit("main-only")
        self.git("update-ref", "refs/remotes/origin/main", main)
        for before in (ZERO, bad, main):
            with self.subTest(before=before):
                result = self.guard(before=before, base_ref="refs/heads/topic", head=head)
                self.assert_rejected(result, bad, "host")

    def test_pull_request_starts_after_base_sha(self):
        base = self.commit("plugins/pay/trade", "host")
        self.commit("plugins/pay/trade")
        self.assert_passes(self.guard(event="pull_request", before="", base_ref=base), 1)

    def test_reject_all_bad_pull_request_commits_even_if_reverted(self):
        first = self.commit("plugins/pay/trade", "host")
        self.git("revert", "--no-edit", first)
        second = self.git("rev-parse", "HEAD")
        result = self.guard(event="pull_request", before="", base_ref=self.base)
        for commit in (first, second):
            with self.subTest(commit=commit):
                self.assert_rejected(result, commit, "host")


if __name__ == "__main__":
    unittest.main()
