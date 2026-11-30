"""Release corpus importer and integrity checks, using synthetic files only."""
import copy
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

if __package__:
    from . import corpus
else:
    import corpus


class CorpusTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name) / "corpus"
        self.root.mkdir()
        self.package = Path(tmp.name) / "package"
        self.fixture = self.package / "fixtures/nested/one.json"
        self.fixture.parent.mkdir(parents=True)
        self.fixture.write_bytes(b'{ "amount": 5 }\n')
        self.wasm = self.package / "plugin.wasm"
        self.wasm.write_bytes(b"synthetic component")
        self.manifest = self.package / "manifest.json"
        self.m = dict(code="demo", version="1.0.0", build=dict(source_commit="a" * 40))
        self.manifest.write_bytes(corpus.canonical(self.m))
        self.report = Path(tmp.name) / "report.json"
        self.r = dict(passed=True, cases=[dict(path="fixtures/nested/one.json", passed=True,
                                               fixture_sha256=sha256(self.fixture.read_bytes()).hexdigest())])
        self.write_report()

    def write_report(self):
        raw = self.manifest.read_bytes() + self.wasm.read_bytes()
        self.r["package_sha256"] = sha256(raw).hexdigest()
        self.report.write_bytes(corpus.canonical(self.r))

    def add(self, origin="v1"):
        return corpus.add(self.root, self.package, self.report, origin)

    def snapshot(self):
        return {p.relative_to(self.root): p.read_bytes() for p in self.root.rglob("*") if p.is_file()}

    def test_canonical_control_escapes_and_unicode(self):
        self.assertEqual(corpus.canonical({"é": "\n\t\r\f\b\0\\n", "a": '"'}),
                         br'{"a":"\"","' + "é".encode() + br'":"\u000a\u0009\u000d\u000c\u0008\u0000\\n"}')

    def test_empty(self):
        (self.root / "README.md").write_text("Corpus")
        with self.assertRaisesRegex(ValueError, "empty corpus"):
            corpus.check(self.root)
        self.add()
        self.assertEqual(len(corpus.check(self.root)), 1)

    def test_host_integer_range(self):
        for number in (-(1 << 63), (1 << 64) - 1):
            raw = corpus.canonical({"n": number})
            self.assertEqual(corpus.canonical_object(raw, "report"), {"n": number})
        for number in (-(1 << 63) - 1, 1 << 64, 1.5):
            with self.assertRaises(ValueError):
                corpus.canonical_object(corpus.canonical({"n": number}), "report")

    def test_lock_dedup_and_origin_merge(self):
        key = self.add("v2")
        previous = self.snapshot()
        self.assertEqual(self.add("v2"), key)
        self.assertEqual(previous, self.snapshot())
        self.add("v1")
        self.wasm.write_bytes(b"another component")
        self.write_report()
        second = self.add()
        records = corpus.check(self.root)
        self.assertEqual(records[key]["origins"], ["v1", "v2"])
        self.assertEqual(records[key]["fixtures"], records[second]["fixtures"])
        self.assertEqual(len(list((self.root / "blobs").iterdir())), 6)
        lines = []
        for name in sorted([key, second]):
            path = f"packages/{name}.json"
            raw = (self.root / path).read_bytes()
            self.assertEqual(raw, corpus.canonical(json.loads(raw)))
            lines.append(f"{sha256(raw).hexdigest()}  {path}\n")
        self.assertEqual((self.root / "corpus.lock").read_bytes(), "".join(lines).encode())

    def test_conflicting_evidence_cannot_add_an_origin(self):
        self.add()
        snapshot = self.snapshot()
        for change in ("report", "fixture"):
            with self.subTest(change=change):
                if change == "fixture":
                    self.fixture.write_bytes(b"{}")
                    self.r["cases"][0]["fixture_sha256"] = sha256(b"{}").hexdigest()
                self.r["version"] = 4
                self.write_report()
                with self.assertRaisesRegex(ValueError, "existing package differs"):
                    self.add("v2")
                self.assertEqual(snapshot, self.snapshot())

    def test_concurrent_imports_preserve_origins(self):
        origins = ["v3", "v1", "v2", "v1"]
        with ThreadPoolExecutor(max_workers=len(origins)) as pool:
            keys = set(pool.map(self.add, origins))
        self.assertEqual(len(keys), 1)
        self.assertEqual(corpus.check(self.root)[keys.pop()]["origins"], sorted(set(origins)))

    def test_rejects_bad_reports(self):
        for change in ("wrong package", "report failed", "case failed", "extra case", "absent case",
                       "wrong hash", "duplicate case", "wrong path", "noncanonical"):
            with self.subTest(change=change):
                r = copy.deepcopy(self.r)
                case = r["cases"][0]
                if change == "wrong package":
                    r["package_sha256"] = "b" * 64
                elif change == "report failed":
                    r["passed"] = 1
                elif change == "case failed":
                    case["passed"] = False
                elif change == "extra case":
                    r["cases"].append(dict(case, path="fixtures/extra.json"))
                elif change == "absent case":
                    r["cases"].clear()
                elif change == "wrong hash":
                    case["fixture_sha256"] = "c" * 64
                elif change == "duplicate case":
                    r["cases"].append(case)
                elif change == "wrong path":
                    case["path"] = "fixtures/../escape.json"
                raw = corpus.canonical(r)
                self.report.write_bytes(raw + b"\n" if change == "noncanonical" else raw)
                with self.assertRaises(ValueError):
                    self.add()
        self.write_report()
        (self.fixture.parent / "unreported.json").write_bytes(b"{}")
        with self.assertRaisesRegex(ValueError, "fixtures missing from report"):
            self.add()
        self.assertFalse(self.snapshot())

    def test_manifest_identity_and_canonical_form(self):
        for commit in ("uncommitted", "a" * 39, "A" * 40, "a" * 63):
            with self.subTest(commit=commit):
                self.m["build"]["source_commit"] = commit
                self.manifest.write_bytes(corpus.canonical(self.m))
                self.write_report()
                with self.assertRaisesRegex(ValueError, "source_commit"):
                    self.add()
        self.manifest.write_bytes(json.dumps(self.m).encode())
        self.write_report()
        with self.assertRaisesRegex(ValueError, "canonical"):
            self.add()

    def test_rejects_links_special_files_and_extra_entries(self):
        extra = self.package / "extra"
        extra.touch()
        with self.assertRaisesRegex(ValueError, "package entries"):
            self.add()
        extra.unlink()
        target = self.fixture.parent / "other.json"
        for kind in ("symlink", "hardlink", "fifo"):
            with self.subTest(kind=kind):
                if kind == "symlink":
                    target.symlink_to(self.fixture)
                elif kind == "hardlink":
                    os.link(self.fixture, target)
                else:
                    os.mkfifo(target)
                with self.assertRaisesRegex(ValueError, "regular file"):
                    self.add()
                target.unlink()
        (self.fixture.parent / "linked").symlink_to(self.fixture.parent, target_is_directory=True)
        with self.assertRaises(ValueError):
            self.add()
        (self.fixture.parent / "linked").unlink()
        report_link = self.package.parent / "linked-report"
        report_link.symlink_to(self.report)
        with self.assertRaisesRegex(ValueError, "regular file"):
            corpus.add(self.root, self.package, report_link, "v1")

    def test_check_rejects_tampering(self):
        key = self.add()
        entry = self.root / f"packages/{key}.json"
        record = json.loads(entry.read_bytes())
        blob = self.root / "blobs" / record["wasm"]
        for path, raw, error in [
            (blob, b"changed", "blob hash"), (blob, None, "No such file"),
            (self.root / "blobs" / sha256(b"extra").hexdigest(), b"extra", "unreferenced"),
            (self.root / "blobs" / "bad", b"bad", "blob name"),
            (self.root / "corpus.lock", b"", "corpus.lock"),
            (entry, entry.read_bytes() + b"\n", "canonical"),
            (entry, corpus.canonical(dict(record, source_commit="b" * 40)), "inconsistent package"),
            (entry, corpus.canonical(dict(record, origins=["z", "a"])), "origins"),
            (entry, corpus.canonical(dict(record, report="../report")), "blob reference"),
        ]:
            with self.subTest(error=error):
                original = path.read_bytes() if path.exists() else None
                if raw is None:
                    path.unlink()
                else:
                    path.write_bytes(raw)
                with self.assertRaisesRegex((ValueError, OSError), error):
                    corpus.check(self.root)
                with self.assertRaises((ValueError, OSError)):
                    self.add("v2")
                if original is None:
                    path.unlink()
                else:
                    path.write_bytes(original)
        entry.rename(entry.with_name("invalid.json"))
        with self.assertRaisesRegex(ValueError, "package name"):
            corpus.check(self.root)

    def test_failed_publication_rolls_back(self):
        write = corpus.atomic_write

        def fail_lock(path, raw):
            if path.name == "corpus.lock":
                raise OSError("lock write failed")
            write(path, raw)

        for existing in (False, True):
            with self.subTest(existing=existing):
                if existing:
                    self.add()
                snapshot = self.snapshot()
                with patch.object(corpus, "atomic_write", side_effect=fail_lock):
                    with self.assertRaisesRegex(OSError, "lock write failed"):
                        self.add("v2")
                self.assertEqual(self.snapshot(), snapshot)
        self.add("v2")
        self.assertEqual(len(corpus.check(self.root)), 1)

    def test_rebuild_host_guard_precedes_worktree(self):
        with patch.object(corpus.subprocess, "check_output", return_value="host: aarch64-apple-darwin\n"), \
                patch.object(corpus.subprocess, "run") as run:
            with self.assertRaisesRegex(ValueError, corpus.RELEASE_HOST):
                corpus.rebuild("v1", self.root, False)
            run.assert_not_called()

    def test_rebuild_discards_dirty_worktree_and_outputs(self):
        commit = self.m["build"]["source_commit"]
        output = self.root / "release"
        removed = []

        def command(args, cwd, **kwargs):
            if args[:3] == ["git", "worktree", "add"]:
                plugin = args[-2] / "guest/plugins/demo"
                plugin.mkdir(parents=True)
                (plugin / "manifest.json").touch()
            elif args[1] == "package":
                args[-1].mkdir()
                (args[-1] / "manifest.json").write_bytes(self.manifest.read_bytes())
            elif args[:3] == ["git", "worktree", "remove"]:
                removed.append(args[-1])

        with patch.object(corpus.subprocess, "check_output",
                          side_effect=[f"host: {corpus.RELEASE_HOST}", commit, b" M tracked\n"]), \
                patch.object(corpus.subprocess, "run", side_effect=command):
            with self.assertRaisesRegex(ValueError, "dirty release worktree"):
                corpus.rebuild("v1", output, False)
        self.assertEqual(len(removed), 1)
        self.assertFalse(removed[0].exists())
        self.assertFalse(output.exists())


if __name__ == "__main__":
    unittest.main()
