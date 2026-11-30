"""Import, verify and reproduce the released plugin replay corpus."""
import argparse
from contextlib import ExitStack, contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
SHA = re.compile(r"[0-9a-f]{64}")
COMMIT = re.compile(r"[0-9a-f]{40}(?:[0-9a-f]{24})?")
RELEASE_HOST = "x86_64-unknown-linux-gnu"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def canonical(value):
    raw = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                     allow_nan=False)
    # The host encodes every C0 control as a lowercase, four-digit Unicode escape.
    controls = dict(zip("bfnrt", (8, 12, 10, 13, 9)))
    return re.sub(r'\\([\\"bfnrt])', lambda m: f"\\u{controls[m[1]]:04x}"
                  if m[1] in controls else m[0], raw).encode("utf-8")


def canonical_object(raw, name):
    def invalid_number(token):
        raise ValueError(f"{name}: unexpected number {token}")

    def integer(token):
        value = int(token)
        require(-(1 << 63) <= value < (1 << 64), f"{name}: integer outside host range")
        return value

    value = json.loads(raw.decode("utf-8"), parse_int=integer,
                       parse_float=invalid_number, parse_constant=invalid_number)
    # Round-tripping also rejects duplicate keys, whitespace and alternative escapes.
    require(isinstance(value, dict) and canonical(value) == raw, f"{name}: expected canonical JSON")
    return value


def files(directory):
    require(stat.S_ISDIR(directory.lstat().st_mode), f"expected directory: {directory}")
    return sorted(directory.iterdir())


def read(path):
    require(stat.S_ISREG(path.lstat().st_mode), f"expected regular file: {path}")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        meta = os.fstat(fd)
        require(stat.S_ISREG(meta.st_mode) and meta.st_nlink == 1,
                f"expected regular file with a single link: {path}")
        return stream.read()


def fixture_path(name):
    return (name.startswith("fixtures/") and name.endswith(".json") and "\0" not in name and "\\" not in name
            and ":" not in name and all(p not in ("", ".", "..") for p in name.split("/")))


def package_fixtures(package):
    result = {}

    def walk(directory):
        entries = files(directory)
        require(entries, f"empty fixture directory: {directory}")
        for path in entries:
            if stat.S_ISDIR(path.lstat().st_mode):
                walk(path)
            else:
                name = path.relative_to(package).as_posix()
                require(fixture_path(name), f"invalid fixture path: {name}")
                result[name] = read(path)

    walk(package / "fixtures")
    return result


def fixture_hash(fixtures):
    h = hashlib.sha256()

    def append(raw):
        h.update(len(raw).to_bytes(4, "big"))
        h.update(raw)

    append(b"aipay.plugin.fixtures.v1")
    for name, data in sorted(fixtures.items()):
        append(name.encode("utf-8"))
        append(data)
    return h.hexdigest()


def describe(manifest, wasm, report, fixtures, origins):
    m = canonical_object(manifest, "manifest")
    commit = m["build"]["source_commit"]
    require(isinstance(commit, str) and COMMIT.fullmatch(commit), "expected full lowercase source_commit")
    require(all(isinstance(m[k], str) and m[k] for k in ("code", "version")), "invalid code/version")
    require(isinstance(origins, list) and origins and all(isinstance(s, str) and s for s in origins)
            and origins == sorted(set(origins)), "expected sorted unique origins")

    package_id = digest(manifest + wasm)
    r = canonical_object(report, "report")
    require(r["package_sha256"] == package_id, "report package_sha256 mismatch")
    require(r["passed"] is True, "report did not pass")
    require(isinstance(r["cases"], list) and r["cases"], "empty or invalid report cases")
    fixture_ids = {name: digest(raw) for name, raw in fixtures.items()}
    seen = set()
    for case in r["cases"]:
        name = case["path"]
        require(isinstance(name, str) and fixture_path(name) and name in fixtures
                and fixture_ids[name] == case["fixture_sha256"], f"fixture mismatch: {name}")
        require(case["passed"] is True and name not in seen, f"failed or duplicate case: {name}")
        seen.add(name)
    require(seen == fixtures.keys(), "fixtures missing from report")
    component, regression = digest(wasm), digest(report)
    return package_id, dict(code=m["code"], version=m["version"], source_commit=commit,
                            origins=origins, manifest=digest(manifest), wasm=component,
                            report=regression, fixtures=fixture_ids, fixtures_sha256=fixture_hash(fixtures),
                            component_sha256=component, regression_sha256=regression)


def lock_bytes(records):
    return "".join(f"{digest(canonical(record))}  packages/{key}.json\n"
                   for key, record in sorted(records.items())).encode("ascii")


@contextmanager
def corpus_lock(root, mode):
    # Coordinate readers and importers without adding a mutex file to the corpus.
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, mode)
        yield
    finally:
        os.close(fd)


def check(root):
    with corpus_lock(root, fcntl.LOCK_SH):
        return check_contents(root, allow_empty=False)


def check_contents(root, allow_empty):
    names = {p.name for p in files(root)} - {"README.md"}
    if not names:
        require(allow_empty, "empty corpus")
        return {}
    require(names == {"blobs", "packages", "corpus.lock"}, "incomplete or unexpected corpus layout")
    available = {p.name for p in files(root / "blobs")}
    require(all(SHA.fullmatch(name) for name in available), "invalid blob name")
    referenced = set()

    def blob(key):
        require(isinstance(key, str) and SHA.fullmatch(key), f"invalid blob reference: {key}")
        raw = read(root / "blobs" / key)
        require(digest(raw) == key, f"blob hash mismatch: {key}")
        referenced.add(key)
        return raw

    records = {}
    for path in files(root / "packages"):
        require(path.suffix == ".json" and SHA.fullmatch(path.stem), f"invalid package name: {path.name}")
        record = canonical_object(read(path), path.name)
        fixtures = {k: blob(v) for k, v in record["fixtures"].items()}
        key, expected = describe(blob(record["manifest"]), blob(record["wasm"]), blob(record["report"]),
                                 fixtures, record["origins"])
        require(key == path.stem and record == expected, f"inconsistent package: {path.name}")
        records[key] = record
    require(records or allow_empty, "empty corpus")
    require(available == referenced, f"unreferenced blobs: {sorted(available - referenced)}")
    require(read(root / "corpus.lock") == lock_bytes(records), "corpus.lock mismatch")
    return records


def atomic_write(path, raw):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as tmp:
        try:
            tmp.write(raw)
            tmp.close()
            os.replace(tmp.name, path)
        finally:
            Path(tmp.name).unlink(missing_ok=True)


def add(root, package, report_path, origin):
    require({p.name for p in files(package)} == {"manifest.json", "plugin.wasm", "fixtures"},
            "unexpected or missing package entries")
    manifest, wasm = read(package / "manifest.json"), read(package / "plugin.wasm")
    fixtures, report = package_fixtures(package), read(report_path)
    key, record = describe(manifest, wasm, report, fixtures, [origin])
    root.mkdir(parents=True, exist_ok=True)
    with corpus_lock(root, fcntl.LOCK_EX):
        records = check_contents(root, allow_empty=True)
        old = records.get(key)
        if old is not None:
            record["origins"] = old["origins"]
            require(record == old, f"existing package differs: {key}")
            if origin in old["origins"]:
                return key
            record["origins"] = sorted([*old["origins"], origin])

        # Publish the lock last. Restore prior files if an import fails partway.
        with ExitStack() as undo:
            for directory in (root / "blobs", root / "packages"):
                if not directory.exists():
                    directory.mkdir()
                    undo.callback(directory.rmdir)
            for raw in (manifest, wasm, report, *fixtures.values()):
                path = root / "blobs" / digest(raw)
                if not path.exists():
                    atomic_write(path, raw)
                    undo.callback(path.unlink)
            entry = root / "packages" / f"{key}.json"
            atomic_write(entry, canonical(record))
            if old is None:
                undo.callback(entry.unlink)
            else:
                undo.callback(atomic_write, entry, canonical(old))
            records[key] = record
            atomic_write(root / "corpus.lock", lock_bytes(records))
            undo.pop_all()
        return key


def rebuild(ref, out, allow_other_host):
    version = subprocess.check_output(["rustc", "-vV"], cwd=ROOT, text=True)
    host = re.search(r"^host: (\S+)$", version, re.MULTILINE)
    require(host and (host[1] == RELEASE_HOST or allow_other_host),
            f"release rebuild requires {RELEASE_HOST}; --allow-other-host is for local experiments only")
    out = out.absolute()
    require(not out.is_symlink() and (not out.exists() or not files(out)),
            "rebuild output must be a new or empty directory")
    out.parent.mkdir(parents=True, exist_ok=True)
    commit = subprocess.check_output(["git", "rev-parse", "--verify", "--end-of-options",
                                      f"{ref}^{{commit}}"], cwd=ROOT, text=True).strip()
    with tempfile.TemporaryDirectory() as scratch, tempfile.TemporaryDirectory(dir=out.parent) as stage:
        tmp = Path(scratch).resolve()
        tree, target = tmp / "checkout", tmp / "target"
        subprocess.run(["git", "worktree", "add", "--detach", tree, commit], cwd=ROOT, check=True)
        try:
            subprocess.run(["cargo", "build", "--locked", "--offline", "-p", "pluginctl"], cwd=tree,
                           env={**os.environ, "CARGO_TARGET_DIR": str(target)}, check=True)
            ctl = target / "debug/pluginctl"
            manifests = sorted(tree.glob("guest/plugins/*/manifest.json"))
            require(manifests, "no plugin manifests at this ref")
            output = Path(stage) / "packages"
            output.mkdir()
            for manifest in manifests:
                name = manifest.parent.name
                built, package = tmp / "build" / name, output / name
                subprocess.run([ctl, "build", "--plugin", manifest.parent, "--out", built], cwd=tree, check=True)
                subprocess.run([ctl, "package", "--dir", built, "--out", package], cwd=tree, check=True)
                subprocess.run([ctl, "replay", "--dir", package, "--out", output / f"{name}.report.json"],
                               cwd=tree, check=True)
                m = canonical_object(read(package / "manifest.json"), name)
                require(m["build"]["source_commit"] == commit, f"{name}: rebuilt source_commit mismatch")
            require(not subprocess.check_output(["git", "status", "--porcelain", "--untracked-files=all"],
                                                cwd=tree), "dirty release worktree")
        finally:
            subprocess.run(["git", "worktree", "remove", "--force", tree], cwd=ROOT, check=True)
        output.replace(out)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    importer = sub.add_parser("add")
    importer.add_argument("--package", type=Path, required=True)
    importer.add_argument("--report", type=Path, required=True)
    importer.add_argument("--origin", required=True)
    builder = sub.add_parser("rebuild")
    builder.add_argument("--ref", required=True)
    builder.add_argument("--out", type=Path, required=True)
    builder.add_argument("--allow-other-host", action="store_true", help="local experiments only")
    sub.add_parser("check")
    args = parser.parse_args()
    root = ROOT / os.environ.get("KAIVO_CORPUS_DIR", "testdata/corpus")
    if args.command == "add":
        print(add(root, args.package, args.report, args.origin))
    elif args.command == "rebuild":
        rebuild(args.ref, args.out, args.allow_other_host)
    else:
        print(f"Verified {len(check(root))} packages")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, KeyError, TypeError, AttributeError, subprocess.CalledProcessError) as error:
        sys.exit(f"corpus: {error}")
