"""Exercise the author CLI and reproduce both committed packages in a second checkout."""
import base64
import hashlib
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import tempfile
import time
import tomllib

ROOT = Path(__file__).resolve().parents[1]
CTL = ROOT / "target/debug/pluginctl"
CASES = {"success", "rejected", "timeout", "signature_error", "amount_mismatch", "missing_order_id"}


def run(cwd, *args, error=None):
    p = subprocess.run(args, cwd=cwd, capture_output=True, text=True)
    if error is None and p.returncode:
        raise RuntimeError(f"{args[1:]} failed: {p.stderr}")
    if error is not None:
        assert p.returncode and error in p.stderr, (args[1:], p.stderr)
        assert "sha256 " not in p.stdout
    return p.stdout


def tree(directory):
    return {str(p.relative_to(directory)): p.read_bytes()
            for p in directory.rglob("*") if p.is_file()}


def acceptance(tmp):
    repo = tmp / "rustc"
    repo.mkdir()
    for path in ["sdk/rust", "third_party/cargo", "wit/v4", "guest/supply-chain"]:
        shutil.copytree(ROOT / path, repo / path, ignore=shutil.ignore_patterns("target"))
    for path in ["rust-toolchain.toml", "build-config.json", ".gitignore",
                 "scripts/generate-v4-sdk.sh", "scripts/build-v4.py"]:
        dest = repo / path
        dest.parent.mkdir(exist_ok=True)
        shutil.copyfile(ROOT / path, dest)
    run(repo, "git", "init", "-q")
    new = [CTL, "new", "--family", "demo-pay", "--type", "payment"]
    before = tree(repo)
    run(repo, *new)
    assert {k:v for k,v in tree(repo).items() if not k.startswith("plugins/demo-pay/")} == before
    family = repo / "plugins/demo-pay"
    original = tree(family)
    run(repo, *new, error="exists")
    for name in ["x", "Bad", "../pay", "two--words", "demo-pay-verify", "z" * 26]:
        run(repo, CTL, "new", "--family", name, "--type", "payment",
            error="collision" if name.endswith("verify") else "family")
    assert tree(family) == original
    assert set(tree(family / "record")) == {"README.md", "trade.json", "verify.json"}
    deny = tomllib.loads((family / "deny.toml").read_text())
    assert set(deny["licenses"]["allow"]) == {"MIT", "Apache-2.0"}
    assert deny["sources"]["unknown-registry"] == deny["sources"]["unknown-git"] == "deny"
    assert not deny["sources"]["allow-git"]
    vet = tomllib.loads((family / "supply-chain/config.toml").read_text())
    audits = tomllib.loads((family / "supply-chain/imports.lock").read_text())["audits"]
    for name, scope in [("sdk", "sdk/rust"), ("guest", "guest")]:
        assert vet["imports"]["kaivo-" + name]["url"].endswith(scope + "/supply-chain/audits.toml")
        assert audits["kaivo-" + name] == tomllib.loads((repo / scope / "supply-chain/audits.toml").read_text())
    # Exercise the published CI entry point from outside the family workspace.
    run(repo, "env", f"PLUGINCTL={CTL}", family / "ci/check.sh", "--allow-uncommitted")
    if os.environ.get("FAMILY_AUDITS") == "1":
        # Git transport is restricted to file: here, so use the advisory database
        # that `make deny` fetched earlier in the same job.
        run(family, "cargo", "deny", "--workspace", *shlex.split(os.environ.get("DENY_FLAGS", "--locked")),
            "--offline", "check", "advisories", "bans", "licenses", "sources")
        run(family, "cargo", "vet", *shlex.split(os.environ.get("VET_FLAGS", "--locked")))

    for role in ["trade", "verify"]:
        for path in (family / role / "fixtures").glob("*.json"):
            f = json.loads(path.read_bytes())
            assert set(f) == {"source", "config", "time", "random_seed", "name", "operation",
                              "signatures", "input", "expected", "exchanges"}
            assert f["source"] == "synthetic" and f["signatures"] == [] and f["config"] == {}
            assert base64.b64decode(f["random_seed"], validate=True) == bytes([1]) * 32
            assert f["input"]["facts"] == [] and f["input"]["references"] == []
            exchange, = f["exchanges"]
            assert exchange["request"]["headers"] == {"Authorization": ["Bearer {{secret:" + role + "_token}}"]}
            assert base64.b64decode(exchange["request"]["body"], validate=True) == b"order-id"
            if "response" in exchange:
                assert exchange["response"]["headers"] == {}
                assert base64.b64decode(exchange["response"]["body"], validate=True) in {
                    b"", b"order-id|73|USD|txn", b"order-id|74|USD|txn", b"|73|USD|txn"}

    def build(checkout, role, out, *extra, error=None):
        return run(checkout, CTL, "build", "--plugin", f"plugins/demo-pay/{role}",
                   "--out", out, *extra, error=error)

    def workflow(checkout, role, out, dirty=False):
        build(checkout, role, out, *(["--allow-uncommitted"] if dirty else []))
        package = out.with_suffix(".pkg")
        run(checkout, CTL, "package", "--dir", out, "--out", package)
        assert tree(package) == tree(out)
        report = out.with_suffix(".report")
        digests = run(checkout, CTL, "replay", "--dir", package, "--out", report)
        result = json.loads(report.read_bytes())
        assert result["passed"] and len(result["cases"]) == len(CASES)
        assert {json.loads(f.read_bytes())["name"].split("/")[1]
                for f in (package / "fixtures").iterdir()} == CASES
        assert len(digests.splitlines()) == 3
        if dirty:
            assert json.loads((out / "manifest.json").read_bytes())["build"]["source_commit"] == "uncommitted"
            run(checkout, CTL, "verify", "--dir", package, "--repo", checkout, error="uncommitted")
        return package

    build(repo, "trade", tmp / "refused", error="uncommitted")
    workflow(repo, "trade", tmp / "dirty-trade", True)
    # Strict generation dispatch runs before package parsing or invoking Cargo.
    scratch_manifest = tmp / "dispatch"
    scratch_manifest.mkdir()
    for raw, error in [(b'{"abi_version":99}', "unknown ABI generation"),
                       (b'{"abi_version":"4"}', "abi_version"),
                       (b'{"abi_version":3,"abi_version":4}', "JSON"),
                       (b" " * 65537, "size")]:
        (scratch_manifest / "manifest.json").write_bytes(raw)
        run(repo, CTL, "build", "--plugin", scratch_manifest, "--out", tmp / "invalid", error=error)
    manifest = family / "trade/manifest.json"
    old = manifest.read_bytes()
    manifest.write_text('{"abi_version":3}')
    build(repo, "trade", tmp / "invalid", error="expected guest plugin member")
    manifest.write_bytes(old)
    legacy_path = repo / "guest/plugins/demo_pay"
    legacy_path.mkdir(parents=True)
    (legacy_path / "manifest.json").write_bytes(old)
    run(repo, CTL, "build", "--plugin", legacy_path, "--out", tmp / "invalid", error="expected plugins/")
    shutil.rmtree(legacy_path)

    # Confirm the closure gate rejects these inert changes to the generated family.
    def rejected(path, data, error):
        prior = path.read_bytes() if path.exists() else None
        path.parent.mkdir(exist_ok=True)
        path.write_bytes(data)
        build(repo, "trade", tmp / "unsafe", "--allow-uncommitted", error=error)
        if prior is None:
            path.unlink()
        else:
            path.write_bytes(prior)
    role_toml = family / "trade/Cargo.toml"
    cargo_toml = role_toml.read_bytes()
    rejected(role_toml, cargo_toml.replace(b'path = "../protocol"', b'path = "../../other"'), "outside closure")
    rejected(role_toml, cargo_toml + b'\n[patch.crates-io]\n', "source override")
    rejected(role_toml, cargo_toml.replace(b'[lib]', b'[lib]\nproc-macro = true'), "library target")
    rejected(role_toml, cargo_toml.replace(b'path = "../protocol"', b'git = "local"'), "dependency source")
    rejected(family / "trade/build.rs", b"fn main() {}", "build script")
    rejected(repo / ".cargo/config.toml", b"[net]\noffline=true", "ambient Cargo")
    link = family / "trade/src/linked.rs"
    link.symlink_to("lib.rs")
    build(repo, "trade", tmp / "unsafe", "--allow-uncommitted", error="symlink")
    link.unlink()
    external = tmp / "public-input.txt"
    external.write_text("public compiler input")
    lib = family / "trade/src/lib.rs"
    rejected(lib, lib.read_bytes() + f'\nconst _: &str = include_str!({json.dumps(str(external))});\n'.encode(),
             "compiler input outside closure")

    # Preserve exact package bytes, cap reads, and suppress reports and digests on failure.
    bad = tmp / "changed-fixture"
    shutil.copytree(tmp / "dirty-trade.pkg", bad)
    fixture = bad / "fixtures/query_payment_success.json"
    data = fixture.read_bytes()
    fixture.write_bytes(data.replace(b'"upstream_id":"txn"', b'"upstream_id":"other"'))
    run(repo, CTL, "package", "--dir", bad, "--out", tmp / "bad-package", error="fixture regression")
    run(repo, CTL, "replay", "--dir", bad, "--out", tmp / "bad-report", error="fixture regression")
    assert not (tmp / "bad-package").exists() and not (tmp / "bad-report").exists()
    fixture.write_bytes(data + b" ")
    run(repo, CTL, "package", "--dir", bad, "--out", tmp / "bad-package", error="noncanonical sample")
    fixture.write_bytes(data)
    fixture.unlink()
    run(repo, CTL, "package", "--dir", bad, "--out", tmp / "bad-package", error="missing required case")
    fixture.write_bytes(b" " * ((1 << 20) + 1))
    run(repo, CTL, "package", "--dir", bad, "--out", tmp / "bad-package", error="size")
    # The package canonical encoder writes all control bytes as lowercase Unicode
    # escapes, including those with a JSON short escape.
    source = json.loads(manifest.read_bytes())
    source["config"]["label"] = {"type": "enum", "required": False, "values": ["first\nsecond"]}
    manifest.write_text(json.dumps(source))
    # An unused directory source is outside both the role closure and the commit
    # snapshot. Never follow a link placed there by another vendor distribution.
    unused = repo / "third_party/cargo/unused-0.1.0"
    unused.mkdir()
    (unused / "docs").symlink_to("unused-docs")
    run(repo, "git", "add", ".")
    run(repo, "git", "-c", "user.name=Acceptance", "-c", "user.email=local@localhost",
        "-c", "commit.gpgsign=false", "commit", "-qm", "Synthetic family")
    second = tmp / "second checkout"
    run(tmp, "git", "clone", "--quiet", "--no-local", repo, second)
    print("synthetic commit", run(repo, "git", "rev-parse", "HEAD").strip())
    for role in ["trade", "verify"]:
        out = tmp / f"committed-{role}"
        package = workflow(repo, role, out)
        other = tmp / f"second-{role}"
        build(second, role, other)
        assert tree(other) == tree(package)
        if role == "trade":
            assert b"first\\u000asecond" in (package / "manifest.json").read_bytes()
        working = second / "plugins/demo-pay" / role / "src/lib.rs"
        original_source = working.read_bytes()
        working.write_text('compile_error!("verification read the working tree");')
        run(second, CTL, "verify", "--dir", package, "--repo", second)
        working.write_bytes(original_source)
        print(role, "wasm", hashlib.sha256((out / "plugin.wasm").read_bytes()).hexdigest(),
              "manifest", hashlib.sha256((out / "manifest.json").read_bytes()).hexdigest())
    def closure(out):
        return json.loads((out / "manifest.json").read_bytes())["build"]["source_tree_sha256"]
    # Verify compares the exact fixture paths and bytes, even when replay would pass.
    renamed = tmp / "renamed"
    shutil.copytree(tmp / "committed-trade.pkg", renamed)
    (renamed / "fixtures/query_payment_success.json").rename(renamed / "fixtures/success.json")
    run(second, CTL, "verify", "--dir", renamed, "--repo", second, error="fixtures differ")
    (renamed / "fixtures/success.json").rename(renamed / "fixtures/query_payment_success.json")
    fixture = renamed / "fixtures/query_payment_success.json"
    original_fixture = fixture.read_bytes()
    fixture.write_bytes(original_fixture.replace(b'"source":"synthetic"', b'"source":"changed"'))
    run(second, CTL, "verify", "--dir", renamed, "--repo", second, error="fixtures differ")
    fixture.write_bytes(original_fixture)
    metadata = renamed / "manifest.json"
    original_manifest = metadata.read_bytes()
    metadata.write_bytes(original_manifest.replace(b'"version":"0.1.0"', b'"version":"0.1.1"'))
    run(second, CTL, "verify", "--dir", renamed, "--repo", second, error="manifest differs")
    metadata.write_bytes(original_manifest)
    shutil.copyfile(tmp / "committed-verify/plugin.wasm", renamed / "plugin.wasm")
    run(second, CTL, "verify", "--dir", renamed, "--repo", second, error="wasm differs")
    reference = closure(tmp / "committed-trade")
    run(repo, CTL, "new", "--family", "another-pay", "--type", "payment")
    with (repo / "plugins/another-pay/protocol/src/lib.rs").open("a") as stream:
        stream.write("\n// Independent family change.\n")
    sibling = family / "verify/Cargo.toml"
    sibling.write_bytes(sibling.read_bytes().replace(b'["query-payment"]', b'["query-payment", "query-refund"]'))
    (family / "record/README.md").write_text("Synthetic recipe documentation change.\n")
    with (family / "ci/check.sh").open("a") as stream:
        stream.write("\n# Synthetic CI-only change.\n")
    untouched = tmp / "unrelated"
    build(repo, "trade", untouched, "--allow-uncommitted")
    assert closure(untouched) == reference
    with (repo / "sdk/rust/src/lib.rs").open("a") as stream:
        stream.write("\n// Synthetic closure check.\n")
    changed = tmp / "changed"
    build(repo, "trade", changed, "--allow-uncommitted")
    assert closure(changed) != reference

    # Workspace metadata sees this optional registry crate. Only the sibling
    # selects it, so trade still reconciles exactly against its own compiler units.
    registry = json.loads((repo / "build-config.json").read_bytes())["registry_crates"]
    pin = registry["itoa"]
    directory = "itoa-" + pin["version"]
    shutil.copytree(ROOT / "guest/vendor" / directory, repo / "third_party/cargo" / directory)
    policy = family / "dependencies.json"
    policy.write_text(json.dumps(dict(json.loads(policy.read_bytes()), itoa=pin)))
    protocol = family / "protocol/Cargo.toml"
    protocol.write_text(protocol.read_text().replace("[dependencies]", (
        '[features]\nformat-id=["dep:itoa"]\n\n[dependencies]\n'
        f'itoa={{version="={pin["version"]}",optional=true}}')))
    sibling.write_text(sibling.read_text().replace('path = "../protocol"',
                                                   'path = "../protocol", features = ["format-id"]'))
    run(family, "cargo", "generate-lockfile", "--offline")
    isolated = tmp / "isolated-features"
    build(repo, "trade", isolated, "--allow-uncommitted")
    with (repo / "third_party/cargo" / directory / "src/lib.rs").open("a") as stream:
        stream.write("\n// Uncompiled sibling dependency.\n")
    build(repo, "trade", tmp / "lock-only", "--allow-uncommitted")
    assert closure(tmp / "lock-only") == closure(isolated)
    build(repo, "verify", tmp / "bad-vendor", "--allow-uncommitted", error="vendor file checksum mismatch")


if __name__ == "__main__":
    os.environ.update(CARGO_NET_OFFLINE="true", GIT_CONFIG_NOSYSTEM="1",
                      GIT_CONFIG_GLOBAL=os.devnull, GIT_ALLOW_PROTOCOL="file", GIT_NO_LAZY_FETCH="1",
                      GIT_AUTHOR_DATE="2026-01-01T00:00:00Z", GIT_COMMITTER_DATE="2026-01-01T00:00:00Z")
    started = time.monotonic()
    with tempfile.TemporaryDirectory() as scratch:
        acceptance(Path(scratch).resolve())
    print(f"v4 two-checkout acceptance passed in {time.monotonic()-started:.2f}s")
