"""Pinned pluginctl v4 builder. Only this host-embedded copy is executed."""
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import tomllib

REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"
SDK = Path("sdk/rust")
VENDOR = Path("third_party/cargo")
RULES = ("build-config.json", "rust-toolchain.toml", "scripts/generate-v4-sdk.sh",
         "scripts/build-v4.py")
BUILDER = "pluginctl/4"


def require(ok, message):
    if not ok:
        raise ValueError(message)


def read(root, rel, limit=16 << 20):
    path = root / rel
    require(path.is_relative_to(root) and path.resolve(strict=True) == path, "source path escape or link")
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size <= limit,
            "unsafe file or size")
    with path.open("rb") as stream:
        opened = os.fstat(stream.fileno())
        require(os.path.samestat(info, opened) and opened.st_nlink == 1, "file changed")
        data = stream.read(limit + 1)
    require(len(data) <= limit, "source file size limit")
    return data


def files(root, rel):
    path = root / rel
    require(path.resolve(strict=True) == path and path.is_dir(), "unsafe source directory")
    for entry in sorted(path.iterdir()):
        require(not entry.is_symlink(), "symlink in source tree")
        name = entry.relative_to(root)
        if entry.is_dir():
            yield from files(root, name)
        else:
            yield name


def unique(items):
    result = {}
    for k, v in items:
        require(k not in result, "duplicate JSON member")
        result[k] = v
    return result


def obj(data):
    return json.loads(data, object_pairs_hook=unique)


def canonical(value):
    # The descriptor contains only reviewed ASCII tokens and version numbers.
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def sha(data):
    return hashlib.sha256(data).hexdigest()


def command(args, cwd, env):
    result = subprocess.run(args, cwd=cwd, env=env, stdout=subprocess.PIPE, check=True)
    return result.stdout


def git(root, *args):
    env = {"PATH": os.defpath, "HOME": str(root), "GIT_CONFIG_NOSYSTEM": "1",
           "GIT_CONFIG_GLOBAL": os.devnull, "GIT_NO_REPLACE_OBJECTS": "1", "GIT_NO_LAZY_FETCH": "1", "GIT_ALLOW_PROTOCOL": ""}
    return command(["git", "-C", root, *args], root, env)


def validate_pins(pins):
    for name, pin in pins.items():
        require(re.fullmatch(r"[a-zA-Z0-9_-]+", name) and isinstance(pin, dict)
                and set(pin) == {"version", "checksum", "features", "vendor_index_sha256"}
                and re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:[-+][a-zA-Z0-9.+-]+)?", pin["version"])
                and all(re.fullmatch(r"[a-f0-9]{64}", pin[k]) for k in ["checksum", "vendor_index_sha256"])
                and isinstance(pin["features"], list) and all(isinstance(f, str) for f in pin["features"])
                and sorted(set(pin["features"])) == pin["features"], "invalid family dependency pin")


def review_target(name, source, kinds, pin, cfg):
    require("proc-macro" not in kinds, "unreviewed proc macro")
    if "custom-build" in kinds:
        require(source == REGISTRY and name == "wit-bindgen" and pin == cfg["registry_crates"][name],
                "unreviewed build script")


def committed_file(repo, commit, rel):
    oid = f"{commit}:{rel}"
    require(int(git(repo, "cat-file", "-s", oid)) <= 16 << 20, "oversized committed source")
    return git(repo, "cat-file", "blob", oid)


def checkout(repo, family, role, out, commit):
    require(re.fullmatch(r"(?:[a-f0-9]{40}|[a-f0-9]{64})", commit), "invalid commit")
    require(git(repo, "rev-parse", "--verify", commit + "^{commit}").decode().strip() == commit,
            "unverifiable commit")
    family_dir = Path("plugins") / family
    lock_path = family_dir / "Cargo.lock"
    pins = obj(committed_file(repo, commit, family_dir / "dependencies.json"))
    validate_pins(pins)
    lock = tomllib.loads(committed_file(repo, commit, lock_path).decode())
    paths = [*RULES, SDK / "Cargo.toml", SDK / "src", "wit/v4", lock_path]
    for pkg in lock["package"]:
        if "source" in pkg:
            pin = pins.get(pkg["name"])
            require(pin and pkg["source"] == REGISTRY and pkg["version"] == pin["version"],
                    "unreviewed locked dependency")
            paths.append(VENDOR / f"{pkg['name']}-{pkg['version']}")
    paths.extend(family_dir / p for p in ["Cargo.toml", "dependencies.json", "trade/Cargo.toml",
                                          "verify/Cargo.toml", "protocol/Cargo.toml", "protocol/src",
                                          "protocol/build.rs"])
    paths.extend(family_dir / role / p for p in ["src", "build.rs", "manifest.json", "fixtures"])
    # Inspect settings Cargo would inherit, including any disallowed config or build script.
    paths.append(SDK / "build.rs")
    for directory in [Path("."), Path("plugins"), family_dir, family_dir / role]:
        paths.extend(directory / ".cargo" / name for name in ["config", "config.toml"])
    entries = git(repo, "ls-tree", "-rzl", commit, "--", *paths)
    total = count = 0
    for row in entries.split(b"\0"):
        if not row:
            continue
        meta, raw = row.split(b"\t", 1)
        mode, kind, oid, size = meta.split()
        require(mode in (b"100644", b"100755") and kind == b"blob", "nonregular committed source")
        size = int(size)
        require(size <= 16 << 20, "oversized committed source")
        rel = Path(raw.decode())
        require(not rel.is_absolute() and ".." not in rel.parts, "invalid committed path")
        if rel.is_relative_to(family_dir / role / "fixtures"):
            count += 1
            total += size
            require(count <= 256 and size <= 1 << 20 and total <= 3 << 20, "fixture size limit")
        dest = out / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(git(repo, "cat-file", "blob", oid))


def ambient(directory, approved):
    for parent in [directory, *directory.parents]:
        for name in ["config.toml", "config"]:
            path = parent / ".cargo" / name
            if path != approved:
                require(not os.path.lexists(path), "ambient Cargo configuration")


def manifests(stage, family, role, cfg, pins):
    workspace = stage / "plugins" / family
    load = lambda p: tomllib.loads(p.read_text())
    ws = load(workspace / "Cargo.toml")
    require(set(ws) == {"workspace", "profile"} and ws["profile"] == {"release": cfg["profile"]},
            "unexpected workspace settings or source override")
    w = ws["workspace"]
    require(set(w) <= {"members", "resolver", "lints"} and w["resolver"] == "3" and
            sorted(w["members"]) == ["protocol", "trade", "verify"], "unexpected workspace members")
    config = load(workspace / ".cargo/config.toml")
    require(config == {"net": {"offline": True}, "source": {"crates-io": {"replace-with": "sdk-vendor"},
            "sdk-vendor": {"directory": "../../third_party/cargo"}}}, "unexpected family Cargo configuration")
    for member in ["protocol", "trade", "verify", "sdk"]:
        directory = stage / SDK if member == "sdk" else workspace / member
        manifest = load(directory / "Cargo.toml")
        allowed = {"package", "features", "lib", "dependencies", "lints"}
        if member == "sdk":
            allowed |= {"workspace", "profile"}
        require(set(manifest) <= allowed, "unsupported manifest section or source override")
        package = manifest["package"]
        require(set(package) <= {"name", "version", "edition", "publish", "license", "description",
                                 "authors", "rust-version", "build"} and package.get("build", False) is False,
                "unsupported package setting or unreviewed build script")
        lib = manifest.get("lib", {})
        require(set(lib) <= {"crate-type", "path", "proc-macro"} and not lib.get("proc-macro")
                and lib.get("path", "src/lib.rs") == "src/lib.rs", "unreviewed library target")
        name = "kaivo-upstream-sdk" if member == "sdk" else f"{family}-{member}"
        require(package["name"] == name, "unexpected crate name")
        require(lib.get("crate-type", ["rlib"]) == (["cdylib"] if member in ("trade", "verify") else ["rlib"]),
                "unexpected crate type")
        for alias, dependency in manifest.get("dependencies", {}).items():
            dep = dependency if isinstance(dependency, dict) else {"version": dependency}
            require(set(dep) <= {"path", "version", "features", "default-features", "optional", "package"},
                    "unreviewed dependency source")
            name = dep.get("package", alias)
            paths = {"kaivo-upstream-sdk": stage / SDK, family + "-protocol": workspace / "protocol"}
            if "path" in dep:
                require(not Path(dep["path"]).is_absolute() and
                        (directory / dep["path"]).resolve() == paths.get(name), "dependency outside closure")
            else:
                require(name in pins, "unreviewed registry dependency")
    return load(stage / SDK / "Cargo.toml")["package"]["version"]


def rustc(args):
    # Cargo hashes the absolute path of SDK path dependencies outside the family
    # workspace. Preserve Cargo's artifact filenames, but give rustc a stable
    # symbol disambiguator for each reviewed compilation unit.
    if "--crate-name" in args and any(arg.startswith("metadata=") for arg in args):
        def option(key, default=""):
            return args[args.index(key) + 1] if key in args else default
        unit = [os.environ["CARGO_PKG_NAME"], os.environ["CARGO_PKG_VERSION"],
                option("--crate-name"), option("--crate-type"), option("--target", "host"),
                sorted(args[i + 1] for i, arg in enumerate(args) if arg == "--cfg")]
        metadata = sha(canonical(unit))[:16]
        for i in range(len(args) - 1):
            if args[i] == "-C" and args[i+1].startswith("metadata="):
                args[i+1] = "metadata=" + metadata
    os.execv(args[0], args)


def build(root, family, role, scratch, commit, cfg):
    base = Path("plugins") / family
    selected = base / role
    sibling = base / ("trade" if role == "verify" else "verify")
    ambient(root / selected, root / base / ".cargo/config.toml")
    require(not scratch.is_relative_to(root), "temporary directory overlaps checkout")
    stage = scratch / "checkout"
    inputs = set()

    def copy(rel, hashed=True):
        rel = Path(rel)
        data = read(root, rel)
        dest = stage / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(data)
        if hashed:
            inputs.add(rel)
        return data

    for rel in RULES:
        copy(rel)
    require(sha(read(stage, "scripts/build-v4.py")) == os.environ["KAIVO_VALIDATOR_SHA256"]
            and obj(read(stage, "build-config.json")) == cfg, "unrecognized build rules")
    toolchain = tomllib.loads(read(stage, "rust-toolchain.toml").decode())["toolchain"]
    require(toolchain["channel"] == cfg["rust_version"] and toolchain["targets"] == [cfg["target"]],
            "toolchain differs from build configuration")
    for path in ["Cargo.toml", "Cargo.lock", ".cargo/config.toml", "dependencies.json"]:
        copy(base / path)
    for directory in [SDK, selected, base / "protocol"]:
        require(not os.path.lexists(root / directory / "build.rs"), "unreviewed build script")
        copy(directory / "Cargo.toml")
        for rel in files(root, directory / "src"):
            copy(rel)
    for rel in files(root, Path("wit/v4")):
        copy(rel)
    copy(sibling / "Cargo.toml", False)
    (stage / sibling / "src").mkdir()
    (stage / sibling / "src/lib.rs").touch()
    raw_manifest = read(root, selected / "manifest.json", 65536)
    source = obj(raw_manifest)
    require("build" not in source and source["abi_version"] == 4 and
            source["type"] == ("payment" if role == "trade" else "verification") and
            source["code"] == family.replace("-", "_") + ("_verify" if role == "verify" else ""),
            "role manifest disagrees with source path")
    operations = sorted(op.replace("_", "-") for op in source["operations"])
    pins = obj(read(stage, base / "dependencies.json"))
    validate_pins(pins)
    sdk_version = manifests(stage, family, role, cfg, pins)
    registry_indexes = {}
    lock = tomllib.loads(read(stage, base / "Cargo.lock").decode())
    for pkg in lock["package"]:
        if "source" not in pkg:
            continue
        name = pkg["name"]
        pin = pins[name]
        require(pkg["source"] == REGISTRY and pkg["version"] == pin["version"] and
                pkg["checksum"] == pin["checksum"], "invalid locked registry package")
        directory = VENDOR / f"{name}-{pkg['version']}"
        index = copy(directory / ".cargo-checksum.json", False)
        require(sha(index) == pin["vendor_index_sha256"], "vendor checksum index mismatch")
        checks = obj(index)
        require(checks["package"] == pin["checksum"], "vendor identity mismatch")
        manifest = copy(directory / "Cargo.toml", False)
        require(sha(manifest) == checks["files"]["Cargo.toml"], "vendor manifest checksum mismatch")
        # Only target discovery needs these paths before cargo tree selects the role.
        for entry in ["src/lib.rs", "src/main.rs", "build.rs"]:
            if entry in checks["files"]:
                stub = stage / directory / entry
                stub.parent.mkdir(exist_ok=True)
                stub.touch()
        vendor_manifest = tomllib.loads(manifest.decode())
        require("patch" not in vendor_manifest and "replace" not in vendor_manifest, "vendor source override")
        for section in [vendor_manifest, *vendor_manifest.get("target", {}).values()]:
            for group in ["dependencies", "build-dependencies", "dev-dependencies"]:
                for dep in section.get(group, {}).values():
                    require(not isinstance(dep, dict) or not {"git", "path", "registry"}.intersection(dep),
                            "unexpected vendor dependency source")
        registry_indexes[name] = (directory, checks["files"])

    env = {"HOME": str(scratch / "home"), "CARGO_HOME": str(scratch / "home"),
           "TMPDIR": str(scratch / "tmp"), "LC_ALL": "C", "CARGO_NET_OFFLINE": "true",
           "CARGO_TARGET_DIR": str(scratch / "target"), "PATH": os.defpath}
    for key in ["HOME", "TMPDIR"]:
        Path(env[key]).mkdir()
    # Tool discovery uses the explicit pin rather than the checkout's rustup override.
    rustc = Path(subprocess.check_output(["rustup", "which", "--toolchain", cfg["rust_version"], "rustc"],
                                         cwd=scratch, text=True).strip()).resolve(strict=True)
    wasm_tools = Path(shutil.which("wasm-tools")).resolve(strict=True)
    env["PATH"] = str(rustc.parent) + os.pathsep + os.defpath
    env["RUSTC"] = str(rustc)
    wrapper = scratch / "compiler"
    wrapper.write_text("#!/bin/sh\nexec " + shlex.join([sys.executable, "-I", "-B",
                                                        str(stage / "scripts/build-v4.py"), "--rustc-wrapper"]) + ' "$@"\n')
    wrapper.chmod(0o700)
    env["RUSTC_WRAPPER"] = str(wrapper)
    version = command([rustc, "-vV"], scratch, env).decode().splitlines()
    host = next(line[6:] for line in version if line.startswith("host: "))
    require(host in cfg["hosts"] and "release: " + cfg["rust_version"] in version, "wrong compiler")
    require(command([wasm_tools, "--version"], scratch, env).decode().strip() ==
            "wasm-tools " + cfg["wasm_tools_version"], "wrong wasm-tools")
    sysroot = rustc.parent.parent
    flags = [f.replace("$WORKSPACE", str(stage)).replace("$TOOLCHAIN", str(sysroot))
             .replace("$BUILD", str(scratch)) for f in cfg["rustflags"]]
    env["CARGO_ENCODED_RUSTFLAGS"] = "\x1f".join(flags)
    cwd = stage / selected
    ambient(cwd, stage / base / ".cargo/config.toml")
    target = cfg["target"]
    def cargo(verb, *args):
        return command([rustc.parent / "cargo", verb, "--locked", "--offline", *args], cwd, env)
    # Metadata resolves the entire workspace, including optional dependencies
    # enabled exclusively by the sibling. Cargo tree selects this invocation's units.
    tree = cargo("tree", "--no-default-features", "-p", f"{family}-{role}", "--target", target,
                 "-e", "normal,build", "--prefix", "none", "--no-dedupe", "--format", "{p}|{f}")
    planned = set()
    for line in tree.decode().splitlines():
        package, _, features = line.rpartition("|")
        name, version, *_ = package.split()
        planned.add((name, version.removeprefix("v"), features))
    planned_packages = {(name, version) for name, version, _ in planned}
    for name, version in planned_packages:
        if name not in registry_indexes:
            continue
        directory, checksums = registry_indexes[name]
        require(version == pins[name]["version"], "unreviewed registry version")
        names = set(files(root, directory))
        require(names == {directory / path for path in checksums} | {directory / ".cargo-checksum.json"},
                "vendor file set mismatch")
        for path, expected_hash in checksums.items():
            require(sha(copy(directory / path)) == expected_hash, "vendor file checksum mismatch")
        inputs.add(directory / ".cargo-checksum.json")
    graphs = {}
    packages = {}
    for triple in [target, host]:
        meta = obj(cargo("metadata", "--format-version", "1", "--filter-platform", triple))
        packages.update({p["id"]: p for p in meta["packages"]})
        graphs[triple] = {n["id"]: n for n in meta["resolve"]["nodes"]}
    ids = set()
    selected_id = next(k for k,p in packages.items() if Path(p["manifest_path"]).resolve(strict=True) == cwd / "Cargo.toml")
    visited = set()
    stack = [(selected_id, target)]
    while stack:
        ident, triple = stack.pop()
        if (ident, triple) in visited:
            continue
        visited.add((ident, triple))
        ids.add(ident)
        p = packages[ident]
        name = p["name"]
        directory = Path(p["manifest_path"]).resolve(strict=True).parent.relative_to(stage)
        if p["source"]:
            require(p["source"] == REGISTRY and directory == VENDOR / f"{name}-{pins[name]['version']}",
                    "unexpected registry path")
        else:
            require(directory in (SDK, selected, base / "protocol"), "package outside closure")
        for t in p["targets"]:
            review_target(name, p["source"], t["kind"], pins.get(name), cfg)
            require(Path(t["src_path"]).resolve().is_relative_to(stage / directory),
                    "target source path outside crate")
        for dep in graphs[triple][ident]["deps"]:
            child = packages[dep["pkg"]]
            if (child["name"], child["version"]) not in planned_packages:
                continue
            for edge in dep["dep_kinds"]:
                if edge["kind"] != "dev":
                    stack.append((dep["pkg"], host if edge["kind"] == "build" else triple))
    before = {rel: sha(read(stage, rel)) for rel in inputs}
    if commit != "uncommitted" and (root / ".git").exists():
        indexed = {}
        for row in git(root, "ls-files", "--stage", "-z", "--", base, SDK, VENDOR, "wit/v4", *RULES).split(b"\0"):
            if row:
                header, path = row.split(b"\t", 1)
                indexed[Path(path.decode())] = header.split()[1].decode()
        for rel in inputs | {selected / "manifest.json", sibling / "Cargo.toml"}:
            data = raw_manifest if rel == selected / "manifest.json" else read(stage, rel)
            oid = hashlib.new("sha1" if len(commit) == 40 else "sha256",
                              b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest()
            require(indexed.get(rel) == oid, "ignored or modified build input")
    messages = cargo("build", "--release", "--lib", "--no-default-features", "--target", target,
                     "-p", f"{family}-{role}", "--message-format=json")
    actual = set()
    units = []
    core = None
    for line in messages.splitlines():
        msg = obj(line)
        if msg["reason"] == "compiler-message":
            print(msg["message"]["rendered"], file=sys.stderr)
        if msg["reason"] != "compiler-artifact":
            continue
        ident = msg["package_id"]
        require(ident in ids, "undeclared compiled package")
        actual.add(ident)
        pkg = packages[ident]
        features = sorted(msg["features"])
        if pkg["source"]:
            require(features == pins[pkg["name"]]["features"], "unreviewed registry features")
        if pkg["name"] == "kaivo-upstream-sdk":
            require([f for f in features if f != "default"] == operations, "SDK operation features disagree")
        units.append([pkg["name"], pkg["version"], msg["target"]["kind"], features])
        if ident == selected_id and msg["target"]["kind"] == ["cdylib"]:
            core, = [Path(p) for p in msg["filenames"] if p.endswith(".wasm")]
    compiled = {(name, version, ",".join(features)) for name, version, kinds, features in units
                if "custom-build" not in kinds}
    require(core is not None and actual == ids and compiled == planned,
            "metadata and compilation disagree")
    # Cargo's final .d omits some registry and build-host inputs. Check each
    # rustc dep-info rule as well, relative to Cargo's actual workspace cwd.
    require(core.with_suffix(".d").is_file(), "missing component dep-info")
    for depfile in (scratch / "target").rglob("*.d"):
        rule = depfile.read_text().split(": ", 1)[1].splitlines()[0]
        for word in shlex.split(rule):
            path = (stage / base / word).resolve(strict=True)
            require(path.is_relative_to(stage) and path.relative_to(stage) in inputs,
                    "compiler input outside closure")
    descriptor = dict(family=family, role=role, operations=operations, units=sorted(units), host=host,
                      builder=BUILDER, sdk=sdk_version, metadata_rule="compilation-unit-v1", **{k: cfg[k] for k in
                      ["target", "profile", "rustflags", "rust_version", "wasm_tools_version",
                       "wit_bindgen_cli_version", "python_version", "component_args"]})
    digest = hashlib.sha256()
    def field(data):
        digest.update(len(data).to_bytes(8, "big"))
        digest.update(data)
    field(b"kaivo.plugin.source-closure.v4")
    field(canonical(descriptor))
    for rel in sorted(inputs, key=str):
        data = read(stage, rel)
        require(sha(data) == before[rel] and read(root, rel) == data, "source changed during build")
        field(b"file")
        field(str(rel).encode())
        field(data)
    wasm = scratch / "plugin.wasm"
    command([wasm_tools, "component", "new", core, "-o", wasm], scratch, env)
    command([wasm_tools, "validate", "--features", "component-model", wasm], scratch, env)
    source["build"] = dict(builder=BUILDER, sdk=sdk_version, rust=cfg["rust_version"],
                           wasm_tools=cfg["wasm_tools_version"], target=target, source_commit=commit,
                           source_tree_sha256=digest.hexdigest())
    # The Rust caller canonicalizes the admitted manifest using plugin-package's strict encoder.
    (scratch / "manifest.json").write_bytes(canonical(source))


if __name__ == "__main__":
    if sys.argv[1:2] == ["--rustc-wrapper"]:
        rustc(sys.argv[2:])
    root, action, family, role, scratch, commit = sys.argv[1:]
    require(re.fullmatch(r"[a-z][a-z0-9]*(?:-[a-z0-9]+)*", family) and role in ("trade", "verify"),
            "invalid family or role")
    cfg = obj(os.environ["KAIVO_PINNED_CONFIG"])
    require(".".join(map(str, sys.version_info[:3])) == cfg["python_version"], "wrong Python version")
    if action == "checkout":
        checkout(Path(root), family, role, Path(scratch).resolve(), commit)
    else:
        build(Path(root), family, role, Path(scratch).resolve(), commit, cfg)
