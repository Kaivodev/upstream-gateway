"""Check the offline SDK lock against ordinary, byte-identical audited vendor sources."""
import hashlib
import json
from pathlib import Path
import tomllib

root = Path(__file__).resolve().parents[1]
sdk = root / "sdk/rust"
vendor = root / "third_party/cargo"
lock = tomllib.loads((sdk / "Cargo.lock").read_text())
locked = {f"{p['name']}-{p['version']}": p for p in lock["package"] if "source" in p}
expected = set(locked)
for family_lock in (root / "plugins").glob("*/Cargo.lock"):
    if (family_lock.resolve(strict=True) != family_lock or not family_lock.is_file()
            or family_lock.stat().st_nlink != 1 or family_lock.stat().st_size > 16 << 20):
        raise SystemExit("unsafe family lock")
    packages = tomllib.loads(family_lock.read_text())["package"]
    expected.update(f"{p['name']}-{p['version']}" for p in packages if "source" in p)
if expected != {p.name for p in vendor.iterdir()}:
    raise SystemExit("SDK and family locks differ from vendored crate set")
for name, package in locked.items():
    crate = vendor / name
    audited = root / "guest/vendor" / name
    index = json.loads((audited / ".cargo-checksum.json").read_bytes())
    if package["checksum"] != index["package"] or crate.is_symlink():
        raise SystemExit(f"{name}: invalid package identity")
    if (crate / ".cargo-checksum.json").read_bytes() != (audited / ".cargo-checksum.json").read_bytes():
        raise SystemExit(f"{name}: checksum index differs")
    files = set()
    for path in crate.rglob("*"):
        if path.is_symlink() or not (path.is_file() or path.is_dir()):
            raise SystemExit(f"{name}: expected ordinary vendored files")
        if path.is_file():
            files.add(path.relative_to(crate).as_posix())
    if files != set(index["files"]) | {".cargo-checksum.json"}:
        raise SystemExit(f"{name}: unexpected vendored file set")
    for rel, digest in index["files"].items():
        if hashlib.sha256((crate / rel).read_bytes()).hexdigest() != digest:
            raise SystemExit(f"{name}: vendor checksum mismatch: {rel}")
