"""Parse the unstable WIT packages and check that shipped code and fixtures never name them."""
import argparse
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
DRAFTS = ("upstream-draft", "crypto-draft", "signer")
NAMES = re.compile(b"|".join(b"kaivo:" + name.encode() for name in DRAFTS))
HOST = Path("crates/plugin-host/src")


def parse_drafts(root):
    wit = root / "wit/v4"
    drafts = root / "spec/draft"
    required = {drafts / f"{name}.wit" for name in DRAFTS}
    with tempfile.TemporaryDirectory() as tmp:
        package = Path(tmp)
        shutil.copytree(wit / "deps", package / "deps")
        upstream = package / "deps/upstream"
        upstream.mkdir()
        for source in wit.glob("*.wit"):
            shutil.copyfile(source, upstream / source.name)
        for draft in sorted(required.union(drafts.glob("*.wit"))):
            source = package / draft.name
            shutil.copyfile(draft, source)
            subprocess.run(["wasm-tools", "component", "wit", package],
                           check=True, stdout=subprocess.DEVNULL)
            source.unlink()


def check_isolation(root):
    def raise_error(error):
        raise error

    for tree in ("wit", "guest", "sdk", "plugins", "crates/pluginctl/templates", "testdata/corpus", HOST):
        for directory, dirs, files in (root / tree).walk(on_error=raise_error):
            relative = directory.relative_to(root)
            if relative == Path("guest") and "vendor" in dirs:
                dirs.remove("vendor")
            if tree == HOST and "tests" in dirs:
                dirs.remove("tests")
            for name in files:
                if tree == HOST and (name == "tests.rs" or name.endswith("_tests.rs")):
                    continue
                path = directory / name
                if NAMES.search(path.read_bytes()):
                    raise ValueError(f"draft package reference in {relative / name}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    root = parser.parse_args().root
    parse_drafts(root)
    check_isolation(root)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        sys.exit(str(error))
