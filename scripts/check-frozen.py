"""Verify the content that ABI v3 freezes against frozen.lock.

A frozen path changes only together with its line in frozen.lock, so every change is
visible in review. Run with --update to rewrite the lock after such a decision.
"""
import argparse
import hashlib
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
FROZEN = (
    "crates/plugin-host/src/abi/v3",
    "guest",
    "testdata/corpus/corpus.lock",
    "wit/kaivo-upstream.wit",
)
GENERATED = {"target", ".DS_Store"}


def files(path):
    if path.is_symlink():
        raise ValueError(f"symbolic link: {path}")
    if path.is_dir():
        for entry in path.iterdir():
            if entry.name not in GENERATED:
                yield from files(entry)
    else:
        yield path


def digest(root, name):
    path = root / name
    if not path.exists():
        raise ValueError(f"missing frozen path: {name}")
    h = hashlib.sha256()
    for file in sorted(files(path)):
        for part in (file.relative_to(root).as_posix().encode(), file.read_bytes()):
            h.update(len(part).to_bytes(8, "big"))
            h.update(part)
    return h.hexdigest()


def lock_text(root):
    return "".join(f"{digest(root, name)}  {name}\n" for name in FROZEN)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--update", action="store_true")
    parser.add_argument("--root", type=Path, default=ROOT)
    args = parser.parse_args()
    lock = args.root / "frozen.lock"
    current = lock_text(args.root)
    if args.update:
        lock.write_text(current)
        return
    recorded = lock.read_text()
    if recorded != current:
        changed = set(current.splitlines()) ^ set(recorded.splitlines())
        paths = sorted({line.split("  ", 1)[-1] for line in changed})
        raise ValueError(f"frozen content changed: {', '.join(paths)}")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError) as error:
        sys.exit(f"check-frozen: {error}")
