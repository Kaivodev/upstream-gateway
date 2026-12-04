"""Require a same-commit review update for each changed capability implementation."""
import json
import os
import subprocess
import sys

from commit_range import git, non_merge_commits

REGISTRY = "crates/plugin-package/registry/capabilities.json"


def reviews_at(revision):
    # A range can cross the introduction or deletion of the registry.
    if not git("ls-tree", "--name-only", revision, "--", REGISTRY):
        return {}
    registry = json.loads(git("show", f"{revision}:{REGISTRY}"))
    return {row["name"]: row["review"] for row in registry["capabilities"] if row.get("review")}


def main():
    commits = non_merge_commits(__doc__, local=True)
    failed = False
    for commit in commits:
        parents = git("rev-list", "--parents", "-n", "1", commit).decode("ascii").split()[1:]
        if not parents:  # A root has no previous reviews.
            continue
        parent, = parents
        before = reviews_at(parent)
        after = reviews_at(commit)
        names = git("diff", "--name-only", "--no-renames", "-z", "--ignore-submodules=none",
                    parent, commit, "--")
        changed = {os.fsdecode(path) for path in names.split(b"\0")[:-1]}
        for name, review in before.items():
            paths = changed.intersection(review.get("files", []))
            if paths and after.get(name) == review:
                failed = True
                print(f"{commit} {name} requires a review update for:", file=sys.stderr)
                for path in sorted(paths):
                    print("  " + ascii(path)[1:-1], file=sys.stderr)
    if failed:
        return 1
    print(f"Checked {len(commits)} non-merge commit(s) for capability reviews.")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except subprocess.CalledProcessError as error:
        sys.exit(error.returncode)
