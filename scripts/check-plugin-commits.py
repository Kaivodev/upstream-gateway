"""Enforce plugin family boundaries on each non-merge commit in CI."""
import os
import re
import subprocess
import sys

from commit_range import git, non_merge_commits


def violation(paths):
    plugin_paths = [path for path in paths if path.startswith(b"plugins/")]
    if not plugin_paths:
        return None
    families = {path.split(b"/", 2)[1] for path in plugin_paths}
    if len(families) > 1:
        return "touches multiple plugin families"
    family, = families
    # pluginctl new reserves room for "_verify" in a 32-byte role code.
    if not (2 <= len(family) <= 25 and re.fullmatch(rb"[a-z][a-z0-9]*(?:-[a-z0-9]+)*", family)):
        return "has an invalid plugin family name"
    if len(plugin_paths) != len(paths):
        return "touches paths outside its plugin family"
    return None


def main():
    commits = non_merge_commits(__doc__)
    failed = False
    for commit in commits:
        names = git("diff-tree", "--root", "-r", "--no-commit-id", "--name-only",
                    "--no-renames", "--ignore-submodules=none", "-z", commit, "--")
        paths = names.split(b"\0")[:-1]
        reason = violation(paths)
        if reason:
            failed = True
            print(f"{commit} {reason}", file=sys.stderr)
            for path in paths:
                # Escape control characters so even a newline in a name stays on one line.
                print("  " + ascii(os.fsdecode(path))[1:-1], file=sys.stderr)
    if failed:
        return 1
    print(f"Checked {len(commits)} non-merge commit(s) for plugin family changes.")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except subprocess.CalledProcessError as error:
        sys.exit(error.returncode)
