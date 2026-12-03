"""Enforce plugin family boundaries on each non-merge commit in CI."""
import argparse
import os
import re
import subprocess
import sys


def git(*args):
    return subprocess.check_output(["git", *args])


def commit_id(ref):
    if not ref:
        sys.exit("Missing Git revision.")
    return git("rev-parse", "--verify", "--end-of-options", ref + "^{commit}").decode("ascii").strip()


def range_base(args, head):
    if args.event == "pull_request":
        return commit_id(args.base_ref)
    if args.base_ref in ("main", "refs/heads/main"):
        if not args.before.strip("0") or subprocess.run(
            ["git", "merge-base", "--is-ancestor", "--", args.before, head]
        ).returncode:
            sys.exit(f"Push to main at {head} requires manual review. "
                     f"Expected a non-zero ancestor as before, got {args.before!r}.")
        return args.before
    try:
        return git("merge-base", "origin/main", head).decode("ascii").strip()
    except subprocess.CalledProcessError:
        sys.exit(f"Could not find the merge base of origin/main and {head}.")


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
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--event", choices=("pull_request", "push"), required=True)
    parser.add_argument("--before", required=True, help="push event's previous commit ID")
    parser.add_argument("--base-ref", required=True, help="PR base SHA or pushed branch ref")
    parser.add_argument("--head", required=True, help="commit at the end of the range")
    args = parser.parse_args()

    head = commit_id(args.head)
    base = range_base(args, head)
    commits = git("rev-list", "--no-merges", f"{base}..{head}", "--").decode("ascii").splitlines()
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
