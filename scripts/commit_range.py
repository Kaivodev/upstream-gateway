"""Select the non-merge commits checked by the plugin CI guards."""
import argparse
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
    return branch_base(head)


def branch_base(head):
    try:
        return git("merge-base", "origin/main", head).decode("ascii").strip()
    except subprocess.CalledProcessError:
        sys.exit(f"Could not find the merge base of origin/main and {head}.")


def non_merge_commits(description, *, local=False):
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument("--event", choices=("pull_request", "push"), required=True)
    parser.add_argument("--before", required=True, help="push event's previous commit ID")
    parser.add_argument("--base-ref", required=True, help="PR base SHA or pushed branch ref")
    parser.add_argument("--head", required=True, help="commit at the end of the range")
    if local and len(sys.argv) == 1:
        head = commit_id("HEAD")
        base = branch_base(head)
    else:
        args = parser.parse_args()
        head = commit_id(args.head)
        base = range_base(args, head)
    return git("rev-list", "--no-merges", f"{base}..{head}", "--").decode("ascii").splitlines()
