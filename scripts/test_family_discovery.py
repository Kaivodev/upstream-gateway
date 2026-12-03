"""Check the actual Make recipes with zero families and two independent families."""
from pathlib import Path
import os
import shutil
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]
with tempfile.TemporaryDirectory() as tmp:
    repo = Path(tmp).resolve()
    shutil.copyfile(root / "Makefile", repo / "Makefile")
    for path in ["guest", "sdk/rust", "bin"]:
        (repo / path).mkdir(parents=True)
    log = repo / "calls"
    fake = repo / "bin/cargo"
    fake.write_text('#!/bin/sh\necho "$PWD $1" >> "$TEST_CALLS"\n')
    fake.chmod(0o755)
    env = dict(os.environ, PATH=str(fake.parent) + os.pathsep + os.environ["PATH"], TEST_CALLS=str(log))
    def check(families):
        log.write_text("")
        subprocess.run(["make", "-s", "family-check", "deny", "vet"], cwd=repo, env=env, check=True)
        calls = log.read_text().splitlines()
        for name in families:
            assert all(calls.count(f"{repo}/plugins/{name} {gate}") == 1
                       for gate in ["family", "deny", "vet"])
        assert len([c for c in calls if "/plugins/" in c]) == 3 * len(families)
    check([])
    for name in ["a-pay", "b-pay"]:
        family = repo / "plugins" / name
        (family / "ci").mkdir(parents=True)
        (family / "Cargo.toml").touch()
        script = family / "ci/check.sh"
        script.write_text('#!/bin/sh\ncd "$(dirname "$0")/.."\ncargo family\n')
        script.chmod(0o755)
    check(["a-pay", "b-pay"])
