#!/bin/sh
set -eu
family=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
root=$(CDPATH= cd -- "$family/../.." && pwd)
ctl=${PLUGINCTL:-"$root/target/debug/pluginctl"}
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
export CARGO_BUILD_JOBS=4 CARGO_NET_OFFLINE=true
cd "$family"
cargo fmt --all -- --check
nice -n 10 cargo test --locked --offline -p sim-legacy-form-protocol
nice -n 10 cargo clippy --locked --offline --all-targets -p sim-legacy-form-protocol -- -D warnings

failed=0
for role in trade verify; do
    nice -n 10 cargo clippy --locked --offline --target wasm32-unknown-unknown -p "sim-legacy-form-$role" -- -D warnings
    recipe="$family/record/$role.json"
    "$ctl" record --plugin "$family/$role" --recipe "$recipe" --check-recipe --diagnose || failed=1
    "$ctl" lint --plugin "$family/$role" || failed=1
    nice -n 10 "$ctl" build --plugin "$family/$role" --out "$out/$role-build" "$@"
    "$ctl" lint --dir "$out/$role-build" || failed=1
    if "$ctl" package --dir "$out/$role-build" --out "$out/$role"; then
        "$ctl" replay --dir "$out/$role" --out "$out/$role-replay.json" || failed=1
        if ! grep -q '"source_commit":"uncommitted"' "$out/$role/manifest.json"; then
            "$ctl" verify --dir "$out/$role" --repo "$root" || failed=1
        fi
    else
        failed=1
    fi
    report="$out/$role-conformance.json"
    "$ctl" conformance --dir "$out/$role-build" --repo "$root" --recipe "$recipe" \
        --declarations "$family/$role/conformance.json" --format json > "$report" || failed=1
    if [ -s "$report" ]; then
        python3 -B - "$report" <<'PY' || failed=1
import json
import sys
from pathlib import Path

report = json.loads(Path(sys.argv[1]).read_bytes())
replay = report["checks"]["replay"]
print(f"{report['code']} conformance: replay={replay}, findings={len(report['findings'])}")
for finding in report["findings"]:
    print(f"{finding['severity']} {finding['path']} {finding['message']}")
sys.exit(replay != "passed" or bool(report["findings"]))
PY
    fi
done
exit "$failed"
