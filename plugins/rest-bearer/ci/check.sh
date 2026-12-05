#!/bin/sh
set -eu
family=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
root=$(CDPATH= cd -- "$family/../.." && pwd)
ctl=${PLUGINCTL:-"$root/target/debug/pluginctl"}
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
cd "$family"
cargo fmt --all -- --check
cargo test --locked --offline -p rest-bearer-protocol
cargo clippy --locked --offline --all-targets -p rest-bearer-protocol -- -D warnings
status=0
for role in trade verify; do
    cargo clippy --locked --offline --target wasm32-unknown-unknown -p "rest-bearer-$role" -- -D warnings
    recipe="$family/record/$role.json"
    declarations="$family/$role/conformance.json"
    "$ctl" record --plugin "$family/$role" --recipe "$recipe" --check-recipe
    "$ctl" lint --plugin "$family/$role"
    "$ctl" build --plugin "$family/$role" --out "$out/$role-build" "$@"
    "$ctl" lint --dir "$out/$role-build"
    "$ctl" package --dir "$out/$role-build" --out "$out/$role"
    "$ctl" replay --dir "$out/$role" --out "$out/$role-report.json"
    report="$out/$role-conformance.json"
    "$ctl" conformance --dir "$out/$role" --repo "$root" --recipe "$recipe" \
        --declarations "$declarations" --format json > "$report" || status=1
    python3 -B - "$report" <<'PY' || status=1
import json
import sys
from pathlib import Path

report = json.loads(Path(sys.argv[1]).read_bytes())
print(f"{report['code']} conformance: {len(report['findings'])} findings")
for finding in report["findings"]:
    print(f"{finding['severity']} {finding['path']} {finding['message']}")
sys.exit(bool(report["findings"]))
PY
    if ! grep -q '"source_commit":"uncommitted"' "$out/$role/manifest.json"; then
        "$ctl" verify --dir "$out/$role" --repo "$root"
    fi
done
exit "$status"
