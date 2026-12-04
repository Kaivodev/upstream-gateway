#!/bin/sh
set -eu
family=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
root=$(CDPATH= cd -- "$family/../.." && pwd)
ctl=${PLUGINCTL:-"$root/target/debug/pluginctl"}
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
cd "$family"
cargo test --locked --offline -p sim-json-rsa-protocol
cargo clippy --locked --offline --all-targets -p sim-json-rsa-protocol -- -D warnings
for role in trade verify; do
    cargo clippy --locked --offline --target wasm32-unknown-unknown -p "sim-json-rsa-$role" -- -D warnings
    "$ctl" lint --plugin "$family/$role"
    "$ctl" build --plugin "$family/$role" --out "$out/$role-build" "$@"
    "$ctl" lint --dir "$out/$role-build"
    "$ctl" package --dir "$out/$role-build" --out "$out/$role"
    "$ctl" replay --dir "$out/$role" --out "$out/$role-report.json"
    (
        set -- --dir "$out/$role" --repo "$root" --recipe "$family/record/$role.json"
        if [ -f "$family/$role/conformance.json" ]; then
            set -- "$@" --declarations "$family/$role/conformance.json"
        fi
        "$ctl" conformance "$@"
    )
    if ! grep -q '"source_commit":"uncommitted"' "$out/$role/manifest.json"; then
        "$ctl" verify --dir "$out/$role" --repo "$root"
    fi
done
