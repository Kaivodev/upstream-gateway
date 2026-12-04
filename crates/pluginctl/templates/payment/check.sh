#!/bin/sh
set -eu
family=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
root=$(CDPATH= cd -- "$family/../.." && pwd)
ctl=${PLUGINCTL:-"$root/target/debug/pluginctl"}
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
cd "$family"
nice -n 10 cargo test --locked --offline -p "@family@-protocol"
for role in trade verify; do
    nice -n 10 cargo clippy --locked --offline --target wasm32-unknown-unknown -p "@family@-$role" -- -D warnings
    "$ctl" lint --plugin "$family/$role"
    "$ctl" build --plugin "$family/$role" --out "$out/$role-build" "$@"
    "$ctl" lint --dir "$out/$role-build"
    "$ctl" package --dir "$out/$role-build" --out "$out/$role"
    "$ctl" replay --dir "$out/$role" --out "$out/$role-report.json"
    declarations="$family/$role/conformance.json"
    (
        set -- --dir "$out/$role"
        if [ -f "$declarations" ]; then set -- "$@" --declarations "$declarations"; fi
        if [ -n "${CONFORMANCE_REPO:-}" ]; then
            set -- "$@" --repo "$CONFORMANCE_REPO"
        elif [ -f "$root/crates/plugin-package/registry/capabilities.json" ]; then
            set -- "$@" --repo "$root"
        fi
        "$ctl" conformance "$@"
    )
    if ! grep -q '"source_commit":"uncommitted"' "$out/$role/manifest.json"; then
        "$ctl" verify --dir "$out/$role" --repo "$root"
    fi
done
