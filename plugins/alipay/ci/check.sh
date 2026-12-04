#!/bin/sh
set -eu
family=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
root=$(CDPATH= cd -- "$family/../.." && pwd)
ctl=${PLUGINCTL:-"$root/target/debug/pluginctl"}
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
cd "$family"
nice -n 10 cargo test -j 4 --locked --offline -p alipay-protocol
nice -n 10 cargo clippy -j 4 --locked --offline -p alipay-protocol --all-targets -- -D warnings
for role in trade verify; do
    nice -n 10 cargo clippy -j 4 --locked --offline --target wasm32-unknown-unknown -p "alipay-$role" -- -D warnings
    "$ctl" lint --plugin "$family/$role"
    CARGO_BUILD_JOBS=4 nice -n 10 "$ctl" build --plugin "$family/$role" --out "$out/$role-build" "$@"
    "$ctl" lint --dir "$out/$role-build"
done
for role in trade verify; do
    "$ctl" package --dir "$out/$role-build" --out "$out/$role"
    "$ctl" replay --dir "$out/$role" --out "$out/$role-report.json"
    (
        set -- --dir "$out/$role" --recipe "$family/record/$role.json"
        if [ -f "$family/$role/conformance.json" ]; then
            set -- "$@" --declarations "$family/$role/conformance.json"
        fi
        if [ -n "${CONFORMANCE_REPO:-}" ]; then
            set -- "$@" --repo "$CONFORMANCE_REPO"
        else
            set -- "$@" --repo "$root"
        fi
        "$ctl" conformance "$@"
    )
    if ! grep -q '"source_commit":"uncommitted"' "$out/$role/manifest.json"; then
        CARGO_BUILD_JOBS=4 nice -n 10 "$ctl" verify --dir "$out/$role" --repo "$root"
    fi
done
