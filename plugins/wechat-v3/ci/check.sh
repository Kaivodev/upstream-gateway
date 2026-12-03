#!/bin/sh
set -eu
family=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
root=$(CDPATH= cd -- "$family/../.." && pwd)
ctl=${PLUGINCTL:-"$root/target/debug/pluginctl"}
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
export CARGO_BUILD_JOBS=4
cd "$family"
nice -n 10 cargo test -j 4 --locked --offline -p "wechat-v3-protocol"
nice -n 10 cargo clippy -j 4 --locked --offline -p "wechat-v3-protocol" --all-targets -- -D warnings
for role in trade verify; do
    nice -n 10 cargo clippy -j 4 --locked --offline --target wasm32-unknown-unknown -p "wechat-v3-$role" -- -D warnings
    nice -n 10 "$ctl" build --plugin "$family/$role" --out "$out/$role-build" "$@"
done
for role in trade verify; do
    "$ctl" package --dir "$out/$role-build" --out "$out/$role"
    "$ctl" replay --dir "$out/$role" --out "$out/$role-report.json"
    if ! grep -q '"source_commit":"uncommitted"' "$out/$role/manifest.json"; then
        "$ctl" verify --dir "$out/$role" --repo "$root"
    fi
done
