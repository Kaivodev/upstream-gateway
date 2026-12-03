#!/bin/sh
set -eu
family=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
root=$(CDPATH= cd -- "$family/../.." && pwd)
ctl=${PLUGINCTL:-"$root/target/debug/pluginctl"}
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
cd "$family"
cargo test --locked --offline -p "epay-v2-protocol"
cargo clippy --locked --offline -p "epay-v2-protocol" --all-targets -- -D warnings
for role in trade verify; do
    cargo clippy --locked --offline --target wasm32-unknown-unknown -p "epay-v2-$role" -- -D warnings
    "$ctl" build --plugin "$family/$role" --out "$out/$role-build" "$@"
done
