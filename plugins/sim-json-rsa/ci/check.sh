#!/bin/sh
set -eu
family=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
root=$(CDPATH= cd -- "$family/../.." && pwd)
ctl=${PLUGINCTL:-"$root/target/debug/pluginctl"}
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
cd "$family"
# Phase one: protocol tests, lints and component builds. Package, replay and
# verify return with the recorded fixtures (S4a2).
cargo test --locked --offline -p sim-json-rsa-protocol
cargo clippy --locked --offline --all-targets -p sim-json-rsa-protocol -- -D warnings
for role in trade verify; do
    cargo clippy --locked --offline --target wasm32-unknown-unknown -p "sim-json-rsa-$role" -- -D warnings
    "$ctl" build --plugin "$family/$role" --out "$out/$role-build" "$@"
done
