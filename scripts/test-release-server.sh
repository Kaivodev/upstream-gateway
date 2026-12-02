#!/bin/sh
# Exercise both binaries against the integration suite's disposable PostgreSQL schemas.
set -eu
root=$(git rev-parse --show-toplevel)
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
git -C "$root" archive -o "$scratch/release.tar" refs/tags/v0.9.0
tar -xf "$scratch/release.tar" -C "$scratch"
# A private target keeps the released executable and the current server independent.
(cd "$scratch" && nice -n 10 cargo build --locked -p upstream-gateway --target-dir "$scratch/target")
GATEWAY_V090_BINARY="$scratch/target/debug/upstream-gateway" nice -n 10 cargo test --release --locked -p upstream-gateway --test server -- --ignored --nocapture --test-threads=2
