#!/bin/sh
# Build, package and replay the named plugins, or all of them, into dist/packages/<code>
# and dist/reports/<code>.json. Callers outside this repository use this entry point.
set -eu
cd "$(dirname "$0")/.."
if [ "$#" -eq 0 ]; then
    for manifest in guest/plugins/*/manifest.json; do
        set -- "$@" "$(basename "$(dirname "$manifest")")"
    done
fi
cargo build --release --locked -p pluginctl
ctl="${CARGO_TARGET_DIR:-target}/release/pluginctl"
mkdir -p dist/reports
for code in "$@"; do
    test -f "guest/plugins/$code/manifest.json" || { echo "unknown plugin: $code" >&2; exit 1; }
    "$ctl" build --plugin "guest/plugins/$code" --out "dist/build/$code"
    "$ctl" package --dir "dist/build/$code" --out "dist/packages/$code"
    "$ctl" replay --dir "dist/packages/$code" --out "dist/reports/$code.json"
done
