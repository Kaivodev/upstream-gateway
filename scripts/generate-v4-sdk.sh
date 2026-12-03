#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
out=sdk/rust/src/bindings
case ${1:-generate} in generate|--check) ;; *) exit 2 ;; esac
version=$(python3 -c 'import json; print(json.load(open("build-config.json"))["wit_bindgen_cli_version"])')
test "$(wit-bindgen --version)" = "wit-bindgen-cli $version"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
wit-bindgen rust wit/v4 --world imports --generate-all --generate-unused-types --out-dir "$tmp" --format
for op in create-payment query-payment close-payment create-refund query-refund callback; do
    module=$(echo "$op" | tr - _)
    wit-bindgen rust wit/v4 --world "op-$op" --out-dir "$tmp" --format \
        --with kaivo:upstream/types@4.0.0-rc.1=crate::types \
        --with kaivo:upstream/runtime@4.0.0-rc.1=crate::runtime \
        --with kaivo:crypto/crypto@1.0.0-rc.1=crate::crypto \
        --pub-export-macro --export-macro-name "export_$module" \
        --default-bindings-module "\$crate::op_$module"
done
rustfmt --edition 2024 "$tmp"/*.rs
if [ "${1:-generate}" = --check ]; then
    diff -ru "$out" "$tmp"
else
    mkdir -p "$out"
    # This directory contains exclusively generated source.
    rsync -rc --delete "$tmp/" "$out/"
fi
