#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
version=$(python3 -c 'import json; print(json.load(open("build-config.json"))["wit_bindgen_cli_version"])')
test "$(wit-bindgen --version)" = "wit-bindgen-cli $version"
out=testdata/v4-probe/src/bindings
wit-bindgen rust wit/v4 --world imports --generate-all --generate-unused-types --out-dir "$out" --format "$@"
for op in create-payment query-payment close-payment create-refund query-refund callback; do
    wit-bindgen rust wit/v4 --world "op-$op" --out-dir "$out" --format \
        --with kaivo:upstream/types@4.0.0-rc.1=crate::types --with kaivo:upstream/runtime@4.0.0-rc.1=crate::runtime \
        --with kaivo:crypto/crypto@1.0.0-rc.1=crate::crypto "$@"
done
