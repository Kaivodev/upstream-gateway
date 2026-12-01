PLUGINS := $(sort $(notdir $(patsubst %/manifest.json,%,$(wildcard guest/plugins/*/manifest.json))))
PROTOCOLS := $(sort $(notdir $(wildcard guest/*-protocol)))
CTL = target/debug/pluginctl
RELEASE_CTL = target/release/pluginctl
VET_FLAGS ?= --locked
DENY_CHECKS ?= advisories bans licenses sources
DENY_FLAGS ?= --locked
.PHONY: fmt check corpus bindings ctl release-ctl plugins package replay repro bench calibrate stress deny vet vendor
fmt:
	cargo fmt --all
	cd guest && cargo fmt --all
	cd testdata/v4-probe && cargo fmt
check: proto-check
	python3 -B scripts/check-frozen.py
	python3 -B scripts/test_check_frozen.py
	python3 -B scripts/test_corpus.py
	cargo fmt --all -- --check
	cd guest && cargo fmt --all -- --check
	sh scripts/generate-v4-probe.sh --check
	cd testdata/v4-probe && cargo fmt -- --check
	cd testdata/v4-probe && cargo clippy --locked --offline --all-features --target wasm32-unknown-unknown -- -D warnings
	cargo clippy --locked --workspace --all-targets -- -D warnings
	cargo test --locked --workspace
	cd guest && cargo test --locked -p kaivo-upstream-sdk --features trade
	cd guest && set -e; for p in $(PLUGINS); do cargo clippy --locked --target wasm32-unknown-unknown -p $$p -p kaivo-upstream-sdk -- -D warnings; done
	cd guest && cargo clippy --locked --target wasm32-unknown-unknown -p abi_probe -- -D warnings
	cd guest && set -e; for p in $(PROTOCOLS); do for w in trade verification; do cargo clippy --locked --target wasm32-unknown-unknown -p $$p --features $$w -- -D warnings; cargo test --locked -p $$p --features $$w; done; done
corpus:
	python3 scripts/corpus.py check
	cargo test --locked -p plugin-host --test corpus
bindings:
	sh scripts/bindings.sh
	sh scripts/generate-v4-probe.sh
ctl:
	cargo build --locked -p pluginctl
release-ctl:
	cargo build --release --locked -p pluginctl
plugins: ctl
	@set -e; for p in $(PLUGINS); do $(CTL) build --plugin guest/plugins/$$p --out dist/build/$$p; done
package: plugins
	@set -e; for p in $(PLUGINS); do $(CTL) package --dir dist/build/$$p --out dist/packages/$$p; done
replay: package
	@mkdir -p dist/reports
	@set -e; for p in $(PLUGINS); do $(CTL) replay --dir dist/packages/$$p --out dist/reports/$$p.json; done
repro: ctl
	python3 scripts/check-reproducible.py
bench calibrate stress: package release-ctl
	@set -e; for p in $(PLUGINS); do $(RELEASE_CTL) $@ --dir dist/packages/$$p; done
deny:
	cargo deny $(DENY_FLAGS) check $(DENY_CHECKS)
	cd guest && cargo deny $(DENY_FLAGS) check $(DENY_CHECKS)
vet:
	cd guest && cargo vet $(VET_FLAGS)
vendor:
	cd guest && cargo vendor --locked --versioned-dirs vendor

.PHONY: proto-sync proto-check integration
export PROTOBUF_DIR PROTOBUF_VERSION
proto-sync:
	python3 scripts/sync-proto.py sync
proto-check:
	python3 scripts/sync-proto.py check
.PHONY: integration-env
integration-env:
	@test -n "$$AIPAY_TEST_DATABASE_URL" || { echo "integration requires AIPAY_TEST_DATABASE_URL" >&2; exit 1; }
integration: integration-env package
	cargo test --locked -p upstream-gateway --lib -- --ignored --test-threads=2
	cargo test --release --locked -p upstream-gateway --test server -- --ignored --nocapture --test-threads=2
