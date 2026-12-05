PLUGINS := $(sort $(notdir $(patsubst %/manifest.json,%,$(wildcard guest/plugins/*/manifest.json))))
FAMILIES := $(sort $(patsubst %/,%,$(wildcard plugins/*/)))
PROTOCOLS := $(sort $(notdir $(wildcard guest/*-protocol)))
CTL = target/debug/pluginctl
RELEASE_CTL = target/release/pluginctl
VET_FLAGS ?= --locked
DENY_CHECKS ?= advisories bans licenses sources
DENY_FLAGS ?= --locked
.PHONY: sdk-check sdk-components fmt check corpus bindings ctl release-ctl plugins package replay repro bench calibrate stress deny vet vendor
fmt:
	cargo fmt --all
	cd guest && cargo fmt --all
	cd testdata/v4-probe && cargo fmt
	cd sdk/rust && cargo fmt --all
check: proto-check sdk-check sdk-components ctl
	python3 -B scripts/test_reflection_isolation.py
	python3 -B crates/plugin-conformance/tests/test_gate.py
	python3 -B crates/plugin-conformance/tests/test_schemas.py
	python3 -B scripts/check-draft-wit.py
	python3 -B scripts/test_check_draft_wit.py
	python3 -B scripts/test_spec.py
	python3 -B scripts/generate-spec-registry.py --check
	python3 -B crates/plugin-conformance/tests/test_cli.py
	python3 -B scripts/test_check_plugin_commits.py
	python3 -B scripts/test_check_capability_reviews.py
	python3 -B scripts/test_family_discovery.py
	python3 -B scripts/test_v4_inputs.py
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
sdk-check:
	sh scripts/generate-v4-sdk.sh --check
	python3 -B scripts/check-sdk-inputs.py
	cd sdk/rust && cargo fmt --all -- --check
	cd sdk/rust && cargo clippy --locked --offline --workspace --all-targets --all-features -- -D warnings
	cd sdk/rust && cargo clippy --locked --offline --workspace --all-features --target wasm32-unknown-unknown -- -D warnings
	cd sdk/rust && cargo test --locked --offline --workspace --all-features
sdk-components:
	cargo test --locked -p plugin-host --lib tests::sdk::sdk_component_worlds -- --ignored --nocapture
corpus:
	python3 scripts/corpus.py check
	cargo test --locked -p plugin-host --test corpus
bindings:
	sh scripts/bindings.sh
	sh scripts/generate-v4-probe.sh
	sh scripts/generate-v4-sdk.sh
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
.PHONY: conformance family-check
CONFORMANCE_REPO ?= $(CURDIR)
CONFORMANCE_STRICT_FAMILIES ?= 0
conformance: ctl
	cargo test --locked --offline -p plugin-conformance
	cargo test --locked --offline -p plugin-host --lib observed_signed_two_exchange_case
	python3 -B crates/plugin-conformance/tests/test_cli.py Commands.test_real_attribute_steps_and_missing_state_writers Commands.test_exercised_calls_and_broader_declared_authority
	python3 -B crates/plugin-conformance/check_roles.py --repo "$(CONFORMANCE_REPO)" $(if $(filter 1,$(CONFORMANCE_STRICT_FAMILIES)),--strict-families)
family-check: ctl
	@set -e; for script in $(wildcard plugins/*/ci/check.sh); do sh "$$script"; done
repro: ctl
	python3 scripts/check-reproducible.py
	# Exercise the generated starter's full conformance.
	CONFORMANCE_REPO="$(CONFORMANCE_REPO)" python3 -B scripts/check-v4-reproducible.py
bench calibrate stress: package release-ctl
	@set -e; for p in $(PLUGINS); do $(RELEASE_CTL) $@ --dir dist/packages/$$p; done
deny:
	cargo deny $(DENY_FLAGS) check $(DENY_CHECKS)
	cd guest && cargo deny $(DENY_FLAGS) check $(DENY_CHECKS)
	cd sdk/rust && cargo deny --workspace $(DENY_FLAGS) check $(DENY_CHECKS)
	@set -e; for family in $(FAMILIES); do (cd "$$family" && cargo deny --workspace $(DENY_FLAGS) check $(DENY_CHECKS)); done
vet:
	cd guest && cargo vet $(VET_FLAGS)
	cd sdk/rust && cargo vet $(VET_FLAGS)
	@set -e; for family in $(FAMILIES); do (cd "$$family" && cargo vet $(VET_FLAGS)); done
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
	sh scripts/test-release-server.sh
