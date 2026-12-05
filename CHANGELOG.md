# Changelog

Versions are repository tags. Plugin packages have their own versions, listed in the README.

## Unreleased

- Upgraded wasmtime to 48.0.11 for RUSTSEC-2026-0633 to 0643 and 0646 to 0648; a host test pins that guarded loop-invariant work stays metered by fuel (0638).
- Recorder header selectors support a fixed public prefix before a signature slot, such as `hmac-sha256=`.
- Callback RPCs return `InvalidArgument` before claiming an exchange for methods over 256 bytes or ABI v4 path suffixes over 200 bytes.
- The gateway screens encoded callback credential echoes before v3 and v4 execution. The v4 host withholds guest logs from route steps.
- ABI v4 registration now checks the pinned toolchain and any configured `v4_toolchains` additions, returning `toolchain_not_allowed` for an unlisted tuple.
- Recorded the S11 reviews for all 32 implemented v4 capabilities and added same-commit CI checks for their implementation files. Reviewed R2 capabilities still require explicit enablement.
- Conformance now checks host containment of reflected synthetic shared credentials in recorded responses and forwarded callbacks.
- Published isolated draft WIT packages and added stub promotion estimates to v4 admission refusals and capability listings.
- Published the ABI v4 rc.1 plugin author standard, manifest and replay fixture schemas, and checked registry references.
- Development trade plugins can persist encrypted per-order state with their terminal journal record after opting in to draft migration 003 and enabling `order.state@1`.
- Development ABI v4 packages now execute payments, refunds and single-payment callbacks through the gateway with journaled evidence.
- The gateway admits, replays and registers ABI v4 packages in development, checks stored packages against configured capabilities on load, and offers a read-only predeployment `check`.
- The v4 host can replay recorded payments, refunds and callbacks offline with fresh credentials. Reports compare validated outcomes and ordered HTTP exchanges. Host failures abort evidence generation.
- The gateway supports the v0.32.0-rc.2 contract and GetHostInfo, preserves existing request digests, and returns NOT_SENT for unsupported ABI v3 inputs.
- The v4 host validates full and partial refunds and resolves callback subjects, events and acknowledgements. Callback payments follow the query rules. Refunds have a binding, which the host lowers unless it sighted the refund id. Rejections and results that deny a payment or refund no longer rest on a 202, a 409 or a 500, unless the package declares the new `http.conflict-refusal@1` for 409 or `http.fault-500@1` for 500.
- The v4 host supports capability-checked digest, HMAC, RSA signing and verification, constant-time equality, and AES-256-GCM opening with host-side key derivation. Graphs can decode hex and base64 credentials. HTTP placements can apply up to four digest and encoding steps while preserving the journal placeholder.
- The v4 host can execute bounded HTTP operations with manifest endpoints, credential placements, identifier mapping, and dispatch receipts. It now validates create, query and close payment results, including movement totals, instruction destinations and evidence for order binding.
- The host can load ABI v4 release-candidate components and run individual sandbox steps alongside v3. Production admission still rejects v4 packages.
- `plugin-package`: manifest v4 release candidate and capability registry; the gateway does not use it yet.
- The host crate is `plugin-host` (was `upstream-host`), the frozen v3 code is under `src/abi/v3`, and the host no longer depends on the guest SDK crate.
- Every released package is replayed on each host commit (`testdata/corpus`), and the frozen v3 content is locked (`frozen.lock`).
- `scripts/build-plugins.sh` builds plugins for other repositories. Test, script, proto and CI job names follow what they do.
- No change to gateway behavior, configuration, v3 WIT, protocol or released package contents.

## v0.9.0 (2026-11-30)

- Last ABI v3 plugin package release: beta and dev simulator hosts in the six packages.
- Startup never changes package registration. Packages that fail to load are unavailable in memory, raise an alert and are retried. Storage errors fail startup.
- Exact toolchain versions are checked at replay and registration, not on load.
- The schema check accepts a newer database whose migrations recorded `min_reader`.

## v0.8.0 (2026-11-26)

- Schema migration is a separate command and login (`migrate`), apart from the running gateway.

## v0.7.0 (2026-11-26)

- The EPay V1 plugins report `not_found` for an order the upstream does not have.

## v0.6.0 (2026-11-26)

- Connection failures before dispatch are NOT_SENT with zero requests.

## v0.5.0 (2026-11-26)

- Kubernetes service identity with projected ServiceAccount tokens, gRPC health, a KEK wrapped by Cloud KMS (`wrap-kek`), PostgreSQL TLS, CONNECT proxies by host name and a container image.

## v0.4.0 (2026-11-26)

- EPay V1 orders unpaid past a timeout are reported closed by inference.

## v0.3.0 (2026-11-25)

- Declared secret fields in query and form bodies, query-only verifiers, EPay V1 order query and `epay_v1_verify`.

## v0.2.0 (2026-11-25)

- `create_payment` carries the buyer IP and device. EPay V1 payment creation and callbacks. Contract v0.18.0.

## v0.1.0 (2026-11-25)

- Gateway service with the ABI v3 host and contract v0.17.0.
