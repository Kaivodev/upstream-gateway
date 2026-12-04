# Kaivo upstream gateway

The Rust host executes ABI v3 payment and verification components in fresh Wasmtime instances. The form/MD5 and JSON/RSA simulators use separate worlds and credentials. The EPay V1 payment plugin creates payments through `mapi.php`, queries orders with `api.php?act=order`, and routes and verifies GET notifications. The `epay_v1_verify` plugin exposes only order queries. With owner approval under A136 ③, the verification instance can separately seal the same merchant key as the trading instance. This release excludes refunds. EPay V1 has no refund-query or close-payment interface. Creating an EPay payment requires a canonical buyer IP and accepts an optional device type. Replay runs offline recordings. The host has no default network transport.

See [CHANGELOG.md](CHANGELOG.md) for released versions.

## Repository

| Path | Content |
| --- | --- |
| `crates/upstream-gateway` | The service: gRPC, journal, credentials, KMS, egress and migrations |
| `crates/plugin-host` | Component host: engine, admission, validation and replay. `src/abi/v3` is the frozen ABI v3 host |
| `crates/plugin-package` | ABI v4 release-candidate manifest, capability registry and admission |
| `crates/pluginctl` | Build, package, verify, replay, record, calibrate and stress plugins |
| `wit` | Frozen ABI v3 interfaces and ABI v4 release-candidate worlds in `wit/v4` |
| [`spec`](spec/plugin-standard.md) | ABI v4 plugin standard, manifest and fixture schemas, and registries |
| `sdk/rust`, `third_party/cargo` | Independent Rust SDK for v4 and reviewed offline crate sources |
| `plugins/<family>` | Generated v4 family workspace with trade, verify and shared protocol crates |
| `guest` | ABI v3 SDK, plugins and vendored crates, a separate Cargo workspace |
| `proto` | Copies of the gRPC contracts with their source version, and the gRPC health contract |
| `testdata` | Released packages and original replay reports in `corpus`, and a standalone WASM guest in `v4-probe` for sandbox tests |
| `scripts` | Build, verification and code generation entry points |

## Development

Install the Rust toolchain in `rust-toolchain.toml`, wasm-tools 1.263.0 and wit-bindgen-cli 0.63.0. The builder also uses Python 3.14.7, Git and tar. Run `cargo fetch --locked` for the host. Guest sources and generated bindings are included. Run `make check plugins replay repro` to test, package, replay and compare two independent builds. `make check` also parses the unstable WIT packages in `spec/draft/` and checks their isolation. Reports are under `dist/reports/`. Run `make bench calibrate stress` for measurements and `make deny vet` for admission checks.

CI requires each non-merge commit that changes a reviewed capability's implementation files to update or remove its review in the same commit. Run `python3 -B scripts/check-capability-reviews.py` locally to check branch commits against `origin/main`.

### Frozen ABI v3 commands

`scripts/build-plugins.sh [CODE...]` builds, packages and replays the named plugins, or all of them, into `dist/packages/CODE` and `dist/reports/CODE.json`. Other repositories should call it rather than depend on plugin paths.

`make corpus` replays every released package in [testdata/corpus](testdata/corpus/README.md) and requires the report its release produced, byte for byte. Use `target/debug/pluginctl verify --dir PACKAGE --repo CHECKOUT` to verify a committed package. Host callers provide a role, credentials and a deadline-aware transport. See [PILOT_NOTES.md](PILOT_NOTES.md) for measured limits, audit status and remaining work.

ABI v3 is frozen. `frozen.lock` holds digests of `crates/plugin-host/src/abi/v3`, `guest`, the v3 WIT and the corpus lock, and `make check` fails when one changes without its line. `wit/kaivo-upstream.wit`, `scripts/bindings.sh`, `scripts/check-build-inputs.py` and `build-config.json` are inputs of the v3 source closure, so renaming one would change every v3 package digest.

To refresh the vendored contract, set `PROTOBUF_DIR` to a protobuf checkout and run `PROTOBUF_VERSION=v0.18.0 make proto-sync`. Run `make proto-check` to verify the digests in `proto/source.json`. With `PROTOBUF_DIR` set, it also compares both files with the recorded tag.

## ABI v4 family authoring

Plugin authors can find the interface contract, manifest fields and replay rules in the [plugin standard](spec/plugin-standard.md).

Run these commands from the checkout root with the pinned development tools installed.

```sh
make ctl
ctl=target/debug/pluginctl
"$ctl" new --family demo-pay --type payment
for role in trade verify; do
    "$ctl" build --plugin "plugins/demo-pay/$role" --allow-uncommitted --out "dist/v4/build/$role"
    "$ctl" package --dir "dist/v4/build/$role" --out "dist/v4/packages/$role"
    "$ctl" replay --dir "dist/v4/packages/$role" --out "dist/v4/$role-report.json"
done
```

Each generated role queries the synthetic HTTPS lookup endpoint using its own named
bearer credential. The POST body contains the wire order ID. A successful
response contains `wire-id|minor-units|currency|transaction-id`. The five
synthetic fixtures per role include HTTP 401 for `signature_error`. Replace the
synthetic protocol and fixtures together as you implement your upstream.

For release verification, build and package again from clean committed source.
Pass the checkout containing that commit to the verifier. The generated
`ci/check.sh` runs this sequence for both roles.

```sh
"$ctl" build --plugin plugins/demo-pay/trade --out dist/v4/build/trade
"$ctl" package --dir dist/v4/build/trade --out dist/v4/packages/trade
"$ctl" verify --dir dist/v4/packages/trade --repo .
```

Verification uses local Git objects and the pinned toolchain. An uncommitted
package supports development replay only. Each family owns its Cargo lock,
dependency allowlist, deny policy and vet store. Run `make deny vet` after
changing dependencies.

### Offline approval commands

All four commands accept `--format human|json`. JSON output is canonical UTF-8 with one trailing newline. Successful checks return 0, failed checks or incomplete required evidence return 1, and usage, I/O or host failures return 2.

| Command | Evidence |
| --- | --- |
| `pluginctl lint --plugin ROLE [--previous DIR]` | Checks source naming, Cargo operation features and manifest admission. An explicit predecessor enables the SemVer check. |
| `pluginctl lint --dir DIR [--previous DIR]` | Checks the built manifest bytes, component limits and exact ABI v4 interfaces. |
| `pluginctl inspect --dir DIR [--previous DIR] [--declarations FILE] [--previous-declarations FILE]` | Shows provenance, endpoints, credential authority, callback ingress, resources and individual changes. It validates fixture structure without executing cases. |
| `pluginctl capabilities [--repo PATH] [--tier T] [--risk R] [--reviewer NAME] [--unreviewed]` | Lists compiled capabilities, default enablement, stub promotion estimates, reviews and simulator mappings. Filters intersect. |
| `pluginctl conformance --dir DIR [--repo PATH] [--recipe FILE] [--declarations FILE]` | Replays twice, measures baseline and boundary steps, challenges query state, checks linked scenarios, classifies exercised verification requests, and runs the negative-response catalogue: altered copies of every recorded message of a completed fixture, which the plugin must refuse. Exit 1 identifies a failed, uncovered or pending check. |

Both commands check simulator evidence references against `--repo PATH`. Running from the gateway root selects that checkout by default. Detached runs report `coverage_references: unchecked`.

The repository gate validates each conformance report and requires lint, structure, baseline replay agreement and registry checks to pass. It prints family findings from scenarios, state, resources, verification routes, mutations and identity binding with a count per fixture-backed role. Use `make conformance CONFORMANCE_STRICT_FAMILIES=1` to fail the gate on those findings. Direct `pluginctl conformance` exits 1 on a family finding in either mode.

Keep optional public declarations at `plugins/<family>/<role>/conformance.json`. Use `--declarations` to bind that file to a detached build. Inspect and conformance also recognize a sidecar beside the input manifest. The sidecar digest covers its exact file bytes. The package digest covers the canonical manifest and component. The transitional `make conformance` gate checks each role and lists fixture-free roles as `awaiting_fixtures`. [Declaration schema](crates/plugin-conformance/schema/declarations.v1.json) · [Declaration example](crates/plugin-conformance/examples/declarations.json) · [Report schema](crates/plugin-conformance/schema/conformance.v1.json) · [Report example](crates/plugin-conformance/examples/conformance.json)

A verification route can use `{order_wire_id}` and `{refund_wire_id}` as whole path segments. For example, `/v3/pay/transactions/out-trade-no/{order_wire_id}` matches the order number the host maps from that fixture's input and config. All other segments match literally. Method, endpoint, action and credential checks still apply.

With `--recipe`, `unknown_dispatch_queries` needs a sequence in which an unknown refund create is followed exclusively by queries of that same order and refund, using the same config and credentials. A terminal unknown create contributes no follow-up evidence. A separate sequence can supply the witness by exercising its own unknown create and query together.

Protocols with a documented notification limit can declare `"events": {"per_order": 1, "evidence": "Protocol section 2.1"}`. One event per order makes `reordered_events` inapplicable. Two distinct event IDs on completed callbacks for the same order and config contradict a one-event declaration. For any declared limit, a single delivery exceeding it fails the check. Multiple callback event kinds conflict with a one-event declaration. The “Events per order” section of `pluginctl inspect` shows the declared limit and its evidence. A higher limit or an omitted declaration requires the usual reordered deliveries. Duplicate delivery remains a separate required check.

A maximum-attribute probe can measure through the guest step that produces a refused request. Strict replay must have served the preceding exchanges with matching signing descriptors. The recorded request at the refusal index must contain the original value of a changed attribute as a whole token in its URL, header values or decoded body. Raw, percent-encoded, form-encoded and JSON string-escaped values qualify. Adjacent ASCII letters or digits disqualify a match. For a combined probe one changed attribute present in the baseline suffices. A diverging probe for an absent attribute requires a new create fixture with that attribute present (any value).

Each partial row gives the zero-based `diverged_at_request` and the number of `unmeasured_steps` remaining in the baseline, including processing the refused request's response. Each row has a `review` finding pointing to its index in `resource_probes`. Human conformance output displays the finding on its own `PARTIAL` line. The repository gate prints the partial count and total unmeasured steps for each role.

The state check exercises completed payment and refund queries with a definite status. A role with only unknown-status queries reports missing positive query coverage. Each replayed state variant must reproduce the definite baseline facts.

### Recording v4 fixtures

Build the role into `dist/build/<manifest code>`. The recorder reads its built manifest and component and compares the declaration with the source role. The family owns the recipe and any referenced JSON shapes under `record/`.

```sh
role=plugins/demo-pay/trade
recipe=plugins/demo-pay/record/trade.json
"$ctl" record --plugin "$role" --recipe "$recipe" --check-recipe
"$ctl" build --plugin "$role" --out dist/build/demo_pay --allow-uncommitted
"$ctl" record --plugin "$role" --recipe "$recipe" --sim http://127.0.0.1:9080 \
    --out dist/recorded-demo-pay --allow-uncommitted
```

Select each credential with `{"env":"KAIVO_RECORD_TRADE_TOKEN"}` or `{"sim":"field"}`. Environment sources must match `^KAIVO_RECORD_[A-Z0-9_]{1,64}$`. The simulator selector reads a field for the selected account. The caller's `UPSTREAM_SIM_CONTROL_TOKEN` is reserved for authenticated control requests. The generated lookup recipes target the synthetic lookup peer. Adapt the control actions and public wire shapes to the chosen test peer. A successful command publishes the role's fixture files to a new directory in an existing parent after the whole-set scan and fresh-key replay. Install those files under the role's `fixtures/` to use the regular build and replay commands.

Each `public_identities` entry requires a public `expected` literal of 1–64 ASCII letters, digits, underscores or hyphens. For example, `{"pid":{"expected":"merchant-207","config":"merchant"}}` binds the merchant ID to config only after the selected account returns that exact string and the protected-value overlap checks pass. A mismatch stops recording before the first scenario, including for known identity and serial names.

Declare required synthetic buyer attributes in `buyer_inputs`. Signed responses and callbacks use a reviewed wire template, independent byte selectors and zero-based replay slots. The recorder verifies the original signature or opens the original ciphertext in memory, substitutes declared buyer fields and checks the complete outcome with fresh replay credentials. The recipe reference includes signed-response and encrypted-callback examples. [Recipe v1](crates/pluginctl/templates/payment/record.md)

## Frozen ABI v3 plugins

To record EPay V1 fixtures, start upstream-sim in its test environment and export its control token as `UPSTREAM_SIM_CONTROL_TOKEN` (at least 16 bytes). Run `target/debug/pluginctl record --plugin guest/plugins/epay_v1 --sim http://127.0.0.1:9080 --out TRADE_FIXTURES` with the simulator's actual loopback port. Repeat with `guest/plugins/epay_v1_verify` and a separate output directory. Each directory must be empty or new. The recorder captures four creates, six queries and five callback cases for trading, and six queries with the verification host. Query cases cover paid, missing order, invalid key, transport timeout, amount mismatch and timeout-inferred closure. Both plugins require `unpaid_timeout_seconds` as a decimal string from 1 to 2592000. Each component HTTP exchange has a two-second deadline and can reach only the selected simulator socket. Before publishing, the recorder scans the fixtures for credentials and signatures and replays them with fresh keys. The recorded query URL retains the merchant key placeholder. After installing both fixture sets, run `make check plugins replay repro deny vet` and `make bench calibrate stress`.

### Package versions

v0.9.0 is the last ABI v3 plugin package release. Host, protocol and SDK crate versions, schema version 2, WIT and protobuf are unchanged, and guest execution behaves as in v0.8.0. The gateway's startup, package loading and schema check do change: see [Package loading](#package-loading) and the schema rule under [upgrading](#upgrading-and-schema-versions). Both package groups retain `upstream-sim.kaivo-sim.svc.cluster.local` for existing staging namespaces. EPay packages omit both beta simulator hosts by design. Orders retain their historical plugin binding. Only orders created after the new packages are published and enabled use the new hosts.

| Plugin packages | Allowed hosts |
| --- | --- |
| `sim_form_md5` 0.3.2, `sim_form_md5_verify` 0.3.2, `sim_json_rsa` 0.3.2, `sim_json_rsa_verify` 0.3.2 | `127.0.0.1`, `sim.beta.012100.xyz`, `upstream-sim.kaivo-beta-sim.svc.cluster.local`, `upstream-sim.kaivo-dev-sim.svc.cluster.local`, `upstream-sim.kaivo-sim.svc.cluster.local` |
| `epay_v1` 0.4.1, `epay_v1_verify` 0.3.1 | `127.0.0.1`, `niuniuapi.qihongmy.cn`, `upstream-sim.kaivo-dev-sim.svc.cluster.local`, `upstream-sim.kaivo-sim.svc.cluster.local` |

## Gateway service

Run one gateway instance per role. Give each instance its own database or PostgreSQL schema, KEK, service identity and outbound network policy. The gateway returns protocol facts, dispatch counts and encrypted exchange evidence. On QueryPayment, a REJECTED result with upstream code `not_found` means the upstream explicitly reported that the order does not exist. Payment and reconciliation own approval, settlement and order state.

| Role | Service name | Sole client | Business RPCs | Package world |
| --- | --- | --- | --- | --- |
| `trade` | `upstream-gateway-trade` | `payment` | CreatePayment, QueryPayment, ClosePayment, Refund, QueryRefund, RouteCallback, VerifyCallback | `payment` |
| `verification` | `upstream-gateway-verification` | `reconciliation` | QueryPayment, QueryRefund | `verification` |

Both roles expose ReplayPackage, RegisterPackage, RevokePackage, StoreCredentials and GetExchange. The default mTLS transport uses TLS 1.3 and HTTP/2. Its listener requires a trusted client chain and exactly one URI SAN of the form `spiffe://<trust_domain>/service/<name>`. The server certificate must identify its configured role and support server authentication. Clients should verify the server chain, hostname and expected service URI. The gateway rejects any `x-aipay-assertion` with Unauthenticated. Missing method policy or a caller outside its descriptor rules returns PermissionDenied. The server validates raw protobuf messages recursively before typed decoding, with a 16 MiB limit in both directions. The service then enforces its role, package world and object ownership.

### Gateway configuration

Choose the [mTLS example](config/development.example.toml) or the [Kubernetes plaintext example](config/kubernetes.example.toml) and supply the referenced files. Relative paths resolve against the configuration file's directory. Set the environment variable named by `database_url_env` to a PostgreSQL connection string for this instance. The migration Job and the running service use separate database logins in production.

| Setting or command | Meaning |
| --- | --- |
| `role`, `allowed_peers` | Required role and its one-element client allowlist from the table above. |
| `mode`, `listen` | Select `development` or `production` and an explicit IP socket address. Development requires exactly one of `local_kek_file` and `[kms]`. Production requires `[kms]`. |
| `v4_toolchains` | Optional top-level list of up to 16 additional toolchains for v4 registration. Each table specifies `builder`, `sdk`, `rust` and `wasm_tools`. The gateway always allows its pinned tuple `("pluginctl/4", "0.1.0", "1.99.1", "1.263.0")`. Duplicate or malformed entries fail startup. A registration outside the allowlist returns `toolchain_not_allowed`. Stored packages can continue serving with historical toolchains. |
| `transport` | Defaults to `mtls` and requires `[tls]`. Kubernetes uses `plaintext` for HTTP/2 prior knowledge (h2c) with `[service_token]`. Configuring both identity mechanisms fails startup. |
| `service_token.jwks_file` | Required in plaintext mode. Mount the issuer's public JWKS. The gateway rereads it every 30 seconds. Failed reloads retain the last valid set. An invalid initial set prevents startup. |
| `service_token.issuer`, `service_token.issuer_file` | Set exactly one in plaintext mode. Supply the exact issuer inline or point to the ConfigMap's `issuer` file. Startup reads the regular file once, accepts up to 1 KiB of UTF-8, trims surrounding ASCII whitespace, and requires a nonempty issuer without internal whitespace. Restart the gateway after an issuer change. |
| `service_token.service_namespaces` | Map ServiceAccount names to namespaces, including this role's sole caller. Clients send one projected token in `x-kaivo-service-token` with audience `kaivo:upstream-gateway-trade` or `kaivo:upstream-gateway-verification`. Use a 600-second projection. The gateway strips the header before dispatch. |
| gRPC health probe | Use `grpc.health.v1.Health/Check` or `Watch` with the empty service name and the configured listener port. The gateway reports SERVING after initialization and NOT_SERVING on drain or executor retirement. Probes bypass token and method authorization. The mTLS listener still requires the role's client certificate. |
| `tls.trust_domain`, `tls.ca_file`, `tls.cert_file`, `tls.key_file` | SPIFFE trust domain, PEM trust bundle, server leaf followed by intermediates, and matching PEM private key. |
| `database_url_env`, `database_ca_file` | Name of the environment variable containing the DSN and optional path to the PostgreSQL CA bundle in PEM format. Production requires the bundle. |
| `migrate_on_start` | Defaults to false. In development, true applies pending migrations before serving, using the configured login and skipping grants. Production rejects true. |
| `database_max_connections` | Size of the shared connection pool for requests, journal workers and maintenance. Defaults to 16 and accepts 4–64. Lower it for managed databases with small connection limits. |
| `local_kek_file` | Optional development-only path to a persistent 32-byte KEK with owner-only read or read/write permissions. |
| `kms.key` | Unversioned Cloud KMS symmetric CryptoKey resource, for example `projects/kaivokms/locations/asia-southeast1/keyRings/test-business/cryptoKeys/upstream-gateway-trade-kek`. |
| `kms.wrapped_key_file` | Path to the role's `kaivo.sealing.v1` JSON file. Mount it from a ConfigMap. Startup requires one current key with purpose `sealing`. |
| `kms.credentials_file` | GCP `external_account` JSON with an absolute file source for a projected Kubernetes JWT and a service account impersonation URL. The source format defaults to `text`. |
| `wrap-kek --config <path> [--version <n>]` | Generate and round-trip verify a fresh KEK. Writes the compact wrapped key file to stdout. The default version is 1. |
| `kms.egress_proxy` | Optional trusted `host:port` CONNECT proxy for the Google APIs. DNS names, IPv4 and bracketed IPv6 addresses are supported. |
| `allow_loopback_http`, `allow_private_http` | Development switches, both default false. The first permits direct loopback connections. The second permits RFC 1918 IPv4 and unique-local IPv6 destinations, including the staging simulator. Either switch enables HTTP and declared HTTP secret fields. Direct cleartext connections require an enabled destination range. Other reserved addresses remain blocked. |
| `allow_uncommitted` | Permits development packages built from uncommitted sources. Defaults to false. Production rejects enabled development switches and the local KMS. |
| `egress_ca_file`, `egress_proxy` | Optional plugin HTTPS trust bundle and trusted plugin CONNECT proxy in `host:port` form. Both proxy settings accept Kubernetes Service DNS names, IPv4 and bracketed IPv6. The gateway resolves the proxy at connection time and permits private proxy addresses. With a proxy, the gateway sends `CONNECT <URL hostname>:<explicit or default port>`. The proxy owns DNS resolution, host allowlisting and destination address policy. TLS still verifies the URL hostname. Direct connections use local DNS and check every returned address before connecting. The default trust store uses Mozilla roots. |
| `timing.heartbeat_ms`, `timing.fence_ms` | Defaults of 3,000 and 30,000 ms. Heartbeats accept 50–60,000 ms. The fence threshold must be at least three heartbeats and at most 600,000 ms. |
| `timing.package_retry_ms` | Default of 60,000 ms. Interval for retrying packages that failed to load. Must be positive. |

For verification, set `role = "verification"` and `allowed_peers = ["reconciliation"]`. Give it independent storage, a KEK and a listener address. Configure its verification certificate for mTLS or map the reconciliation ServiceAccount to its namespace for plaintext. Start either instance with the same command.

```sh
cargo build --locked --release -p upstream-gateway
target/release/upstream-gateway --config path/to/instance.toml
```

### Deploying and upgrading the database

For each trade or verification instance, provision a schema owned by the migration login and a separate application login with database connection access. Set the same explicit schema search path on both connections. The application login must have no ownership, owner membership or inherited schema creation rights. Check grants to `PUBLIC` when reusing an older database, including database `TEMPORARY` if temporary tables are prohibited.

1. Run a one-shot Job from the gateway image with the owner's DSN in the environment variable named by `database_url_env`. Give it the database configuration and production CA bundle. Its configuration can consist of `mode`, `database_url_env` and `database_ca_file`. It needs no service identity files, KEK, or KMS access.

   ```sh
   upstream-gateway migrate --config path/to/instance.toml --app-role gateway_app
   ```

   In Kubernetes, use the image entrypoint and set the Job container `args` to `["migrate", "--config", "/run/kaivo/inputs/gateway.toml", "--app-role", "gateway_app"]`.

2. Wait for the Job to exit successfully. It serializes migrations under the schema advisory lock and reapplies the listed grants to the existing role on every run. The summary reports the schema version and grant status.
3. Start `upstream-gateway --config path/to/instance.toml` with the application DSN in the same named variable. Mount the runtime authentication material, database CA and wrapped KEK, and grant the runtime identity KMS decrypt access. Startup requires schema version 2 for v0.8.0.

| Object | Application privileges | Runtime use |
| --- | --- | --- |
| Instance schema | USAGE | Resolve gateway objects |
| `gateway_migrations` | SELECT | Check the schema version |
| `gateway_identity` | SELECT, INSERT | Read or initialize the singleton fingerprint key |
| `credentials`, `revocations` | SELECT, INSERT | Store immutable credentials and permanent revocations, then consult them |
| `executors` | SELECT, INSERT, UPDATE | Register executors, refresh heartbeats and fence them |
| `packages`, `commands` | SELECT, INSERT, UPDATE | Register and load packages, set readiness, reserve and complete idempotent commands |
| `operations`, `attempts` | SELECT, INSERT, UPDATE | Journal dispatches and receipts, recover operations and read sealed evidence |

Schema 2 uses no sequences. The Job adds the listed privileges to the role's existing grants. Provision a dedicated application login with the intended baseline privileges.

#### Upgrading and schema versions

A gateway serves a database at its own schema version. It also serves a newer one when every migration newer than its own recorded, in the `min_reader` column of its `gateway_migrations` row, a version no higher than the gateway's. No migration records it yet, and a missing or NULL value means the migration's own version, so a newer database is refused until one does. On an accepted newer database, `migrate` applies no migration, reapplies the grants and reports the database's version, so a rolled-back release's Job succeeds. It fails without changes on any other newer database, and an older one still needs `migrate`.

**Upgrading from v0.7.0 or earlier.** Keep the original schema, gateway role and KEK, and run the migration before the first v0.8.0 start. In production, run the migration Job with the existing table owner and pass the new application login with `--app-role`; it installs the grants and preserves the sealed fingerprint key. In development, run the same command, or set `migrate_on_start = true` as the development example does (the Kubernetes example uses the Job). Any database last started by an earlier gateway release reports schema 2, but a database created or restored by other means can report schema 1 (seen on a local development stack). v0.8.0 refuses to serve until such a database is migrated, so do not skip the migration on upgrade. To migrate a single-login development database explicitly, omit `--app-role` and leave startup migration disabled.

### PostgreSQL TLS

Set `sslmode` in the database URL. For a managed database, mount the provider CA bundle, set the top-level `database_ca_file` to its path, and use `?sslmode=require`. For CloudNativePG, mount the cluster's server CA and connect using a Service DNS name covered by its certificate.

| Database CA file | URL `sslmode` | Development | Production |
| --- | --- | --- | --- |
| Set | `require` | Verify chain and host | Verify chain and host |
| Set | Absent, `prefer`, or `disable` | Startup error | Startup error |
| Omitted | `require` | TLS without certificate verification | Startup error |
| Omitted | Absent, `prefer`, or `disable` | Plaintext | Startup error |

Database TLS requires a single TCP host and uses TLS 1.2 or 1.3. With a CA file, the gateway trusts only that bundle and verifies the URL host against the certificate's DNS or IP subject alternative names (libpq `verify-full` semantics). The gateway loads the bundle at startup. The connector reports no PostgreSQL channel binding.

### Container image

Build from the repository root with BuildKit.

```sh
docker build -t upstream-gateway:0.8.0 .
```

The builder installs wasm-tools 1.263.0, fetches the locked host dependencies, and compiles the release binary with network access disabled. The shared deploy workflow may supply the `COMMIT` build argument and the optional `aipay_modules_token` secret. Neither is used.

The image runs `/app/upstream-gateway --config /run/kaivo/inputs/gateway.toml` as UID and GID 65532. Mount the configuration and referenced files read-only with permissions that allow this user to read them. Supply the database URL through the configured environment variable. A read-only root filesystem requires no writable volume. Wasmtime compiles components in memory and its disk cache is disabled. Persistent gateway state lives in PostgreSQL.

### Provisioning and loading a wrapped KEK

Run the following command once for a new role and database. The provisioning identity needs permission to encrypt and decrypt with the configured CryptoKey. The running service needs decrypt permission. Both identities use workload identity federation with service account impersonation.

```sh
target/release/upstream-gateway wrap-kek --config path/to/instance.toml --version 1 > kek.json
```

The version defaults to 1. The command reads the role and KMS access settings, generates a random 32-byte KEK in memory, encrypts it with role, purpose and version as AAD, and decrypts it to verify the result before writing the wrapped JSON to stdout. Ship the resulting file at `kms.wrapped_key_file` and retain it across restarts.

Allow HTTPS to `sts.googleapis.com`, `iamcredentials.googleapis.com` and `cloudkms.googleapis.com` on port 443 at startup and during provisioning. With `kms.egress_proxy`, the proxy receives `CONNECT <Google hostname>:443`. TLS validates the Google hostname against Mozilla roots. Startup exchanges the projected token, impersonates the configured service account, and unwraps the KEK once. Record encryption and decryption then use the in-memory KEK.

Cloud KMS primary key-version rotation requires no file change. Keep the KMS version that produced the ciphertext enabled for decryption. Replacing the gateway KEK itself requires a versioned sealed-record format and migration first. Existing records have no KEK version, so startup rejects multi-key files. Generating a fresh KEK for an existing database would make its records unreadable.

### Service lifecycle

Startup validates configuration and the selected identity material, checks the schema version, then reads the singleton gateway identity. On first start it seals a fresh fingerprint key, inserts it with conflict handling, and reads back the stored row. Concurrent replicas use the same winning key. Each replica checks the stored gateway role and opens the key before loading components, registering its executor and starting maintenance. Listener mTLS files are reread every 30 seconds. A changed bundle must validate as a whole and preserve its authentication usages before new handshakes adopt it. Established connections keep their original peer identity.

SIGTERM closes admission and allows up to 75 seconds for active RPCs and detached journal workers to finish. Once the executor requires restart, new requests receive Unavailable while the listener drains, and the process exits unsuccessfully. Run under a supervisor that starts a new process identity on failure. The new executor seals a previously dispatched, interrupted operation as UNKNOWN with `dispatch_interrupted`. An operation without a dispatch marker can execute when its owner retries the original key.

The gateway opens the upstream connection before it journals a dispatch. A URL or address rejected by egress policy returns `address_forbidden`. DNS, TCP, CONNECT tunnel and TLS setup failures return `transport_connect`. Cancellation during setup returns `cancelled`. If no earlier request was dispatched, the terminal result is NOT_SENT with zero requests and responses. Repeating the same idempotency key returns that sealed result. If an earlier request was dispatched, a later connection failure returns UNKNOWN and preserves the count. After a grant, a peer that closes before returning a complete HTTP response head yields UNKNOWN with `transport_error` and the dispatch counted.

On a trade instance with draft migration 003, startup and `check` require both SELECT and INSERT on `order_states` to enable `order.state@1`. When a state read fails before execution, the gateway records NOT_SENT `state_unavailable` for that idempotency key. Other orders continue to run.

StoreCredentials returns an immutable reference and a digest. RegisterPackage requires the approved digests computed by replay. GetExchange returns authenticated evidence to the original caller. Callback screening fingerprints all stored credential values, including registered public keys. A callback reflecting one of these values can therefore produce `secret_leak` and quarantined evidence. The caller still receives the exchange ID and digest.

Run `make integration` with `AIPAY_TEST_DATABASE_URL` in the environment for PostgreSQL-backed service tests and real-process mTLS and projected-token acceptance. The test database login must be able to create disposable schemas and application logins. The tests use generated certificates and keys, and loopback HTTP simulators.

### Package loading

Startup loads every ready package and never changes a package's registration. A database error while listing or reading packages fails startup without writing to `packages`, so the supervisor retries. A package that cannot be decoded, verified or compiled is marked unavailable in that process only: the gateway prints `gateway event package_unavailable package=<digest>`, keeps serving the other packages, answers operations on the marked one with NOT_SENT and `package_unavailable`, and retries it every `timing.package_retry_ms`. A later success prints `package_recovered`, and a new registration of the same package also clears the mark. The same applies to a package first read during an operation. Releases up to v0.8.0 instead stored `ready=false` after any such error, and that value stays until the package is registered again under a new idempotency key.

The exact Rust and wasm-tools versions are an admission rule: ReplayPackage, RegisterPackage and `pluginctl build`, `package` and `verify` refuse other versions. Loading a package that is already registered requires only well-formed versions, so a toolchain upgrade does not disable packages registered earlier.
