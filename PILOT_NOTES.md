# UG-2 pilot notes

## Status

| Milestone | Local result |
| --- | --- |
| Toolchain, WIT, SDK and components | Both worlds built, validated and matched the complete reference interface. Regeneration preserved the checked-in binding bytes. |
| Host and offline replay | All 30 payment and 10 independent verification recordings passed with exact Execution values and exchange consumption. |
| Sandbox conformance | The real probe component exercised traps, limits, leak alerts, routing, SDK defaults, dispatch and fresh state. Component admission rejected wrong or additional interfaces. |
| Build and CLI | Build, package, replay, verify, bench, calibrate and stress ran locally. Different build paths produced identical components, manifests and fixture sets. A disposable committed repository exercised clean-commit verification. |
| Dependency admission | The reviewer refreshed the vendor tree and audit imports from the network. The guest vet store imports Bytecode Alliance, Google and Mozilla audits and trusts the crates.io publishers dtolnay and BurntSushi for safe-to-deploy until 2027-11-20. All 12 locked guest packages are fully audited with no exemptions. |

The two delivered packages have development provenance. The working repository is on its original unborn main branch. The CI workflow is prepared for Ubuntu. All validation reported here ran locally on Apple Silicon.

## Toolchain and design decisions

- Rust and Cargo 1.99.1, Rust commit 58cf8f9c35b355199727627d07ae34a4e2846d67, LLVM 23.1.1, edition 2024, rustfmt 1.10.0-stable and Clippy 0.1.99. Guests target wasm32-unknown-unknown. The accepted build hosts are aarch64-apple-darwin and x86_64-unknown-linux-gnu. The actual triple contributes to the closure digest.
- Wasmtime 48.0.10 with runtime, cranelift, component-model, pooling-allocator, std and anyhow integration. The root lockfile has 160 registry packages. Host tools include wasm-tools 1.263.0, wit-bindgen-cli 0.63.0, cargo-vet 0.10.3 and cargo-deny 0.22.0. Build configuration validation uses Python 3.11+ tomllib. Local tools included Python 3.14.7, Git 2.54.0, GNU Make 3.81 and the system tar.
- The host directly uses anyhow 1.0.104, serde 1.0.229 with derive, serde_json 1.0.154, sha2 0.11.1, md-5 0.11.0, sha1 0.11.0, hmac 0.13.0, rsa 0.10.0, base64 0.23.1, subtle 2.6.1, zeroize 1.9.2 and getrandom 0.4.3. The memchr 2.8.3 dependency provides byte-oriented substring search for the leak scanner. pluginctl uses tempfile 3.27.0 for isolated builds, atomic directory staging and verification. Host tests use wat 1.263.0 for component admission cases.
- The guest workspace owns its own manifest, release profile, registry replacement, lockfile and vendor tree. The root workspace depends on the featureless SDK for strict JSON, form, money and timestamp utilities. Guest builds select a single world per Cargo invocation. The SDK retains all seven host entry points through linker roots. The release profile preserved the required component type metadata without a strip workaround.
- Source manifests omit the build object. Packaged manifests include the complete object and must already match canonical bytes. The WIT matches the ABI document verbatim. All 40 fixture files match the prototype at ed8f177 byte for byte.
- A reference component for each world is generated from the WIT at host build time. Registration compares structural types, signatures and exact member sets before creating the typed InstancePre. The in-memory cache belongs to one role and engine. The default pool has 32 component slots. Options::max_concurrent_steps defaults to available CPU parallelism, capped by pool_slots. The sandbox reported 10 available CPUs. Each admitted step has capacity for 16 core instances, eight memories and eight tables. Each memory slot reserves 32 MiB of virtual address space plus a 64 KiB guard. A separate growth limiter enforces 32 MiB summed per step. Component transfer fuel bounds host allocations during lift. A single 5 ms epoch ticker serves each engine. Blocking service adapters receive the operation cancellation handle and the applicable deadline. The step clock starts after admission. It covers instantiation, guest execution, host calls, automatic post-return and validation. Options::step_wall_clock defaults to 200 ms in production and five seconds in offline replay. A queued caller observes cancellation and its operation deadline. The permit is released before HTTP dispatch. Ordinary failures still deliver buffered logs after the operation. A secret leak discards all buffered logs and raises one trusted alert.
- Environments provide synchronous, bounded services. Egress receives both the header template and the expanded request for one dispatch. The adapter owns validated DNS/IP/TLS connections, header limits and deadline-aware body reads. The core has no network default. The offline signer generates independent shared or RSA credentials as required by the manifest. Test RSA keys stay in typed memory.
- The closure uses the guest workspace root files. The host Cargo.lock and other plugins' sources are outside the compiled guest closure. The builder walks target and native metadata, compares the actual compiled packages and selected features, checks compiler dep-info, and compares the snapshot digest before and after compilation. Cargo receives a fresh home, target directory and a snapshot containing closure files plus the manifests and empty entry points needed to resolve inactive members. The builder checks every vendored file against the pinned index before compiling. Workspace build scripts and procedural macros require explicit review. Only the five registry build scripts in serde, serde_core, serde_json, wit-bindgen and zmij execute for these packages.

### Local tool fingerprints

These SHA-256 values identify the executables used in the Apple Silicon pilot. The compiler driver also depends on its sysroot and shared libraries.

| Executable | SHA-256 |
| --- | --- |
| rustc | `1ba7bb8e273bd64125f4048d2ecce530e0a6470e565ab1b3aecf0b82b532f7b1` |
| cargo | `6d576d8058f8ca643e8fce55b64ee3c614ba64c9da2e536bae843e6a2e1f3951` |
| wasm-tools | `c205049c2228820ff9f4bff92c4d44f28f418823810ce7da6600909580597504` |
| wit-bindgen | `ad0f01f3dcd886f3db385cacf380b94ff58ec54b646a4fb063fdedc5bbf7754a` |
| cargo-deny | `632077350728d2c6ce4601e6620d8bc5b230eafef84cbbad703c75e4abebbedb` |
| cargo-vet | `8c85a1a2b31cfe29a9a3286d599ae94683ec80f64b51974e342a69e607bef5ac` |

## Guest dependency inventory

The following packages compile for both plugins. Registry checksums are the Cargo.lock package checksums.

| Crate | Version | Features | Purpose | Checksum |
| --- | --- | --- | --- | --- |
| itoa | 1.0.19 | none | Integer formatting | `3bd1574e617a9a6c1f8f8181bd7e841e1f20e4277607ef28945765188d6284d4` |
| memchr | 2.8.3 | alloc, std | JSON byte search | `cf8baf1c55e62ffcace7a9f06f4bd9cd3f0c4beb022d3b367256b91b87513d98` |
| serde | 1.0.229 | default, std | Visitor and deserializer traits | `4148590afebada386688f18773da617792bf2ef03ffc1e4cbd2b1d45b023e0ba` |
| serde_core | 1.0.229 | result, std | Serialization data model | `67dca2c9c51e58a4791a4b1ed58308b39c64224d349a935ab5039aa360942a48` |
| serde_json | 1.0.154 | default, std | Strict upstream JSON and Value | `e7e9cc8b1b85264074fbcc02a88680c4096b1e47df8f739dceb03bf482f04bd6` |
| wit-bindgen | 0.63.0 | realloc | Canonical ABI runtime and realloc | `b85a987ab61d365382d25c7d47e26edd48941b3bf6e3fbf76eff918bc71dab06` |
| zmij | 1.0.23 | none | Transitive number formatting used by serde_json | `29666d0abbfad1e3dc4dcf6144730dd3a3ab225bbbdac83319345b1b44ccfc1b` |

Cargo also resolves the following packages for inactive target or optional derive paths. Cargo vendor copies the full lockfile. Neither guest enables derive or links a procedural macro. The target-specific cargo-deny allow-list includes only the seven compiled registry crates.

| Lock-only crate | Version | Checksum |
| --- | --- | --- |
| proc-macro2 | 1.0.107 | `985e7ec9bb745e6ce6535b544d84d6cd6f7ad8bd711c398938ae983b91a766d9` |
| quote | 1.0.47 | `1fbf4db142a473a8d80c26bbf18454ed458bf8d26c8219c331daecfdbd079001` |
| serde_derive | 1.0.229 | `e7a5d71263a5a7d47b41f6b3f06ba276f10cc18b0931f1799f710578e2309348` |
| syn | 3.0.10 | `4ae9ccbea3a7b0b09443036490c8f34a8b1b760fd345e5c0dae0aac718faea79` |
| unicode-ident | 1.0.27 | `a2c754d6c33795a1c324727428e5a7dedb5b06195f9890bdbcba760d3e246563` |

## Replay evidence

The Go sizes come from the existing Go artifacts. Both round 2 sandbox runs reproduced the following component bytes, canonical manifests, fixtures and reports.

| Package | Go bytes | Rust bytes | Cases passed |
| --- | ---: | ---: | ---: |
| sim_form_md5 | 5,428,141 | 124,539 | 30 |
| sim_form_md5_verify | 5,428,213 | 94,792 | 10 |

**sim_form_md5**

- Package SHA-256 `3876ec6504ba577f515063b5a264b38790233f7fe0fe53ea4a0c2ac7d5aa0d01`
- Fixture set SHA-256 `6fa220ad2cc0ca5787c6a9ad07e480e227172f715d24687ac664cf05fdd3104f`
- Regression SHA-256 `20af2184deb4aab0491acebca13cf292d20501062c2182657b56205822ee8a59`
- Source closure SHA-256 `7a3a99b4de622506db9222e2c323df40b5c0cff3149f6ef2580b755655a78c1b`

**sim_form_md5_verify**

- Package SHA-256 `5389a2e0b7470550ce0fea73108712cea8743d7b94d2e09cdd4280e7ec1463ce`
- Fixture set SHA-256 `fe1720960f3109f0dca94972b4645e6c25b0bcebed537285bc850a7cd4dcf5c0`
- Regression SHA-256 `56324b8eea6982cbc8f51c8157fa0464f5511b25462415a1cbaa5d9a9fcea679`
- Source closure SHA-256 `3d58623ee2aa985a51a7c7f249e26a8a1152b6526a008a8c5f456b47dc60e261`

## Round 2 review

The builder now checks paths relative to canonical package, checkout, scratch and output roots. Tests exercise an external directory alias and reject links inside each protected tree. Form escaping now copies literal byte runs and writes escaped bytes into a shared output buffer. The protocol reuses the signed byte buffer for the HTTP body. All 40 original recordings passed. A separate Go net/url comparison matched the Rust output byte for byte for the full byte range, UTF-8 path escaping, the original canonical MD5 form vector, repeated and empty values, malformed pairs and a long literal run.

## Timing and calibration

All timings below are from the Apple Silicon sandbox with a release pluginctl and release guests. Each column is a separate run of the same packages. The first inherited the macOS temporary directory. The second used a temporary directory inside the workspace. Bench used 100 iterations of each shape. Calibration ran all 40 recordings and synthetic maximums under the normal replay fuel limit.

| Benchmark | macOS temp p50 / p99 ns | Workspace temp p50 / p99 ns | Peak bytes |
| --- | ---: | ---: | ---: |
| verify_callback operation | 70,375 / 108,583 | 70,167 / 130,625 | 1,179,648 |
| verify_callback step 1 | 56,958 / 90,166 | 56,625 / 115,375 | 1,179,648 |
| query_payment operation | 101,666 / 162,833 | 103,541 / 121,291 | 1,179,648 |
| query_payment step 1 | 50,125 / 86,917 | 51,042 / 62,250 | 1,179,648 |
| query_payment step 2 | 30,000 / 52,167 | 30,709 / 37,750 | 1,179,648 |

The accepted group includes all cases matching their expected outcome under normal limits. Its winning cases are the maximum accepted inputs. These include 100-byte IDs, signed 64-bit simulator amounts, a 256 KiB JSON response, a 256 KiB create request or a 64 KiB callback form with the 16 KiB header budget. HTTP operations accept one response and callbacks accept zero. The boundary group contains the 1 MiB create Call that terminates with host_io_limit before dispatch. Every other operation has zero host-limit boundary cases.

| Role | Operation | Group | Winning case | Step | Fuel | macOS temp wall ns | Workspace temp wall ns |
| --- | --- | --- | --- | ---: | ---: | ---: | ---: |
| Payment | close_payment | accepted | close_payment/maximum_accepted | 2 | 2,260,908 | 426,167 | 443,708 |
| Payment | create_payment | accepted | create_payment/maximum_accepted | 1 | 6,081,943 | 1,882,125 | 1,941,292 |
| Payment | create_payment | boundary | create_payment/maximum_call | 1 | 24,154,643 | 4,257,250 | 4,357,208 |
| Payment | query_payment | accepted | query_payment/maximum_accepted | 2 | 2,260,857 | 398,833 | 422,791 |
| Payment | query_refund | accepted | query_refund/maximum_accepted | 2 | 7,651,384 | 580,416 | 622,291 |
| Payment | refund | accepted | refund/maximum_accepted | 2 | 7,651,384 | 580,459 | 636,583 |
| Payment | route_callback | accepted | route_callback/maximum_accepted | 1 | 2,967,409 | 189,792 | 214,042 |
| Payment | verify_callback | accepted | verify_callback/maximum_accepted | 1 | 4,766,255 | 593,833 | 605,542 |
| Verification | query_payment | accepted | query_payment/maximum_accepted | 2 | 2,260,828 | 414,750 | 468,834 |
| Verification | query_refund | accepted | query_refund/maximum_accepted | 2 | 7,651,358 | 588,083 | 587,917 |

Aggregate rates divide the sum of fuel by the sum of measured step wall time over all cases. Timing starts at admission, includes instantiation, host imports, post-return and validation, and excludes permit waits and transport.

| Role | Total fuel | macOS temp fuel/ms | Workspace temp fuel/ms |
| --- | ---: | ---: | ---: |
| Payment | 62,662,415 | 5,156,143.42 | 4,938,536.27 |
| Verification | 10,743,109 | 5,266,222.16 | 4,980,576.74 |
| Both | 73,405,524 | 5,171,965.41 | 4,944,644.63 |

The largest accepted step used 7,651,384 fuel. The create boundary used 24,154,643 fuel, down from the previous 95,388,535. Multiplying the larger maximum by two and rounding up to the next ten million yields the provisional **50,000,000 fuel per step**. This corresponds to **9.67 ms** at the first combined rate and **10.11 ms** at the second, or **4.8%** and **5.1%** of the 200 ms production fallback. These are empirical estimates for this mix of guest code and native validation. The four-package calibration in UG-3 will set the release budget.

## Commands and results

The following acceptance commands passed twice in the sandbox, first with the macOS default temporary directory and then with a workspace-local temporary directory. The shell supplied a disposable Cargo home, a private vet cache, and offline mode. The full deny runs used the cached crates.io index and RustSec database from the reviewer's connected checks.

```sh
make bindings
make check plugins replay repro deny vet calibrate stress bench
cargo deny --locked --offline check licenses bans sources
(cd guest && cargo deny --locked --offline check licenses bans sources)
```

- Compared binding SHA-256 values before and after both regenerations. Verified every indexed vendor file against its on-disk checksum, refreshed the seven active vendor index pins, and verified all three cargo-vet store files against their original bytes. The 12 registry package checksums in the guest inventory still match Cargo.lock.
- Formatting, Clippy with warnings denied, host tests, guest tests and CLI integration tests passed. The tests used an external directory symlink for a clean checkout and its outputs, and rejected symlinked plugin entries, closure inputs, package directories, output directories, fixture directories and fixture files. A held permit exercised cancellation and caller deadlines. An occupied Wasmtime pool exercised the host_service fallback. Log tests verified deferred delivery after an ordinary failure and suppression across an alert.
- The two paths in each reproduction test yielded identical packages. Independent SHA-256 calculations verified canonical manifest and report bytes, fixture file hashes, both fixture-set digests and both package digests. Comparing the outputs of the two temporary-directory profiles also yielded identical bytes.
- All four cargo-deny checks passed in both workspaces using the local RustSec snapshot at `074ea9a7ed619f511b5b7374c7a97e98d1e98be4` and a populated crates.io index. Host duplicate-version warnings remain. The separate offline license, ban and source commands passed. Locked, frozen cargo-vet then reported two fully audited and ten exempted. After the owner chose publisher trust, the reviewer's locked cargo-vet run reported **12 fully audited** with no exemptions.
- The release CLI ran bench, calibrate and stress for both packages. At four workers and four rounds, every report digest equaled the single-thread baseline. CI now runs release calibration and stress. The Ubuntu workflow was prepared locally.
- Independently ran release stress at 64 and 128 workers, one round per worker per package, first without additional load and then with 20 concurrent CPU busy loops. All 192 reports per package in each experiment matched its single-thread SHA-256. Every background load process was stopped and reaped after measurement.

## Spec deviations

Line references below refer to the normative UG-1 edition of upstream-gateway-abi.md.

- **Wall-clock fallback, lines 133–144.** The reviewer observed timeouts at 64–128 replay workers on a 10-core machine with 20 CPU busy loops. Steps normally taking approximately 50 µs sometimes timed out after one dispatch and returned unknown. Up to 32 workers were stable in that experiment. Offline replay, approval evidence, bench, calibration and stress now use five seconds. Production retains 200 ms. Fuel and the recorded inputs remain the primary replay controls.
- **Execution budget, lines 133–144.** The ABI calls for four simulator packages to freeze fuel and component-size limits. This milestone supplies provisional values from two. Repeat with the two JSON/RSA components and the deployed engine before freezing them.
- **Reproducible builds and dependencies, lines 196–215, and source closure, lines 216–230.** The local pilot fixes releases, compilation options, target, host policy and vendored inputs. It has no immutable release-image identifier or independently verified per-host tool binary checksums. The clean environment and source snapshot constrain Cargo inputs. A nested OS filesystem sandbox could not be installed in the test environment. The outer build worker must enforce network and filesystem isolation for native tools and build scripts. Compiler dep-info covers compiler-observed inputs and cannot attest arbitrary native system calls.
- **Third-party admission, lines 212–215.** The reviewer fetched live audits and ran all four cargo-deny checks. By the owner's decision the guest store imports only Bytecode Alliance, Google and Mozilla audits and trusts two publishers: dtolnay (itoa, proc-macro2, serde, serde_core, serde_derive, serde_json, syn, unicode-ident, zmij) and BurntSushi (memchr). wit-bindgen is covered by the Bytecode Alliance wildcard audit and quote by Google and Mozilla audits. The publisher trust entries expire on 2027-11-20 and need renewal. Narrowing trust to fewer crates would require new audits or exemptions.
- **Operations and validation, lines 96–114.** The typed v3 SDK must reject unrepresentable upstream enum values and malformed timestamp strings inside the simulator. Such data produce plugin_error. The v2 JSON boundary could carry the invalid strings through to host output_identity or output_time. All 40 recorded outcomes and business bytes are preserved.

## Connected follow-up and UG-3

The reviewer performed the connected vendor and audit refresh and full advisory checks. Keep those sources current during future release reviews.

Run the prepared Ubuntu workflow on a committed checkout. Use pluginctl verify on that checkout's committed packages. The two-path development run here used uncommitted snapshots. The clean-commit verification test used its own temporary Git repository.

UG-3 owns the immutable release builder, production DNS/IP/TLS transport, credential storage, gRPC, operation journal, encrypted exchange evidence and service deployment. Consider a persistent native code cache keyed by engine, target, configuration and package digest when deployment requires it.

## UG-3 four-package calibration and release limits

Measured on 2026-11-22 with macOS 27.2.1 arm64, `aarch64-apple-darwin`, Rust/Cargo 1.99.1, LLVM 23.1.1, wasm-tools 1.263.0 and Wasmtime 48.0.10 (Cranelift). The release pluginctl exercised release guests built with the pinned fat-LTO profile. The local packages carry `uncommitted` development provenance on top of `214a007dc2eee74183589cca59cca502febae35a`.

### Protocol, fixtures and package evidence

The new `sim-json-rsa-protocol` guest has separate trade and verification features. It signs the ordered Go JSON bytes with the role's declared private key reference. Callback verification authenticates the raw body, then checks its schema and identity. Routing reads only the untrusted order clue. Simulator wire decoding checks exact field names, nested duplicates, integer widths and trailing data. Go scalar nulls decode to their zero values. The typed ABI continues to require representable status and time values.

The Go 1.27.4 encoder and the Rust encoder test produced identical bytes for an all-fields vector using the original wireRequest definition, an i64 maximum, HTML characters, Unicode separators, quotes and control characters. The 243-byte vector's SHA-256 is `276035d4f36a4612ca09a7ab65420383229b7ede0df0915bbe67bbedf8514f37`. The two source manifests are compact canonical v3 bytes, version 0.3.0, with explicit collections and build provenance supplied at packaging. The three new workspace members use the existing registry inventory and vendor tree.

| Package | Component bytes | Component SHA-256 | Package SHA-256 |
| --- | --- | --- | --- |
| sim_form_md5 | 124,539 | 4d3c1eb92666bc7a1f2b3bbbee744160919a09f7d75ac7221ab198cf5eeadb04 | b802186e4f991737c6e930aa1d9c06b9c823906543a3c3458b45156c03e79b75 |
| sim_form_md5_verify | 94,792 | 92c010ddf91fcee86d6d2f38a49710e160913d4c4a3ce39e1fb86cbbf150844d | ba3a675141ef7c7b05052e93db37c721e1994fa5be4c3061584c0fd0a0584b78 |
| sim_json_rsa | 115,300 | 79fa78fc06a4dcef5f09ed7923b7f9058c4fc6b57234193119a9ae770772ac4e | 59de07aa5df3761383a5f4faccdaddb3d9246f190b77b249a95f2456b39f0426 |
| sim_json_rsa_verify | 93,537 | 5b19c1390c96b01835c9cacc1b733cedd9e425b9c66d72dc57bd6fb79ea825a6 | eabab0e2acbd7dfb660c844d326f384397ebebfaa41f7823356178c56bd3e3c2 |

| Package | Fixtures matched | Fixture-set SHA-256 | Regression SHA-256 |
| --- | --- | --- | --- |
| sim_form_md5 | 30/30 | 6fa220ad2cc0ca5787c6a9ad07e480e227172f715d24687ac664cf05fdd3104f | b0a29a08908ff761f3589c686c7c4c72a0d0d065e366c443eeb4c71ed6fe4257 |
| sim_form_md5_verify | 10/10 | fe1720960f3109f0dca94972b4645e6c25b0bcebed537285bc850a7cd4dcf5c0 | b785a58f4ca6307930d52b6716c3ef37caeae21a68f888a222fe8263221b91aa |
| sim_json_rsa | 30/30 | 0825720e59c8a58ec16fa62dd84fdeaf5f09de287905f269ae750b92440a50f4 | 67f3209d8344119d03cd84a316fae2981f732973fbf1a24a7e91cc86b3945006 |
| sim_json_rsa_verify | 10/10 | ea422021b85216fa141fe26337158f0d39278b9a77b64460dfe143186b58d262 | 8a7c7343de1f306421b9e6b415f2abb71efe20db156003633259b1abdd7ad916 |

For every path in the four Go fixture trees at `ed8f1779766c38cda2fb023a6f6e613d0fab3e8b`, an independent check compared the source Git blob, guest file and packaged bytes, and checked the report's individual SHA-256 against the blob. All 40 newly copied JSON/RSA fixtures matched. The 40 existing form fixtures also matched. All 80 actual Execution objects equaled their individual expected objects and replay exhausted each recording. The fixture-set column hashes the ABI length-prefixed paths and original bytes. The regression column hashes the canonical report bytes, including package identity.

### Per-operation maxima and frozen limits

Each row is the maximum single guest step across all recordings and synthetic cases in that operation and group. The accepted group includes normal terminal outcomes. The two `maximum_call` rows are the pre-dispatch `host_io_limit` group. Each group was checked against its expected Execution before its metrics were counted.

| Package | Operation | Winning case | Step | Fuel |
| --- | --- | --- | --- | --- |
| sim_form_md5 | close_payment | close_payment/maximum_accepted | 2 | 2,260,746 |
| sim_form_md5 | create_payment | create_payment/maximum_accepted | 1 | 6,081,943 |
| sim_form_md5 | create_payment | create_payment/maximum_call | 1 | 24,154,643 |
| sim_form_md5 | query_payment | query_payment/maximum_accepted | 2 | 2,260,874 |
| sim_form_md5 | query_refund | query_refund/maximum_accepted | 2 | 7,651,384 |
| sim_form_md5 | refund | refund/maximum_accepted | 2 | 7,651,384 |
| sim_form_md5 | route_callback | route_callback/maximum_accepted | 1 | 2,967,409 |
| sim_form_md5 | verify_callback | verify_callback/maximum_accepted | 1 | 4,766,255 |
| sim_form_md5_verify | query_payment | query_payment/maximum_accepted | 2 | 2,260,845 |
| sim_form_md5_verify | query_refund | query_refund/maximum_accepted | 2 | 7,651,358 |
| sim_json_rsa | close_payment | close_payment/maximum_accepted | 2 | 2,260,870 |
| sim_json_rsa | create_payment | create_payment/maximum_accepted | 1 | 4,750,034 |
| sim_json_rsa | create_payment | create_payment/maximum_call | 1 | 18,896,615 |
| sim_json_rsa | query_payment | query_payment/maximum_accepted | 2 | 2,260,998 |
| sim_json_rsa | query_refund | query_refund/maximum_accepted | 2 | 7,651,487 |
| sim_json_rsa | refund | refund/maximum_accepted | 2 | 7,651,487 |
| sim_json_rsa | route_callback | route_callback/maximum_accepted | 1 | 603,496 |
| sim_json_rsa | verify_callback | verify_callback/maximum_accepted | 1 | 681,890 |
| sim_json_rsa_verify | query_payment | query_payment/maximum_accepted | 2 | 2,260,943 |
| sim_json_rsa_verify | query_refund | query_refund/maximum_accepted | 2 | 7,651,439 |

The HTTP cases use 100-byte identifiers, the maximum positive signed 64-bit amount and one 256 KiB JSON response. The largest accepted create request has a 256 KiB body. The boundary create fills the 1 MiB Call projection and stops during the projected signing import before sending any request. Synthetic JSON callbacks use 64 KiB of body and 16 KiB of headers, including the actual base64 signature width. Their signers and signatures exist only in replay memory.

**Fuel is frozen at 50,000,000 per step.** The local high-water mark is 24,154,643. Multiplying by two gives 48,309,286 and rounding upward in units of 10,000,000 gives 50,000,000. The winning form create boundary also won UG-2. The JSON/RSA create boundary consumed 18,896,615. The highest accepted step across all four guests was 7,651,487. Production and replay use the frozen fuel with their respective 200 ms and five-second wall clocks.

**Component size is frozen at 4 MiB (4,194,304 bytes).** The largest component was the 124,539-byte form payment guest. All four fall below the 1 MiB review threshold. Recalibrate both approved hosts when the engine, target/compiler, profile, component bytes, ABI projections, limits or calibration workload changes. Use the largest single step across both hosts and both groups with the same factor and rounding. The first Linux measurement for these exact sources is pending CI. If the two-host result crosses the rounding boundary, revise the default and its regression assertion together.

### Component identity on different build hosts

Release and approval rebuilds use `x86_64-unknown-linux-gnu`. The reviewed closure includes the actual build host in its configuration. An approved macOS builder can produce development and comparison evidence. Given a committed package and a clean repository, `pluginctl verify` rebuilds the named commit on its current host and compares component bytes, manifest, package digest and fixtures. Rebuilding on the other approved triple changes the closure digest in the manifest and fails with `clean-commit rebuild differs`, even if component bytes match. Development packages fail earlier with `uncommitted package`.

Cargo 1.99.1 commit `5f94df4789f005f9a352888e8355ffc645b7ed0e` excludes the `host:` line of stable `rustc -vV` for explicit target units. Native units hash that line. Cargo then feeds the sorted dependency metadata hashes into each dependent unit's `-C metadata`. This lets the five native build scripts influence symbols in the Wasm dependency graph. The hypothesis that each Wasm unit directly hashes the complete host version string is false for this Cargo release. [Pinned Cargo version-hash code](https://github.com/rust-lang/cargo/blob/5f94df4789f005f9a352888e8355ffc645b7ed0e/src/compiler/build_runner/compilation_files.rs#L902-L916) and [dependency hash code](https://github.com/rust-lang/cargo/blob/5f94df4789f005f9a352888e8355ffc645b7ed0e/src/compiler/build_runner/compilation_files.rs#L844-L851).

An offline `cargo build -v --locked --no-default-features --release --lib --target wasm32-unknown-unknown -p sim_form_md5` on macOS emitted native build-script metadata `465aa0e432f6563c` for serde_core. The Wasm serde_core unit received `df51a9a8912ea334`, the SDK `77ea3ce5bdd73e8d`, and the final cdylib `e08aee6e44d00ea0`. The last command used `-C lto=fat -C codegen-units=1` and stripped symbols.

In a separate same-host sensitivity test, two otherwise identical builds added stable target flags `-Cmetadata=ug3_a` and `-Cmetadata=ug3_b`. Their core Wasm **code sections** measured 98,603 and 98,972 bytes (SHA-256 `1254c1beab4db44b1a47845d496c21e1fc8a903899b9d12f678daaf6bb12d624` and `eedf7e6c065988b3411c8a00c0d4ad6db17f84c75681c29240261d5963891644`). The component digests were `4d3c1eb92666bc7a1f2b3bbbee744160919a09f7d75ac7221ab198cf5eeadb04` and `a76cb51e1d71c8665ada0709dea28d14abe6c126299238d70133a7f569009796`. Release calibration of the two experimental components measured 7,651,384 and 7,650,408 fuel for the maximum accepted query_refund step. Both create boundaries consumed 24,154,643. This establishes metadata sensitivity after LTO on one machine. Attribution of the historical Linux fuel difference still requires paired evidence.

The matrix builds all four guests natively, prints the verbose metadata for the form guest, reproduces packages on two paths on each host and uploads one component/fuel manifest per host. Its comparison job reports cross-host component differences and prints the combined budget. Missing or mislabeled measurements fail the comparison. The ABI binds release identity to the approved build host, so cross-host component inequality is informational. No host-detection wrapper or metadata override participates in packaging. The release worker image and tool binary attestations remain separate release-engineering work.

### Validator and acceptance

The builder compares build-config.json with the copy embedded in pluginctl. That file is an explicit closure input and now pins Python 3.14.7. The builder checks `python3 -I --version` before invoking the embedded validator with `-I -B`, isolating it from user site packages and PYTHON* environment variables. A regression test supplies 3.14.0 and verifies rejection before validator execution. A separate build with invalid PYTHONHOME and PYTHONPATH reproduced the JSON verification package digest. CI installs the same patch release. Checkout, setup-python and both artifact actions use full commit pins and Node 24.

| Local acceptance | Result |
| --- | --- |
| `make bindings` and binding drift check | Both regenerated bindings matched the original SHA-256 and the Git tree. |
| `make check` | Formatting, Clippy with warnings denied, host/CLI/SDK tests, and each guest protocol feature passed. The CLI tests covered a disposable committed checkout and repeat replay using fresh in-memory credentials. |
| `make plugins replay` | Four packages built and all 80 recorded cases passed. |
| `make repro` | Four packages reproduced byte for byte in two independent build paths. |
| `make deny vet` | Both workspaces passed advisories, bans, licenses and sources. The host emitted duplicate-version warnings. RustSec checkout `d1fe6ac3eba823a3515e849045f36dc34543885d`. All 12 locked guest registry packages were fully audited. |
| `make calibrate stress bench` | Release calibration completed on all four packages. Four workers × four rounds produced 16 reports per package identical to each single-thread baseline. Each benchmark ran 100 samples. |
| CI workflow | actionlint 1.7.12 passed locally. The comparison script accepted complete synthetic host pairs, reported differing hashes and rejected missing evidence. Both hosted jobs await execution. |

| Package | Operation | p50 (ns) | p99 (ns) | Peak linear memory (bytes) |
| --- | --- | --- | --- | --- |
| sim_form_md5 | verify_callback | 80,083 | 120,584 | 1,179,648 |
| sim_form_md5_verify | query_payment | 118,125 | 175,458 | 1,179,648 |
| sim_json_rsa | verify_callback | 122,125 | 323,750 | 1,179,648 |
| sim_json_rsa_verify | query_payment | 1,227,958 | 2,510,584 | 1,179,648 |

## UG-3 gateway service

The host workspace contains the twelve library RPCs and the upstream contract released in protobuf v0.18.0 (commit `fd769b1`). The PostgreSQL journal fences executors, commits each request before transport, and seals the terminal response and exchange in one transaction. Immutable credential versions use instance-specific envelope encryption. Routing checks write-time credential fingerprints without opening the credential envelope. The live HTTP/1.1 transport pins the validated destination through direct TLS and CONNECT.

Phase one acceptance used Rust 1.99.1 and PostgreSQL 18.7.

- `make proto-sync` and `make proto-check` compared both files with the protobuf checkout. The embedded descriptors retained every method policy. Running `make bindings` on a temporary copy of the binding inputs produced byte-identical trade and verification bindings.
- `make check` passed formatting, Clippy, host, guest and CLI checks. The gateway passed nine database-independent tests, including canonical vectors, descriptor checks, local KMS permissions, TLS, proxy targeting, limits, deadlines and cancellation. The host passed fifteen unit tests.
- `make integration` passed thirteen tests in independent temporary schemas. The tests covered original-key response bytes, both revocation orders, package publication, pre-dispatch fencing, an in-flight fenced sender, a lost dispatch acknowledgement, cancellation, credential binding, routing without credential decryption, quarantined echoes and ciphertext integrity. All seven trade operations ran with the real component. The verification package ran with its independent role and credential reference. The test database contained zero temporary gateway schemas after the run.
- `make plugins replay` passed all 40 cases. The development report hashes were `20af2184deb4aab0491acebca13cf292d20501062c2182657b56205822ee8a59` and `56324b8eea6982cbc8f51c8157fa0464f5511b25462415a1cbaa5d9a9fcea679`. Replaying the original clean-source packages also reproduced both original report files byte for byte. Their hashes were `b86859d4cb5b655bf613ee9be14469d34d78a9eccacbd56bda3aef534ab97f28` and `aba414ab86a7996ca885aa566e1ce71ae9b837d99e01fc32d51e1762c4129af6`.
- `make repro` reproduced both packages in independent directories. `make deny` passed advisories, bans, licenses and sources in both workspaces. The host reported duplicate-version warnings. `make vet` reported 12 fully audited guest dependencies.
- `make bench calibrate stress` passed. Release operation p99 was 84,333 ns for verification of a callback and 170,708 ns for a payment query. The recorded aggregate fuel totals were 62,662,415 and 10,743,109. Sixteen concurrent reports per package matched their respective serial baselines.

### Phase two service boundary

The binary uses the vendored descriptor extension to authorize each method before decoding its body. TLS 1.3 validates the chain, the sole SPIFFE URI and the instance's single peer during the handshake. The connected stream carries the verified name. Every inbound message passes recursive wire validation before prost can discard a tag. The server uses the 16 MiB limit for requests and responses.

Migration 002 adds database-clock operation creation, completion, dispatch-marker and response-receipt times. Existing events with unknown times retain NULL. An attempt with no captured response has no receipt time. The evidence encoding and its digest exclude all four timestamps. During duplicate waits the database query takes no operation row lock. A released operation still requires a transactional claim.

The executor heartbeat and fence threshold are configurable. A retryable storage failure uses exponential backoff, starting at 25 ms and capped at 500 ms, within a ten-second budget per retryable journal step. Each attempt's receipt is reused on retry. An ambiguous dispatch authorization still sends zero requests. A terminal commit with uncertain acknowledgement can recover the stored immutable response. Callback credential fingerprints cover public keys as well as secrets, so a reflected public key can quarantine an exchange.

Local phase two acceptance ran on Apple Silicon with Rust 1.99.1 and PostgreSQL 18.7.

- `make bindings` preserved both generated files byte for byte. `make proto-check` also matched the designated protobuf checkout. `make check` passed formatting, Clippy, host, SDK, guest and CLI checks, including 10 database-independent gateway tests and 15 host tests.
- `make plugins replay repro deny vet` passed. All 80 recordings succeeded, all four packages reproduced byte for byte across build directories, and both workspaces passed all four deny checks. The guest vet store reported 12 fully audited packages. Local vet used a writable temporary cache.
- `make integration` passed 14 database service tests and 13 release-binary end-to-end tests. The final schema count was zero. Both roles completed their allowed paths with independent stored credentials. Loopback simulators verified each live signed request. Tests covered rejected handshakes, assertion and method policy ordering, malformed nested fields, the 16 MiB boundary, isolated storage, idempotency conflicts, revocation, evidence retrieval and credential echo quarantine.
- The pre-dispatch SIGKILL test held the attempt insertion behind a database lock. Upstream count was zero at process death and one after the owner's retry. The completed response recorded one request and one response. The post-dispatch test withheld the upstream response after receiving the first complete request. Recovery returned UNKNOWN with `dispatch_interrupted`, one request and zero responses. The upstream count stayed at one across restart and repeated retrieval. Both tests used the ordinary gateway binary.
- SIGTERM closed the listener and allowed an active request to commit its successful terminal. An external fence during a separate live request produced a durable interrupted terminal before the binary exited unsuccessfully. Across two scheduled TLS reloads, a partial bundle retained the previous material. Valid replacement of the CA, certificate and key admitted the new client, rejected new handshakes from the old CA, and kept the established connection usable.
- `make calibrate stress bench` passed for all four packages. The peak single-step fuel was 24,154,643. Each package produced 16 reports matching its serial digest. The 100-iteration offline operation p99 values were 0.436 ms and 0.573 ms for form trade and verification, and 0.517 ms and 4.463 ms for JSON trade and verification, respectively.

The following release measurements each cover one 64 KiB callback from the gRPC client through terminal persistence and back. The signed payload and its credentials were generated in memory.

| Package | RouteCallback | VerifyCallback |
| --- | ---: | ---: |
| sim_form_md5 | 8.209 ms | 9.168 ms |
| sim_json_rsa | 9.107 ms | 10.752 ms |

All four observations were below the 50 ms review threshold. The fingerprint implementation was retained.

The current contract defines enums only in response trees. A real enum descriptor rejected an unknown category. Submitting those same bytes over gRPC exercised wire-type rejection at the request boundary. Production startup still requires a production KMS adapter. The PostgreSQL 18 integration workflow passed actionlint locally. Hosted CI and deployment verification remain outstanding.

## UG-3 reviewer verification

On 2026-11-22 the reviewer reran the full acceptance suite on the merged working tree, on Apple Silicon with PostgreSQL 18.7:

- `make bindings` regenerated both bindings without drift. `make proto-check` matched both vendored files byte for byte against the `ug3-upstream-contract` branch based on protobuf v0.16.0.
- `make check plugins replay repro deny vet` passed. Replay passed 30, 10, 30 and 10 cases. All four packages reproduced byte for byte in two paths. Both workspaces passed all four cargo-deny checks. cargo vet reported 12 fully audited guest packages.
- `make integration` passed 14 database tests and 13 binary end-to-end tests, including both SIGKILL cases.
- `make calibrate stress bench` passed. The maximum step remained 24,154,643 fuel. Each package produced 16 identical stress reports.

At B0, `proto/source.json` recorded the released protobuf tag v0.17.0 (commit `8442a37`). For B0, `make proto-sync` preserved both files byte for byte, and `make proto-check` passed locally and against the tag. Temporary copies rejected invalid versions, a one-byte change and a missing tag. Both bindings regenerated without drift, and `make check` passed. In UG-4, payment and reconciliation ran the full stage 2 demo through a trade and a verification instance on the local mTLS stack. Hosted CI, including the two-host component comparison and the PostgreSQL job, has not run yet.

## UG-7 EPay V1 callbacks

The host accepts a callback without Content-Type when its manifest allows GET, the request method is GET and the body is empty. An explicit media type must match the manifest. Both callback operations retain their method, query, size, header and secret checks.

For EPay replay, a marked callback with an empty body, nonempty query and absent Content-Type uses the manifest's single shared secret. The re-signer decodes form bytes, rejects malformed escapes, empty keys and duplicates, and requires a sign field. It omits sign, sign_type and empty values, joins the remaining decoded fields in bytewise key order and appends the key directly before computing lowercase MD5. Only the signature value changes on the wire. The output scanner also protects the regenerated signature. Calibration exercises the 16 KiB query limit with both callback operations.

The recorder uses the authenticated test control endpoint on an explicit IPv4 or IPv6 loopback socket. Each HTTP/1.1 request uses a fresh connection with five-second timeouts and a 1 MiB response limit. Control credentials stay in memory. The recorder independently signs a simulator purchase, checks the payment URL's origin, acknowledges the raw notification, and runs the component with the simulator key to obtain its expected execution. It scans the full fixture set for credentials and signatures, including their hex and Base64 encodings and the decoded wire data. It publishes the JSON files to an empty or new directory after strict fixture decoding and offline replay with ephemeral keys.

In UG-7, EPay V1 0.1.0 declared route_callback and verify_callback. Payment creation depended on adding the buyer IP to WIT. An EPay urlscheme has no mapping to the URL instruction.

The trial and source fixture sets each passed all five cases on Apple Silicon. Both success cases completed. Malformed routing and invalid-signature verification returned `not_sent/plugin_error`. The signed amount mismatch returned `not_sent/amount_mismatch`. Every case used one host step and zero exchanges. Both simulator processes were stopped after capture.

| Local artifact | Value |
| --- | --- |
| EPay component size | 117,826 bytes |
| Component SHA-256 | `888e18769f2798bc593c4d76a2e63fcbaf47fa1f32c7cb734d498d6cfcde00ea` |
| Trial fixture set SHA-256 | `7fb3f6d375e1f3a6dab83291f0f105210fbe4a387648396fcbec948a705da1d7` |
| Source fixture set SHA-256 | `5dc6104d9636750fbb684ddbe5e403c107c220060486ecf7d110f976723b1ef1` |

- `make bindings` on a temporary copy of the pinned inputs reproduced both SDK files byte for byte. Both workspaces passed `cargo fmt --all -- --check` and the host workspace passed `cargo clippy --locked --workspace --all-targets -- -D warnings`.
- Guest Clippy passed for epay_v1 and the SDK on wasm32-unknown-unknown and for all native epay_v1 targets. All 16 epay_v1 unit tests passed, including the payment creation tests. Python hashlib independently produced the fixed query signature used by both Rust implementations.
- Replaying the four original packaged components with the updated host reproduced all four saved report files byte for byte (80 cases).
- `cargo test --locked -p upstream-host -p pluginctl` passed 17 host tests, seven CLI unit tests and four CLI integration tests. The listener test delivered an unrelated order and then the selected order using fragmented writes. The first trial encountered an intermittent callback read failure. The final listener explicitly sets accepted sockets to blocking mode before its bounded reads.
- `make check` passed the contract digest check, workspace checks and guest checks. The ordinary workspace test command skipped its 27 explicitly ignored gateway integration tests.
- `make plugins replay repro` built all five packages, passed all 85 cases and reproduced the complete packages byte for byte in two independent source directories. For the four rebuilt simulator packages, the reports differed from the prior files only in package SHA-256. Their build manifests carried the updated source-tree digest, and their case arrays were identical. The EPay replay report SHA-256 was `15f2143f41294c11d1ec50e901a0c3bfdf56391af654554c76a4b5fbe562782a`.
- `make deny vet` ran offline with the cached advisory database, `cargo deny --locked --offline` and `cargo vet --locked --frozen` with a temporary cache. Both workspaces passed advisories, bans, licenses and sources. The host reported duplicate-version warnings. Guest vet reported 12 fully audited packages.
- `make bench calibrate stress` passed for all five packages. In this local 100-iteration release run, EPay verification took 197,792 ns at p50 and 357,916 ns at p99 with 1,179,648 peak guest bytes. The highest EPay calibration step used 835,791 fuel on the maximum accepted verification query. Each package produced 16 concurrent reports identical to its serial baseline.

## UG-6 buyer IP and device

The gateway vendors protobuf v0.18.0 (`fd769b1`). Compared with v0.17.0, only the two optional fields and their comments in CreatePaymentInput changed. The authorization policy is byte-identical. WIT adds client-ip and device after instruction. The package stays at kaivo:upstream@3.0.0 because v3 has not entered production. Both worlds export the types interface. All five previous components were tested with the new host and rejected with `component does not match declared WIT world`.

The gateway and host share the buyer-field validators. A present buyer IP must round-trip byte for byte through the standard IP parser and formatter. IPv4-mapped IPv6, ports and zone identifiers are invalid. A present device contains 1–32 lowercase ASCII letters, digits or underscores. Absent fields are omitted from host JSON. The WIT call preserves both options. Validation errors contain fixed codes. The host screens buffered guest log messages and fields for buyer metadata before forwarding them. Alert codes and numeric execution metrics carry no input values.

The canonical CreatePayment request appends field 7 and then field 8. Each absent field contributes one zero byte. Each present field contributes one byte of value 1 followed by the big-endian u32 byte length and UTF-8 bytes. Even with both absent, the new encoding adds two zero bytes. Retrying a pre-upgrade order under its existing idempotency key can therefore conflict with its stored request digest. Exchange evidence includes that digest and the journal's actual HTTP request. An independent Python encoder produced the SHA-256 vector `e1c772272dfcc13838f85da9d19fcfc8ffb1b17d2c53b5a7ec1a7796dba579b1` for the two-field example in `create_buyer_fields_validate_and_bind_the_request_digest`.

EPay V1 0.1.0 requires client_ip to sign and dispatch a mapi purchase and sends device when present. The recorded success response supplies a payment URL and the plugin reports pending. EPay returns no amount in this response, so the payment output echoes the input amount. Admission requires success, rejected, signature_error and timeout for create_payment. Supplied amount_mismatch cases still undergo expectation checks and replay. Output amount checks still apply to every plugin.

The recorder installs each order's test scenario, executes the real component with the simulator key and records the exchange. It captures the four creates before the five callback cases. Its mapi transport accepts a form POST to the selected HTTP loopback socket, opens a fresh connection, sends Connection: close, and reads at most 1 MiB of response body within a two-second deadline. The signature-error case changes only the outgoing form signature to 32 zeroes. The captured request uses replay's signature marker. A three-second simulator delay produces a timeout exchange. The pre-publication scan covers the simulator token, key, generated request and callback signatures, headers, and decoded wire bodies. Strict decoding and replay with ephemeral keys run before publication.

| Operation | Scenario | Category | Host error | Upstream code |
| --- | --- | --- | --- | --- |
| create_payment | success | completed (pending, URL) | — | — |
| create_payment | rejected | rejected | — | epay_code_-1 |
| create_payment | signature_error | rejected | — | epay_code_-1 |
| create_payment | timeout | unknown | transport_error | — |
| route_callback | success | completed | — | — |
| route_callback | malformed | not_sent | plugin_error | — |
| verify_callback | success | completed | — | — |
| verify_callback | signature_error | not_sent | plugin_error | — |
| verify_callback | amount_mismatch | not_sent | amount_mismatch | — |

The final temporary capture and installed source set matched byte for byte. Both simulator runs stopped after capture. The four simulator fixture directories have no changes. The three relaxations tracked under A136, EPay order queries and refunds, and epay_v1_verify remain open.

| Package | Component bytes | Component SHA-256 | Fixture-set SHA-256 |
| --- | ---: | --- | --- |
| epay_v1 | 129,546 | `e87ebb57f612a26ff6547ec9ed1809f393042bcce94033c6bdff5a0b4c842cc5` | `a5002eaaf1312ce942acacbc7c1b58d8454a2d137902676164ca0241bd9c54d0` |
| sim_form_md5 | 124,760 | `4576b180aee36d2a6d0e68602dbaf7d3901bfc79c28217c3af620d80ddd4d6a9` | `6fa220ad2cc0ca5787c6a9ad07e480e227172f715d24687ac664cf05fdd3104f` |
| sim_form_md5_verify | 94,830 | `32ff97d5f420bfdb65da48b1f491c3972ba54f6a2569e2dc763f60d6dd795513` | `fe1720960f3109f0dca94972b4645e6c25b0bcebed537285bc850a7cd4dcf5c0` |
| sim_json_rsa | 115,515 | `65319b01b15532c9f38a24cb58e8172c8d380222f7c15cee8eeb8d9ecb064a9b` | `0825720e59c8a58ec16fa62dd84fdeaf5f09de287905f269ae750b92440a50f4` |
| sim_json_rsa_verify | 93,575 | `2faeb40d9c46ca8fe3234b33a08159824a7aeb455ea61cdd836e61b1205901db` | `ea422021b85216fa141fe26337158f0d39278b9a77b64460dfe143186b58d262` |

- `make proto-sync` and `make proto-check` passed against the local v0.18.0 tag. The digest-only check also passed. Repeating `make bindings` reproduced both updated SDK source files byte for byte.
- `make check` passed both workspaces' checks, including 11 database-independent gateway tests, 19 host tests, 11 CLI unit tests, four CLI integration tests and 16 EPay protocol tests. The gateway digest tests compare six presence/value combinations against independently computed SHA-256 vectors.
- `make plugins replay` built all five components and passed 89 cases. The four simulator packages' 80 case records matched their previous reports exactly. The installed EPay fixture-set hash matched the final temporary recording. Its replay report SHA-256 was `1584aaf509bf43f8aafab9bfc5e836ebe779022d8218ae7d0490a8836d18b28b`.
- The first EPay calibration of the 1 MiB call exhausted the guest fuel budget while scanning the callback URL. A byte search for the ASCII query and fragment delimiters preserved URL validation and let the final component reach the expected pre-dispatch `host_io_limit`. The accepted synthetic EPay create has a 39-byte canonical IPv6 address, a 32-byte device and a 256 KiB request and response. All nine recordings were repeated with this component.
- `make integration` stopped at the environment check with `integration requires AIPAY_TEST_DATABASE_URL`. The 14 PostgreSQL tests and 13 release-binary tests remain unverified in this run.
- `make repro` reproduced all five complete packages byte for byte across two independent source and build paths. Offline `make deny` passed advisories, bans, licenses and sources in both workspaces, with duplicate-version warnings in the host workspace. Frozen `make vet` reported 12 fully audited guest packages.
- `make bench calibrate stress` passed for all five packages on aarch64-apple-darwin. The EPay verify_callback benchmark recorded 102,958 ns at p50 and 140,041 ns at p99 over 100 iterations, with 1,179,648 peak guest bytes. EPay's highest single step used 12,621,226 fuel on the pre-dispatch create boundary. The highest across all packages was 24,152,683 for sim_form_md5. Each package produced 16 concurrent reports identical to its serial baseline.

## v0.3.0 (UG-6) declared secret fields and query-only verification

A manifest declaring `secret_fields` must supply at least one of `query` or `form` and declare a shared secret. Each supplied array contains 1–16 distinct, case-sensitive names of 1–64 ASCII letters, digits, underscores, hyphens or dots. Omitting the object preserves the canonical manifest bytes used in the package digest.

The host validates the guest's request and exact egress domain before it resolves placeholders for transport. Without `secret_fields`, it checks the URL and body for the literal `{{secret:` prefix and rejects it with `secret_placeholder`. It forwards query and form bytes unchanged, including repeated keys and malformed percent escapes.

With `secret_fields`, the host decodes query pairs and form pairs separately. Form bodies require exactly one Content-Type value with base media type `application/x-www-form-urlencoded`. A repeated declared name in the same location, an undecodable pair, a misplaced placeholder or ambiguous braces in a declared value fails with `secret_placeholder`. Undeclared field names may repeat. An allowed field accepts a whole decoded `{{secret:NAME}}` value referencing a declared shared credential. Substitution copies the original bytes around each value and uses the SDK encoder for the credential bytes. Header and field substitutions share the control-byte policy, including the horizontal tab exception. The expanded URL fits the gateway transport's 65,534-byte URI limit and the expanded body fits 256 KiB.

Production requires HTTPS. The host rejects query or form substitution over HTTP with `https_required` before expansion unless HTTP field substitution is explicitly enabled. The development gateway enables it only with `allow_loopback_http` and sends cleartext requests only when every resolved address is loopback. Offline replay and the loopback recorder enable the exception with test credentials.

Dispatch authorization, attempt evidence and fixture capture receive the original request template. Only the trusted transport receives the expanded request. Replay expands the recorded template with the current test credentials before comparison. For exchanges with field substitution, the recorder and replay mask a separate form signature in place. This preserves surrounding wire bytes and also permits the declared credential field itself to be named `sign`. Existing recordings retain their signature projection. Before publishing fixtures, the recorder scans decoded request URL fields as well as decoded wire bodies. Response scanning covers raw header names, header values and body bytes, including the encoded credential sent on the wire. When a response leaks a credential for a manifest declaring secret fields, the host stops with `secret_leak` and retains only its status in the quarantined response receipt. This prevents an echoed request from entering the evidence.

Inspection of gateway egress, its service and journal callers, and the server event sink found no complete outbound URL or request body in logs, metrics or public errors. There were no gateway log or error message changes. The replay diagnostic for an invalid recorded template now reads `invalid recorded request template` and carries no request data.

For an approved upstream that cannot issue independent read-only credentials, the verification instance can seal the same merchant key as the trading instance and declare only `query_payment`. The owner approves this credential arrangement. The gateway enforces the manifest, role and egress policy. A verifier can also declare both query operations in either order. Replay requires scenarios for the declared capabilities, and an undeclared entry returns `unsupported_operation` before the first step.

The requirement to declare at least one group matches payment commit `cbe32ce`. Remaining integration work includes EPay V1 order queries and refunds, the epay_v1_verify component, and acceptance of `secret_fields` by the reconciliation manifest parser.

Verification on aarch64-apple-darwin with Rust 1.99.1:

- `make bindings` reproduced both checked-in SDK bindings byte for byte.
- `make check` passed workspace formatting, Clippy, contract digests, host and guest tests. The host passed 26 tests, the gateway passed 13 database-independent tests, and pluginctl passed 12 unit and four integration tests. Coverage includes empty declarations, raw and encoded placeholders, malformed escapes and repeated fields in both query and form data. A loopback transport test observed the original repeated query and `%zz` on the wire. Gateway tests covered the field substitution switch in production and both development settings, as well as the resolved-address policy for HTTP and HTTPS. The query-payment-only verifier passed all five required scenarios and rejected query_refund with zero steps and zero requests.
- The recorder's loopback test observed expanded bytes on the socket and placeholders in the captured query and body. Tests rejected fixture publication for encoded credentials in either position. Replay matched a signed form with a wire body exactly 256 KiB, detected non-secret byte changes, and preserved a placeholder in a field named `sign`.
- The 14 PostgreSQL tests and 13 release-binary tests are outside `make check`. The earlier `make integration` attempt stopped at the environment check for `AIPAY_TEST_DATABASE_URL`. This review used offline fixtures and local test sockets.
- `make plugins replay repro` rebuilt all five packages and passed all 89 cases. For each simulator, the trade and verification reports covered 30 and 10 cases respectively. EPay V1 covered nine. A direct `cmp` against the five reports saved before these review changes found all five byte-identical. The independent two-path build also reproduced all five packages byte for byte.
- Offline `make deny vet` passed advisories, bans, licenses and sources in both workspaces. The host workspace reported duplicate-version warnings. Frozen guest vet reported 12 fully audited packages.
- `make bench calibrate stress` passed for all five packages. Across 100 release iterations, EPay verify_callback took 314,292 ns at p50 and 5,770,292 ns at p99. A standalone repeat measured 77,917 ns at p50 and 112,459 ns at p99. Both runs used 1,179,648 peak guest bytes. EPay peaked at 12,621,226 fuel in the create_payment boundary case. The highest single step overall was 24,152,683 fuel for sim_form_md5. For each package, four workers ran four replays apiece. All 16 reports matched the serial baseline.

## UG-6 EPay V1 order query and verifier

The trading component `epay_v1` 0.2.0 and the query-only `epay_v1_verify` 0.1.0 share `epay-v1-protocol`. Both issue a bodyless GET to `api.php` with `act=order`, the configured PID, the merchant order ID and a form-encoded merchant key placeholder. Both manifests declare the query field `key`. The host expands its value only for transport. The verifier requires just `gateway` and `pid`. Under A136 ③, the verification instance separately seals the trading instance's merchant key. The owner must approve this credential arrangement.

After HTTP 200, the plugin parses the JSON object, accepting a UTF-8 BOM, surrounding whitespace and PHP-style escapes. An integer or decimal-string code other than 1 yields an upstream rejection. For success, the plugin checks the PID and merchant order ID and requires a nonempty upstream trade number. It converts the response's yuan string to integer CNY minor units. The host compares this amount with the input. Status 0 yields pending and 1 yields paid. For paid orders, a present, nonempty `endtime` must be a valid civil date and time to the second. The plugin interprets it as Asia/Shanghai at fixed UTC+8 and reports UTC. Missing, null and empty paid times are omitted. Malformed identity, amount, status or time yields an unknown outcome. Query responses carry no payment instruction or expiry.

Refunds are outside the initial EPay V1 release. The upstream provides neither a refund query nor a close-payment interface. UG-8 still needs the manual refund procedure. Payment owns the outstanding decision on handling EPay orders when the upstream cannot close them.

Both sets below were recorded in temporary directories against one local test simulator. For queries, the recorder created and paid the setup orders directly through the simulator and skipped creation for the missing-order case. Each role used its corresponding host. The invalid-key case changed only the outgoing encoded key value to equally many zeroes. All query recordings retained the placeholder. Independent inspection confirmed the simulator's distinct missing-order and invalid-key responses, the 123.46 CNY mismatch, and the UTC conversion for both paid results. The 3,000 ms simulator fault exceeded the two-second transport deadline. The recorder checked all fixtures for protected values and expanded URLs before publication and replayed them with fresh credentials. The installed files matched the temporary sets byte for byte. The simulator was stopped.

| Operation | Scenario | Trading | Verification | Host error | Upstream code |
| --- | --- | --- | --- | --- | --- |
| create_payment | success | completed (pending, URL) | — | — | — |
| create_payment | rejected | rejected | — | — | epay_code_-1 |
| create_payment | signature_error | rejected | — | — | epay_code_-1 |
| create_payment | timeout | unknown | — | transport_error | — |
| query_payment | success | completed (paid, paid_at) | completed (paid, paid_at) | — | — |
| query_payment | rejected | rejected | rejected | — | epay_code_-1 |
| query_payment | signature_error | rejected | rejected | — | epay_code_-1 |
| query_payment | timeout | unknown | unknown | transport_error | — |
| query_payment | amount_mismatch | unknown | unknown | amount_mismatch | — |
| route_callback | success | completed | — | — | — |
| route_callback | malformed | not_sent | — | plugin_error | — |
| verify_callback | success | completed | — | — | — |
| verify_callback | signature_error | not_sent | — | plugin_error | — |
| verify_callback | amount_mismatch | not_sent | — | amount_mismatch | — |

All nine pre-existing cases matched `7747c9a` in category, host error, upstream code and counts of steps, requests and responses.

On aarch64-apple-darwin with Rust 1.99.1, two independent checkout and build paths reproduced all six complete packages byte for byte. The table gives the component file size and digest, and the package-format digest over fixture paths and bytes.

| Component | Bytes | Component SHA-256 | Fixture-set SHA-256 |
| --- | ---: | --- | --- |
| epay_v1 | 139,838 | `52b0848cf7f1594a4feec352fd45b4c170bac60bbe983a108960aa4b9a3f853d` | `15a2251f71df8a3317acaf3d849eb142cdde34d1851b947aacd798d370d02250` |
| epay_v1_verify | 108,715 | `7a6741b4607ae05b7a5205c7c6c547fab306d1d55584d275e1b39071815843e4` | `1c5ec88b43c2326d816305e610ec8ba3e00ddadb7ff459f1d4495edf54e3fa91` |
| sim_form_md5 | 124,760 | `4576b180aee36d2a6d0e68602dbaf7d3901bfc79c28217c3af620d80ddd4d6a9` | `6fa220ad2cc0ca5787c6a9ad07e480e227172f715d24687ac664cf05fdd3104f` |
| sim_form_md5_verify | 94,830 | `32ff97d5f420bfdb65da48b1f491c3972ba54f6a2569e2dc763f60d6dd795513` | `fe1720960f3109f0dca94972b4645e6c25b0bcebed537285bc850a7cd4dcf5c0` |
| sim_json_rsa | 115,515 | `65319b01b15532c9f38a24cb58e8172c8d380222f7c15cee8eeb8d9ecb064a9b` | `0825720e59c8a58ec16fa62dd84fdeaf5f09de287905f269ae750b92440a50f4` |
| sim_json_rsa_verify | 93,575 | `2faeb40d9c46ca8fe3234b33a08159824a7aeb455ea61cdd836e61b1205901db` | `ea422021b85216fa141fe26337158f0d39278b9a77b64460dfe143186b58d262` |

- `make bindings` reproduced the checked-in SDK bindings. The SDK diff was empty.
- `make check` passed contract checks, formatting, Clippy and tests. EPay passed 22 tests with the trade feature (16 original and six query tests) and six query tests with verification. The host passed 26 tests, the gateway passed 13 database-independent tests, and pluginctl passed 13 unit and four integration tests. A recorder test observed the expanded GET and its corrupted variant on a loopback socket and checked their saved templates.
- `make plugins replay repro` built six components, replayed all 99 cases and reproduced the packages. All 80 case records from the four simulator packages matched the reports saved before the change.
- `make deny` passed advisories, bans, licenses and sources for both workspaces, with duplicate-version warnings in the host workspace. The aggregate make command stopped at `vet` because the sandbox denied the default cache lock. Rerunning `make vet` with a writable temporary cache and the same locked audits passed with 12 fully audited packages.
- `make integration` stopped at its environment check for `AIPAY_TEST_DATABASE_URL`. The 14 PostgreSQL tests and 13 release-binary tests remain unverified in this run.
- `make bench calibrate stress` passed for all six packages. Over 100 release iterations, EPay trading's verify_callback measured 125,458 ns at p50 and 246,833 ns at p99. The verifier's query_payment measured 173,500 ns at p50 and 285,458 ns at p99. Both used 1,179,648 peak guest bytes. The EPay query calibration exercised a 100-byte order ID, the maximum signed 64-bit minor-unit amount and a 256 KiB response, reaching 7,550,518 fuel for trading and 7,549,297 for verification. Each package's 16 concurrent replay reports matched its serial baseline.

## v0.4.0 (A140) EPay V1 timeout-inferred closure

The trading plugin `epay_v1` moves from 0.2.0 to 0.3.0 and the query-only verifier `epay_v1_verify` from 0.1.0 to 0.2.0. Both manifests require the string `unpaid_timeout_seconds`. Add it to each existing trading channel and verification account before activating the new packages. The shared parser accepts ASCII decimal integers from 1 through 2592000 seconds (30 days), without signs, whitespace or leading zeroes. An invalid value fails configuration validation before dispatch.

Both roles validate the EPay response code, identity and amount as before. For numeric status 0 they interpret `addtime` as Shanghai civil time to the second (`YYYY-MM-DD HH:MM:SS`, UTC+08:00). A missing, null or invalid value, or a value more than 300 seconds ahead of the host clock, leaves the payment pending. A future timestamp within the tolerance also stays pending until its full timeout elapses. At or after `addtime + unpaid_timeout_seconds`, the result is completed with payment status `closed`, no `paid_at` and completion code `timeout_inferred_close`. Status 1 continues to report paid under the existing `endtime` rules. Other statuses yield `response_status` in the guest.

The code denotes a local inference. EPay continues to report unpaid and provides no confirmation of upstream closure. The exchange retains the raw response, including status 0 and `addtime`. The approved channel or verification configuration supplies the threshold. The gateway carries the completion code in `ExecutionResult.upstream_code` and the canonical evidence. After committing a new successful query with this code and a closed payment, the gateway emits the fixed event `gateway completion timeout_inferred_close`. Log-based metrics can count this reason separately from ordinary closure, paid results and transport timeouts.

### Recorded EPay cases

Both roles were recorded against a test simulator bound to IPv4 loopback, with an in-memory control token. Each `unpaid_closed` case created an order, left it unpaid, waited two seconds and queried it with the recorded threshold `"1"`. Relative to the raw Shanghai creation time, the recorded host clocks were 2.192179 seconds later for trading and 2.073358 seconds later for verification. The other 19 cases were re-recorded with `"2400"` (the 10-minute instruction lifetime plus the 30-minute late-payment window). Their categories, codes and step, request and response counts matched the preceding release. All 21 installed fixtures matched the recorder output byte for byte. The simulator was stopped after recording.

Replay accepts `query_payment/unpaid_closed` as an optional scenario because the policy is specific to upstreams that infer unpaid closure. It requires a response, a completed closed payment without a paid time, and the inference code. The two columns below cover 15 trading and six verification cases. Codes are present only where shown.

| Operation | Scenario | Trading | Verification | Host error | Result code |
| --- | --- | --- | --- | --- | --- |
| create_payment | success | completed (pending, URL) | — | — | — |
| create_payment | rejected | rejected | — | — | epay_code_-1 |
| create_payment | signature_error | rejected | — | — | epay_code_-1 |
| create_payment | timeout | unknown | — | transport_error | — |
| query_payment | success | completed (paid) | completed (paid) | — | — |
| query_payment | unpaid_closed | completed (closed) | completed (closed) | — | timeout_inferred_close |
| query_payment | rejected | rejected | rejected | — | epay_code_-1 |
| query_payment | signature_error | rejected | rejected | — | epay_code_-1 |
| query_payment | timeout | unknown | unknown | transport_error | — |
| query_payment | amount_mismatch | unknown | unknown | amount_mismatch | — |
| route_callback | success | completed | — | — | — |
| route_callback | malformed | not_sent | — | plugin_error | — |
| verify_callback | success | completed | — | — | — |
| verify_callback | signature_error | not_sent | — | plugin_error | — |
| verify_callback | amount_mismatch | not_sent | — | amount_mismatch | — |

### Owner follow-up

Payment still owns scheduling queries, skipping an unsupported `close_payment` operation and registering a system cancellation intent against the current hold and version. The owner must approve the per-channel threshold and enforce a lower bound of the instruction lifetime plus the late-payment window. Payment uses the configured hard upper bound for that window and reconciliation checks the actual window. Reconciliation still requires two observations separated by at least the late-payment window before authorizing cancellation. A payment received after cancellation follows UG-8 for manual seller refund and platform review.

### Components and fixture digests

Measured on aarch64-apple-darwin with Rust 1.99.1. The fixture digest covers length-prefixed package-relative paths and file bytes in package order.

| Component | Bytes | Component SHA-256 | Fixture-set SHA-256 |
| --- | ---: | --- | --- |
| epay_v1 | 140,265 | `f76b82e3879bb17836948119847c8aca4cead1aec72a261ab3a149cff8ca1853` | `0e4140f90ed8d2e8531a8fb3c72eed4543e18ea83cd4714fef904e2f70e0e2db` |
| epay_v1_verify | 109,205 | `6fb367138f1e0f03a3896ede2f1022dffe9bb7861bcaf67bb75582d1613679d7` | `e31b807c72512335a99e845f2772be733aa9df841587117ec35cd730a1ab7882` |
| sim_form_md5 | 124,760 | `4576b180aee36d2a6d0e68602dbaf7d3901bfc79c28217c3af620d80ddd4d6a9` | `6fa220ad2cc0ca5787c6a9ad07e480e227172f715d24687ac664cf05fdd3104f` |
| sim_form_md5_verify | 94,830 | `32ff97d5f420bfdb65da48b1f491c3972ba54f6a2569e2dc763f60d6dd795513` | `fe1720960f3109f0dca94972b4645e6c25b0bcebed537285bc850a7cd4dcf5c0` |
| sim_json_rsa | 115,515 | `65319b01b15532c9f38a24cb58e8172c8d380222f7c15cee8eeb8d9ecb064a9b` | `0825720e59c8a58ec16fa62dd84fdeaf5f09de287905f269ae750b92440a50f4` |
| sim_json_rsa_verify | 93,575 | `2faeb40d9c46ca8fe3234b33a08159824a7aeb455ea61cdd836e61b1205901db` | `ea422021b85216fa141fe26337158f0d39278b9a77b64460dfe143186b58d262` |

### Verification

- `make bindings` regenerated both SDK bindings. `git diff --exit-code -- guest/sdk/src` passed.
- `make check` passed the pinned contract digest check, formatting, Clippy and tests. The EPay protocol passed 25 tests with the trade feature and nine with verification. Tests cover the second before, at and after expiry, invalid and future timestamps, paid precedence and invalid configuration before dispatch. The host passed 27 tests, the gateway passed 14 database-independent tests, and pluginctl passed 13 unit and four integration tests. The new host test rejects incorrect optional-scenario expectations. The gateway test checks projection of the recorded completion code and distinguishes inferred closure from an ordinary closure or a paid result.
- `make plugins replay repro` built all six components, passed all 101 replays (21 EPay and 80 simulator cases), and reproduced all six complete packages byte for byte in two independent source and build directories. The packaged fixtures matched the source fixture paths and bytes.
- The default aggregate command stopped at `deny` because the sandbox denied the advisory database lock. A separate default `make vet` also encountered a read-only cache lock. The offline `make deny vet` rerun passed advisories, bans, licenses and sources in both workspaces and reported 12 fully audited guest packages. Deny used each workspace's policy and the default cached RustSec checkout at `d1fe6ac3eba823a3515e849045f36dc34543885d`, with its lock in a temporary directory. The host reported duplicate dependency versions. Vet used `--locked --frozen` with its default cache. All runs used the default Cargo home.
- `make integration` stopped at the environment check for `AIPAY_TEST_DATABASE_URL`. The sandbox denied the shared-memory allocation needed to initialize isolated PostgreSQL 17 and 18 instances. The 14 database tests and 13 release-binary tests were skipped. The post-commit event was not exercised against a live database in this run.
- Two additional offline replay variants per role used the recorded unpaid response. With a 2400-second threshold the query returned pending with no completion code. With the one-second threshold and a mismatched input amount the host returned unknown with `amount_mismatch` and no completion result.
- `make bench calibrate stress` passed for all six components. In 100 release benchmark iterations, EPay trading's verify_callback measured 119,000 ns at p50 and 329,917 ns at p99. The verification query measured 158,000 ns at p50 and 222,000 ns at p99. Both used 1,179,648 peak guest bytes. The maximum accepted query step used 7,552,678 fuel for trading and 7,551,476 for verification. The highest single step across all packages was 24,152,683 fuel for sim_form_md5. Each component produced 16 concurrent replay reports identical to its serial baseline.

## v0.5.0 (UG-4b part 1) Kubernetes identity and staging egress

In plaintext mode each listener checks its role-specific audience and ServiceAccount namespace mapping. The token header is stripped at the RPC boundary. Health Check and Watch share the executor lifecycle with admission and shutdown. Direct egress checks the full DNS answer. A configured CONNECT proxy receives the original hostname and owns resolution and destination address checks.

- A temporary Go module ran servicekit's `verify.go` and `jwks.go` from `origin/main` at `1266cf162fc472ed466f57065bd265fb5b81ae5e`. Rust and Go agreed on 118 token/admission decisions and 70 JWKS decisions, including reason ordering, both signature algorithms, cross-instance denial and skew boundaries. With `UG4B_VECTOR_DIR` set to a temporary directory, `cargo test --locked -p upstream-gateway --lib service_token::tests` emitted synthetic vectors. The comparison ran with `GOPROXY=off go test -count=1 -v ./internal/servicetoken` in the temporary module.
- Ring verifies RSA moduli up to 8192 bits. Rust rejects an entire JWKS containing a larger modulus. A separate 8200-bit case confirmed that Go admits that set. The gateway uses the requested lowercase gRPC message `service authentication required`. Servicekit capitalizes its first letter.
- `make bindings` and `git diff --exit-code -- guest/sdk/src` passed. `make plugins replay repro` reproduced all six packages byte for byte in separate build trees. All 101 packaged fixtures matched the checked-in bytes and passed replay. `make bench calibrate stress` passed with 16 identical concurrent reports for each plugin.
- `make check` passed. The gateway passed 21 database-independent tests. The h2c wire test observed SERVING followed by NOT_SERVING and a clean Watch close during drain. The boundary tests checked the fixed rejection message, event contents, header removal and descriptor policy. Local CONNECT tests verified the hostname, default and explicit ports, and TLS server name through a proxy serving a DNS-inaccessible target.
- `cargo test --release --locked -p upstream-gateway --test edge --no-run` compiled the real-process suite, including the projected-token StoreCredentials call and the health checks on both transports. `AIPAY_TEST_DATABASE_URL` was absent, so the PostgreSQL 18 run of `make integration` is pending in CI.
- The default deny and vet runs encountered read-only cache locks. Frozen runs with the existing RustSec snapshot at `d1fe6ac3eba823a3515e849045f36dc34543885d` passed advisories, bans, licenses and sources for both workspaces and all 12 guest audits. The complete `make check plugins replay repro deny vet` retry passed with `VET_FLAGS='--locked --frozen'` and `DENY_FLAGS='--frozen --config "$$UG4B_CHECK_DIR/$$(basename "$$PWD").toml"'`. Each temporary policy retained its workspace rules and redirected the advisory lock directory.

Development packages below were built on aarch64-apple-darwin with Rust 1.99.1 and uncommitted provenance. Fixture-set digests match the v0.4.0 table above.

| Plugin | Version | Cases | Component SHA-256 | Package SHA-256 | Replay SHA-256 |
| --- | --- | ---: | --- | --- | --- |
| sim_form_md5 | 0.3.1 | 30 | `308169a050fe34660ee58c85f538f10d1369b250171476ed8e727bbecdd03db1` | `a3babb04f728b83e1e3e5d8f7117a0fad54bfdb7b717cea6798e9049c8ef75a2` | `ce10b9787d97e109927af92097edf5195c5cc8303d5d791e26dee99f50dfe92c` |
| sim_form_md5_verify | 0.3.1 | 10 | `32ff97d5f420bfdb65da48b1f491c3972ba54f6a2569e2dc763f60d6dd795513` | `3a8b1ae8d79678fb5233f2c3aef7c304f178c8fdca6612694c97d6d086173695` | `a8fd9473835e4e8a3e766515889fa5028226d79e708cf08b8ffbdb8bc9c76a6c` |
| sim_json_rsa | 0.3.1 | 30 | `65319b01b15532c9f38a24cb58e8172c8d380222f7c15cee8eeb8d9ecb064a9b` | `5cd3084d348c1343f897fc6a0e82d67bbccf8a164a28a89d6e1724381c6926e1` | `9c595c9503c566ca471a0ba0abcfe25719143c663a91f5214b66ee38ac03994f` |
| sim_json_rsa_verify | 0.3.1 | 10 | `00bd464344627cc311d08d1a010d5cbced238e0b823b47edc66d9a09f6eb5fb2` | `2157a7351b0ab752e88eeca48ab6e3f9b76cebf2997c778efb421f81172c8a82` | `8f70e8e5942c514ba39e6495dc7e03569b2b23b273039ebd3b5634be42fed3df` |
| epay_v1 | 0.3.1 | 15 | `6b758e5e1816f4c71a776aac78b4766a04f517e8027154ea04a0fb41aba4e329` | `6055deeb965b4ab2847b24b078389b8132f1e648741d2a26c0beb09085fdb61e` | `dbf8ed3590e6dc80d0e2978d17c322e51984e47f472d31aecb2c8de376e7eb7a` |
| epay_v1_verify | 0.2.1 | 6 | `70832c0133981640ee201b5b3e1cb28112ff74c417f46140da437feab0695efd` | `06c37fd970d28dc763c71ebc5a9b408d25a11e3a26c15e55639e5db82045107b` | `ce3ab5bbf0cd26aa12a227933918ce9b14c88ad2a23b38653aec348b1c2f7cfd` |

## v0.5.0 (UG-4b part 2) Cloud KMS wrapping for gateway KEKs

Production startup exchanges the projected Kubernetes JWT at STS, impersonates the configured service account, and decrypts the role's KEK with Cloud KMS. The record path uses the existing AES-GCM vault with that in-memory key. The wrapped file accepts one current KEK because sealed records carry no KEK version. The provisioning command verifies an encrypt/decrypt round trip before emitting the file.

- `make bindings` and `git diff --exit-code -- guest/sdk/src` passed with Rust 1.99.1. `make check` passed, including 28 gateway library tests and the CLI argument test. Loopback HTTPS tests used generated certificates and credentials. They checked SNI, CONNECT by hostname, form and JSON bodies, bearer headers, the CRC32C fields, the 32-byte key length and exact output bytes. Failure cases covered redirects, non-retryable errors, bounded retries, oversized responses, invalid wrapped files and credential configurations, and redacted errors and events.
- `cargo build --locked -p upstream-gateway` built the service binary. A local CONNECT proxy returned 403 to the real `wrap-kek` command and to production startup. Each made one CONNECT, exited unsuccessfully, wrote zero bytes to stdout and reported the STS step and status on stderr. Both read a credential file with more than 64 KiB of ignored metadata. Production startup rejected a multi-key file before connecting.
- An offline `go test -v ./sealing` with the servicekit sources from `origin/main` at `1266cf162fc472ed466f57065bd265fb5b81ae5e` compared the gateway's golden file with Go's `NewKeyFile` plus a newline. The bytes matched, Go parsed the file, and the version-7 trade AAD matched the HTTPS test.
- `make plugins replay repro` passed all 101 cases across six components and reproduced the six packages byte for byte. `make bench calibrate stress` completed for every component. Each produced 16 concurrent replay reports identical to its serial report.
- `make deny vet` passed offline. Deny used frozen copies of the two workspace policies with the advisory lock in a temporary directory and the cached RustSec snapshot at `c9f6c91a44dbad9d71742329e9df061279f9c4be`. Both workspaces passed advisories, bans, licenses and sources. The host reported duplicate-version warnings. Vet used `--locked --frozen` and reported 12 fully audited guest packages. The lockfile adds direct gateway references to two already locked crates.
- Google IAM permissions, cluster egress and live KMS decryption remain deployment checks. All KMS traffic in verification was local. The separate PostgreSQL and real-service integration suite requires `AIPAY_TEST_DATABASE_URL`, which was absent.

## v0.5.0 (UG-4b part 3) Database TLS, projected issuer and gateway image

Production requires a PostgreSQL CA bundle and `sslmode=require`. The ring-backed connector verifies the chain against the configured bundle and the DNS name or IP SAN against the database host. Development also supports encryption without certificate verification and plaintext. The connector reports `ChannelBinding::none()`. The Kubernetes example reads the ServiceAccount issuer once from the projected ConfigMap, independently of JWKS reloads.

- `make bindings` and `git diff --exit-code -- guest/sdk/src` passed. The gateway tests exercised the mode/CA/URL matrix and PostgreSQL SSLRequest on loopback with generated CAs. TLS 1.2 and TLS 1.3 both accepted matching DNS and IP SANs. They rejected wrong DNS and IP SANs and an unrelated CA. The development encryption-only case accepted the unrelated server identity. Issuer coverage includes both configuration forms, both/neither errors, projected-volume symlinks, the 1 KiB boundary, invalid UTF-8, whitespace, and key reload after the issuer file is removed.
- `make check plugins replay repro deny vet bench calibrate stress` passed offline. The final `make check` also passed with 32 gateway library tests and one CLI test. All 101 replay cases passed, all six packages reproduced byte for byte, and each stress run produced 16 identical reports. Deny passed advisories, bans, licenses and sources in both workspaces with `--frozen`, the repository policies and a writable lock directory for the cached RustSec snapshot at `c9f6c91a44dbad9d71742329e9df061279f9c4be`. Vet passed with `--locked --frozen` and reported 12 fully audited guest packages.
- Five invocations of the native release binary with a projected issuer and synthetic DSNs confirmed the startup diagnostics for a missing CA, a weak SSL mode, multiple hosts, a Unix socket, and a malformed CA. Each failed before KMS access with empty stdout and the expected redacted error on stderr.
- Docker was unavailable. The exact source paths copied by the Dockerfile passed `cargo fetch --locked --offline` and `cargo build --release --locked --offline -p upstream-gateway` with Rust 1.99.1 on the native host. Source inspection confirmed that the host caches components in memory, disables Wasmtime's filesystem cache feature, and uses anonymous memory images on Linux. Building the Linux image and running it with a read-only root filesystem remain unverified.
- `cargo test --release --locked -p upstream-gateway --test edge --no-run` compiled the real-process suite. The PostgreSQL-backed integration tests remain configured for plaintext. No test DSN was supplied, and local PostgreSQL 18 initialization stopped when the sandbox denied shared-memory allocation.

## v0.6.0 (A144 ①) Connection failures before dispatch

The gateway opens the connection with the request template before authorizing an attempt. A first open failure leaves both counters at zero. A later open failure preserves the earlier dispatch count. The opened connection checks the expanded request’s scheme, host and effective port before writing it.

- `make bindings` and `git diff --exit-code -- guest/sdk/src` passed with Rust 1.99.1. Loopback tests covered direct and tunneled setup, TLS authentication, deadline and cancellation, origin changes and truncated responses.
- `make check` passed, including all six host dispatch tests and all 14 gateway egress tests, including a TCP handshake that never completes. `make plugins replay` passed all 101 cases. The six components, six manifests and 101 fixtures matched an unmodified archive of `f80dd81` byte for byte with the same uncommitted build provenance. `make repro` independently reproduced all six packages. All 17 recorded timeouts retained UNKNOWN with one request. A temporary replay copy with a recorded `transport_error` also passed that expectation.
- Default deny and vet stopped on read-only cache locks. Frozen checks passed advisories, bans, licenses and sources in both workspaces using the cached RustSec snapshot `c9f6c91a44dbad9d71742329e9df061279f9c4be` and a writable lock directory. Vet reported 12 fully audited guest packages.
- `make bench calibrate stress` passed for all six plugins. Across 100 release iterations per plugin, operation p50 ranged from 74,625 to 1,347,042 ns and p99 from 109,750 to 1,520,625 ns. Peak guest memory was 1,179,648 bytes for every plugin. The largest calibrated step used 24,152,683 fuel. Each plugin produced 16 reports identical to its serial baseline with four workers and four rounds.
- `make integration` against a disposable local PostgreSQL 18 passed 15 database-backed service tests and 15 real-binary edge tests. They include CreatePayment and QueryPayment open failures sealed as NOT_SENT with zero attempts and idempotent replay, a refused port classified NOT_SENT and a peer closing after the request classified UNKNOWN, and both SIGKILL cases.

## v0.7.0 (A144 ②) EPay V1 order not found

Both EPay plugins returned `rejected("not_found")` for the recorded missing-order query. Each fixture differed from HEAD only in its expected code. Both invalid-key recordings and the synthetic create response with the same missing-order message retained `epay_code_-1`.

- `make bindings` and `git diff --exit-code -- guest/sdk/src` passed on aarch64-apple-darwin with Rust 1.99.1.
- `make check` passed. The EPay protocol ran 29 trade tests and 12 verification tests. They covered raw and escaped messages, string codes, BOM and whitespace, ambiguous messages, non-200 status and malformed JSON. The gateway fixture test verified the fixed event label and its method, category and code conditions.
- `make plugins replay repro` passed all 101 cases and reproduced all six packages byte for byte across two build paths.
- Compared with an archive of HEAD `341f2a8`, the four simulator components, four source manifests and 80 fixtures matched byte for byte. With both builds marked `uncommitted`, each packaged simulator manifest differed only in `build.source_tree_sha256`. The source closure hashes the entire guest lockfile, including the three updated EPay versions.
- Default deny and vet encountered read-only cache locks. Frozen deny passed advisories, bans, licenses and sources for both workspaces with their existing policies, a temporary advisory lock directory and RustSec snapshot `c9f6c91a44dbad9d71742329e9df061279f9c4be`. The host reported duplicate-version warnings. Guest vet passed with `--locked --frozen` and 12 fully audited packages.
- `make bench calibrate stress` passed for all six plugins. Across 100 iterations, EPay trade callback and verification query p99 were 145,500 ns and 249,292 ns respectively. Both peaked at 1,179,648 bytes. Their maximum calibrated steps used 12,622,328 and 7,553,889 fuel. All six plugins produced 16 reports identical to their serial replay.
- The separate PostgreSQL integration target was outside this run. The standard suite skipped its 15 database-backed service tests and 15 real-process edge tests.

The following SHA-256 digests identify the local packages with `uncommitted` build provenance.

| Plugin | Package | Component | Fixture set |
| --- | --- | --- | --- |
| epay_v1 0.4.0 | `565aa4489e943df602cb736d0668f1250177aa27d89e6b964168c872d67c840d` | `d57a4bdded2fe2d00a4fc19962c8bfa4f7c2d4e779da2b39b658c6b59ec3ea3f` | `d89cfbe559ff030c4f0f7186074378470eab79fe6b924d0675fa598d1d66ee0d` |
| epay_v1_verify 0.3.0 | `ccb6095344226d4dd812acecdc212855ff5d8a5f603fa75246edef75f22d0032` | `a8a42bfd1ba7d894411808b434af51b969ce448bc425d6efe5862f1537731db5` | `1c0d9669ff7025629d37be02117f98003c4664c831134a1bc749628b0302d4ba` |

## v0.8.0 (A138) Schema migration Job

The owner runs `upstream-gateway migrate --config <path> --app-role <name>`. The Job uses the database DSN and its TLS trust configuration. Schema version 2 and the v0.7.0 fingerprint envelope format are retained. The application login checks the version and initializes or opens the singleton fingerprint key. Both development examples explicitly enable startup migration.

- `make bindings` and `git diff --exit-code -- guest/sdk/src` passed using Rust 1.99.1. `make check` passed, including the serve, wrap-kek and migration CLI tests, the production configuration guard and the migration binary's database TLS checks.
- `make plugins replay repro` passed all 101 replay cases and reproduced all six packages byte for byte. `make bench calibrate stress` passed for all six plugins. The highest calibrated step used 24,152,683 fuel. Each stress run returned 16 reports identical to its serial replay.
- Both workspaces passed frozen `make deny` for advisories, bans, licenses and sources using cached RustSec revision `c9f6c91a44dbad9d71742329e9df061279f9c4be`. The default advisory lock location was read-only. The successful run used the existing policies with a writable advisory lock directory. The host emitted duplicate-version warnings. `make vet VET_FLAGS='--locked --frozen'` passed with 12 fully audited guest packages.
- `cargo test --locked -p upstream-gateway --no-run` and `cargo test --release --locked -p upstream-gateway --test edge --no-run` compiled the PostgreSQL suites. No PostgreSQL 18 test URL was provided, so the 17 ignored service tests and 17 ignored edge tests await execution with `make integration`. New cases cover schema mismatches, repeated migrations and grant repair, a restricted login serving RPCs, denied DDL and DML, concurrent identity creation and preservation of a v0.7.0 identity.
- Deployment requires a pre-existing non-owner application login and a successful owner migration Job for each gateway schema. Configure both DSNs to select the same schema, mount the PostgreSQL CA for both workloads, and retain the existing runtime KEK and identity material.

## v0.8.0 upgrade note (2026-11-26)

- A local development stack database reported schema version 1 when v0.8.0 first started, so the gateway refused it with the "run upstream-gateway migrate" message. The README upgrade section now requires running the migration (or `migrate_on_start` in development) before the first v0.8.0 start. servicekit's native and Compose gateway configs set `migrate_on_start = true`.

## v0.9.0

v0.9.0 is the last ABI v3 plugin package release. Host, protocol and SDK crate versions, schema version 2, WIT and protobuf are unchanged, and guest execution behaves as in v0.8.0. The release also contains the startup change described in the next section. Both package groups retain `upstream-sim.kaivo-sim.svc.cluster.local` for existing staging namespaces. EPay packages omit both beta simulator hosts by design. Orders retain their historical plugin binding. Only orders created after the new packages are published and enabled use the new hosts.

| Plugin packages | Allowed hosts |
| --- | --- |
| `sim_form_md5` 0.3.2, `sim_form_md5_verify` 0.3.2, `sim_json_rsa` 0.3.2, `sim_json_rsa_verify` 0.3.2 | `127.0.0.1`, `sim.beta.012100.xyz`, `upstream-sim.kaivo-beta-sim.svc.cluster.local`, `upstream-sim.kaivo-dev-sim.svc.cluster.local`, `upstream-sim.kaivo-sim.svc.cluster.local` |
| `epay_v1` 0.4.1, `epay_v1_verify` 0.3.1 | `127.0.0.1`, `niuniuapi.qihongmy.cn`, `upstream-sim.kaivo-dev-sim.svc.cluster.local`, `upstream-sim.kaivo-sim.svc.cluster.local` |

- `make bindings` and `git diff --exit-code -- guest/sdk/src` passed on aarch64-apple-darwin with Rust 1.99.1. `make check plugins replay repro` passed all standard checks and all 101 replay cases, and reproduced all six complete packages byte for byte across two independent paths.
- The default `make deny vet` stopped at the read-only advisory database lock. The documented frozen fallback passed advisories, bans, licenses and sources for both workspaces with their existing policies, a temporary lock directory and RustSec snapshot `c9f6c91a44dbad9d71742329e9df061279f9c4be`. The host reported duplicate-version warnings. Guest vet passed with `--locked --frozen` and 12 fully audited packages.
- `make bench calibrate stress` ran alone and passed for all six plugins. Across 100 iterations per plugin, operation p99 ranged from 107,042 to 1,347,500 ns. All peaked at 1,179,648 guest bytes. The largest calibrated step used 24,152,683 fuel for `sim_form_md5`. Each plugin produced 16 concurrent reports identical to its serial replay.
- Live DNS, cluster egress, package publication and order routing were outside this local run. The separate PostgreSQL integration suite was not run. The standard suite skipped 17 database-backed service tests and 17 real-process edge tests.

An archive of `c1f3a79` and a copy with the package changes were built and packaged in separate temporary directories with the same builder and `uncommitted` provenance. The candidate packages matched the working checkout byte for byte. In every packaged manifest, exactly `domains`, `version` and `build.source_tree_sha256` differed. Every fixture path and byte matched.

Three component digests changed. Rebuilding the baseline with only the plugin Cargo version bumps and guest lockfile changes reproduced all three new components byte for byte. Only the main core module's function, element and code sections changed. In `sim_form_md5`, `sim_json_rsa` and `sim_json_rsa_verify`, respectively, 55, 56 and 23 function definitions moved. Restoring their order and remapping direct calls and element-table indices made the complete component disassemblies identical. All custom sections, including metadata, were byte-identical.

| Plugin | Fixtures | Component SHA-256 at `c1f3a79` | Component SHA-256 at v0.9.0 | Fixture-set SHA-256 in both builds |
| --- | ---: | --- | --- | --- |
| `sim_form_md5` | 30 | `308169a050fe34660ee58c85f538f10d1369b250171476ed8e727bbecdd03db1` | `4576b180aee36d2a6d0e68602dbaf7d3901bfc79c28217c3af620d80ddd4d6a9` | `6fa220ad2cc0ca5787c6a9ad07e480e227172f715d24687ac664cf05fdd3104f` |
| `sim_form_md5_verify` | 10 | `32ff97d5f420bfdb65da48b1f491c3972ba54f6a2569e2dc763f60d6dd795513` | `32ff97d5f420bfdb65da48b1f491c3972ba54f6a2569e2dc763f60d6dd795513` | `fe1720960f3109f0dca94972b4645e6c25b0bcebed537285bc850a7cd4dcf5c0` |
| `sim_json_rsa` | 30 | `65319b01b15532c9f38a24cb58e8172c8d380222f7c15cee8eeb8d9ecb064a9b` | `02b5a8db6dad51e3ee4f41dd188a236a80bb44788245a9d9c00ca0e8487c5fb6` | `0825720e59c8a58ec16fa62dd84fdeaf5f09de287905f269ae750b92440a50f4` |
| `sim_json_rsa_verify` | 10 | `00bd464344627cc311d08d1a010d5cbced238e0b823b47edc66d9a09f6eb5fb2` | `3990090cae96d82d6f3be180146b84214504089829a3cf45eff72b4f1fa50faf` | `ea422021b85216fa141fe26337158f0d39278b9a77b64460dfe143186b58d262` |
| `epay_v1` | 15 | `d57a4bdded2fe2d00a4fc19962c8bfa4f7c2d4e779da2b39b658c6b59ec3ea3f` | `d57a4bdded2fe2d00a4fc19962c8bfa4f7c2d4e779da2b39b658c6b59ec3ea3f` | `d89cfbe559ff030c4f0f7186074378470eab79fe6b924d0675fa598d1d66ee0d` |
| `epay_v1_verify` | 6 | `a8a42bfd1ba7d894411808b434af51b969ce448bc425d6efe5862f1537731db5` | `a8a42bfd1ba7d894411808b434af51b969ce448bc425d6efe5862f1537731db5` | `1c0d9669ff7025629d37be02117f98003c4664c831134a1bc749628b0302d4ba` |

### v0.9.0 startup and package loading

v0.8.0 and earlier stored `ready=false` for any package whose load returned an error at startup, including a transient database error or a toolchain version change, and nothing restored it. Startup no longer writes to `packages`. Storage errors fail startup. Package errors mark the package unavailable in process memory, raise `package_unavailable` with the digest, and are retried every `timing.package_retry_ms`. Exact toolchain versions are checked by replay, registration and `pluginctl build`, `package` and `verify`, not on load. The schema check accepts a newer database only through `min_reader`, which no migration records yet. `packages` rows already stored as `ready=false` are not repaired.

- `make integration` passed on aarch64-apple-darwin with Rust 1.99.1 and PostgreSQL 18.7 on a temporary cluster: 25 service tests and 17 real-process tests. They compare `ready` and `xmin` across startup for a failing package read, a failing listing, undecodable and truncated packages, a historical toolchain, and revoked bad packages in both roles, and cover background recovery, on-demand failure, registration during an in-flight retry, and a `migrate` on readable and unreadable newer databases with a catalog comparison.
- `make check plugins replay repro bench calibrate stress` and an offline `make vet` passed, and bindings did not drift. All six packages reproduced byte for byte. Offline `make deny` passed bans, licenses and sources. The advisory check had no local database and runs in CI.
- An upgrade from v0.8.0 to a different toolchain was not rehearsed on a deployed environment.

## Released package corpus

`testdata/corpus` holds 53 packages: all plugins of v0.2.0 through v0.9.0 and of commit `c1f3a79238eac5357276c90a9818f5a1e62a60bc`, from which the demo images were built between v0.8.0 and v0.9.0. v0.1.0 is excluded because its components lack two input fields the host has required since v0.2.0.

- The packages and reports were produced on a GitHub-hosted x86_64 Linux runner (run 46463349780), each by its own commit's `pluginctl`, and replayed there with the v0.9.0 host: all 53 reports were identical. A separate macOS rebuild of the 47 tagged packages with the same comparison was identical too. Those bytes are not in the corpus because components differ between build hosts.
- For the four demo packages the package, component, fixture-set and regression digests equal those in the log of the deploy image build 46109173339 (linux/amd64). They were not compared with the rows registered in any environment.
- 254 blobs, 2.7 MB in total. All 131 fixture blobs are objects reachable from published tags. A scan of every blob, including Base64 fields, found no private-key header, token, email address, machine path, or address other than loopback and 203.0.113.0/24.
- Failing evidence: one flipped bit in a component is refused by name, changing a transport error code changes all 53 reports, and lowercase to uppercase MD5 output changes 18. The corpus proves that released reports reproduce. It does not cover every host check: changing the transport error returned when a response body read fails or passes its deadline left the corpus and the workspace tests green.
- `make corpus` takes about 25 seconds on aarch64-apple-darwin.

## Host error branch coverage before the v3 code moves

Every place in `crates/upstream-host/src` that produces a fixed error code for input, request, response, output or import admission was listed: 167 places in `execute.rs`, `http.rs`, `state.rs`, `engine.rs`, `environment.rs` and `json.rs`. Coverage was measured by replacing the code of one place at a time and running the workspace tests and the corpus. Tests that need PostgreSQL were not counted.

- 58 places were already covered and 93 are covered by the added tests. The other 16 are unreachable behind an earlier check (11), need an allocation failure (1), duplicate an earlier check (1) or are internal messages that callers map to a code (3).
- 62 of the newly covered places allow removing the check itself. Removing it alone fails a test in 57. Two are duplicated by another check and fail when both change (the string check of optional create fields, and the acknowledgement scan). Three are `let else` branches that cannot be removed and fail when their code changes. The two payment amount comparisons duplicate each other and were already covered.
- The money, time, strict JSON, canonical JSON and form helpers the host uses have a frozen table of inputs and outputs. Seven single changes to them each fail it.
- No behavior was changed, and none was found to be wrong.

## Repository layout (S1)

Paths in the sections above are the ones at the time. The host crate is now `crates/plugin-host`, its v3 code is in `src/abi/v3`, and the README lists the layout.

- The six plugins built from archives of `aa56387` and of this change with the same `uncommitted` provenance have identical component, fixture-set, source-closure, package and report digests. The corpus reproduces all 53 reports.
- The host, gateway and pluginctl no longer depend on `kaivo-upstream-sdk`. The form, JSON and time helpers are byte-identical copies, which `tests/sdk_parity.rs` checks.
- The 526 assertions of the moved Rust files are unchanged apart from module paths.
- `wit/kaivo-upstream.wit`, `scripts/bindings.sh`, `scripts/check-build-inputs.py` and `build-config.json` keep their paths because they are inputs of the v3 source closure. They move or go when `guest` does.
- `make bindings check replay repro bench calibrate stress` and an offline `make vet` passed on aarch64-apple-darwin with Rust 1.99.1, and bindings did not drift. `make integration` passed with PostgreSQL 18.7: 25 service tests and 17 real-process tests.
- The file sets copied by this repository's Dockerfile and by servicekit's `dev/Dockerfile.gateway` (which still copies `guest/sdk`) each built the gateway in release mode, offline and locked. The plugin steps of deploy's `images/demo-stack/Dockerfile` ran on a clone and left it clean. Docker itself was not run.

## Manifest v4 RC1 and admission (S3a)

`plugin-package` validates v4 manifests, config and capabilities. Its only consumer is the host parity test. The gateway does not load v4 packages.
Development admission checks declared capabilities before the RC1 schema so newer packages can identify the host support they need.
Frozen v3 remains enabled by default to preserve existing packages, including those that can issue refunds.
List sizes are bounded by the 64 KiB manifest, except credentials (32) and secret placements (64), which every operation or request pays for. Currency codes follow the v3 money rule. Hosts in a package are public: DNS names of at least two labels outside the special-use zones, or IPv4 addresses outside the ranges that direct egress refuses. New vocabulary needs a capability name, so an older host reports what it lacks.

On Rust 1.99.1, `cargo test -p plugin-package`, `cargo test -p plugin-host --test package_parity --test corpus` and `python3 -B scripts/check-frozen.py` passed. Parity covered all 53 released packages.
`make check plugins replay repro deny` and offline `make vet` passed. All six plugins reproduced byte for byte. `make bindings` in a temporary copy reproduced both frozen SDK bindings.

## S3b ABI v4 single-step host

Standard steps get 50,000,000 fuel and a 1 s wall clock. Large steps get 250,000,000 fuel and 5 s. Fuel bounds guest execution.
Host calls receive the earlier class or operation deadline. Class expiry yields `sandbox_timeout`, operation expiry or a cancel flag yields `cancelled`, and fuel exhaustion yields `fuel_exhausted`.
A large step takes one of `max(1, shared_permits / 2)` large slots before a shared permit and releases them in reverse. Standard and v3 steps use only shared permits.
A queued step that reaches its operation deadline returns `host_busy` with zero fuel and memory. An explicit cancellation returns `cancelled`.
Coexistence covers the newest release of each of the six plugin codes. The separate corpus test replays every released package.
Local debug v4 module time fell from 143.25 s to 26.45 s. Bindings, frozen checks, host/package/CLI tests, check, plugins, replay, repro, bench, v3 calibration, stress, deny and vet passed. All 53 corpus reports and six rebuilt packages matched byte for byte.

## S3c ABI v4 transport

The operation driver uses the existing dispatch journal and returns an opaque guest result for S3e. Production admission uses v3. All four HTTP placement capabilities remain stubs.
All 760 recorded requests from the 53 released packages passed the v4 endpoint, header and placement rules.
Both template and expanded URLs are limited to 65534 bytes. Methods are uppercase HTTP tokens except CONNECT and TRACE. Headers allow HTAB and require UTF-8 for credential insertion.
Only one form Content-Type selects form edits. With declared JSON placements the host inspects JSON under any other media type. Other bodies pass through after the marker check.
Route and Verify can return an opaque result without dispatch. The five HTTP operations require a response. The host checks cancellation before accepting a result and then flushes buffered logs.
On Rust 1.99.1, the isolated v4 debug module passed all 62 tests in 19.54 s. Each of 18 single mutations failed its designated test across the nine round-two review items. All nine bindings regenerated byte for byte in a temporary copy. The frozen-content check, deny and vet passed.
The workspace check and host/package/CLI tests passed. All 53 archived v3 reports matched byte for byte. All six plugins passed build, replay, two-path reproducibility, bench, calibration and stress.

## S3d ABI v4 crypto

`decode` accepts exactly one direct shared credential. Data and node operands fault with `crypto_graph`. Strict decoding preserves sensitivity, supplies no data evidence and charges actual operand lengths. AES-256-GCM keys must decode to 32 bytes or `open` faults with `crypto_key`.
Only nonempty message data contributes HMAC data evidence. Keys contribute sensitivity. SHA-256 and SHA-512 regressions cover zero padding, long keys and equivalent hashed keys with empty and nonempty messages.
All three round-5 controls remain covered. A matching secret still faults with `secret_leak`. Credential length, decoded length and whole-credential encoding validity may affect outcomes. Fixed nonempty message data still permits caller-side decryption with a returned digest.
Placement limits use the credential length alone: three bytes per byte in a query or form, six plus quotes in JSON. An exact expanded size let a plugin count special characters by padding the request. Values of at least 16 bytes are also scanned as base64 at all three alignments. Nested encodings are not scanned.
The deterministic property covered 4,096 distinct graphs, 582 accepted results, 384 individual data witnesses and 16,384 fault comparisons in 6.46 s in an isolated debug run. Terminal RSA signatures were compared by recovered digest. All 118 v4 tests and the workspace and frozen checks passed. Nine bindings and 53 archived reports matched byte for byte. All six plugins passed build, replay, reproduction, bench, calibration and stress. Deny and vet passed.

## S3e ABI v4 payment results

Create, query and close return validated payment outcomes. Refund and callback payloads remain opaque for S3f.
Query and close require pay-before when lazy creation is enabled. Order times outside the valid range fail before any guest call.
Paid results with movements must balance exactly in the order currency and may not hold final returns in another. Settlement downgrades clear paid-at, and the delay never starts before the order does.
Closed and failed admit no movement but fees. Reversed needs evidence of payment, no open charge, and every currency back at zero.
A lazily created order is never reported missing, and may not be closed or failed before its payment deadline and margin have passed: until then it can still be created and paid. No claim of the plugin, such as an upstream id, moves that moment. Without an upstream id it closes by inference only, even then. The user confirmed this tightening of the approved standard in A161.
The order id counts as sighted in 2xx bodies, and in opened plaintext whose key cannot leave the host. Error pages and headers echo requests, and a plugin can seal text under any key it holds.
A 408, or any status above 500, is no answer from the application. A result needs one answer and a rejection admits nothing else. S3f tightened refusals further.
Codes and diagnostics are scanned for private buyer attributes of at least four bytes in the encodings used for logs.
The independent review ran 115 mutants; 11 of 17 survivors were missing tests and are covered now. One kill came from a test with a real 60-second deadline under load, which is now an hour.
Operator mutants over the four result files and 95 targeted ones left 17 survivors. One was the error code of an early inferred close. 16 sat in code merged with S3b and S3c: 14 missing tests and two halves of a redundant condition, now removed. None survives.

## S3f ABI v4 refunds and callbacks

Every v4 operation returns a validated outcome. Refunds compare canonical minor-unit amounts by digit count and bytes; a partial refund never exceeds the total, nor the total the order. A known upstream refund id must match and an unknown one stays optional; create inputs carry none, and the owner only records what a callback reports.
Refunds have a binding like payments: `refund-id`, `reference`, `none`. The host lowers `refund-id` unless it sighted the wire refund id itself, in the places where it looks for order ids. The two ids are sighted apart. Where text naming one can show the other, as when they are equal, one holds the other, or the end of one meets the start of the other at a delimiter (`A.B`, `B.C`), neither counts as sighted. Text is searched raw and percent-decoded, so each id is compared with the other in both forms: `A!%2EC` names `A!.C` and holds `%2EC`. Where an id holding `%` is found raw, an escape beside it delimits only if it decodes to a delimiter, and one that takes the id's first bytes hides it. Lowering changes no status. The release candidate of the WIT gained `refund.binding` and `refund-binding.upstream-refund-id` for this, before its freeze.
The request is checked before any credential is loaded: method, query, sizes, path suffix, source address, body rule. Undeclared headers never reach the guest. A request without a body may lack a content type, so that a package can take GET and POST.
Content routing reverses the declared mappings and keeps the routed wire ids, which verification must receive unchanged. An empty batch answers with a declared ack; a batch in which nothing maps back is `no_subject`, the caller's 404. URL routing goes straight to verification, where an order subject may omit its wire id.
Verification takes one resolved subject and accepts events of its kind only, so the checks made on the input cover every event. Payments share the query rules, including the settlement downgrade and the lazy-create deadline. Query and body, not headers, can sight the order id, as can plaintext opened with a key that cannot leave the host.
Route and verify cannot dispatch, so a failure is never unknown. `callback_invalid` keeps a sanitized diagnostic and nothing else. Route loads no credentials and its scanner is empty; verify scans events and the resolved ack.
A rejection, and a result that denies a payment or refund (closed, failed), needs every response of the operation to be 200-299 or 400-499, except 202, 408 and 409. A server error may follow work already done, 202 announces it, and the conflict behind a 409 may be the same request done before: a retry would pay a refund twice. Packages whose upstream refuses with 409, or with 500 as SOAP does, declare `http.conflict-refusal@1` or `http.fault-500@1`, which admission can see. The user confirmed this tightening of the approved standard in A161.
A refused refund query is no failed refund.
115 targeted and 122 operator mutants left nine survivors and two that did not compile, which were rewritten and killed. Six survivors were missing tests: a refused request must load no credential, the declared header list may be empty, a short code that is not one is dropped. Three are equivalent: the arm that answers for steps without a response, and twice a missing callback declaration, which the next line refuses with the same code.
The independent review ran 187 mutants. 16 of 23 survivors were missing tests. Seven of those moved text out of the leak scan; a field list that holds `Copy` values only now keeps them from compiling. 60 targeted mutants of what followed left one, a binding of `none` that was raised. A second review found two holes: route dropped the wire ids, and ids overlapping at a delimiter could pass for each other. Of 25 mutants of the fix, two survivors needed tests and one is equivalent: an empty refund id stays empty. A third review found that only one id was compared in decoded form, so a percent-encoded order id could show a refund id that starts with a literal escape; escapes beside a raw id also counted as delimiters. All 18 targeted mutants of that fix are killed, five after an exhaustive comparison of short ids with an independent overlay of their forms.

## S3g ABI v4 offline replay

Replay compares the validated outcome and every exchange in order. Samples record a verification subject's routed wire ids as given, since the owner passes them on unchanged; replay derives only the ids the host maps for order and refund inputs. At open, the method, resolved URL, normalized headers and body must match the recorded template, including secret placeholders. A connect failure consumes its exchange at open. Other exchanges are consumed at send, which checks the method and rejects leftover secret placeholders.

Samples use canonical JSON and require a `signatures` array. Entry 1 describes the first distinct nonempty secret-derived compute result. Numbering continues across steps. A repeated value keeps its number and must still match its original descriptor. Replay compares the operation, algorithm, encoding, key and ordered operands on every observation. A difference or a different value count fails the case. Only a passing report supplies the package, fixture and report digests.

For example, the first signature of the synthetic order query is HMAC-SHA256 over the eight bytes of `order-id`, returned in lowercase hex.

```json
{"algorithm":"sha256","encoding":"hex","key":{"secret":"shared"},"op":"hmac","parts":[{"sha256":"e3f2b5e82143dacd474ae540dc298393639a5edb73b9eb271caa9f25b2cf9712"}]}
```

Each descriptor requires `op`, `algorithm`, `encoding` and `parts`. Only keyed nodes have a `key`. A credential is `{"secret":"name"}`, an earlier returned value is `{"value":1}`, and a public data operand is `{"sha256":"<64 lowercase hex digits>"}`. A single byte operand containing an earlier result among public bytes uses an ordered array of those fragments. This preserves the original operand boundaries. A multi-node call records its preceding nodes in an optional nonempty `prefix` array. Within that call, `{"node":0}` refers to an earlier node by its zero-based graph index. The outer descriptor describes the returned node. All record members are closed.

Recorded requests carry the numbers of values they use. The optional sample member `unplaced_signatures` lists, in ascending order, numbers computed without an outbound occurrence. A callback that computes one HMAC for verification lists `[1]`. Admission checks both sources against the descriptor array, so missing and extra entries are detectable before execution.

The raw marker is `TEST_SIGNATURE_REGENERATED_AT_REPLAY_<n>`. Matching reserves longer values first. A literal or escaped marker supplied by the component fails the case. The method, URL before the first query delimiter, headers and non-form bodies accept only raw signature bytes. In the URL query and an `application/x-www-form-urlencoded` body the marker can also carry one of these spelling suffixes.

| Suffix | Wire bytes |
| --- | --- |
| `_PCT`, `_PCT_LOWER` | Unreserved ASCII stays literal. Other bytes use upper- or lowercase percent escapes. |
| `_FORM`, `_FORM_LOWER` | The corresponding percent spelling with spaces written as `+`. |
| `_PCT_ALL`, `_PCT_ALL_LOWER` | Every byte is percent-escaped in upper- or lowercase hex. |
| `_MIX_<digits>_` | One digit per byte for other partial or mixed-case spellings. `0` is literal, `1` is a form space, and `2` through `5` are escapes with neither nibble lowercase, only the low nibble lowercase, only the high nibble lowercase, or both lowercase. |

Byte-identical encodings take the first applicable spelling in the order raw, ordinary percent, form, then fully escaped. Uppercase wins a tie with lowercase. A suffix belongs to its marker, so adjoining literal text cannot supply the suffix.

Sample admission and materialization each size all substitution locations before rendering them. One 1 MiB budget covers literal bytes and every slot occurrence across callback query, headers, body and recorded response headers and bodies. Fixed values use their placement length. A generated query slot reserves up to three bytes per byte. Slot input and output limits also apply independently.

The scanner aborts the run with `regenerated value` if the actual outcome contains a protected value. It covers credential-dependent slots and their descendants, each secret-derived compute result, and its bytes before the final encoding. Scanner spellings include raw bytes, both cases of hex, standard and URL-safe base64, percent/form escapes and JSON string escapes. Arbitrary guest transformations such as a decimal rendering are outside this scan. A decimal rendering of the fresh value cannot reproducibly match a fixed recording.

Each run generates fresh credentials. Shared keys default to 32 alphanumeric bytes. A sample can specify alnum, hex or base64 and the byte count before encoding. RSA keys are 2048 bits, with a separate pair per public-set ID and `default` for an unspecified set.

Sandbox timeout, host contention, cancellation and host-service failures abort the run. Replay supplies every admitted credential and its own transport. A guest rejection named `credential_unavailable` or `transport_unavailable` stays in the report. The transport and Wasmtime epoch callback share `State::clock`. Freezing it would disable the step watchdog, so replay retains the live clock and aborts a transport error the recorder did not return.

Before these fixes, the signing-input variants, compute order, wire spelling, signature admission, cumulative expansion and failing-report digest assertions failed. Both outcome leak tests failed with only the returned compute bytes in the scanner. The extra repeated header, unrecorded request and secret-slot descendant tests exercised existing checks and passed on the baseline.

The final offline `make check` passed on Rust 1.99.1. All 254 plugin-host library tests passed, including 47 v4 replay tests. The frozen checks passed and all 53 archived reports matched byte for byte. The two frozen guest bindings reproduced in a temporary output tree and all seven v4 probe bindings passed the generator drift check.

Review history: 32 review mutations of the first draft failed their targeted tests, and six targeted mutants of the routed wire ids were killed after the rebase onto the final S3f. An independent review of `3d0ac1e` ran 67 mutants, killed 59, and found the five issues fixed here; three survivors were missing tests, now added, and three are equivalent. Review of the fixes added tests for a key derived from the same credential, a graph extended by a no-op node and a percent-spelled signature in a JSON value, and moved the three 1 MiB slot budgets into the host constant `SLOT_BYTES`. Mutants that accept percent spellings in every body, skip the node count or raise the budget to 64 MiB were all killed.

The re-check of the fixes found no code defect. Its 67 mutants left 30 survivors on the suite above. Thirteen boundary tests from that review now kill ten of them: an extra operand, bytes after a previous result, the operation and node index of a graph node, two same-style values trading places, a skipped verification, a recased hex result, the tripled query reservation, a null signature member and a percent-spelled path. A unit test pins the query size of a placement. The other survivors loosen only sample validation that no real compute can satisfy, are equivalent, or are exotic and fail closed. Three low residues remain documented rather than fixed: a recorded marker followed by literal digits or by text that starts like a suffix is misread at admission, which fails closed and never changes the textual comparison; a form body with several content types; and percent spellings in header names.

All six development packages reproduced byte for byte and passed all 101 packaged replay cases. Bench and calibration completed for each package. Each stress run produced 16 identical reports. Frozen dependency checks passed both workspaces against the cached advisory database, and vet reported 12 fully audited guest packages.

## S3h-a contract sync

The gateway vendors protobuf tag `v0.32.0-rc.2`. Its business request digest keeps the complete legacy prefix. Each present extension appends its big-endian u32 tag and value in tag order. An absent field or empty attribute list contributes zero bytes. Attribute lists retain caller order. Order facts encode both timestamps and the upstream ID with presence bytes, followed by references and facts.

| RPC | Appended digest tags |
| --- | --- |
| CreatePayment | 9 intent, 10 attributes, 11 order_facts |
| QueryPayment, ClosePayment | 3 order_facts |
| Refund | 4 order_facts, 5 total, 6 reason, 7 callback_url, 8 attributes |
| QueryRefund | 4 order_facts, 5 total, 9 upstream_refund_id |
| RouteCallback | 6 path_suffix |
| VerifyCallback | 4 order_facts, 5 wire_id, 106 raw.path_suffix |
| StoreCredentials (admin command) | 5 kinds, when supplied, in credential-name order |

After package selection, ABI v3 returns NOT_SENT with `input_unsupported` for a create intent other than `sale`, create or refund attributes, a refund total differing from money, refund reason or callback URL, a query-refund upstream refund ID, or a verify-callback wire ID. Both refund methods accept the original full amount. V3 ignores structurally valid order facts and callback path suffixes. Method misuse and malformed fields return InvalidArgument before the journal claim.

The unchanged gateway produced all eight pinned digest and v3 JSON vectors before the sync. All eight passed again under the RC. The version parser passed 13 stable, RC and invalid tag cases. The local tag comparison, all nine regenerated bindings, the frozen check and serial offline `make check` passed. Plugin-host passed 207 unit and 11 integration tests. The gateway passed 52 library, two binary and one server test, with 43 database or service integration tests ignored. GetHostInfo covered both roles, both modes, all 77 capabilities and every limit. The sandbox denied PostgreSQL shared-memory creation during isolated cluster initialization, so the new journal integration test remains unverified.

Review moved the limits both generations pass (callback query and body, egress body, component size) back to gateway constants; a test keeps them equal to the v4 limits that GetHostInfo reports, so a later v4 change cannot silently alter v3 admission. The v4 memory limit no longer borrows the v3 constant. The eight pinned vectors were also checked separately against an unmodified `main` worktree. All 25 targeted mutants of the digest extensions, the structural checks, the v3 rejection, the credential kinds and GetHostInfo were killed.

All 101 offline replay cases passed across six packages, and all six packages reproduced byte for byte. Both workspaces passed frozen cargo-deny checks against the cached advisory database. Cargo-vet reported 12 fully audited guest packages. Release benchmarks and calibration passed for all six packages. Each stress run produced 16 reports identical to its serial replay.

## S3h-b admission and registration

`enabled_capabilities` replaces the instance allowlist when present, including when empty. The default remains `abi.v3@1`. Production requires a review to enable any other capability. All v4 review records remain absent. Development accepts an explicit list of implemented capabilities and optional `development_hosts` for configured endpoints. Production refuses a nonempty development host list.

The following 31 capabilities moved from stub to implemented. All names have major version 1. Paths are relative to `crates/plugin-host/src/abi/v4`. The registry test checks the names against the implemented entries and locates each named host test.

| Capabilities | Host implementation | Host test under `tests/` |
| --- | --- | --- |
| `op.create_payment@1`, `op.query_payment@1`, `op.close_payment@1`, `op.create_refund@1`, `op.query_refund@1`, `op.callback@1` | `component.rs`, `step.rs` | `execution.rs` · `all_calls_decode` |
| `create.offline@1` | `execute.rs`, `results.rs` | `transport/payment_results.rs` · `offline_create_and_instruction_secret_scan_through_component` |
| `create.deferred@1`, `instruction.redirect@1`, `instruction.qr@1`, `instruction.form-post@1` | `results.rs` | `results.rs` · `instructions_expiry_and_deferred_create` |
| `create.late-upstream-id@1` | `results.rs` | `results.rs` · `references_upstream_identity_and_binding` |
| `query.inferred-close@1` | `results.rs` | `results.rs` · `inferred_close_requires_query_capability_deadline_and_no_payment_evidence` |
| `http.conflict-refusal@1`, `http.fault-500@1` | `execute.rs` | `transport/payment_results.rs` · `refusals_need_the_application_to_have_refused` |
| `http.secret-header@1`, `http.secret-query@1`, `http.secret-form@1`, `http.secret-json@1`, `crypto.digest@1` | `http.rs`, `http/json.rs`, `crypto/primitives.rs` | `transport.rs` · `password_digest_placements_expand_only_on_the_wire` |
| `crypto.hmac@1` | `crypto.rs`, `crypto/primitives.rs` | `crypto/graphs.rs` · `hmac_key_normalization_preserves_message_policy` |
| `crypto.rsa-sign@1`, `crypto.rsa-verify@1` | `crypto.rs`, `crypto/primitives.rs` | `crypto/keys.rs` · `rsa_sign_and_verify_use_standard_pkcs1v15` |
| `crypto.aead-open@1` | `crypto.rs`, `crypto/primitives.rs` | `crypto/keys.rs` · `nist_aes256_gcm_examples` |
| `callback.route-content@1` | `callbacks.rs` | `transport/refunds_callbacks.rs` · `routing_structure_reverse_mapping_and_ack` |
| `callback.route-url@1` | `callbacks.rs` | `transport/refunds_callbacks.rs` · `verify_subject_binding_before_step` |
| `callback.event-payment@1`, `callback.event-refund@1` | `callbacks.rs` | `transport/refunds_callbacks.rs` · `verify_events_ack_and_payment_rules` |
| `callback.any-method@1`, `callback.any-body@1` | `callbacks.rs` | `transport/refunds_callbacks.rs` · `inbound_methods_body_limits_and_path` |
| `callback.any-ack-status@1` | `callbacks.rs` | `transport/refunds_callbacks.rs` · `nonstandard_callback_method_and_ack_reach_the_host` |

`plugin-package::admit` owns construction of `Admitted`. It binds the validated manifest to its original bytes. The v4 loader checks canonical serialization before consulting its component cache. The replay constructor requires the same admission token. The host registry keeps `resource.large@1` and `order.state@1` as stubs. Large-step scheduling tests use an explicitly enabled synthetic registry.

The gateway reads the generation from the stored manifest. V3 replay and registration require `abi.v3@1`. Development v4 replay uses the configured host policy and an isolated component cache, then returns the descriptor and the three digests of a passing report. Production returns `abi_not_frozen`. Registration retains the original package and the approval in the existing schema.

Startup and retries reapply the instance policy. A rejection marks the package unavailable in memory and emits a warning with the digest, rejection code and applicable capability names. A loaded v4 package returns NOT_SENT `package_unavailable` before credential access or dispatch. `GetHostInfo` reports the instance allowlist.

Before narrowing the allowlist, run `upstream-gateway check --config <path>`. It streams ready, unrevoked registrations in a read-only PostgreSQL transaction. Each rejected package produces one line with its digest, code, version, ABI generation, rejection code and applicable capability names. An empty result exits successfully. Rejections or an inspection error yield a nonzero exit.

The baseline failed the registry, configuration, CLI, host-info, generation-gate and real v4 replay tests. The original v4 loader accepted the raw manifest in the negative compile test. Tests for the new admission token and the loader's digest check initially failed to compile against the older interfaces. The extra non-2xx callback acknowledgement test exercises existing host behavior.

After rebasing onto the merged S3g replay commit, the final offline `make check` passed on Rust 1.99.1. Plugin-host passed 256 unit tests, 11 integration tests and one compile-fail doctest. Plugin-package passed 32 tests. The gateway passed 60 library tests, four binary tests and one server test. The frozen checks passed, all 53 archived reports matched and all nine bindings regenerated byte for byte in an isolated copy.

All 28 ignored gateway library tests passed against a temporary local PostgreSQL 18 server, including the two new ones. `registered_v4_reloads_and_stops_before_credentials_and_dispatch` checks registration, restart, readmission, warnings, unchanged package rows and the execution boundary with the credentials table inaccessible. `predeploy_check_reads_only_unrevoked_registrations_without_writes` checks both generations, revocation filtering, skipping of incomplete registrations and row versions through a view visible only inside a read-only transaction. Targeted mutants that start the check read-write, invert its revocation filter, drop its readiness filter, or remove the early v4 return before callback credential markers are read each failed one of these tests.

All six development packages reproduced byte for byte across two independent build paths. The six packaged reports passed all 101 cases. Release benchmarks and calibration passed for all six packages. Each stress run produced 16 identical reports. Both workspaces passed frozen cargo-deny checks against cached RustSec commit `c9f6c91a44dbad9d71742329e9df061279f9c4be`. Frozen cargo-vet reported 12 fully audited guest dependencies in an isolated copy. Cargo and Make invocations used `nice -n 10`. The sandbox denied the priority change.

Review added tests for sample paths with `.`, `..` or empty segments and for the sample limits (256 files, 1 MiB each, 3 MiB together, as for v3). Eight targeted mutants removed the `abi.v3@1` requirement, the sample path and total checks, the production gate, the enabled-list check, the production review requirement, the manifest byte check at load and the production refusal of development hosts. All are killed; the two sample mutants only after those tests.

## S3h-c v4 execution

A development v4 package runs on the same lease, dispatch journal, transport and evidence path as v3. The trade revocation fence covers CreatePayment and Refund at selection and before first dispatch. Queries, ClosePayment and both callback methods remain available to finish existing orders. Verification instances retain their existing revocation policy.

| RPC or record | Protobuf input to host | Reviewed host result to protobuf |
| --- | --- | --- |
| All operations on an order | `order_id`, order amount and currency, `order_facts.{created_at,pay_before,upstream_id,references,facts}` → WIT order. State is absent. The host derives the order wire ID. | The selected package digest comes from the lease. The host supplies dispatch, valid response and sandbox step counts. |
| CreatePayment → `create-payment` | `method`, `intent` (default `sale`), optional nonempty `callback_url`, ordered attributes. Merge `client_ip` as `buyer.ip` and `device` as `buyer.device`. Identical aliases occur once in the plugin input and both original fields bind the request digest. | Payment identity, money, status including REVERSED, binding, references, movements, instruction, timestamps and facts. An absent upstream ID becomes an empty string. Redirect and QR values also populate `url` and `qrcode`. Form fields retain their order. |
| QueryPayment, ClosePayment → `query-payment, close-payment` | The complete order. | The same PaymentOutput mapping. |
| Refund → `create-refund` | `refund_id`, refund `money`, `total` (default `money`), reason, callback URL and attributes. The order amount is the total. The host derives the wire refund ID and checks the amount. | Order, refund and optional upstream refund IDs, money, total, refund status, binding, success timestamp and facts. |
| QueryRefund → `query-refund` | The same identities and amounts plus the owner's `upstream_refund_id`. | The same RefundOutput mapping. A missing upstream refund ID becomes an empty string. |
| RouteCallback → `callback.route` | Method, query bytes, repeated header values, body, source IP and path suffix (default empty). No credential decryption. | One order subject yields its platform order ID and exact routed wire ID. The host rejection `no_subject` remains a rejection. Multiple subjects, refund callbacks and routes that return only an ack yield NOT_SENT `route_unsupported` pending owner support in S5 and S6b. RouteCallbackOutput has no ack field, and the owner tries the next binding after NOT_SENT. |
| VerifyCallback → `callback.verify` | Raw callback, order, and one order subject. The subject receives the caller's `wire_id` unchanged. URL routing permits an absent wire ID and passes the supplied path suffix. | One reviewed payment event supplies event ID, order ID, upstream ID, money and status. Its declared ack supplies HTTP status, optional Content-Type and body bytes. |
| ExecutionResult | Original caller and key bind the complete request digest across both generations. | A rejection code and an optional successful extra code become `upstream_code`. Host failures retain `error_code`. The host's sanitized diagnostic, including on `callback_invalid`, is troubleshooting metadata. Non-success has no output. |

Times retain their UTC seconds and nanoseconds. Attribute pairs retain name, value and list order. Each movement carries its optional ID, kind, amount and currency, final flag and optional occurrence time. An instruction carries kind, value and ordered fields. Payment and refund status strings map to the corresponding protobuf enum values. The callback projector uses the same payment status mapping.

Missing order facts or create time yield NOT_SENT `order_facts_unavailable`. A create with an upstream ID, references or either deprecated input yields `input_unsupported`. Conflicting aliases and duplicate attributes yield `attribute_invalid`. The host owns attribute declarations and types, refund bounds (`input_refund`), callback policy, subject comparison (`input_subject`), result identity, status review and secret scanning. The execution registry lists the existing `input_unsupported` and the new `route_unsupported`. The gateway uses the latter for reviewed subjects or events the single-payment RPC cannot represent. Host failures preceding projection keep their own codes. Structural errors common to both generations, including refund-only fields on QueryRefund, keep the existing InvalidArgument response.

The immutable reference for a newly typed StoreCredentials version includes the SHA-256 of its ordered length-prefixed name/kind pairs. Both the stored row and the envelope AAD bind the full reference. The content digest and the admin command digest keep their established encodings. Untyped versions continue to bind by exact credential names. Prior binaries validated supplied kinds and included them in the one-way command digest, but did not persist separately readable kind metadata. Existing references therefore carry no recoverable kind declaration. This representation requires no migration or credential decryption for routing.

Canonical payment output appends present tags 9–13, refund output 6–9 and route output 2 after the complete legacy prefix. CallbackOutput has no new fields. Nested records use their declared field order, list counts and optional presence bytes as in OrderFacts. `diagnostic_code` contributes no bytes. The exchange domain is still `aipay.upstream.exchange.v1`.

The S3h-a structural gate rejected an empty create callback URL, a present OrderFacts without create time, create references or upstream ID, and malformed refund amounts before a claim. V3 keeps that behavior. V4 journals these inputs and applies its own contract after selection. Generation lookup for these wire shapes uses immutable package material even when the current instance has disabled that generation, so completed idempotency keys remain readable. Preexisting refund method-misuse checks still apply at the RPC boundary.

The callback screen checks the original raw headers before the host filters its allowlist and includes the address suffix for v4. Screening reads keyed markers. Binding checks credential metadata. Only an operation that needs credential values opens the envelope. The host reviews callback identity before projection. A host identity or structural failure therefore precedes any single-event compatibility decision. CallbackOutput exposes only the event ID, payment identity, money, status and ack. The RC host currently rejects nonempty result facts. The adapter and evidence encoder cover both facts fields for future registered values. The RC host also permits an offline create with no upstream ID under its offline-create rules. Both kinds of missing ID use the protobuf empty string.

A valid HTTP receipt that commits during cancellation still counts as a response. The regression initially saw one request, zero responses and one step while the journal had one response. Cancellation and deadline expiry now return UNKNOWN with one request, one response and one step. A secret in the v4 callback suffix and a malformed v4 refund reaching the common v3 structural check also failed their regression tests before the fixes.

| New or updated regression | Rule |
| --- | --- |
| `create_merges_identical_buyer_fields_and_binds_both_sources` | Default intent and callback URL, matching aliases and fixed request hashes for matching and conflicting IPs. |
| `create_rejects_preexisting_identity_and_deprecated_fields` | Create rejects either stored identity field and either deprecated option. |
| `orders_require_created_at_and_refunds_carry_the_original_total` | Absent order facts or create time, full and partial refund amounts, preserved order fields, refund options and the recorded query-refund ID. |
| `malformed_refund_amounts_keep_v3_wire_errors_and_reach_the_v4_host_check` | V3 structural validation remains intact while v4 checks invalid amounts before credentials. |
| `real_component_checks_refund_totals_and_the_routed_wire_id` | Content and address routing, missing and substituted wire IDs, duplicate attributes and invalid refund amounts through the real host. |
| `typed_credential_references_bind_names_and_kinds_without_opening_the_envelope` | Exact names, matching typed and untyped references, and swapped kinds. |
| `callback_screening_includes_the_address_suffix_only_for_v4` | The original v4 suffix is screened for credential fingerprints. |
| `route_maps_only_a_single_order_subject` | Preserves the routed wire ID and checks registered execution codes. Multiple subjects, a refund subject and an ack-only route each yield NOT_SENT `route_unsupported` pending owner support in S5 and S6b. |
| `v4_packages_of_the_other_role_are_rejected_at_admission` | A v4 package whose type differs from the instance role is `plugin_role` at admission, before the loader's own check. |
| `rejection_and_failure_keep_codes_counters_and_no_output` | Rejections, diagnostics, request/response/step counts and exclusion of diagnostics from evidence. |
| `seven_operations_pin_reviewed_output_evidence_and_legacy_instruction_aliases` | Seven fixed exchange digests, redirect/QR aliases, REVERSED, refund success time, verified ack, and unrepresentable event lists. |
| `successful_v3_outputs_keep_their_untagged_evidence_bytes` | Fixed hashes for the four successful legacy output shapes. |
| `form_fields_and_output_facts_keep_their_values_and_order` | Form fields, both facts lists and successful extra codes survive projection. |
| `cancellation_after_a_valid_receipt_preserves_the_journal_response_count` | A successfully recorded response still counts on cancellation or deadline expiry. |
| `preflight_checks_routed_refund_ids_against_the_platform_binding` | The public host preflight uses the mapped platform refund ID for comparison. |
| `http_probe_exercises_all_five_dispatching_operations_over_loopback` | Five real HTTP exchanges through the gateway egress transport and the existing loopback simulator. |
| `registered_v4_requires_order_facts_before_credentials_after_restart` (PostgreSQL) | The credentials table is inaccessible on both sides of a restart. Missing facts still yield a selected-package terminal response. |
| `registered_v4_executes_before_and_after_restart_with_the_same_evidence` (PostgreSQL) | Real replay and registration, fresh execution after restart, identical-key replay, same-key conflict for changed input, GetExchange and replay under a narrowed capability policy. |
| `seven_v4_rpcs_share_dispatch_evidence_and_trade_revocation_rules` (PostgreSQL) | All seven gRPC operations, an unreadable ciphertext column on route, kind mismatch, aliases, full and partial refunds, callback limits and the trade revocation fence. |

The all-export host probe always echoes refund amounts. It cannot produce registration's required `query_refund/amount_mismatch` recording. The seven-RPC test restores that component through the ordinary stored-package loader. The separate registration test uses the replayable single-export development package. No new guest implementation is needed.

Final offline `nice -n 10 make check` passed on Rust 1.99.1. Plugin-host passed 258 library tests, 11 integration tests and one compile-fail doctest. Plugin-package passed 32 tests. The gateway passed 74 library tests, four binary tests and two server tests. The S3h-a pinned digest tests ran unmodified. All 53 archived packages passed corpus verification and their replay reports matched. All nine regenerated bindings matched byte for byte in an isolated output tree.

All six development packages passed their 101 packaged replay cases and reproduced byte for byte in two independent paths. Bench and calibration passed for each package. Each stress run produced 16 reports identical to its serial replay. Both cargo-deny workspaces passed advisories, bans, licenses and sources against the cached RustSec snapshot `c9f6c91`. Its lock required a writable copy of the offline advisory database. Frozen cargo-vet passed with 12 fully audited guest dependencies in an isolated copy. Cargo and Make ran serially through `nice -n 10`. The sandbox refused the requested priority adjustment.

The new public-API consumer tests first failed to compile against S3h-b. The receipt count, suffix screening, malformed refund, refund-subject preflight and missing execution registry entry had observed behavioral failures. The sandbox that wrote this branch could not start PostgreSQL. Against a temporary local PostgreSQL 18 server, all 32 ignored gateway library tests and all 19 ignored release server tests passed after the review fixes, including the three database regressions in the table. The separate five-operation HTTP simulator test and real-component callback tests ran locally. Nineteen targeted mutants of the mapping, evidence and credential binding rules were each killed by a test in the table.

### S3h independent review (S3h-a to S3h-c)

An independent reviewer checked `9566902..bd25a51` and found no path that admits, loads or executes a v4 package in production. It found no v4 input that decrypts credentials ahead of the documented checks. Of its 39 mutants, 38 were killed and one was equivalent after the gap tests below were added.

- **`check` now reads the same rows as startup.** A trade instance keeps revoked packages loaded to finish existing orders. `check` therefore includes them for the trade role, so narrowing the list cannot silently make them unavailable. Verification instances still skip revoked packages. `check_reports_revoked_trade_packages_that_restart_would_reject` and the renamed `predeploy_check_reads_startup_registrations_without_writes` protect this.
- **`Packages::new` refuses `development_hosts` in production**, in addition to configuration (`production_packages_refuse_development_hosts`).
- New tests pin three wiring paths:
  - `v4_host_input_checks_precede_credential_access`: the host input check runs before credentials are read.
  - `v4_route_screens_the_path_suffix_for_credential_secrets`: the v4 path suffix is screened for credential secrets.
  - `v3_empty_create_callback_url_stays_invalid_argument`: a v3 create with an empty callback URL is still rejected.
- **Not changed: retries of a refused package.** The retry loop re-reads a package refused by instance policy and warns about it again each pass. Production registration refuses v4, so a production database holds no v4 rows. A refusal therefore needs an operator to narrow the list, which `check` exists to prevent. The repeated warning keeps that state visible. This is by design; control decided it on 2026-12-02.
- **Not changed: untyped credential references match by names.** The host still validates the value of each kind when it uses it.

The S3i follow-up exercised five individual mutations of four S3h-c rules. The database-free gateway test observed `Ok(())` on an invalid `buyer.ip` when either create arm skipped its attribute check. Removing the URL-routing filter preserved `unsupported_operation` for an allowed POST because `prepare` repeats the guard. For a GET, preflight returned `callback_request` before reaching `prepare`. The PostgreSQL RPC tests cover both methods with inaccessible credential ciphertext, and both create operations with the credentials table hidden. Each checks the credential-decryption counter.

On the transport mutant, the expired operation returned UNKNOWN `transport_response` after dispatch. The restored host retained that code in the attempt and returned UNKNOWN `cancelled`. The same test covers a body-read error recorded during explicit cancellation. On the refund-subject mutant, a missing routed refund ID matched a missing binding. The host regression checks all four presence combinations, including acceptance when both are present and match.

After restoring the mutants, offline `nice -n 10 make check` passed with 263 host and 81 gateway library tests. The two PostgreSQL RPC regressions compiled and await the owner's database run. All nine regenerated bindings matched. All six packages passed 101 replay cases in total and reproduced byte for byte. Frozen dependency checks passed in both workspaces against cached RustSec snapshot `c9f6c91`, and frozen guest vet passed with 12 fully audited packages.

## S3i order state

Draft migration 003 adds `order_states` and the nullable integer `gateway_migrations.min_reader`. Its history row is `(3, 2)`. Section 5.3 describes one new application table. The explicit S3i decision also adds the compatibility column to migration history. Both modes migrate through 002 by default and the CLI reports the draft on stderr. Development accepts `migrate --include-draft`. Production rejects the flag before opening the database. Startup migration still uses the stable path. The schema advisory lock covers DDL, the migration row and grants together.

The primary key is `(role text, channel text, order_id text, code text, state_schema integer, version bigint)`. The platform order ID identifies refunds as well as payments. The table accepts trade rows, manifest schemas 1 through 65535 and positive versions. Every row has a non-null `sealed bytea` and 32-byte `state_sha256 bytea`. The envelope-length check allows zero through 4096 plaintext bytes, independent of wrapped DEK length. An immutable-record trigger rejects updates and deletes. The application receives SELECT and INSERT. Versions have the same retention as the immutable operation journal.

The value is the exact opaque byte string. Credentials and state use the same Vault envelope. State uses the independent domain `aipay.upstream.order-state.v1`. AAD concatenates the domain, role, channel account, platform order ID, plugin code, decimal state schema and decimal version, in that order. Each string starts with a four-byte big-endian UTF-8 byte length. Reads open the highest version under the full key and verify the plaintext length and SHA-256. Missing rows supply WIT none. A present zero-length value supplies some(empty).

On a trade instance, every order-bound operation of a state-declaring package receives the latest committed value. The first create on a new order receives none. A later create with a fresh idempotency key can receive already committed state for the same order. Callback routing has no order. The verification role has neither a state input on the RPC contract nor an order-state access path. A validated manifest determines writers. The current admitted writer names are `create_payment`, `close_payment` and `create_refund`. Section 4.18 illustrates `advance_payment`, which remains a stub in this RC. An undeclared state result is a host `output_structure` failure, including on `query_payment`.

A potential writer takes a transaction-scoped PostgreSQL advisory lock before reading or entering the guest. Its 64-bit key is the first eight SHA-256 bytes of the framed lock domain, role, channel and platform order ID. Writers on the same order therefore serialize across plugin codes and state schemas. The RPC deadline bounds waiting for capacity, a connection and the lock. Writer reservations leave pool capacity for dispatch receipts and readers. Readers use a plain latest-version SELECT and see only committed versions. The lock transaction rechecks the executor and lease generation, appends any reviewed state, seals the exchange and commits its terminal response together. Dispatch and receipt commits retain their independent durability. Recovery can finish a dispatched orphan as UNKNOWN without publishing state. Idempotent replay returns the existing terminal bytes.

A returned state adds a present-only SHA-256 to the end of the canonical result, with payment tag 14 or refund tag 10 and a length-prefixed digest. It has no protobuf field. Credentials are scanned in both WIT directions. Public guest results, diagnostics and Verify acknowledgements screen echoes of state values of 16 bytes or longer. Buffered plugin logs and wire evidence screen every non-empty state. HTTP can carry an upstream session value. If a wire fragment contains state, its public evidence projection retains a hash of that fragment in its body slot and omits the variable wire fields. Receipt status, completeness and journal outcome survive. A reader screens loaded state before persisting the wire. A potential writer persists only a SHA-256 commitment for each wire fragment, since a crash can prevent the new state from ever being identified. The live worker holds at most four request/receipt pairs in zeroizing memory. On a reviewed success, it checks them against the durable commitments and restores clean fragments byte for byte after screening both old and new state. Failure or recovery uses the durable fragments directly. State-free packages retain the existing evidence bytes and request digest.

`check` and startup narrow the explicitly configured capability if the role or installed schema cannot provide it. Startup takes this policy snapshot before loading packages. Restart after applying 003 to advertise an explicitly enabled capability. The default list stays unchanged because `order.state@1` is R3 and has no review. The check uses its read-only transaction. Neither path reads state values or rewrites registrations.

Two future additions can preserve the 003 key, value and AAD. A future owner method can take the same order lock and record an immutable marker for each current plugin/schema version in the existing `commands` table. A dedicated internal command method and the SHA-256 of that version's full AAD identify each marker. Commit them with the owner's idempotent command. A reader checks the marker for the latest version and returns none if it exists. It never falls back to older rows. A new writer appends above the previous maximum, so the new version has a different marker key. This needs no extra column or table, retains every version and distinguishes a valid empty value from absence. A future capability can admit `query_payment` in `state.write`. The existing query WIT result already has `extra.state` and the gateway chooses the lock and terminal write from that declaration. Neither addition requires resealing a row. Enabling an invalidation method would require all active readers to honor the cutoff.

| Regression | Rule |
| --- | --- |
| `include_draft_is_an_explicit_migrate_only_switch` | The CLI accepts the flag once, on migrate. |
| `draft_migration_requires_both_development_and_opt_in` | The four mode/flag combinations select stable, draft or refusal. |
| `state_aad_authenticates_every_key_field_and_version` | The envelope authenticates the domain, framed key and version, including ambiguous concatenations. |
| `verification_and_unbound_routes_have_no_order_state_access` | No state access for verification, unbound routing or a manifest without state. A trade query only reads. |
| `a_later_create_on_the_same_order_can_read_its_committed_state` | Create and query resolve the same read key. The gateway RPC regression also runs a later create against committed state. |
| `reviewed_state_adds_only_its_digest_to_payment_and_refund_evidence` | Both successful output types append only the digest. Empty state is distinguishable from absence. Public replies are identical. |
| `wire_evidence_keeps_clean_parts_and_hashes_parts_containing_order_state` | Clean callback, request and response fragments retain their bytes. Matching fragments carry a digest. |
| `interrupted_writers_persist_only_wire_commitments_until_terminal_review` | A prospective state value cannot be recovered from a durable writer receipt. Restoring clean bytes requires a reviewed success and an exact commitment match. |
| `credential_scan_checks_order_state_in_both_directions` | The real component cannot receive a credential in order state or assemble one in returned state. |
| `state_echoes_in_public_results_and_buffered_logs_are_private` | Under A164 this fixture's long state still triggers `secret_leak` in public fields. Logs screen every non-empty state. Oversized and undeclared writes retain their structural errors. |
| `one_byte_state_is_delivered_by_a_writer` | A writer delivers each one-byte state and withholds the matching log. |
| `one_byte_prior_state_preserves_a_dispatched_refund_result` | A refund whose public ID contains a one-byte prior state still returns its result after dispatch. |
| `public_codes_screen_state_echoes_from_sixteen_bytes` | A public code may echo 15 bytes of prior or returned state. At 16 bytes either source triggers `secret_leak`. |
| `failure_diagnostics_screen_state_echoes_from_sixteen_bytes` | A guest failure retains its 15-byte diagnostic. A 16-byte state echo triggers `secret_leak`. |
| `verify_ack_body_and_content_type_screen_state_echoes_from_sixteen_bytes` | The resolved Verify acknowledgement body and content type each allow 15-byte echoes and reject 16-byte echoes. |
| `short_state_withholds_matching_buffered_logs_on_success` | An operation can succeed while its log is withheld for a one-byte, multi-byte or shifted base64 state match. The same log is released with no state. |
| `short_state_base64_windows_cover_every_determined_alignment` | For lengths 1 through 15, check every alignment with both base64 alphabets, with and without padding or trailing bytes. Empty patterns never match. |
| `shifted_short_state_commits_reader_and_writer_wire_evidence` | A request containing short state only in shifted base64 yields its SHA-256 commitment on reader capture and successful writer publication. |
| `result_fields_screen_state_echoes_from_sixteen_bytes` | A result field may echo 15 bytes of prior state. At 16 bytes the echo triggers `secret_leak`. |
| `callback_evidence_follows_the_state_read_outcome` (PostgreSQL) | A callback that contains no state keeps its raw evidence. An unreadable state row yields NOT_SENT `state_unavailable` and commits the callback. |
| `a_state_read_failing_through_the_retry_window_is_a_replayable_not_sent_result` (PostgreSQL) | A state read that fails until the retry window ends records NOT_SENT `state_unavailable` without dispatch, and the same key replays it. |
| `host_emitted_execution_codes_are_registered` | Every execution code the host emits is in the registry, so a plugin cannot reuse one. |
| `order_state_input_cannot_exceed_4096_bytes` | The host accepts the input boundary and rejects the next byte. |
| `embedded_capabilities_match_the_release_candidate`, `each_implemented_v4_capability_has_a_host_test` (updated) | The R3 registry entry has no review. Its named host regression is `state_writes_deliver_exact_bytes_only_to_declared_operations`. |
| `draft_versions_are_idempotent_sealed_and_isolated_by_the_full_key` (PostgreSQL) | Stable/draft migration, minimum reader, immutable rows, isolation, authenticated opens and latest-version reads. |
| `every_version_requires_authenticated_bytes_and_their_digest` (PostgreSQL) | Reject absent envelope/digest and oversized ciphertext. Empty/binary boundary values round-trip. A substituted digest fails closed. |
| `order_writers_serialize_to_deadline_while_readers_see_the_last_commit` (PostgreSQL) | An uncommitted writer is invisible to the reader. A second writer times out, then acquires the released lock and reads its predecessor. |
| `terminal_state_is_private_replayed_once_and_survives_a_dispatched_fence` (PostgreSQL) | Stateful package admission before/after 003, shared transaction ID, actual WIT input, digest-only evidence, idempotency, manifest locking, query refusal and UNKNOWN after a fence. |
| `released_v090_serves_reads_with_003_application_grants` (PostgreSQL) | The integration runner builds tag `v0.9.0` (`1af06a2`). The current CLI migrates and grants. The released process starts as the restricted login and serves an authenticated GetExchange read. |

The initial registry tests observed the stub tier and the CLI rejected the new switch. The storage tests first failed to compile against the missing APIs. Executable regressions then exposed acceptance of 4097 input bytes, raw state in buffered logs (including oversized rejected state), an undeclared query write classified as a state echo, a prospective session value in a durable receipt, and an unconditional read skip on create. A new create on an existing platform order now resolves the same state key as a query.

Before A164, the offline `nice -n 10 make check` passed with Rust 1.99.1. Plugin-host passed 265 unit tests, 11 integration tests and one compile-fail doctest. Plugin-package passed 32 tests. The gateway passed 86 library tests, six binary tests and two server tests. Both frozen checks and the 53 archived reports passed. Regenerating all nine bindings in an isolated copy produced byte-identical files.

All six development packages passed 101 replay cases and reproduced byte for byte in independent build paths. Their packaged manifests, components and fixtures also matched an independent development build from the S3h-c base (`296e2e7`) byte for byte. Bench and calibration passed for all six. Each stress run produced 16 reports identical to serial replay. Both workspaces passed frozen deny checks against the cached RustSec snapshot `c9f6c91`. Frozen guest vet reported 12 fully audited packages in an isolated copy. The current CLI also refused production `--include-draft` with a database-free configuration.

The sandbox that wrote this branch could not start PostgreSQL. Against a temporary local PostgreSQL 18 server, all 43 ignored gateway library tests and all 21 release server tests passed after the review fixes, including the new database tests. `scripts/test-release-server.sh` built the unmodified gateway executable from tag `v0.9.0` offline, and that executable served a read against a database migrated to 003. Cargo and Make were run serially through `nice -n 10`. The sandbox denied the scheduling adjustment.

### Review

State reads and writer lock acquisition retry transient storage errors before dispatch. A failed open, invalid length or digest, or unsuccessful read produces a replayable NOT_SENT `state_unavailable`. This includes a read that still fails when the ten-second storage retry window ends, and a KMS failure, as a KMS failure on credentials produces `credential_unavailable`. The result belongs to the idempotency key, so a retry needs a new key. Payment uses `op:GrantID` for create and close. Each `order.dispatch_control`, `retry_claimed` and `close_claimed` receives a fresh audit UUIDv7 as its GrantID (payment `internal/orders/postgres.go`, around line 554), so every retry changes the key. Query keys carry a round. Only a byte-identical callback redelivery replays `state_unavailable`, and active query covers it. Credential failures retain `credential_unavailable`. A writer retries its pre-dispatch read with a fresh transaction and the order lock. A terminal transaction error still goes through fencing and recovery. PostgreSQL releases the transaction-scoped advisory lock on rollback or disconnect, and a lost commit acknowledgement leaves the commit outcome uncertain. Reacquiring the lock cannot prove uninterrupted ownership: another writer could have dispatched without appending a version. Retrying the old guest result in that interval would violate order serialization.

A hot order can occupy half the connection pool until the RPC deadline. A lock timeout records NOT_SENT `cancelled` for that idempotency key, and a same-key retry replays it. Startup and `check` require the trade role, migration 003 and effective SELECT and INSERT privileges. Before promotion, the stable runner and 003 must agree on one insertion of the history row with `min_reader = 2`. Stable migration prints the draft notice only below version 3.

Evidence screening commits a fragment containing a verbatim copy of the complete state or a supported spelling. Transforming the state or splitting it across fragments can leave those bytes in evidence. Failed and UNKNOWN writers deliberately retain fragment hashes and receipt metadata because recovery may never learn the candidate state. Verify now durably seals a matching callback's fragment commitment under the lease before giving state to the guest. V4 Verify has no HTTP request step. Recovery releases its undispatched lease, and the retry keeps the original commitment even if the order has advanced. A failed state read also commits the callback conservatively. An orphan from an older binary carries no record of which state version it used.

The gateway moves authenticated plaintext into the guest input without making a second plaintext copy. The generated WIT order still owns an ordinary byte vector. Stateful guest logs remain buffered and are discarded on failures without a reviewed terminal result, since they may contain prospective state. Under A164, the host permits public guest echoes of state shorter than 16 bytes. From 16 bytes onward, an echo of prior or returned state fails closed with `secret_leak`. Evidence and buffered logs screen every non-empty state, including the whole base64 characters determined by its bytes at each alignment. A single byte at offset 1 modulo 3 shares both of its base64 characters with neighboring bytes, so it determines no complete character by itself. The scanner skips that empty window. A state of a few bytes matches most wire fragments and most log lines, so evidence for such orders is mostly digests and their plugin logs are mostly withheld.

Before A164, the focused review tests failed with M19 and M25, the plaintext length guard removed, 003 appended unchanged, and the old draft notice. The old capability predicate accepted missing grants in an offline privilege matrix. All nine bindings regenerated byte for byte. All six packages passed 101 replay cases, reproduced across build paths and matched all 113 pre-review package files. Bench, calibration, stress, frozen deny and frozen vet passed. That review also added seven PostgreSQL tests covering the real grant matrix, transient and permanent reads, credential failure, and Verify recovery. All Cargo and Make invocations used `nice -n 10` serially. The sandbox denied the priority adjustment.

### A164 verification

All eight new regressions failed on the pre-A164 implementation. The one-byte writer and dispatched refund returned `secret_leak`. The 15-byte public code, failure diagnostic and Verify acknowledgement also triggered `secret_leak`. The scanner missed one byte at offset 2, the host released a buffered guest log containing shifted base64, and both reader capture and successful writer publication retained the raw request. With the fix applied, temporarily using the echo view for evidence and logs broke all three corresponding tests. Restoring the 16-byte window minimum for state broke the alignment matrix again.

Offline `nice -n 10 make check` passed on Rust 1.99.1 with 272 host unit tests, 11 host integration tests and one host doctest, 32 package tests, 21 pluginctl tests, and 87 gateway library, six CLI and two server tests. All nine regenerated bindings matched byte for byte. All eight A164 regressions run without PostgreSQL. Against a temporary local PostgreSQL 18 server, all 43 ignored gateway library tests and all 21 release server tests passed on the A164 commit, including the `v0.9.0` read. The two PostgreSQL tests ported from the re-review passed separately afterwards. With them, the final offline `make check` passed 273 host unit tests and 88 gateway library tests, with 45 library and 21 server tests ignored. Cargo and Make ran serially under `nice -n 10`. The sandbox denied the priority adjustment.

All six development packages passed 101 replay cases and reproduced byte for byte across independent build paths. All 113 packaged files also matched their pre-A164 bytes. Bench and calibration passed for all six packages, and each stress run produced 16 identical reports. Both workspaces passed frozen cargo-deny checks against the cached advisory database. Frozen guest cargo-vet passed with 12 fully audited packages.

### Re-review

The original reviewer re-reviewed the fixes and A164 on `5013681`. Every finding is closed, or closed as documentation, except two partial closures. F1 leaves the writer's terminal commit on fencing, as decided. F7 documents hot-order starvation and the replayed `cancelled` outcome rather than fixing them. Of 34 mutants of the changed code, the suite now kills 29. R28 and R34 are equivalent. Three low gaps have no test:

- R14: the error code when a state read fails after cancellation;
- R17: the writer permit cap at its call site, which is tested only through `writer_slots`;
- R23: the lease-generation check in `protect_callback`. A stale owner could rewrite a callback commitment, but only with a commitment of the same callback bytes.

The reviewer's outage test reached no state row, so it never evaluated the failing projection. The ported test first stores a row. It pins the replayable result described in the Review section.

## S4a1 SDK, packaging and replay fixes

Part 1 delivers the independent Rust SDK and its offline crate source. Part 2 adds development build, package, replay and verify commands for v4, the source closure, family scaffolding with `pluginctl new`, and CI family discovery. S4a2 owns recording.

A validated zero-request `create_payment` with `create.offline@1` can carry an observed signature in the redirect query (request-query spelling rules) or any `form_post` field value (raw bytes). HTTP secret placements authorize expansion of credentials into transport requests. The instruction projection uses the operation's original signature descriptors and numbering, preserves all surrounding bytes and counts placed values when checking `unplaced_signatures`. A signed create result discarded by host validation cannot produce a report.

Slot keys and ordered parts accept `{"secret":"webhook_key","decode":"hex"}` or standard padded `base64`. The sample supplies only a format and original byte count. Parse checks require a matching explicit spec, reject unsupported operands and validate sizes for fixed-size primitives. Fresh replay credential material is decoded once per named operand, checked against the spec's length, zeroized and included in outcome scanning. Input, encoded output and expanded wire bytes each have their own 1 MiB limit across the sample. Input charges every use of a part and HMAC or AEAD key at its resolved byte length, including repeated slot references. AEAD nonce and AAD charge their decoded lengths. An RSA selector contributes no private-key bytes.

The SDK has a separate lock, offline directory source and no default exports. Its sole registry dependency is the ordinary, checksum-preserving copy of `wit-bindgen 0.63.0` from the frozen guest vendor. Cargo requires no additional lock-only packages for this graph. SDK cargo-deny accepts MIT and Apache-2.0 and denies unknown registries and Git sources. SDK cargo-vet uses the guest audit evidence. Shared host/SDK vectors cover money, UTC, form/query, strict and canonical JSON, and credential placeholder spelling. The SDK retains JSON source spans for signed values.

### Part 1 verification

Before the replay fixes, an offline redirect fixture failed admission with `signature placement disagrees with descriptors`. Marking the same value unplaced was accepted, and a signed result discarded during host validation still produced a report. The integration tests now replay redirect, percent-spelled redirect and named form placements with fresh keys. They check descriptor changes, missing occurrences, changed spelling and surrounding bytes. Signatures in the redirect path or host, another result field, a form field name or target URL, a percent-spelled form value, or a non-offline create abort the run.

The original parser rejected the whole-credential decoder with `invalid sample members`. The parser tests cover missing or mismatched specs, unknown decoders, slicing, unnamed members and an AES key of the wrong decoded length. Malformed actual text and length mismatches are also tested at the material decoder. A real guest verifies the independently computed HMAC. Substituting credential text for the decoded key broke that round-trip. Removing decoded bytes from the scan allowed an echo through and failed its test.

The original budget check accepted two slots at the combined limit plus one byte. Restoring a per-slot counter after the fix reproduced that failure. Additional boundary coverage charges both keys, a 12-byte nonce and the AAD against the same remaining budget.

Offline SDK resolution first failed at the missing directory source. Before implementation the native contract tests failed to resolve the new APIs, and the empty example had no query export. An extra generated file failed the complete binding comparison. A query value ending in a question mark initially swallowed the separator before a credential placeholder. The test retains the original target bytes. The first full query example measured 36,705 bytes. The smaller example posts the wire ID directly and parses its response without collecting fields into a vector.

On `aarch64-apple-darwin` with Rust 1.99.1, the release examples were wrapped with the pinned wasm-tools and stripped with `wasm-tools strip --all` before loading. Standalone create-refund exports the requested world. Admission rejects it for the missing query-refund operation, and admits the paired trade component.

| SDK example | Stripped bytes |
| --- | ---: |
| Query payment | 27,514 |
| Create payment | 27,090 |
| Close payment | 22,440 |
| Create refund | 22,878 |
| Query refund | 22,427 |
| Callback | 25,679 |
| Verification with both queries | 33,215 |
| Trade with both refund operations | 28,275 |
| Query with raw JSON spans and host crypto | 60,830 |
| Signed create used by replay tests | 40,108 |

Query payment is 5,254 bytes below 32 KiB and imports no crypto. With the host toolchain already built, SDK formatting, clippy, native tests, drift, and the component matrix took 21.08 seconds on this Mac. The six SDK-backed replay tests took another 14.85 seconds in a separate invocation. An empty SDK Cargo home and target successfully ran the native suite offline in 2.95 seconds. Hosted Linux and macOS times and Linux component sizes await CI.

The final offline `make bindings` and complete SDK drift check passed. All frozen guest and independent probe bindings matched the checkout. `make check` passed in 440 seconds, including 285 host unit tests, the separately invoked SDK component matrix, and all 53 archived report comparisons. A subsequent focused projection test also passed. Permitting one request in the offline projection made that test miss the protected value. The same test checks a signature simultaneously placed in an allowed query and another result field. Isolated native SDK mutations of the registry constant, JSON depth bound, raw span, graph node limit and money grammar each failed its named test.

Frozen `make deny` passed advisories, bans, licenses and sources for the host, historical guest and SDK against cached RustSec revision `c9f6c91a44dbad9d71742329e9df061279f9c4be`. Frozen `make vet` reported 12 fully audited historical guest dependencies and one fully audited SDK dependency. Verification used writable local cache copies. The sandbox refused the scheduling adjustment on `nice -n 10`. Cargo and Make commands were issued serially.

All six legacy packages built, passed 101 replay cases, reproduced byte for byte across two paths and passed bench and calibration. Each stress run produced 16 reports identical to its serial replay. Every archived report blob also matched the base commit and its recorded digest. The existing EPay signing, transport, callback and evidence tests passed, and the CLI retained its record command. Live EPay recording against the external simulator and hosted CI were outside the offline run.

### Part 2 source closure

Before the first family build, the v4 closure is defined as SHA-256 over unsigned
64-bit big-endian length-prefixed byte strings. Feed the domain
`kaivo.plugin.source-closure.v4`, the canonical JSON descriptor and, in sorted
checkout-relative UTF-8 path order, the three strings `file`, path and contents.
The descriptor binds the family, role, operation features, resolved compilation
units and features, target, host triple, release profile, remaps, componentization
arguments and builder, SDK, Rust, Python, wit-bindgen and wasm-tools versions.

The file records cover the family's Cargo.toml, Cargo.lock, .cargo/config.toml,
dependencies.json, the selected role and protocol Cargo.toml and complete src/
trees, sdk/rust/Cargo.toml and complete src/ (including checked-in bindings),
scripts/generate-v4-sdk.sh, all WIT inputs under wit/v4, rust-toolchain.toml,
build-config.json, scripts/build-v4.py and every regular file (including
.cargo-checksum.json) in each compiled registry package under third_party/cargo.
The source role manifest supplies operations and package metadata. Its exact
packaged bytes have their own package digest. Fixtures have their own digest.
The sibling role sources, other families, SDK examples, recipes, CI and audit
records do not enter the component closure.

### Dispatch, family review and verification

The strict generation reader checks a regular manifest of at most 65,536 bytes.
Only generation 3 enters the historical guest builder or EPay recorder. Generation
4 builds `plugins/<family>/trade` or `verify` and checks the type, derived code,
SDK features and component interfaces. Unknown generations, duplicate members
and malformed selectors fail before compilation. A dirty v4 build requires
`--allow-uncommitted`. Only a full local commit ID can be verified.

Each family maintains its own lock and registry pins (version, package and index
checksums, exact features), deny policy and vet imports of the SDK and guest
audits. Native compiler extensions need separate review by the builder. The one
reviewed registry build script is the pinned wit-bindgen script. The builder
takes fresh source and target directories, checks both host and target metadata,
and checks each compiler unit's dep-info. The compiler wrapper replaces Cargo's
path-dependent symbol metadata with the first 16 hex digits of SHA-256 over the
canonical JSON array of package name, package version, crate name, crate type,
target (or `host`) and sorted `--cfg` arguments. Its version and the actual unit
features are in the closure descriptor. Cargo still selects and links the
artifacts. The family workspace, SDK and historical guest retain independent locks.
Two same-name, same-version crates from different sources would collide under this compilation-unit metadata rule (package name, version, crate name, type, target and cfg), while the closure restricts sources and the build compares metadata with the compiled units.

`make repro` generates a family in a temporary Git repository, checks the
generated CI script, builds and replays both roles, and verifies the committed
packages from another checkout. It exercises the negative admission, dependency,
fixture and path boundaries and changes an unrelated family, the sibling role
features and a used SDK source. The CI matrix also discovers checked-in
`plugins/*/ci/check.sh` scripts. The zero-family case and deny/vet discovery
across two families run in `make check`.

The obsolete undeclared-form-field rejection and declaration-list validation
(empty, duplicate, invalid, oversized, and missing form/offline prerequisites)
were removed. The raw-only marker test remains. Live and replay execution
exercise raw, hex and base64 credentials in both instruction placements. A
form field name, form target, redirect host or path, another result field, or a
create with dispatch cannot carry a signature marker.

S4a2 adds recording recipes, loopback capture, in-memory sanitization and
fresh-key replay before fixture publication. The starter includes only a
recording README and synthetic queries. Release tooling must produce
`release.json` beside the package, with per-file sizes and hashes, all three
digests, source commit and build run. This remains **required before the freeze gate**.

### Part 2 regression evidence

| Check | Observed failure before correction |
| --- | --- |
| Offline instruction markers | Removing the form declaration from the test manifest caused `signature placement disagrees with descriptors`. A changed HMAC descriptor still returned a report. The location tests also caught a rejected create without the `secret_leak` classification. |
| CLI dispatch and material | The old CLI required `--dir` for `new`, required a guest member for `build`, and rejected `abi_rc` in package, replay and verify. The passing workflow compares the exact manifest, component, fixture paths, bytes and passing reports. |
| Closure and compile units | Workspace metadata included an optional registry dependency selected only by verify. The trade build failed with `metadata and compilation disagree`. The role-specific Cargo tree now reconciles metadata with the actual compiler messages. An edit to uncompiled vendor source also used to fail checksum validation for trade. Only resolution metadata is staged for a lock-only crate. The role that compiles it still checks its complete file set and bytes. |
| Canonical manifest and protocol | A legal enum value containing a newline caused `noncanonical packaged manifest`. The host canonical encoder now supplies the build output. The native protocol test initially accepted the noncanonical amount `073`; the template now uses the SDK money validator. |
| Two-path verification | Fresh builds with identical closures had different core module function orders. Cargo's SDK fingerprint included the external path dependency's absolute path. Adding a constant target rustflag still produced two digests in eight builds. Normalizing the compiler unit metadata fixed the independent builds. |
| Dependency review and discovery | The SDK check rejected a legitimate family-only vendor directory, then accepted a linked family lock in the negative test. The Make discovery test initially failed with no `family-check` target. The first generated vet store failed cargo-vet's locked formatting check. The generated policy now passes the real tools offline. |

### Part 2 verification results

On `aarch64-apple-darwin` with Rust 1.99.1, the final two-checkout acceptance
run took **107.78 seconds** with the generated family's deny and vet checks
enabled. Both roles replayed their five synthetic cases. The verifier reproduced
the following bytes from temporary commit
`f2bd0afbd5e07effb32d3cc868a4c5bf89632208` while the second checkout had a
deliberately unbuildable working copy of the selected crate.

| Role | Wasm SHA-256 | Canonical manifest SHA-256 |
| --- | --- | --- |
| trade | `a6e4db113450c1f49ae1f4099e3c2594c30419ee5c3a551e488e4cf7fa415b62` | `0d99bb9c2b6b02ab61b236b8f5a76dd255287a8b28e7e6eec41c101ea18cca8f` |
| verify | `cad65342a020779c2fbbca39ad99d4992a9fc5a1f060e753950346cad502965f` | `13d34e7a8e05aa60a1b9665c35a3d5e7a3bd52fd4d6561f7416a5e6123032596` |

`make check` passed in 558.95 seconds. The host unit suite had 288 passes and
the separately invoked SDK component matrix passed. All 53 released reports
matched their archived bytes. Legacy EPay recorder tests passed.
`make bindings` regenerated 2 frozen guest, 7 probe and 7 SDK files in an
isolated copy. All 16 files matched byte for byte. Frozen deny passed against
the local advisory database with the same 13 host duplicate-version warnings
as part 1. Frozen vet reported 12 audited dependencies for the legacy guest
and one each for the SDK and generated family.

The acceptance restricts Git to the file protocol. With `FAMILY_AUDITS=1`, as on the Linux CI job,
the generated family runs `cargo deny --offline` against the advisory database that `make deny`
fetched earlier in the job. The first CI run failed because that audit tried to fetch the database
over HTTPS.

`make replay repro` passed in 267.16 seconds including all 101 legacy cases
and byte-identical rebuilds of all six legacy packages. Bench, calibration and
stress passed in 111.99 seconds, with 16 identical stress reports per package.
All Cargo invocations ran serially under the nice wrapper. The sandbox refused
the priority adjustment and the measured inherited process niceness was 10.

Discovery and vendor-policy tests took 0.51 and 0.11 seconds respectively.
The focused replay suite took 19.50 seconds, compared with 14.85 seconds
recorded in part 1. Together with acceptance these measurements imply about
113 seconds of additional local execution for the CI job that runs all checks.
Hosted matrix timing and Linux reproduction await a CI run.

### Part 3 mutation results

The reviewer's run killed mutants that dropped the zero-request condition, projected the entire redirect value, allowed a signed rejected create, accepted percent spellings in form values, projected form field names, exempted instruction values and fields from credential scanning, or accepted a descriptor-less value (dropping the `create.offline@1` check was equivalent because admission requires it whenever `offline_operations` is present). The new redirect regression killed the spelling-check mutant when a raw signature followed by literal `_PCT` incorrectly passed replay, and the restored code passed the ABI v4 suite, `make check`, binding drift, plugin replay and reproducibility, dependency audits, benchmarks, calibration and stress.

## Plugin commit guard

Under sections 3.8 and 4.16, a non-merge commit that touches `plugins/<family>`
or a path below it must stay within that one family. Family names follow
`pluginctl new`. Deletions and both sides of renames count. New vendor crates
belong in a separate dependency commit so reviewers can audit shared
`third_party/cargo` changes independently of the plugin that uses them.

Pull requests check `base.sha..HEAD`. Pushes to `main` check `before..HEAD`
and require manual review if `before` is zero, missing or not an ancestor.
Other branch pushes check `merge-base(origin/main, HEAD)..HEAD` on every push.
The guard skips merge commits because `main` only accepts fast-forward updates.

All 30 rejection assertions failed against a permissive stub. The implemented
guard passed all 15 temporary-repository tests, and the CI workflow parsed
locally. Hosted CI timing remains unverified.

## SDK gaps from S7 (encoding, JSON members, form, fixture-free build, key-set verify)

| Change | Regression and observed failure before the change |
| --- | --- |
| Byte encoding | The SDK consumer failed to compile because `encoding` was missing. `crypto_encoding_vectors` runs the same hex, uppercase hex, standard Base64 and Base64url cases against both workspaces, including invalid bytes, whitespace and trailing bits. `sdk_decoders_require_canonical_padding` checks empty input and the SDK-specific padding rules. Host credential decoding retains its existing acceptance of either padding convention and its nonempty-material requirement. |
| JSON accessors | The consumer found a private `Kind` and missing accessors. `json_members_follow_document_order_and_expose_typed_values` checks unescaped names, nested and empty objects, duplicate rejection, all six kinds and wrong-kind calls. Object iteration follows the document, while canonical output sorts keys. `json_integer_accessors_respect_spelling_and_range` checks both integer limits and overflow. The strict object reader rejects fractions, exponents, negative zero and values outside its integer range before exposing a value. |
| Form values | The consumer failed to resolve `form::single`, `all` and `set`. `form_accessors_distinguish_absent_empty_and_repeated_bytes` checks binary field names and values, repetition order, insertion and replacement without disturbing sibling fields. |
| Fixture-free v4 build | `v4_build_with_fixture_directory_absent` failed with OS error 2 and `v4_build_with_fixture_directory_empty` failed with `empty fixture set`. Both now exercise the real builder, development admission and component load, then check the source digest and the two output files. Package and verify still reject this output with the existing missing-file error. The v3 missing-fixtures control passed before the change. |
| JSON string literal | S7b asked for the private quoting routine. `json::quote` returns a quoted literal spelled as canonical serialization spells strings. `quote_spells_strings_like_canonical_serialization` round-trips quotes, backslashes, controls, DEL, U+2028 and a surrogate pair through the strict reader and canonical output. A shared canonical vector with the same characters passes in both the host and the SDK. |
| RSA set verification | As an rc refinement of standard 4.6, a missing key ID tries every approved key of the set and returns a boolean. The host holds the set as a map keyed by ID, so it tries keys in ascending ID order; the result does not depend on the order. Explicit selectors, single public keys and the four-key limit retain their previous behavior. The unit test initially trapped with `crypto_key`. It covers both signers, a mismatch, an unknown selector and one credential read. The existing single-key test covers a missing ID. |

The real SDK component replay initially failed with a two-key set. Its `rsa-sign` slot selects the second signing pair by ID, and the guest calls verify without an ID. A verify call returns a boolean, so it contributes no compute descriptor or entry in `unplaced_signatures`. Restricting the no-ID path to the first key failed both the RSA unit test and the real-component replay.

The host's existing observations track wire identifiers and computed bytes, and its evidence has no field for the verified RSA key ID.

Offline `nice -n 10 make check` passed on Rust 1.99.1, including the nine SDK component configurations, 293 regular host unit tests and all 53 archived v3 replay reports. Each archived report also matched its SHA-256 and the bytes at `3a002f7`. Running `make bindings` in an isolated copy reproduced all 16 binding files byte for byte. An independent Python comparison matched all 25,044 codec results. The sandbox denied the scheduling adjustment requested by `nice`. Cargo and Make invocations ran serially.

All six legacy development packages passed their 101 replay cases, reproduced byte for byte across two build paths, and passed bench and calibration. Each stress run produced 16 reports identical to serial replay. The v4 two-checkout build, package and verify suite passed for both generated roles. Frozen deny passed for all three workspaces against cached RustSec revision `c9f6c91`. Frozen vet reported 12 fully audited legacy guest dependencies and one fully audited SDK dependency.

## S4a2 recorder

Run A records one synthetic v4 role at a time. Build the component at `dist/build/<manifest code>` before invoking the recorder. This location lets the recorder read the two package inputs without launching the compiler or creating a temporary build. The built manifest must match the source declaration after removing build provenance. An uncommitted build requires the explicit development switch. Recording uses the admitted component's digest.

The caller provides a variable name or a simulator field for each credential. A simulator selector reads the selected account from the guarded loopback credential endpoint. Run A protected every string in that reply, including public metadata that happened to collide with evidence. The run-wide inventory includes unselected accounts and read-only keys. The control bearer comes from the recorder process environment. Recipe and shape files are opened relative to the family recording directory, with no-follow directory traversal, regular-file checks and bounded reads.

Capture uses the host's endpoint, placeholder, dispatch and operation checks. The transport observes the logical template at open and connects to the pinned IP socket. The expanded request lives through one send. The observer shares the S3g graph descriptors, operand boundaries, spelling comparison and instruction projection. Placement transforms and secret-dependent graph intermediates feed the same run-wide inventory. Guest UTC and the 32-byte public seed are recorded per operation. The watchdog keeps its monotonic clock.

The callback listener registers synthetic paths against platform order and refund IDs. It checks the public message shape, keeps repeated headers and the raw query and body, and sends the declared acknowledgement. A content-routed verify uses the chosen subject's wire IDs. The in-memory order state belongs to the invocation's account, role, component and schema. A completed declared writer can publish an exact recipe-approved synthetic state, including an empty one. Each earlier guest operation in a driver sequence gets its own fixture with a scenario and action index. The last operation uses the author's scenario name.

`CapturedSet` holds the candidate canonical bytes in memory. Scanning covers every fixture path, key and member, typed bytes and nested encodings with one inventory across all scenarios. A shape mismatch prevents publication. Reviewed shape literals cannot declare named signatures or ciphertext public. The validator initially accepted an `X-Upstream-Signature` shape. The listener and credential provider drop before `ScannedSet` enters S3g with fresh keys. A passing report with digests must also pass the capture-inventory scan. Only `ReplayPassedSet` can reach the private sibling staging directory. Publication fsyncs files and directories and uses a no-replace rename relative to the opened destination parent.

### Run A regression evidence

| Property | Test and observed development result |
| --- | --- |
| Generated recipes, source-only validation and confinement | S4a1 generated only the recording README and rejected the check flag with `missing option value`. `recipe_validation_needs_only_source_and_confines_paths` covers unknown, duplicate and positional members, missing coverage, literal credential selectors, traversal, symlinks, business control paths and unresolved slots. A success recipe with category rejected was initially accepted. |
| Graph observation and byte spelling | `capture_emits_the_descriptor_and_spelling_that_replay_checks` initially failed to compile because the capture façade was absent. It checks the prefix, node and credential references and the percent marker. The existing replay tests still exercise spelling boundaries, repeated values, instruction projection and exact request comparison. |
| Inventory and encodings | The late-discovery inventory test initially failed to compile without the inventory. `capture_scan_decodes_nested_and_literal_plus_percent_spellings` subsequently returned `missed spelling` for the literal-plus/mixed-percent case. An independent check then exposed a skipped value before a duplicate JSON key inside a Base64 body. The scanner now visits each string token and checks nested encodings. |
| Real transport, faults, replays and canaries | `capture_gate_and_two_offline_reports` uses the starter, a FIFO, proxy environment, guarded peer, distinct selected/sibling/read-only/control values, refused connection, reserved-marker replay failure and an existing destination. The fake stops before the two report byte comparisons. `signed_wire_faults_and_derived_canaries` independently checks wire HMAC and transformed authentication. It reflects decoded key bytes, a transform intermediate, HMAC text and pre-encoding bytes. The first late-reflection implementation stopped at the early shape mismatch before discovering the last HMAC. A second-step HMAC remains unplaced as number 2. An independent hash checks the UTC timestamp and the next nine public seed bytes after the first step consumed three. |
| Callback, state and logs | `callback_wire_and_registered_order_are_bound_together` initially could not resolve registration or subject binding. It exercises a real socket, guarded sender, repeated values, binary bytes, wrong-order refusal, routed ID preservation and an unexpected header. `only_declared_public_state_advances_and_empty_is_present` initially lacked the order-state model. `protected_panic_has_fixed_output` checks a child process with a random panic payload and backtraces enabled. The integration tests inspect stdout and stderr on success and refusal. |
| Publication | The fake monitors the output parent from credential acquisition. Negative runs also compare its modification time. `error_before_rename_cleans_every_staged_file` injects an invalid second staged path. The destination-race tests open both publishers before the winner and check an existing empty directory as well. |

In an isolated source copy, six focused tests passed before mutation and all six failed with their protection removed. The mutations allowed replacing an empty destination, restored the default panic hook, skipped the public-state comparison, skipped the cashier origin comparison, discarded repeated header values, and skipped the registered order/refund comparison. The checked-out sources retained the guards.

### Run A local verification

On aarch64-apple-darwin with Rust 1.99.1, `make bindings` regenerated all 16 binding files in an isolated directory and the complete trees matched. All 53 archived report blobs matched both commit 4ff864f and their recorded SHA-256 digests. The full offline `make check` passed in 800.2 seconds, including 292 host unit tests, the separate SDK component matrix, the recorder integration tests and corpus replay. The two historical EPay source roles still reached the legacy control-token check. The recorder integration suite ran without an external simulator. The final `make replay repro` passed in 356.9 seconds, including 101 cases across six legacy packages, their two-path rebuilds, and the generated trade and verification package checks. The only change to `scripts/check-v4-reproducible.py` is the exact generated recording-directory file set. Bench and calibration passed for all six legacy packages. Each stress run produced 16 byte-identical reports. Offline deny passed advisories, bans, licenses and sources in all three workspaces against cached RustSec revision `c9f6c91a44dbad9d71742329e9df061279f9c4be`. Frozen, locked vet reported 12 fully audited historical guest dependencies and one SDK dependency.

The focused signed-guest clock, seed and unplaced-signature check passed again after extending its independent assertion. Final formatting and pluginctl all-target clippy with warnings denied passed.

Commands used the nice wrapper and offline dependency resolution. The sandbox reported a denied priority adjustment and the measured inherited niceness was 10. The Linux loopback-only CI step uses a separate network namespace. Hosted execution and recording against the separate simulator were outside this run.

### Run B inbound material and buyer data

A response or callback declaration pairs an exact wire template with scoped slot and buyer-field selectors. The recorder locates the original JSON token or ordered form value, verifies RSA with the selected public key, recomputes a digest or HMAC, or authenticates AES-GCM. A wrong-message declaration requires an invalid observed signature and adds a fixed public prefix on replay. The recorder constructs slot operands from sanitized byte ranges, named credentials and earlier slot outputs. The host's capture observer checks coverage of inbound crypto sightings. The writer uses the replay parser for the cumulative input, output and expansion limits before adding the fixture to the captured set.

Required buyer attributes come from named synthetic generators. Nested form JSON and opened resources retain the bytes surrounding each declared substitution. Unclassified fields, mismatched public templates and outcome changes prevent publication. When a captured HMAC signs a field that needed substitution, its public-fragment descriptor must name the sanitized bytes. The initial fresh-key replay failed until the writer mapped the hashes of the independently selected byte spans. The recorder still checks the live guest's original outcome.

Each declared public identity pins a selected-account credential-endpoint field to a reviewed `expected` string and can bind the matched literal to a manifest config field. Capture resolves identity placeholders in reviewed wire templates and result strings. The manifest credential names, selected credential sources, sibling accounts, read-only credentials and control bearer stay covered by the run-wide inventory.

The callback fake uses a control-authenticated listener origin. Its test component verifies the envelope with the explicit current or old key ID and parses the raw signature with the existing SDK form API. The recorder opens the AES-GCM resource independently. The test runs successfully with the current SDK and host. The separate SDK changes, fixture-free builder and public-set verification without an ID belong to the other branch.

### Run B regression evidence

| Property | Local evidence |
| --- | --- |
| Independent inbound bytes | The first signed-response integration run failed at the assertion for an independently diagnosed bad signature. The passing tests cover an ignored RSA signature, HMAC with a hex-decoded key, a Base64-decoded secret operand, exact nested form and decimal JSON spans, repeated headers and ordered excluded fields. An absent or ambiguous selector produces trusted indices. A referenced shape initially accepted an explicit null that the inline schema rejected. Both now use the strict member check. |
| Public identities | The guarded peer reflects its undeclared merchant ID in an ignored wire header and the run fails at the pre-write scan. Exempting that field without a declaration killed the integration test. A declaration with a matching literal supplies the same public merchant ID to config and an identity placeholder. Manifest credential names and aliases of selected credential fields are rejected. |
| Buyer data, encryption and rotation | The real callback accepts independently signed deliveries under each of two generated RSA pairs and rejects a wrong-message signature. It uses an AES-GCM envelope and a signature over the exact envelope. The fresh-key signature takes the base64 ciphertext from slot 0. The fake supplies bad ciphertext under a valid signature, an unexpected decrypted field, a valid signature declared defective, and a buyer substitution that changes the replay outcome. Suppressing generated required attributes stopped the create at scenario 0. The fake also checks the generated buyer value in the first business request. A short state from an earlier order and an approved public reference that collides with a captured buyer value both fail the whole-set scan. The output parent is checked after every refusal. |
| Literal instruction text | The existing example component computes a real HMAC, joins two public strings, then emits the literal marker in the redirect query or a form field. With the guard removed, both fresh-key reports incorrectly passed and both regression tests failed. Both tests passed after restoration. Run A had moved the guard to `replay/observation.rs`. |
| Privacy matrix and egress | Before logical-field reconstruction, the repeated-value regression failed with `logical field escaped the inventory`. The gate now inspects concatenated repeated header and form values and adjacent decoded data operands. The scanner tests cross fixture locations and member names with raw, hex, Base64, UTF-8 JSON escapes and mixed percent spellings next to malformed escapes. Typed byte fields exercise short values at all three Base64 offsets. Live cases cover unclassified repeated fragments, nested apparent IDs, decimal renderings, ignored values, a cashier on a second origin, a missing endpoint binding, proxy variables, redirects and an unauthorized callback. A second loopback listener counts attempted outside connections. A cashier regression initially lost the verified live URL after replacing its buyer field. Live navigation now retains the original URL in memory and rechecks its origin. |

### Run B local verification

On aarch64-apple-darwin with Rust 1.99.1, all 11 `cargo test -p pluginctl --test record_v4` integration tests passed in the focused run and again under `make check`. Both documentation examples passed the actual credential-free CLI recipe check. The final offline `make check` took 252.6 seconds, including the SDK component matrix, 294 host unit tests, 25 pluginctl unit tests and corpus replay. All 16 regenerated binding files matched the checkout. All 53 archived v3 reports matched their SHA-256 names and the bytes at 3a002f7.

The final `make replay repro` took 176.2 seconds. All 101 cases passed across six legacy packages, all six packages reproduced byte for byte, and the v4 trade and verification two-checkout acceptance passed. Bench, calibration and stress passed, with 16 identical stress reports for each package. Frozen deny passed advisories, bans, licenses and sources in the root, guest and SDK workspaces using cached RustSec revision `c9f6c91a44dbad9d71742329e9df061279f9c4be`. Frozen, locked vet reported 12 fully audited guest dependencies and one SDK dependency.

Top-level Cargo and make commands ran serially with the nice wrapper and offline dependency resolution. The sandbox denied the priority adjustment and the measured inherited niceness was 10. Hosted Linux CI, recording against the separate simulator and integration after the SDK rebase remain unverified.

### S4a2 independent review fixes

The simulator's credential handler returns an account map of flat string maps for all seven styles. JSON-RSA puts its request, query and callback keys in the account map. Form-MD5 puts both shared secrets there. EPay V1 and V2 put the decimal-string `pid` beside shared or RSA material respectively. Alipay and WeChat V3 mix merchant identifiers and serials with keys. REST bearer mixes `merchant_account` with trade, read and webhook credentials. A field declaration therefore needs checks on both its name and its actual value.

Before contacting the peer, the recorder validates field names and checks each literal for identifier syntax, the 64-byte limit and PEM armour. After acquiring the protected reply and environment values, it checks exact aliases and both directions of substring overlap. Only the selected account's explicitly declared fields qualify. The threshold for a protected substring is eight bytes. An exact collision fails at any length. Environment credential names must match `^KAIVO_RECORD_[A-Z0-9_]{1,64}$`. The control token belongs to authenticated control traffic.

At `be623f7`, the reviewer's test published both `read_token` and the unused `request_mac` through `config.merchant`. A source-only recipe also accepted `GITHUB_TOKEN`, and capture accepted an identifier longer than 64 bytes. The regression tests cover each sensitive name fragment, environment suffix boundaries, invalid identity literals, nested sibling values, both substring directions, and exact short aliases. A numeric merchant ID and a 40-hex serial pass together and appear in their declared fixture config fields.

The form-MD5 callback initially failed at scenario 1, action 1, callback slot 0 with the new selector. `form_md5_callback_records_encoded_pairs_and_replays_with_a_fresh_key` uses an SDK guest, a loopback delivery and an independently computed MD5. The decoded default refuses the callback. With `fields.encoded`, the operand retains `paid_at=12%3A34%3A56`, the escaped UTF-8 name and the plus sign. An escaped spelling of `sign` is excluded. The offline replay report matches the digest returned by recording. `encoded_query_pairs_preserve_escape_spelling_and_stable_decoded_order` also covers interleaved duplicate names, lower-case escapes, an omitted empty field and the query source.

The gate module owns the private fields of `ScannedSet` and `ReplayPassedSet`. Previously the recording session constructed both wrappers directly. In production only the fixture scan constructs the former and only fresh replay followed by the report scan constructs the latter. The scan moves out of the completed capture inventory and stays with the checked fixtures until the report passes. The publisher takes a replay-passed set. Direct-construction probes from the session failed with E0451 for the scanned fields and E0603 for the replay-passed constructor. Publication unit tests exercise the private writer with synthetic bytes.

All nine tests from the review patch retain their rule coverage. Reapplying S6 failed the spelling table. I4 and R2 failed the identity-literal and symlinked-record tests respectively, and P4 failed the destination symlink test. The other publication tests preserve a non-empty racing destination and verify that eight concurrent publishers produce one complete winner across twenty rounds. The split-member test reports the scanner's reach. The macOS test runs the CLI under Seatbelt with a denied home directory, process restrictions and a loopback proxy trap. Its positive control permits the probe executable itself so a failed stat exercises the file rule. The macOS CI job explicitly invokes this test.

| Mutant | Result and distinguishing observation |
| --- | --- |
| T3 | Killed. `business_wires_reject_the_control_token_before_sending_any_bytes` observed bytes on the peer when the URL check was removed. It also exercises both header positions and the body. |
| C6 | Killed. `env_only_credentials_are_protected_through_report_scan` sets an unused environment credential to a preceding run's package digest. The simulator never returns that value. Removing acquisition-time protection allowed publication. |
| I1 | Killed. At the first review, removing the identifier check admitted punctuation in the fetched merchant ID. The current recipe-check test covers punctuation in the required literal. |
| L2 | Killed. Formatting the underlying serde unknown-field error exposed its generated member-name canary on stderr in `underlying_recipe_errors_are_absent_from_both_output_channels`. The test captures both output channels. |
| N10 | Killed. `independent_witnesses_must_cover_every_guest_crypto_sighting` still had an unmatched RSA sighting after the digest witness was consumed. The mutant accepted the incomplete witness set. |
| S5 | Killed. `numeric_members_are_scanned_in_their_parsed_spelling` supplies an exponent-form JSON number whose parsed decimal spelling contains the canary. Removing the scalar walk admitted it. |
| N2 | Killed. `recipe_validation_needs_only_source_and_confines_paths` accepted a wrong-message slot in a positive case during offline declaration validation. |
| N3 | Killed. `nested_form_span_order_and_negative_signature_are_independent` projected the captured bad signature with the negative flag clear. |
| N11 | Killed. Both the declaration and projection tests failed independently with the two guards removed together, before replay. |
| S13 | Killed. `intermediate_graph_digest_protects_its_pre_encoding_bytes` supplies an earlier typed body containing the raw intermediate digest of a two-node graph. After the state drops the whole-run scanner must refuse that body. Removing both protections admitted it. The live recorder test also reflects the raw bytes of a future terminal HMAC in the first response. With both guards removed, capture reached the final scenario and missed that earlier value at the scan gate. Either individual guard caught the terminal HMAC. |
| G2 | Killed. `env_only_credentials_are_protected_through_report_scan` reaches a passing replay with a canary present only in its report. Dropping the report scan published the set. |
| C3 | Killed. The same test supplies a different environment credential with the control token strictly inside its value. Removing the containment check bypassed the required acquisition failure. |
| C5 | Killed on the reviewed code. `control_token_is_never_a_recipe_env_source` accepted the reserved name without its explicit guard. The new namespace independently excludes that name. |
| R6 | Killed. `credentials_endpoint_is_reserved_for_acquisition` accepted an authenticated GET to the reserved endpoint during source-only recipe validation. |
| S8 | Equivalent for successful recording. The crypto graph registers derived nodes' raw and encoded results in the same run-wide inventory as each node executes. It tracks secret operands, dependencies on earlier nodes and data containing a previous signature. Run-end registration repeats protection for the observed terminal results. The late raw-HMAC integration case still passed with only S8 applied. |
| S9 | Killed. The intermediate-digest test failed with only the in-graph raw-byte registration removed. Run-end registration covers terminal results and cannot reconstruct a nonterminal digest from the final hash. |
| S11 | Equivalent on the recorder acquisition path. `Inventory::credential` already protects the decoded bytes of every selected credential before guest entry. It covers hex and both Base64 alphabets with and without padding. When multiple Base64 decoders accept a spelling, they yield the same bytes. `credential_acquisition_covers_every_guest_secret_decode_format` checks the raw bytes in the acquisition scanner for each encoding and passed with S11 applied. |
| E1 | Killed. `a_callback_from_a_non_loopback_peer_is_refused_before_reading` supplies foreign peer metadata to the callback reader over a real loopback socket. Without the check the reader accepted the request. The matching loopback peer can still read the original bytes. |
| P5 | Killed. `staging_refuses_an_existing_file_without_truncating_it` precreates the basename in an open directory. Substituting truncate for exclusive create reopened the winner. |
| P6 | Killed. `a_successful_write_still_propagates_a_file_sync_error` uses a writable socket descriptor that accepts the entire payload and rejects fsync. Skipping file sync falsely reported success. The staging loop propagates the error before rename. |

### S4a2 review verification

On aarch64-apple-darwin with Rust 1.99.1 the focused recorder command ran 24 tests. All 23 portable tests passed. The managed sandbox rejected the macOS Seatbelt positive control with `sandbox_apply: Operation not permitted` before the recorder could start under the requested profile. The same test stopped the unfiltered `make check`. The native macOS CI step enforces this test. Hosted CI was unavailable during the offline run.

All 33 pluginctl unit tests and all 301 enabled host unit tests passed, including the five focused capture tests. The separate SDK component matrix also passed. Workspace rustfmt and Clippy with warnings denied passed. An isolated `make bindings` reproduced all 16 generated Rust binding files. All 53 archived regression reports matched their recorded SHA-256 digests and the bytes in `be623f7`. The workspace gateway tests, doctests, and remaining guest SDK and protocol checks passed separately after the Seatbelt failure.

`make replay repro` passed 101 cases across six legacy packages, reproduced all six packages byte for byte and passed the v4 two-checkout acceptance. Offline deny and frozen vet passed using cached advisories and audits. Bench and calibration completed for all six packages, and each stress run produced 16 identical reports. Cargo and make ran serially with `nice -n 10` and offline dependency resolution. The process inherited niceness 10.

### S4a2 public identity re-review

F1 is closed. Every public identity requires a recipe literal. The recorder checks the selected account's credential reply against that literal byte for byte before starting a scenario. Known merchant and serial names are exceptions only to the name filter. A new upstream can use a different field name with a reviewed literal and the same overlap checks.

Before this fix, `--check-recipe` accepted both an empty `pid` declaration and a config-only declaration. The ported test published sets for all eight unlisted field names with no literal. The previously supported explicit literal already rejected a case-only mismatch on `pid` with one credential request, empty stdout, fixed stderr and an empty output directory.

The independent reviewer ran 29 mutants against the preceding fix. The tests killed 28. C5b was equivalent because removing only the explicit control-token name check leaves the required `KAIVO_RECORD_` prefix in place, which already excludes `UPSTREAM_SIM_CONTROL_TOKEN`.

Re-review N2 (informational) concerns protected values shorter than eight bytes. The identity overlap check compares such a value only for exact equality. If a longer identity contains it, the run-wide scanner rejects the containing literal and the whole-set gate fails closed before publication.

All six focused identity regressions passed on the rebased `3847cf3` worktree. The unfiltered recorder suite passed 25 of 26 tests. Both `cargo test --locked -p pluginctl --test record_v4` and `make check` stopped at the macOS Seatbelt test because the managed sandbox denied its nested profile before recorder startup. The workspace run passed formatting, Clippy, the SDK component matrix, all 301 enabled host unit tests, all 33 pluginctl unit tests, and all 11 CLI tests. All 53 archived v3 reports matched their recorded digests and their bytes at `3847cf3`.

`make family-check` in the edited worktree reached the first Alipay component build and refused uncommitted source. The same target passed in a clean local copy of `3847cf3` with `PLUGINCTL` pointing to the binary built from the fix. All six families passed their 209 protocol tests and Clippy checks, and the patched CLI built all 12 role components with committed source provenance. An isolated `make bindings` reproduced all 16 checked-in binding files byte for byte.

The remaining gateway tests, workspace doctests and guest SDK and protocol checks passed separately. `make plugins replay repro` passed, including byte-identical builds for all six legacy packages and the v4 two-checkout acceptance. Frozen offline deny and vet passed, including the six family workspaces. The Seatbelt probe still needs a macOS runner that permits its sandbox profile.

### S4a2 residuals

A secret shorter than eight bytes embedded in a longer declared value escapes the disjointness check, but every supported credential kind has a minimum length above that threshold.

Sibling registration misses a non-key secret shorter than 16 bytes, but the host's minimum lengths exclude such a secret for every supported credential kind, and the selected account still protects short undeclared values.

A credential split across different JSON members or header names of a request can escape the scanner. Responses have independent reviewed shapes. A guest deliberately splitting a credential across request members performs an arbitrary transformation outside the scanner's guarantee, as in S3i F4.

Fixtures publish public-set key IDs and the format and length of shared secrets so replay can generate fresh keys. Key IDs must be public selectors such as serial numbers.

A crash after stage creation can leave a `.record-*` directory. By construction its files contain only checked bytes.

The recorder refuses `--out` under a symlinked parent, including `/tmp` on macOS. Use the physical parent path.

The Linux CI job exercises `renameat2(RENAME_NOREPLACE)` through real publications and destination races. Local macOS execution exercises the platform's exclusive rename.

Scenario `config` overrides apply to every guest operation, configured endpoint origin and fixture in that scenario. Three new regressions passed for six-fixture offline replay, credential-free validation and rejection of protected values before any action. Both the focused suite and `make check` passed 28 of 29 recorder tests. The managed macOS sandbox denied the Seatbelt probe before recorder startup. The remaining workspace and guest checks passed separately. All 16 regenerated bindings matched, all 101 packaged replay cases passed, and the reproducibility and offline dependency checks passed.

Capture checks both levels of config for embedded credential spellings before any scenario action. Stored and simulator-assembled RSA sets publish their checked IDs and protect each key's PEM, DER and base64 material. A `sim_set` selector can use a declared identity's expected value and reads its PEM from the selected account. Callback replay exercises both rotated keys with explicit and omitted selectors. Fixed signature algorithm labels such as `sign_type=RSA` must match the reviewed wire value. Both requested commands passed 37 of 38 recorder tests, including all nine new regressions. The managed macOS sandbox denied the nested Seatbelt probe before recorder startup. The remaining workspace and guest checks passed separately. All 16 bindings matched, both documentation examples passed offline recipe checking, and packaged replay, reproducibility, offline deny and frozen vet passed.

### S4a2 WeChat v3 recording and failure diagnostics

A reviewed signature algorithm label may end in an underscore or hyphen followed by `type`, `method`, `alg` or `algorithm`, case-insensitively. Its literal is 1–32 visible ASCII characters and must match the wire exactly. WeChat's `wechatpay-signature-type` qualifies and `wechatpay-signature` requires a slot. The header regression initially failed at the first hyphenated suffix.

An input's `callback_url` registers its path when the action runs. A create can therefore supply the WeChat notification URL and finish without a wait. URL routing binds one order per path. Content routing can select among orders sharing `/callback`. An unconsumed delivery, including one already queued on the listening socket at shutdown, fails capture. Before the fix the listener refused the registration and the encrypted callback integration stopped at the no-wait create in scenario 4.

The diagnostic format records the failed check and its zero-based recipe coordinates. Shape failures can identify a reviewed header, a wire-only header ordinal or a body byte offset. Selector failures identify the field in the resolved recipe shape. A dash marks a stage outside a scenario or action. The subprocess tests compare both output streams byte for byte with a fixed allowlist and use generated credentials, signatures and buyer values on the loopback wire. On the original binary every default-output case passed and every `--diagnose` case stopped in argument parsing before credential acquisition. The shared CLI parser is outside the patch's file allowlist, so exposing the recorder's diagnostic option is pending.

Both requested commands reached all 41 recorder integration tests. Each passed 38. The two CLI diagnostic tests failed because the parser rejected the switch, and the managed macOS sandbox refused the nested Seatbelt probe before recorder startup. A temporary test build enabled the recorder option directly and passed all 15 failure cases, successful offline validation, and ambiguous selectors in a callback and a response array. The normal build passed the original byte-for-byte output assertions in all 15 cases. All 35 pluginctl unit tests passed, including the no-wait delivery and shared content-route tests. Workspace Clippy passed, and regenerating bindings in an isolated directory reproduced all 16 files. Cargo and Make ran offline and serially through `nice -n 10`. The sandbox denied the priority adjustment.

The remaining gateway tests, workspace doctests and guest checks passed separately. All six legacy packages passed replay and reproduced byte for byte. The v4 two-checkout acceptance, frozen offline deny and frozen vet checks also passed.

### S4a2 focused review after the simulator fixture rebase

Before the fix, `--check-recipe` accepted a 32-hex literal in both `sign_type` and `signature_method` and a 24-character Base64 literal in `encrypted_alg`. The rule now rejects a run containing 16 or more characters from `[A-Za-z0-9+/=]`. Only a hyphen, underscore, period or space starts a new run. The regression covers the 15/16 boundary and accepts RSA, RSA2, MD5, HMAC-SHA256, SHA256withRSA and WECHATPAY2-SHA256-RSA2048.

| Focused-review mutant | Result |
| --- | --- |
| P2, omit public DER | Killed. A one-byte prefix shifts the Base64 encoding of the fixture body. With P2 applied, the scan missed the raw DER reflected inside that body for both a single public key and a set member. |
| P5, omit the unwrapped public Base64 body | Killed. A set ID uses a substring spanning both a PEM line break and a 20-character inventory block boundary. With P5 applied, the ID passed acquisition and reached scenario actions. |
| P4, route private PEM through the public-key path | Killed. Only an unselected account supplies the generated private key. With P4 applied, the scan missed a hex reflection of its derived public DER in the response. |
| D1, D5, D6, remove diagnostic header-name guards | Equivalent on this path. Printed header names come only from the reviewed recipe or shape files, which the recorder already scans against the inventory. Wire-only names contribute an ordinal. |

The focused recorder suite passed 42 of 43 tests on Rust 1.99.1. The macOS sandbox denied the nested Seatbelt profile before recorder startup. An isolated `make bindings` reproduced all 16 binding files byte for byte.

`make family-check` in the edited worktree stopped at the first Alipay build because it requires committed source. The same family target passed with the patched CLI and a clean local copy of rebased commit `e74568c`. All six families passed their 209 protocol tests. Both simulator families packaged, replayed and verified all 44 trade and 11 verification fixtures apiece. Their CI scripts also passed package and replay directly in the edited worktree with `--allow-uncommitted`. All four fixture digests matched across runs, and the fixture files matched main `8f75f1c` byte for byte.

`make check` reached the same Seatbelt denial after formatting, Clippy, the SDK component matrix, 301 host unit tests, 35 pluginctl unit tests and 11 CLI tests passed. The gateway, workspace doctests and remaining guest checks passed separately. The six legacy packages replayed all 101 cases and reproduced byte for byte. The v4 two-checkout reproducibility check, offline deny and frozen vet passed. Cargo commands ran serially and offline under `nice -n 10`. The sandbox denied the priority adjustment.

### S4a2 short sibling values

The multi-account regression reproduced the EPay failure at `check=config` before the first scenario. The original code also accepted a config or form label that was a fragment of an eight-byte protected value. Capture now calls `Recipe::check_declared_values` for both config levels and reviewed label literals, using the existing `Inventory::disjoint_identity` comparison shared by set IDs and public identities. Only the capture session calls the new method. The fixture and report gates call `Replay::check_recording_document` directly.

The pre-capture whole-recipe check still uses the any-length scanner. Its inventory and the existing eight-byte cutoff are private to the host implementation outside the recorder file scope. The required simulator argument also contains `http`, and a fixture that preserves the HTTPS gateway contains it again.

The focused recorder run passed 42 of 45 tests. In the final workspace run, the additional direct argument and fixture scanner test passed, giving 43 of 46. The two failing regressions still find the HTTPS config and seven-byte substrings at declaration time. The third failure is the managed sandbox denying the nested Seatbelt profile. Seven-byte equality, eight-byte containment in both directions and the existing long-credential spelling tests pass. All 16 regenerated bindings matched. Legacy package replay, byte-for-byte reproduction, v4 two-checkout acceptance, offline deny and frozen vet passed.

The gateway, doctests and remaining guest checks passed separately after the recorder failures stopped `make check`. Plain `make family-check` stopped at its committed-source guard. All 209 family tests passed with the edited CLI, both in this worktree with explicit `--allow-uncommitted` builds and against a clean local copy of `e74568c`. The four simulator fixture digests matched between the two runs. Cargo and make ran serially and offline under `nice -n 10`. The sandbox denied the priority adjustment.

### S4a2 sibling account registration

During credential acquisition, the recorder registers a sibling string when its UTF-8 encoding is at least 16 bytes, it has a PEM header or its bytes parse as a DER key. The decision applies at each leaf of a nested account object. Registered values use the existing credential spelling and scanning paths.

Before this change, the loopback fake with sibling `http` failed at the argument scan with an empty config. Exact `http` and the HTTPS gateway both failed at the config check. Across recipe config, scenario config, labels, set IDs and identities, all 25 expected publications with seven-, eight- or fifteen-byte sibling metadata failed. The new fixture-reflection assertions already passed on the original implementation, including a 16-byte UTF-8 value, a short selected-account value, a short DER public key and the private and public PEM spelling cases.

After fixing registration, the publication tests reached a mismatch in their synthetic final request. The fake used a different order ID in its amount-mismatch response. Using the signature-error scenario for the final-request marker let all three URL cases publish. All 35 declaration cases passed, including both directions of containment at 16 bytes in every declaration context.

On Rust 1.99.1, the standalone recorder suite passed all 47 runnable tests. The managed macOS sandbox denied the nested Seatbelt probe before recorder startup. The final recorder run and `make check` excluded only that probe, and both passed. `make family-check` passed with explicit `--allow-uncommitted` on each family build. All 209 family protocol tests passed, and both simulator families replayed 44 trade and 11 verification fixtures each. Isolated `make bindings` reproduced all 16 files. Legacy plugin builds, package replay, two-path reproduction, v4 two-checkout acceptance, frozen deny and frozen vet passed. The offline advisory check used a temporary writable copy of the cached database. Cargo and Make ran serially and offline through `nice -n 10`. The sandbox denied the priority adjustment.

## S4b conformance tooling

Run A adds a host-workspace library linked by a single path dependency into the existing `pluginctl` executable. It uses development admission with the compiled implemented capability set. Source lint supplies validation-only build metadata in memory. Built lint, inspect and conformance load exact component interfaces with the declared role. B1 measures the execution path used by strict replay.

For an explicitly supplied predecessor, the compatibility gate requires matching code and type, increasing SemVer precedence, and at least a minor bump for a new required config or attribute, an optional input becoming required, or a new credential. Other declaration changes appear as review findings. Inspect compares set members by identity, preserves transform order and reports digests, provenance, hosts, callback headers, routes and credential authority. A verifier without access declarations is unassessed.

The optional per-role `conformance.json` declares field semantics, unsigned messages, refund shape, verification routes and credential authority. Its exact bytes have a separate SHA-256. Both the package identity and registration evidence continue to use their original inputs. An explicit public recipe is bound by its bytes after a version and role check. B1 uses its action order when linking recorded driver fixtures. Sidecar declarations grant no exemptions or passing verdicts. [Schemas and examples](README.md#offline-approval-commands)

Run A implements §4.15 items 1, 2 and 8. Item 2 uses one strict Replay and two runs with fresh in-memory keys. It compares both complete reports and all three S3g digests. Missing fixtures receive `awaiting_fixtures`. An incomplete or malformed set is a finding. B1 executes resources, scenarios, state and verification-only checks after baseline agreement. Only mutations and identity binding await B2 on fixture-backed roles.

The simulator registry maps exact versioned names to lists of style, status (`planned` or `exercised`) and repository-relative evidence reference. Family recording paths and frozen corpus package records supply evidence. Runtime reference checks use the explicit checkout or the current directory when it is the gateway root. Detached commands report references as unchecked. Both directions of the join run before filtering. All 33 implemented names currently lack an entry. During this transition an absent mapping is reported even for a reviewed name. An existing mapping for a reviewed name must contain exercised evidence. Set `REQUIRE_ALL_IMPLEMENTED_SIMULATOR_COVERAGE` to true when the S7 phase-2 fixtures land. Every remaining missing mapping then fails CI.

B2 adds mutation execution and judgement, identity and binding. Remove the temporary CLI allowance and its invocations in the starter and Make gate at that point. For an other-field mutation whose decoded value appears verbatim in baseline output, run B records the field and the reason as `not_applicable`. Identity, amount, signature and binding fields always receive judgement. Authentication, guest refusal, host containment and observed downgrade have distinct evidence labels. S7 supplies authenticated wrong-payee, missing-order-number and closed-with-paid-time controls for each signed family. The family README documents an unavailable control, and its scenario receives `uncovered`. Payment and reconciliation retain approval, order state and settlement ownership.

### Run A tests and initial failures

| Check | Tests | First observation |
| --- | --- | --- |
| CLI usage, exit codes and canonical JSON | `test_usage_and_io` and the shared CLI assertions | The original dispatch returned exit 1 for new-command usage errors and emitted no JSON report. |
| Source and built lint | `test_source_lint_and_compatibility`, `test_built_admission`, `compare_versions_and_required_transitions` | The original CLI rejected the new options. The contract test could not import the comparator from the empty library. The first source implementation also rejected real role Cargo manifests until it used the TOML document parser. |
| Inspect and sidecar | `test_approval_goldens`, `test_declared_authority_and_digest`, `test_malformed_and_absent_fixtures`, `declarations_are_closed_at_every_level` | The original CLI produced no projection, changes or fixture finding. The strict parser import failed before implementation. A subsequent test showed that an unsigned declaration for an undeclared operation was initially accepted. |
| Coverage | `test_capability_rows`, `coverage_join_validates_both_directions_before_filtering`, `reviewed_mappings_need_exercised_evidence` | The old listing hit legacy directory parsing. The empty library had no join. A narrower reverse-join test then failed when a reviewed, unmapped name incorrectly triggered the future strict gate. |
| Structure, double replay and report schema | `test_double_replay_and_pending`, `test_sidecar_and_recipe_binding`, `baseline_requires_two_passes_identical_bytes_and_all_three_digests`, `mutation_results_require_field_reason_and_typed_evidence` | The original CLI produced no baseline report. The report types and byte/digest predicate were missing at compile time. The first report also lacked the per-scenario list. Standalone schema tests initially failed on both missing schema files. |
| Transitional Make and starter gates | `test_pending_is_only_allowed_for_run_b`, role discovery, generated starter acceptance in `make repro` | Make reported no conformance target and the gate test could not import its checker. The test rejects every missing check, failed or uncovered item, unexpected exit and fixture-backed role claiming to await fixtures. |

The fixture-budget regression first showed structure passed for an oversized input, with replay marked failed. The bound now applies during structure before replay starts. A discovery test also showed that a role with a malformed ABI field previously disappeared from CI. Role directories now go through lint before their manifests can influence admission. The verdict schema test first rejected a failed case carrying a host-containment label. The report can now identify the observed enforcement stage on a failure.

### Run A local verification

The worktree was already at `2705a6b`, one commit after `8f75f1c`. Verification used Rust 1.99.1, Python 3.14.7, wasm-tools 1.263.0 and wit-bindgen-cli 0.63.0. Cargo and Make ran serially with offline inputs under `nice -n 10`. The managed macOS sandbox denied the scheduling adjustment.

- All six Rust contract tests, ten CLI groups, two CI gate tests and two schema tests passed. All four source/built combinations for current and previous lint inputs passed. Formatting and Clippy with warnings denied passed.
- `make bindings` regenerated 16 files with zero tracked drift. Corpus integrity and released-package replay passed for all 53 frozen v3 reports, including exact canonical-byte comparison.
- `make conformance` passed structure and both lint modes for 12 roles. The two simulator families supplied 44 trade and 11 verify fixtures each, totalling 110 cases per baseline pass. Both roles of Alipay, EPay V1, EPay V2 and WeChat V3 reported `awaiting_fixtures`. All six run-B checks remained pending.
- `make plugins replay repro` passed. Six current v3 packages replayed 101 cases and reproduced byte-for-byte. The generated starter checked both roles through its CI script, and v4 two-checkout acceptance passed.
- Frozen offline `make deny` and `make vet` passed with cached advisory and audit data. The advisory lock used a temporary writable cache.
- Unfiltered `make check` stopped at the existing recorder test `rules::record_runs_under_a_deny_profile_and_touches_nothing_else`. The nested Seatbelt probe returned `sandbox_apply: Operation not permitted` before recorder startup. The other 47 recorder tests passed. The 301 runnable host unit tests, SDK component matrix, released corpus, 35 pluginctl unit tests and 11 existing CLI integration tests passed. Gateway tests (96 runnable), workspace doctests and the remaining guest test and Clippy recipes passed separately. The outstanding verification is the Seatbelt test on a host that permits its profile.

### Run B1 checks

An ordinary passing replay pair establishes the baseline. The probe session uses a fresh in-memory key set, the existing strict case runner and its scanned projection. Each unchanged probe must match the baseline actual and the entire recorded transcript. The execution change in `crates/plugin-host/src/abi/v4/execute.rs` adds the following three lines immediately after `step_with_class` (lines 393–395).

```rust
if let Some(recorder) = &next.replay {
    recorder.observe_metric(&metric);
}
```

The observer receives an immutable recorder and an immutable metric and returns unit. Its collection scope belongs to the synchronous probe thread. The report gives each baseline and boundary step's fuel and aggregate linear-memory bytes, plus the fixture, variant and one-based step at both peaks. Response probes pad the materialized byte length, adjust a recorded Content-Length, and test the configured maximum and the next byte separately. The over-limit case requires a host refusal at that exchange. Completed baseline steps must be present. The fuel limit is half the declared class and the memory limit is 32 MiB. A reported guest parse refusal retains its diagnostic. Attribute probes cover each declared maximum and their combination.

State probes compare the complete positive result, including money, identifiers and facts, against strict replay and reject query state writes. Empty state and absence are separate inputs. State evidence comes from a recorded writer or from recorded input bytes attested by the named recipe scenario’s public synthetic state. A stale state requires an earlier fixture for the same order. Foreign state requires a distinct value from another order in the same configuration and credential scope. Missing evidence is uncovered. A verifier exercises its positive queries with state absent.

The scenario driver checks duplicate and reversed event deliveries, links partial refunds by account and order, and checks refund recovery against operation order and matched HTTP requests. A reviewed read-only action can distinguish a multiplexed query route. For verification roles, every matched request template has a row with its endpoint, method, path, dispatch status, credential use and route classification. Signature descriptors establish signing use and template placeholders establish placement. The separate credential-authority list carries scope, evidence and exceptions from the sidecar. Missing authority is unknown.

| Check | Focused tests | First failures and coverage |
| --- | --- | --- |
| Runtime checkout and pending allowance | `test_checkout_and_detached_references`, `runtime_checkout_checks_missing_files_and_symlinks`, `test_pending_option_cannot_hide_a_b1_failure`, `test_b1_role_gate`, `test_template_uses_the_cli_exit`, `only_the_named_pending_checks_can_change_the_exit` | Run A rejected both CLI options. The gate rejected B1's successful exit and the starter still asserted its exact pending matrix. Tests cover explicit, implicit and detached operation, missing checkout entries, the starter exit and rejection of a B1 waiver. |
| Observer and budgets | `observed_signed_two_exchange_case_has_three_real_steps_and_preserves_replay`, `observer_budget_accepts_exact_limits_and_rejects_the_next_unit`, `test_b1_metrics_and_boundaries` | Run A returned null peaks. With metric forwarding disabled, the signed two-exchange control recorded zero of three steps. The budget test covers the exact half-class and 32 MiB limits and the next unit. The same control compares ordinary bytes before and after observation and rejects a changed signature descriptor. |
| Boundary inputs | `resource_boundaries_are_maximal_and_parse_refusal_is_visible`, `shortest_admissible_https_url_is_exercised`, `test_real_attribute_steps_and_missing_state_writers` | CLI tests exercise measured max and over-limit responses, a response slot, maximum create attributes and their combination. The nine-byte HTTPS URL test initially exposed an unnecessarily long minimum. A focused test distinguishes an orderly parse refusal. |
| Order state | `state_controls_require_current_facts_and_reject_foreign_writes`, `five_distinct_inputs_use_writer_state_in_the_current_account`, `state_evidence_requires_a_positive_query`, `test_real_attribute_steps_and_missing_state_writers` | The initial contract had no facts comparator. The writer-provenance test then selected another account's state and the empty suite reported success. The real-component test initially exercised only three inputs when given attested state fixtures. It now exercises all five for the positive query and also checks missing writer evidence. |
| Cross-fixture scenarios | `event_sequences_compare_every_id_and_body_in_delivery_order`, `driver_reverses_linked_callbacks_and_detects_duplicate_id_drift`, `partial_refund_uses_individual_and_cumulative_money_and_number`, `partial_refunds_need_distinct_linked_observations`, `refund_sequence_rejects_a_second_create_and_wrong_subject`, `unknown_refund_checks_the_action_of_every_followup_exchange`, `missing_query_does_not_hide_a_second_create_in_a_different_sequence` | The initial contract could not resolve the event, partial-refund and recovery predicates. A subsequent red test showed that renaming a partial-refund fixture counted the same observation twice. The focused cases change event facts, refund number, amount and total, and exercise wrong-subject queries and a repeated create. A driver test checks the observed delivery order. |
| Verification | `verify_exports_are_query_only`, `route_checks_match_action_endpoint_and_observed_signing_credential`, `route_selectors_resolve_nested_and_repeated_fields_on_the_exercised_request`, `declarations_cannot_hide_unknown_multiplexed_actions`, `test_exercised_calls_and_broader_declared_authority`, `test_sidecar_and_recipe_binding` | The initial contract lacked the export predicate and route classifier. An unrestricted path declaration initially hid an unknown multiplexed action. The fixture-free role initially returned null access evidence. Tests check exact exports, action selectors, endpoint, method, observed signing and placement, read-only usage and broader declared authority. |

The table records the first observed failure for each check. The additional nested-selector, delivery-order, matched signing-route and missing-follow-up driver examples first ran green and supply positive and negative controls.

B2 owns the `mutations` and `identity_binding` obligations. Until B2 merged, the repository gate and the generated starter accepted those two checks as pending only with `ALLOW_PENDING_B2=1`, which CI and the reproducibility recipe set. B2 removed the switch; see S4b part 2. The starter's fallback declaration applies to its fixed synthetic lookup route and verify token.

#### B1 local verification

The final conformance gate took 131.78 seconds on arm64 macOS 27.2.1, including builds, synthetic acceptance and all 12 roles. The following times cover the individual conformance command after each build. All four roles passed structure, baseline agreement, coverage and resources.

| Family and role | Fixtures | Resource probes | Seconds | Peak step fuel | Peak memory bytes | Family evidence findings |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| sim-form-md5 trade | 44 | 98 | 3.45 | 14,788,914 | 1,507,328 | One positive event delivery, no linked partial refund, no query for the refund whose create dispatch was unknown |
| sim-form-md5 verify | 11 | 29 | 1.90 | 14,774,526 | 1,507,328 | No linked partial refund and no declared route for any of 11 exercised requests |
| sim-json-rsa trade | 44 | 98 | 12.78 | 14,788,732 | 1,507,328 | One positive event delivery, no linked partial refund, no query for the refund whose create dispatch was unknown |
| sim-json-rsa verify | 11 | 29 | 3.79 | 14,774,607 | 1,507,328 | No linked partial refund and no declared route for any of 11 exercised requests |

Each verification role exercised five payment queries and six refund queries. The MD5 request templates used POST on `/api/md5-demo/query` and `/api/md5-demo/refund-query`, with the `query_key` signing credential. The RSA templates used POST on `/api/rsa-demo/query` and `/api/rsa-demo/refund-query`, with `query_private_key`. Their upstream credential authority is unknown without a declaration.

Duplicate event delivery passed on both trade roles. The two verification components reproduced their positive query facts without state. Neither simulator trade role declares order state. The isolated stateful acceptance case exercised all five inputs and measured maximum attributes on a real component. Both roles of Alipay, EPay V1, EPay V2 and WeChat V3 reported `awaiting_fixtures`. Before the B1 gate policy follow-up, the Make gate returned failure after processing every role.

Verification used Rust 1.99.1, wasm-tools 1.263.0, wit-bindgen-cli 0.63.0 and Python 3.14.7. Cargo and Make ran serially with offline inputs under `nice -n 10`. The macOS sandbox denied the priority adjustment.

| Verification | Result |
| --- | --- |
| Bindings, formatting and workspace Clippy | Passed in 0.36 s, 0.48 s and 1.49 s respectively. Regeneration produced zero tracked binding drift. |
| B1 tests | Seven conformance library tests, 17 Rust contracts, the CLI pending-policy test, the signed two-exchange observer test, three gate tests and two schema tests passed. All 15 CLI groups passed in 90.20 s. The conformance gate also ran the real-component state and verification acceptance cases. |
| Archived reports | Final `make corpus` passed in 77.08 s. All 53 released ABI v3 reports matched their archived canonical bytes. |
| Full workspace gate | `make check` took 1,051.24 s. The macOS recorder test `rules::record_runs_under_a_deny_profile_and_touches_nothing_else` stopped at `sandbox_apply: Operation not permitted`. Its other 47 tests passed. The final independent host suite passed all 302 runnable tests in 288.00 s. |
| Remaining workspace checks | Gateway tests, workspace doctests and the remaining guest test and Clippy recipes passed separately in 52.74 s. The Seatbelt test still requires a host that permits the nested profile. |
| Supply chain | Offline deny passed in 3.64 s using a writable copy of the cached advisory database. Frozen vet passed in 1.16 s. |
| Replay and reproducibility | Final `make replay repro` passed in 169.85 s. Six legacy packages reproduced byte for byte and both generated starter roles passed their CI scripts and the two-checkout acceptance. |
| Release measurements | `make bench calibrate stress` passed in 220.86 s, including the release build. Each of six packages produced 16 identical stress reports. |

#### B1 file inventory

| Directory | Files |
| --- | --- |
| Root | `Cargo.lock`, `Makefile`, `README.md`, `PILOT_NOTES.md` |
| `.github/workflows` | `ci.yml` |
| `crates/plugin-conformance` | `Cargo.toml`, `build.rs` (removed), `check_roles.py` |
| `crates/plugin-conformance/src` | `coverage.rs`, `lib.rs`, `probes.rs`, `report.rs`, `resources.rs`, `scenarios.rs`, `state.rs`, `verification.rs` |
| `crates/plugin-conformance/tests` | `contracts.rs`, `test_cli.py`, `test_gate.py` |
| `crates/plugin-conformance/schema` and `examples` | `schema/conformance.v1.json`, `examples/conformance.json` |
| `crates/plugin-host/src/abi/v4` | `execute.rs`, `replay/record.rs`, `replay/metrics.rs` |
| `crates/pluginctl` | `src/capabilities.rs`, `src/conformance.rs`, `templates/payment/check.sh` |

#### B1 repository gate policy

After S4b merges, each family adopts strict conformance in its own `plugins/<family>/ci/check.sh` and supplies its missing evidence. Make `CONFORMANCE_STRICT_FAMILIES=1` the repository default when every family's `check.sh` runs conformance.

The repository gate validates the full versioned report before interpreting exit 1. Only explained `failed` or `uncovered` results for `scenarios`, `state`, `resources` and `verification_only` on fixture-backed roles are advisory. Their paths and reasons are printed under each role's count in both modes. A crash, missing or malformed report, schema mismatch, unexpected exit, lint or structure error, unchecked or invalid coverage registry, missing baseline or replay disagreement fails both modes. Fixture-free roles must report `awaiting_fixtures`.

Before the policy change, the gate test failed on all four family checks, the checker passed the pending allowance with the variable unset, and the generated starter exited 0 without the opt-in. The CLI already rejected extra and unknown check names with exit 2.

Both repository modes printed 30 findings across four of the 12 roles. Each simulator trade role reported three scenario gaps (reordered events, linked partial refunds and a query after an unknown refund create). Each verification role reported 12 findings (one partial-refund gap and 11 requests without a declared route). Eight roles reported `awaiting_fixtures`. All four fixture-backed roles passed baseline replay agreement, resource checks and coverage registry validation.

The follow-up's six gate tests, two schema tests and 16 CLI test groups passed. The generated starter exited 1 with both B2 checks pending when the variable was unset, then exited 0 for both roles with the opt-in. A direct simulator conformance run still exited 1 on its scenario finding with the B2 allowance. An extra or unknown check name produced usage exit 2.

Binding regeneration produced no tracked drift. The unfiltered `make check` ran for 373.63 seconds. All 302 runnable host tests and the released corpus replay passed. The recorder passed 47 of 48 tests. Its nested Seatbelt probe stopped at `sandbox_apply: Operation not permitted`. The gateway tests, workspace doctests and remaining guest test and Clippy recipes passed separately in 18.03 seconds. Offline frozen deny and vet passed. The advisory database lock used a temporary writable copy. The Seatbelt probe still needs a host that permits a nested profile.

With `ALLOW_PENDING_B2=1` and the checkout supplied explicitly, the final `make conformance` exited 0 in 125.68 seconds. With `CONFORMANCE_STRICT_FAMILIES=1`, Make exited 2 in 126.16 seconds and printed the same per-role findings. Plain `make replay repro` passed in 168.16 seconds with the variable unset in the caller. All six legacy packages reproduced byte for byte, and both generated roles passed two-checkout acceptance.

#### S4b refund-shape declaration

A role that exports `create_refund` may declare `"refunds": {"partial": false, "per_order": 1}` in its `kaivo.plugin.declarations.v1` sidecar. The object requires a boolean `partial`. The optional positive integer `per_order` limits refunds per order. Omitting it means unlimited. A declaration on a role without `create_refund` is a structure error. Its absence on a query-only role makes the refund-create scenario inapplicable.

Either `partial: false` or `per_order: 1` replaces the partial-chain scenario with two independent replay obligations. One fixture must show the guest refusing a refund for an amount different from the order amount. Another must show a refusal for a different refund ID on an order with an existing refund in the same configuration and credential scope. The report names the fixtures and the guest's refusal. Recipe action order or fixture clocks establish which refund came first. For a shared clock, the explicit guest reason `refund_already_exists` corroborates the prior refund. Transport errors, host containment and unreadable responses supply no refusal evidence.

Each missing refusal is `uncovered`. A completed partial refund against `partial: false`, or more distinct completed refund IDs than the declared limit, is `failed` even when refusal evidence is present. A create and a query of the same refund count once. Undeclared refund-capable roles and roles declaring partial and multiple refunds retain the existing chain check. Inspect displays the shape under Refunds and at `derived.refunds` in JSON. The conformance report includes `refunds` alongside the sidecar digest.

The control session will decide before the freeze gate whether to add host capabilities such as `refund.partial@1` and `refund.multiple@1`.

| Follow-up test | First observation |
| --- | --- |
| Sidecar parser, declaration schema and report schema | Valid refund shapes failed with an unknown `refunds` member. Tests cover an omitted limit, positive limits, missing or mistyped members, explicit nulls and extra fields. |
| Both refusals, each refusal missing, successful partial and successful second refund | The original parser stopped all five at structure. With the parser in place, the synthetic fixtures passed strict replay, but only the old `partial_refunds` scenario appeared. |
| Transport failure and another credential scope | The evaluator had no rows for either refusal. Both controls must remain uncovered. |
| Guest parse failure | The first evaluator credited `plugin_error/response_json` on a partial amount. The corrected evaluator reports the missing refusal. |
| Role applicability and sidecar validation | Query-only verification initially reported `uncovered`, and a fixture-free payment-query-only role had no applicability row. Inspect and conformance initially gave a generic declaration error on the prohibited sidecar. |
| Visibility and compatibility | Inspect initially rejected the sidecar. The undeclared trade control passed on the first run with its existing `uncovered` chain. A positive limit greater than one also retains that chain. |

Offline verification used Rust 1.99.1. Bindings regenerated with zero tracked drift. The 28 CLI tests, six repository gate tests, three schema tests and 18 Rust contracts passed. After adding applicability to fixture-free reports, three focused CLI tests rechecked fixture-free and query-only roles and both human and JSON output. Workspace formatting, Clippy and all 302 runnable host unit tests passed. The separate corpus suite reproduced the canonical bytes of all 53 archived ABI v3 reports.

Unfiltered `make check` ran for 820.99 seconds. Its only failure was the recorder's nested Seatbelt test, which stopped at `sandbox_apply: Operation not permitted`. The other 47 recorder tests passed. The remaining gateway tests, workspace doctests and guest recipes passed separately. Cargo and Make ran serially under `nice -n 10`. The macOS sandbox denied the priority adjustment.

With `ALLOW_PENDING_B2=1` and the checkout supplied explicitly, `make conformance` passed in 130.03 seconds. Four of twelve roles had fixtures. Each simulator trade role had three advisory scenario gaps, including the undeclared partial chain. Each query-only simulator verifier had eleven route findings and an inapplicable refund scenario. The eight fixture-free roles reported `awaiting_fixtures`.

`make replay repro` passed in 173.91 seconds. All six legacy packages reproduced byte for byte, and the generated starter passed two-checkout acceptance. Frozen offline deny and vet also passed.

| Follow-up files | Paths |
| --- | --- |
| Documentation | `PILOT_NOTES.md` |
| Sidecar and report contracts under `crates/plugin-conformance` | `schema/declarations.v1.json`, `schema/conformance.v1.json`, `examples/declarations.json`, `examples/conformance.json` |
| Library under `crates/plugin-conformance/src` | `declarations.rs`, `inspect.rs`, `report.rs`, `scenarios.rs`, `scenarios/refunds.rs` |
| Tests under `crates/plugin-conformance/tests` | `contracts.rs`, `test_cli.py`, `test_schemas.py` |
| CLI | `crates/pluginctl/src/conformance.rs` |

## Family conformance checks for recipes, verification routes, events and resource probes

Regression tests first exercised the unchanged conformance CLI against recorded EPay V2 trade and verification packages. The recipe with an independent same-refund witness reported `unknown_dispatch_queries` as `uncovered`. The verification fixture whose wire ID equalled the declared path segment had zero classified calls. The single-event sidecar failed structure validation with `invalid declarations`, including on a two-kind manifest where the test expected a specific contradiction. The `attribute/buyer.ip` probe produced `not_sent / transport_connect`, one metered step and no divergence index. Three schema tests also reproduced the missing declaration and probe field and the acceptance of embedded and unknown placeholders.

An isolated build of the original conformance sources at `91c20c4` with the behavioral regression tests confirmed four failing unit tests and two failing contract tests. The original seven unit tests and eighteen contract tests passed in that comparison. The four unit failures identified the masked refund witness, rejected event declaration, unclassified WeChat request and strict transcript refusal. The contract failures identified acceptance of an embedded placeholder and rejection of a valid positive event limit.

The verification classifier takes both wire IDs from the host's read-only `Replay::wire_ids`, so route placeholders follow ABI v4's identifier mapping exactly, including UUID mappings, prefix, charset and maximum length. It compares segments without decoding or normalizing the path. Both verification calls and refund-query route evidence use these IDs. (The first version mirrored the mapping in the conformance crate; the S4b follow-up replaced the copy.)

Strict replay checks the request template in `Recorder::open`. On mismatch it marks the transcript unmatched and returns an error before dispatch or `send`. The driver maps this to `transport_connect` with no diagnostic. After zero served exchanges the category is `not_sent`; after one or more it is `unknown`. Dispatched requests and delivered responses both equal the zero-based refused request index. A recorded connect failure consumes the recorded error and stops with the same counters, but has no recorded response at that index. A partial attribute measurement requires a completed baseline that dispatched past the prefix and had a response at the index, matched signing descriptors throughout the served prefix, and the metered request-producing step. A wire invariant failure in `send` occurs after dispatch and maps to `unknown / transport_error` with `k + 1` requests and `k` responses. All measured steps contribute to the existing fuel and memory checks.

The recipe tests cover terminal-only scenarios, a separate witnessed create and query, a wrong refund, config or credentials, and a second create. Callback tests cover repeated delivery, distinct event IDs under one config, separation across configs, and an oversized event delivery. Attribute tests exercise both first and later refusals, mismatched or missing earlier descriptors, host refusals, completed outcomes and matched probes.

Rust 1.99.1 offline verification passed all 12 conformance unit tests, 20 Rust contract tests, 33 CLI integration tests, six schema tests and six repository gate tests. The pinned bindings regenerated with zero tracked drift. Workspace Clippy passed. The full `make check` exited 2 on the existing macOS recorder test `record_runs_under_a_deny_profile_and_touches_nothing_else`. The managed sandbox rejected the nested Seatbelt profile before recorder startup with `sandbox_apply: Operation not permitted`. The other 47 recorder integration tests passed. The gateway tests, workspace doctests and remaining guest SDK and protocol recipes passed separately. A full green `make check` still requires a host permitting that nested profile.

With `ALLOW_PENDING_B2=1` and the checkout supplied as `CONFORMANCE_REPO`, the repository conformance gate passed across all 12 fixture-backed roles. EPay V1 and V2 trade passed their resource checks (75 and 209 probe rows). The Alipay page-pay maximal return URL and combined attributes still failed with `secret_leak: unmatched signature descriptor`. A separate WeChat verification package run with the two templated GET declarations classified all ten recorded exchanges and passed verification-only checks. The WeChat sidecar was supplied from the temporary verification directory.

`make replay repro` passed all 101 legacy replay cases, reproduced the six packages byte for byte and passed v4 two-checkout acceptance. Frozen vet passed. The first offline deny run could not lock the read-only advisory database. It passed using a writable copy of cached revision `7a3b44c`.

Builds used `nice -n 10`. The effective niceness was 10. The system `pgrep` could not enumerate processes in this sandbox, so a temporary exact-name lookup used macOS libproc to check cargo and rustc, waiting 30 seconds between busy polls.

### Addendum for attribute probes, inspect and query state

| Regression | First test result |
| --- | --- |
| Request attribution | The resource check passed when only an earlier request contained the attribute. At the refused index, `pc` occurred in a header name and inside longer tokens. A create input missing the attribute also passed. The combined probe credited an unchanged attribute. |
| Encodings and step counts | The first- and second-request tests emitted no `unmeasured_steps`. The schema rejected the new field and accepted an index on its own. A subsequent test with JSON Unicode escapes and a surrogate pair caught an implementation that recognized only the serializer's preferred spelling. |
| Human and gate output | The EPay V2 human report contained no `PARTIAL` lines. The repository gate emitted neither partial counts nor step totals. It treated an informational review pointing to a valid partial row as an error. |
| Inspect | The JSON projection omitted `derived.events`, and human output omitted the heading, limit and protocol reference. |
| State | For the mixed controls, the harness invoked all three queries, including an unknown and a missing status. The unknown-only input produced `failed` instead of the existing `uncovered` finding. The existing facts check already failed a definite query whose variant became unknown. |

The request lookup uses the zero-based strict refusal index and the fixture's recorded URL, header values and base64-decoded body. It compares only baseline values changed by the probe, preserving the case of literal bytes and checking the ASCII-alphanumeric boundaries on the original wire spelling. The combined probe can use any one such value. Both partial fields are omitted for matched probes and failures. A missing baseline attribute produces a family finding directing the recorder to include that attribute with any value.

Human conformance output uses the existing review-finding renderer. Each accepted partial produces a line with the fixture, variant, refusal index and number of unmeasured steps. The repository gate reports both totals per role and recognizes a partial review only when its path and message agree with the structured row. Verification roles with an unknown-only query set still need a definite query fixture.

Changed by this addendum: `README.md`, `PILOT_NOTES.md`, and, under `crates/plugin-conformance/`, `src/{resources,report,inspect,state}.rs`, `schema/conformance.v1.json`, `check_roles.py`, and `tests/{test_cli,test_gate,test_schemas}.py`. Rust unit tests live in `resources.rs` and `state.rs`.

The event-contradiction and replayed-facts controls passed on the first run. The descriptor cases passed once the new step-count assertions in their test were satisfied. In an isolated source copy, disabling the descriptor-prefix check caused an invalid resource probe to pass. Disabling the single-event contradiction check changed the two-callback result from failed to not applicable. Disabling replayed-facts validation allowed a definite refund query to return unknown. All three corresponding tests failed on those controls and passed in the worktree.

Offline verification passed 19 conformance unit tests, 20 Rust contract tests, 34 CLI tests, eight gate tests and six schema tests. With `ALLOW_PENDING_B2=1` and the checkout supplied explicitly, the conformance gate exited 0 for all 12 fixture-backed roles. EPay V1 trade reported 14 partial probes and 14 unmeasured steps. EPay V2 trade reported 42 and 42. The other ten roles reported zero for both totals. The device-only probes on both EPay trade roles failed because their create fixtures omit `buyer.device`. Alipay's unmatched signature descriptor still failed its resource check.

Binding regeneration had zero tracked drift. The unfiltered `nice -n 10 make check` passed workspace Clippy and all 302 runnable host unit tests. It exited 2 at the macOS recorder test `record_runs_under_a_deny_profile_and_touches_nothing_else`. The nested Seatbelt profile stopped at `sandbox_apply: Operation not permitted` before recorder startup. The other 47 recorder tests passed. A fully passing unfiltered check remains outstanding on a host where that profile can run.

The remaining gateway tests, workspace doctests and guest SDK and protocol checks passed separately. `make replay repro` passed all 101 legacy replay cases, reproduced all six packages byte for byte and passed v4 two-checkout acceptance for both generated roles. Offline deny and frozen vet passed. The two focused CLI tests also passed after the EPay assertion was scoped to the measured fixtures, so a family can supply the missing device evidence without breaking the tool's own test.

Builds used Rust 1.99.1 and `nice -n 10` at effective niceness 10. The process gate polled at 30-second intervals and used macOS libproc for exact process names when system pgrep could not enumerate them.

## S4b part 2: negative-response catalogue (B2)

This part was written directly in the S4 session. The provider stopped two Codex attempts with a cybersecurity flag, and the user decided that this session writes it. It reuses the S3g strict case runner through `Replay::observe_fixtures`. The only host addition is the read-only `Replay::wire_ids`, which applies the manifest's identifier rules to a fixture's own input and config. Replay judgement is unchanged.

`crates/plugin-conformance/src/mutations.rs` builds altered copies of every recorded message of each fixture whose baseline category is `completed`. That covers each HTTP response, and for callbacks the forwarded body and query. `src/wire.rs` edits bytes in place, so every untouched byte, signature included, stays as recorded. Edits never touch a slot placeholder, since the fixture would stop being admissible. Signed messages are never re-signed. A signature or ciphertext slot is instead made to compute over other bytes, by appending a data part or extending the AEAD associated data, while the message stays unchanged.

| Operator | Check | Required |
| --- | --- | --- |
| `empty`, `malformed`, `truncated` | mutations | refuse |
| `status_502`, `redirect_302` (2xx responses) | mutations | refuse |
| `amount_plus_one` (minor units and major units at the manifest scale, whole tokens only) | mutations | refuse |
| `order_number_substituted`, `refund_number_substituted` (host-mapped wire ids, whole tokens) | mutations | refuse |
| `field_removed`, `field_changed`, `duplicate_key_first`, `duplicate_key_last` (JSON members and form pairs not classified as amount, number or identity) | mutations | refuse, or complete with the identical outcome. A changed outcome is `not_applicable` only when the decoded value equals a whole scalar value of the baseline result. |
| `identity_substituted:<field>` (recipe `public_identities.*.expected`) | identity_binding | refuse |
| `order_binding_removed`, `refund_binding_removed` | identity_binding | refuse, or complete with a weaker binding |
| `signature_altered`, `ciphertext_altered`, `signature_removed` (responses; the slot moves to an extra header) | identity_binding | refuse |

Judgement uses the actual outcome, never `Report::passed()`.

- A response edit counts only when the plugin reached the altered exchange, and the signing trace up to it matches the baseline. Otherwise the result is `uncovered`.
- A refusal is attributed to the altered exchange only if the run stopped there. A plugin that sent a further request after it is `uncovered`.
- A host ingress refusal of the altered response is host containment.
- `not_sent` after a dispatch fails.
- Refusals are labelled by where they were enforced:
  - `host_containment`, first: a host code such as `amount_mismatch`, `redirect_forbidden`, `output_*`, `response_*` or `unsubstantiated_result`. The plugin accepted what the host then stopped.
  - `authentication`: a signed message, an edit of its bytes (not of its status line), and a refusal whose code or diagnostic names a signature failure.
  - `guest_refusal`: any other refusal.
- A harness failure is a tooling finding under `/tooling/`, never a family finding. That covers an unchanged control that diverges from strict replay or cannot run, and a variant that cannot run, `signature_removed` included. The repository gate fails on it in either mode. A raw slot cannot move into a header, so no `signature_removed` variant is generated for it.
- An identical completed outcome on an unrelated field is `unchanged_output`.
- A weaker binding after removal is `observed_downgrade`.

**Authenticated semantic controls.** A signed message cannot be altered without failing authentication, so the checks behind authentication need correctly signed but semantically wrong messages. Each message class is judged on its own: query responses as `query_payment/*` where the manifest declares `query_payment`, and callbacks as `verify_callback/*` where it declares `callback`. A class is signed when one of its recorded fixtures places a signing or sealing slot in that message. A sidecar cannot change this.

- A signed class requires the recorded scenarios `<op>/wrong_payee`, `<op>/missing_order_id` and `<op>/closed_with_paid_at`.
- An unsigned class is altered directly instead. `wrong_payee` and `missing_order_id` are `not_applicable` when at least one `identity_substituted` or `order_binding_removed` variant of that class ran and was judged, and `uncovered` otherwise. Byte edits do not know which field is the status, so no direct mutation shows that contradictory status evidence yields `unknown`. `closed_with_paid_at` therefore needs the recorded scenario whether or not the class is signed.
- A recorded control must be the contradiction it is named for, whatever the scenario is called. It is `uncovered` when:
  - a slot in its message starts with the recorder's deliberate wrong-message part (a recorded bad signature);
  - its refusal names a signature failure;
  - its class is signed and its message carries no signing slot;
  - its message bodies equal another fixture's of the class (a copy);
  - the host refused it for an unrelated code. Only `output_identity` stands for `wrong_payee`, `output_identity` or `output_reference` for `missing_order_id`, and `output_status` or `output_time` for `closed_with_paid_at`;
  - for `wrong_payee`: no payee field is declared for a fixture of the class, the control's fields apart from the declared payees differ from every completed fixture of the class or cannot be read, or the control keeps every declared payee value (a declared payee shows a changed payee only when it is absent from the control, or differs and is no recipe public identity);
  - for `missing_order_id`: the control still carries its own host-mapped order number, or no other fixture of the class carries its order number.
  - Message content includes the plaintext of a sealing slot, all of its parts joined, so an encrypted callback is checked by what it carries.
- A recorded scenario is otherwise always judged.
  - `wrong_payee` must not complete.
  - `missing_order_id` must refuse, or complete with only `reference` or `none` bindings (`observed_downgrade`).
  - `closed_with_paid_at` must refuse, or complete with every payment result `unknown`, no movements and no refund result (`status_unknown`). It may carry the observed paid time, as standard 4.8 allows. A native closed status with a paid time can mean an unpaid timeout or a payment later refunded in full. It fails when it completes as paid, closed, failed, pending or reversed, carries movements, or has no payment result.
- The sidecar's `query` and `callback` objects declare protocol facts of each message class, with `evidence`. They are facts with checkable evidence, not exemptions. `inspect` and the report's `message_facts` show them together.
  - `statuses` lists the payment statuses the class can express. For example, EPay V1 queries report only paid or unpaid. Without `closed`, that class's `closed_with_paid_at` is `not_applicable`. A recorded result of the class that completes with an undeclared payment status fails that control. A close the plugin inferred from time (`timeout_inferred_close`) is not a wire status and does not count.
  - `payee_on_wire: false` states that the class carries no payee and that an authenticated per-merchant credential binds it. The evidence names that credential. That class's `wrong_payee` is then `not_applicable`. The control fails instead when any recipe public identity or fixture config value (three bytes or more) appears as a whole token in a recorded message of the class, raw or form-decoded, or when the role has no credential at all.
- A content-routed role (`callback.routing` is `content`) cannot record `verify_callback/missing_order_id`: the gateway refuses such a callback at routing and never asks the plugin to verify it. The control is `not_applicable` when the fixtures show this: a completed `route_callback` fixture carries its routed `wire_id` in one field, and a `route_callback` fixture refused at routing has exactly the same fields without that one. A recorded control is still judged. Alipay and EPay V2 trade roles qualify through their `route_callback/malformed` fixtures.
- A missing control is `uncovered`.

**Declared field roles.** The sidecar's `fields` entries select one field of one recorded fixture: its message (a response `exchange`, or a callback `body`, `query` or `headers`; `sealed: true` selects the plaintext of the sealing slot placed in it) and a selector (JSON pointer, form or query name with an optional JSON pointer into the value, header, or delimited index). A declaration selects a field; it cannot waive a judgement.

- Every `payee`, `native_status` or `paid_time` declaration must find its field in the named recorded fixture, and a `payee` value must equal a recipe public identity. Otherwise a `declared_field:<class>` case fails (`mutations` for status and time, `identity_binding` for payee).
- `payee` names the merchant a message is for. The `wrong_payee` control of that class is judged by these fields only, so identities that never change (an application id, a platform key id) may stay in it. A payee field contradicts `payee_on_wire: false` for the class.
- `native_status`: `field_changed` is `not_applicable`, since a changed status legitimately changes the result and the `closed_with_paid_at` control covers its meaning. `field_removed` must refuse or complete with every payment `unknown` (`status_unknown`). Duplicated keys are judged as for any field.
- `paid_time`: `field_changed` is `not_applicable` for the same reason. `field_removed` must refuse, complete identically, or complete with the baseline outcome minus `paid_at` and nothing else (`paid_at_dropped`). Duplicated keys are judged as for any field.
- Only unsealed JSON members and form or query pairs reach the field operators. A declaration of a header, delimited or sealed field is checked for existence and, for payees, used by the control.

**Generated starter.** The starter's synthetic lookup is unsigned and carries neither a status nor a payee. It now records `query_payment/missing_order_id` (a lookup without the order number, which it refuses), and each role's generated `conformance.json` declares `statuses: ["pending"]` and `payee_on_wire: false`. The verification role's route and authority declaration moved from `ci/check.sh` into that file.

**Removed switch.** `ALLOW_PENDING_B2` and `--allow-pending` are gone from the CLI, the generated starter, the Makefile and CI. The repository gate now treats findings from `mutations` and `identity_binding` like the other family findings: printed, and failing only with `CONFORMANCE_STRICT_FAMILIES=1`. A pending B2 check is a tooling error.

**Results on the twelve recorded roles** (this machine, debug build):

| Role | Time | Results |
| --- | --- | --- |
| `alipay/trade` | 72 s | 745 variants passed |
| `epay-v2/trade` | 89 s | 1,057 passed |
| `wechat-v3/trade` | 61 s | 655 passed, 1 with no effect |
| `sim-json-rsa/trade` | 38 s | 642 passed |
| every other role | 1–14 s | |

- Every signed family reports its three semantic controls as uncovered until S7 records them.
- `epay-v1` trade and verify each have four failures. Removing `endtime`, or removing, changing or duplicating `addtime`, completes with a different result in an unsigned query response. The changed values are reformatted rather than copied into the output, so the carried-value exception does not apply. The family owner should decide whether those fields must be validated.
- `make conformance` on all twelve roles took about five minutes.

**Detection evidence.**

- `an_accepting_plugin_fails_every_operator` builds every operator for a signed JSON fixture and feeds the judge a plugin that completes. Every operator fails, and a signed edit never changes the slot inputs of the altered message.
- End to end, `test_catalogue_catches_a_plugin_that_ignores_the_order_number` patches the generated starter so that it no longer compares the order number, and removes its unit tests. Conformance then fails `order_number_substituted` and `malformed`.
- A starter that accepts any status is contained by the host, because a 502 cannot substantiate a result. `test_host_contains_a_plugin_that_accepts_any_status` pins that.
- The judge's unit tests cover unreached targets, a diverged signing trace, `not_sent` after dispatch, carried values and binding downgrades.

**Not covered.**

- A reflected credential cannot be expressed in a fixture, because replay generates fresh keys the fixture never sees. The S3g outcome scanner covers it on the host side.
- Signature removal is applied to responses only. Moving a callback signature slot would change callback ingress.
- `unchanged_output` passes any field outside the amount, order, refund and recipe identity values when the outcome is byte-identical. That includes algorithm labels such as `sign_type`, which is right only for a plugin with a fixed algorithm. Without `--recipe` no identity values are known, so merchant identity fields fall under this rule too.
- A `closed_with_paid_at` control's content is checked only as far as the rules above go (no copy, no unrelated host code). A plugin refusal for another reason, such as EPay V2's `unsupported_event` for a closed callback, is credited as a refusal. A `missing_order_id` control whose order number was replaced rather than removed also passes; `order_number_substituted` covers that change separately. Which field carries the native status and paid time is not known generically; review of the recipe's simulator switch covers the rest.
- A declaration is cross-checked against the recorded fixtures only. A family that never records the contradicting case (for example a closed WeChat query) can declare `statuses` without `closed` undetected, and `payee_on_wire: false` is checked only against recipe identities and config values. The evidence text is not machine-checked; `inspect`, the report and the `DECLARED` lines show it for the approver.

## S11 F1 transformed upstream responses

A v4 plugin may omit `Accept-Encoding` or supply `identity`. The host preserves that choice on the wire. A response may omit either coding header. If present, `Content-Encoding` must be a single `identity` and `Transfer-Encoding` must be a single `chunked`, ignoring case and surrounding whitespace. Hyper removes the chunk framing and egress forwards all header values. Offline replay forwards the values recorded in the fixture. Both paths reach v4 `receive()`, which withholds unsupported encodings from the guest, records only the upstream status and returns `UNKNOWN/response_encoding`. A detected credential takes precedence as `secret_leak`. The scanner checks bodies and header values after decoding character references and, separately, after removing zero bytes. Accepted responses retain their original body bytes.

The zero-byte view covers only ASCII credential forms. Residuals include non-ASCII credential bytes in UTF-16 or UTF-32, nested encodings, character references missing their terminating `;`, undeclared compression, reversed or split credentials, and other charsets that change the credential bytes.

The first fix added seven regressions. Before that fix, the request with `Accept-Encoding: gzip` was dispatched. The gzip response and the response with mixed content codings reached the probe. The markup and UTF-16LE responses also reached the probe, and the scanner missed a valid character reference beside malformed ones. Only the identity control passed on its first run.

The reviewer regressions first ran against `2dbdb45`. Two `identity` values grouped under one header name were accepted. Two separate `Content-Encoding` fields with the same value returned `response_headers`. A mixed transfer coding reached the guest, and offline replay reported a completed operation with two responses. The controls for empty and comma-separated content codings, absent headers, plain chunk framing, ASCII wide forms and numeric character references already passed. The in-memory egress test observed the full `gzip, chunked` field alongside the dechunked payload.

All 19 focused tests passed after the addendum. All 16 regenerated bindings matched byte for byte. On Rust 1.99.1, `make check` passed all 320 enabled host tests. Its sole failure was the macOS recorder's nested Seatbelt probe (`sandbox_apply: Operation not permitted`). The remaining 47 recorder tests passed, and the gateway, workspace doctest and guest recipes passed separately. `make replay repro` passed 101 replay cases, reproduced six packages byte for byte and passed the v4 starter's two-checkout comparison. Repository conformance exited successfully with replay passing for all 12 fixture-backed roles and reported non-blocking family findings. Frozen deny and vet, benchmarks, calibration and stress passed. Each package produced 16 identical stress reports.

**S11 F2 — log retention.** The host withholds all buffered operation logs when a secret-derived compute result exceeds 16 KiB or would take retention above 1 MiB. Before the fix, a base64 signature reached the log after 64 retained 16 KiB results, and a single oversized result allowed two unrelated messages through. Both regressions pass. Within budget, a retained signature still filters its log and unrelated messages still reach the logger. All 326 enabled host tests passed.

**S11 F3 — shared credential validation.** Credential validation and operation preparation now reject embedded PEM armour and DER in PKCS#8, PKCS#1 RSA private or public, and SPKI formats. The query-placement test initially dispatched a generated private PEM. All seven key-material cases now return NOT_SENT with `credential_unavailable` before dispatch. Random bytes, hex and base64 text, and a 32-byte value starting with `0x30` all pass the dispatch control. The gateway sealing test still expects the same public PEM to pass as shared and fails at that assertion.

**S11 R1 — recorder PEM whitespace.** The recorder trims ASCII whitespace before recognizing and decoding PEM. A leading newline initially left private DER unprotected. The recorder now recognizes private and public PEM, DER, and base64 DER for the same generated key with no prefix, a newline, or leading spaces. The recorder suite passed 47 tests. Its nested Seatbelt probe stopped `make check` because the sandbox denied `sandbox_apply`.

**S11 T1 — request body boundary.** The transport probe dispatches a 262,144-byte body without placements and returns NOT_SENT with `request_limit` at 262,145 bytes. Removing the validation guard let the oversized request complete and failed the regression. Restoring the guard made both cases pass. Offline replay passed 101 cases, six packages reproduced byte for byte, and the v4 starter comparison and 12-role repository conformance gate passed.

**S12 placeholder capabilities.** Every `stub` row carries its appendix J work item and person-days as `promotion`; `implemented` and `reserved` rows carry none. `capability_not_implemented` appends the estimate, in the gateway (registration and startup), `pluginctl lint`/`package` and conformance findings, through `Rejection::promotion_message`. `pluginctl capabilities` and `spec/registry/capabilities.md` list it. The draft WIT packages `kaivo:upstream-draft@0.1.0`, `kaivo:crypto-draft@0.1.0` and `kaivo:signer@0.1.0` live in `spec/draft/`; `scripts/check-draft-wit.py` parses them with wasm-tools and fails if host sources, the SDK, WIT, plugins, templates or the corpus name them.

Tests: `crates/plugin-package/tests/registry.rs` pins the 21 estimates across 35 stubs and the promotion rules; `tests/admission.rs` refuses each of the 44 inactive capabilities by its proper declaration, refuses to enable them and checks the message; `admin/package.rs` `registration_refuses_every_placeholder` and `startup_unpack_refuses_every_placeholder` check both gateway paths without PostgreSQL (`load_package` reads the database before it unpacks); the host refuses draft imports (`runtime-ext`, `crypto-ext`) with `component_import` and a draft export with `component_export`; `test_cli.py` checks lint, package and the capability listing; `scripts/test_check_draft_wit.py` covers a malformed draft and a stray reference.

**V4 registration toolchains.** Standard 4.11 rule 5: registration matches the exact `(builder, sdk, rust, wasm_tools)` tuple of a v4 `build` against an allowlist, before replay, in the v4 branch of `Packages::replay`; startup loading and `upstream-gateway check` do not. The default is the pinned tuple `PINNED_TOOLCHAIN` in `crates/plugin-package/src/manifest/toolchain.rs`; `[startup] v4_toolchains` adds up to 16 more and never removes it. An unlisted tuple returns the bare package code `toolchain_not_allowed`.

Tests: `crates/plugin-package/tests/toolchain.rs` pins the default to `build-config.json`, `sdk/rust/Cargo.toml` and `BUILDER` in `scripts/build-v4.py`, and checks that each member alone breaks a match; `config.rs` `v4_toolchains_validate_additions_in_both_modes` covers valid additions, malformed members, unknown and missing members, 17 entries, duplicates, the repeated default and bounded diagnostics; `admin/package.rs` refuses a historical Rust at registration after loading it, and accepts it once configured; the PostgreSQL test `historical_v4_toolchain_serves_and_passes_check_but_cannot_register` (`tests/server/v4.rs`) inserts a ready historical row, serves it after restart, refuses its registration and finds nothing for `check` to report. That test, the v3 `historical_toolchain_loads_but_cannot_be_admitted` and `predeploy_check_reads_startup_registrations_without_writes` passed against a local PostgreSQL 18.

**S11 capability reviews (standard 4.2, rule 8).** The 32 reviews cover 27 implementation files. Every list shares a core: the v4 host step, component, scan and result code, the gateway's v4 business path and package admission (`admin/package.rs`), and the `plugin-package` admission, manifest, syntax, config and registry code with `values.json`, which the runtime consults for hosts, configured endpoints and registered values. Groups add their own files (HTTP and egress, identifiers, crypto, callbacks, attributes, order state). The gateway's `service.rs` and `config.rs` are left out: v3 shares them, so listing them would require every unrelated change to re-review all 32 records. Registry, admission, CLI and gateway tests check file lists and existence, review metadata and filters, defaults, explicit R2 consent and the production freeze gate. Eleven temporary Git histories exercise shared and unlisted files, a change to the second of two listed files, renames, late updates, same-commit updates and removals, a moved and a deleted registry (both rejected, since either would silence the rule), merge resolution and first reviews. The guard skips merge commits, as the plugin-commit guard does; this relies on main accepting only rebased commits fast-forwarded onto it. A commit can also weaken the guard script itself and be checked by the weakened copy; review covers that, as for the plugin-commit guard. All 16 bindings matched. `make check` stopped at the nested macOS Seatbelt probe (`sandbox_apply: Operation not permitted`). The other 47 recorder tests, remaining gateway tests, doctests and guest recipes passed. The PostgreSQL restart test requires a database and was skipped. Replay passed 101 cases, six packages reproduced byte-for-byte, the v4 two-checkout comparison passed, and repository conformance passed on 12 roles with non-blocking family findings. Frozen deny and vet passed offline. The local review guard passed with zero branch commits.

**wasmtime 48.0.11 (RUSTSEC-2026-0633 to 0643, 0646 to 0648).** All fourteen advisories published on 2026-12-04 cover 48.0.10 and list 48.0.11 as patched. Against this engine configuration (Cranelift, fuel, epoch interruption, pooling, explicit bounds checks from the 32 MiB reservation, no GC, SIMD, component-model async or `call-hook`; WIT without resources or lists of zero-sized types; no host re-entry), the advisories that apply are 0634 and 0637 (Cranelift code generation), 0638 (fuel amplification through LICM), 0646 (component self-instantiation panics: admission compares only the component type, so a package can define resources and nested components; the panic unwinds into a failed step on the blocking pool) and 0639 (bulk-memory Spectre guards: explicit bounds checks apply, and guests can read nanosecond time through `host.now` and `runtime.now` about 127 times per step). The rest need features this host does not use. Only the wasmtime, cranelift and pulley crates moved (27 entries in `Cargo.lock`). Replay, corpus, reproducibility, conformance and the twelve family checks passed; corpus report digests and deterministic fuel peaks are unchanged. `engine::admission_tests::guarded_loop_invariant_work_is_metered_by_fuel` reproduces 0638 with a 256-step chain: under 48.0.10 it ran about 7.6 s on 50 M fuel (the earlier 64-step chain 1.4-2.3 s), under 48.0.11 it exhausts its fuel in milliseconds, well inside the 200 ms production wall clock. On 48.0.10 only that wall clock stopped such a step. The deployed v0.8.0 and v0.9.0 gateways also lock 48.0.10.

**Reflected credentials (4.13).** `test_reflection_isolation.py` pins the conformance-only Cargo feature, Rust call sites and absence of the marker from the public schemas, standard and WIT. `normal_replay_refuses_reflection_marker` and `recorder_refuses_reflection_marker` exercise admission with the existing fixture shape. Replay selects a generated shared key by manifest name. `reflection_refuses_unknown_and_typed_credentials_with_plain_errors` covers unknown names, public keys and the typed RSA private key supplied to preparation. The hook wipes its key, response and projection scratch buffers and returns only category, code and exposure. `reflection_never_exports_an_unwitnessed_guest_code` pins disclosure of guest codes to public fixture or registry strings. `reflection_detects_a_broken_scan`, `reflection_withholds_strings_from_a_broken_projection` and `reflection_detects_emitted_log_fragments` exercise that boundary. `reflection_placement_preserves_wire_bytes_and_slots` and `reflected_credential_judges_the_host_and_exercises_routes` pin placement, host-only success and the route exemption. `reflection_skips_roles_without_shared_credentials` pins eligibility, and `test_reflection_failure_is_a_host_gap` pins repository reporting.

Across 12 roles, 76 reflection variants passed and 13 route variants were not applicable. All 101 replay cases, both reproducibility checks, all 16 regenerated bindings, and offline deny and vet passed. The clean-source family check verified all 12 packages with the patched CLI at `0f052ad`. In the edited worktree its committed-source guard refused the build. The sole `make check` failure was the nested Seatbelt probe (`sandbox_apply: Operation not permitted`). The other 47 recorder tests and the remaining workspace and guest checks passed.

**Recorder header prefixes.** A synthetic callback recorded its HMAC as `hmac-sha256={{slot:2}}` and passed the publication gate and a separate fresh-key replay. The captured hex was absent from every published fixture and the replay report. Outbound capture preserved its existing signature marker after the prefix. All 16 regenerated bindings matched. The offline `make check` run passed 49 of 50 recorder integration tests. macOS refused the nested Seatbelt probe before recorder startup. The remaining default gateway, doctest and guest checks passed separately. `make replay repro` passed 101 cases, reproduced six packages byte for byte and passed v4 two-checkout acceptance. Frozen deny and vet passed.

**S11 F4 — callback routing.** The shared gateway screen now catches all seven previously missed encoded echoes. The raw control passed throughout. The v4 probe initially released the same guest log from route and query. Route now withholds it and query preserves it. The MD5 placement transform remains a known residual pending part B. All 16 bindings matched. The sole `make check` failure was the nested Seatbelt probe. The remaining recipes passed separately. All 101 replay cases, both reproducibility checks, benchmarks, calibration, stress and frozen deny and vet passed. The v3 RPC regression could not run because the sandbox denied PostgreSQL shared-memory creation.

**S11 F4 — callback admission.** Route and verify now return `InvalidArgument` before claim for methods over 256 bytes on either ABI and path suffixes over 200 bytes on v4. Previously the screen ran first and the host refused requests that passed it. Neither refusal is journaled, matching oversized bodies and queries. Honest traffic uses short declared methods such as `GET` and `POST` and already meets v4’s suffix limit. Bindings, replay, repro, benchmarks, calibration, stress and vet passed. The sandbox blocked the Seatbelt probe and PostgreSQL startup. All other check recipes passed. Frozen deny reported 14 advisories on the existing Wasmtime pin.
