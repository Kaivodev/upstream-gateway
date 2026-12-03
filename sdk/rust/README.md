# Kaivo upstream Rust SDK

The SDK translates a protocol into the v4 operation interfaces. A component returns a request, a completed protocol result, or a failure. The host supplies credentials, computation, transport, time and entropy. Payment and reconciliation own settlement decisions.

Use a path dependency on this directory. Enable each operation in the **component** crate. The SDK has no default features. Pure protocol libraries can use it with all operation features disabled. Enable `create-payment`, `query-payment`, `close-payment`, `create-refund`, `query-refund`, or `callback`. Each enables a module with its WIT `Guest` trait and a public export macro. Callback implements both `route` and `verify`. A verification component selects `query-payment` and optionally `query-refund`. A trade component offering `create-refund` must also offer `query-refund`. Build each role separately so Cargo feature unification cannot add another role's exports.

A query component can depend on `kaivo-upstream-sdk` with `features = ["query-payment"]` and use a `cdylib` crate. This minimal example returns one request and reports an unsupported response until the author implements their protocol parser.

```rust
use kaivo_upstream_sdk::{export_query_payment, query_payment::{Guest, Step}, request, types::*};

struct Lookup;

impl Guest for Lookup {
    fn run(order: Order, responses: Vec<Response>) -> Step {
        if responses.is_empty() {
            let mut r = request::http("api", "POST", "/lookup");
            r.body = order.wire_id.into_bytes();
            return Step::Request(r);
        }
        Step::Fail(Failure::Unknown("unsupported_response".into()))
    }
}

export_query_payment!(Lookup);
```

| Module | Author surface |
| --- | --- |
| `money`, `time` | Canonical minor-unit strings and currencies, checked decimal conversion at scales 0–36, Unix seconds and nanoseconds, RFC 3339 parsing and UTC formatting. Excess decimal places are rejected. |
| `encoding` | `hex_encode(bytes, upper)`, `base64_encode(bytes)` and `base64url_encode(bytes)` return strings. The matching `hex_decode`, `base64_decode` and `base64url_decode` return `Option<Vec<u8>>`. Hex accepts either case in pairs. Standard Base64 requires canonical padding and Base64url omits it. Both reject whitespace, the other alphabet and nonzero trailing bits. Empty input round-trips. |
| `form` | Byte-oriented query and path escaping, strict forms, partial query results on malformed input, sorted encoding and wire-order pairs. On `Values`, `single` borrows the only value, `all` borrows all values in field order (empty if absent), and `set` replaces all values for one name. |
| `json` | Size- and depth-bounded integer-only objects, duplicate-key rejection, RFC 6901 lookup, original byte spans via `raw()`, and canonical serialization in sorted key order. `members()` iterates unescaped names and values in document order. `kind()` returns `json::Kind`. Use `as_bool()`, `is_null()`, `as_i64()` and `as_u64()` for typed access. `json::quote(s)` returns a string literal with quotes, spelled as canonical serialization spells it, for building request bodies in a fixed member order. Integer accessors check the target range. The reader rejects fractions, exponents and negative zero. |
| `graph` | Ordered data, credential-name and prior-node operands, digest, HMAC, RSA, concat, encoding and decoding. Graphs are submitted to host compute or authenticated open. Host verification with a public-key set and no ID tries the keys in stored order. An explicit ID selects one key. Equality calls the host. |
| `request` | Build endpoint-relative HTTP requests and header, query, form or JSON templates from `SecretName`. JSON replacement preserves all bytes outside the selected string token. Declare placements and transforms in the manifest. |
| `result`, `types` | WIT records, attribute declarations and privacy, payment/refund constructors, references, movements, bindings, instructions, callback results and standard codes. `extra(None, None)` leaves state absent. `extra(None, Some(vec![]))` writes an empty state. State is limited to 4 KiB. |
| `services` | Host-bound config, UTC time, random bytes and bounded logging. |
| Operation modules | Typed inputs, steps and export macros. Selecting an operation does not require a crypto import. |

Run native tests from this directory with `cargo test --locked --offline --all-features`. Build a component with `cargo build --locked --offline --release -p sdk-component --features query-payment --target wasm32-unknown-unknown`, then wrap the resulting core module using the pinned `wasm-tools component new`. Downstream workspaces must configure their own directory source for `third_party/cargo`. Cargo does not inherit a dependency's workspace configuration.

The checked-in bindings come from `scripts/generate-v4-sdk.sh`. Its `--check` mode checks the complete directory. The SDK lock resolves only the guest-audited WIT runtime. The SDK workspace has its own cargo-deny policy and cargo-vet store.
