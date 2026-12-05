# Kaivo upstream plugin standard

Version **1.0.0-rc.1**  
Status: release candidate; shapes may change until the freeze gate.  
Interfaces: `kaivo:upstream@4.0.0-rc.1` and `kaivo:crypto@1.0.0-rc.1`. Manifest: `abi_version: 4` and `abi_rc: 1`.

Sections are numbered 4.0–4.21 to match the maintainers' design document, so the two can be compared section by section. The appendix titles name the corresponding design sections. MUST and MUST NOT express requirements. SHOULD expresses a recommendation that needs a reason to depart from. MAY expresses permission. A *family* contains the upstream protocol implementation and its trade and verification roles. An *owner* is the service that supplies trusted order facts and decides what to do with the gateway result.

The schemas are necessary but not sufficient. The gateway is the only complete validator. It checks original bytes, unknown members, references between declarations, runtime evidence and deployment policy. Start with a source manifest and an actual replay input for the role you are implementing. [Reference trade manifest](../plugins/epay-v1/trade/manifest.json) · [Query fixture](../plugins/epay-v1/trade/fixtures/query_payment_success.json) · [Rust SDK](../sdk/rust/README.md)

## 4.0 Scope and capability tiers

Each family declares the subset of upstream functions it implements. Four boundaries apply in order of scope: the registry names the capability, the host implements it, the instance enables it, and the plugin declares its use. Owners independently decide whether to invoke an admitted operation. A payment plugin MAY omit operations. Any package declaring `create_refund` MUST declare `query_refund` so an owner can resolve an uncertain dispatch.

The registry distinguishes `implemented`, `stub` (a draft) and `reserved` (a name). The WIT packages in `spec/draft/` are unstable. The host never links them, and the corpus excludes them. Registration and startup loading reject both inactive tiers with `capability_not_implemented`. There is no fallback implementation. An undeclared operation yields `unsupported_operation`. The registry lists all names, tiers, risk levels and the frozen-generation exception. [Capability registry](registry/capabilities.md)

A candidate for promotion needs an upstream use case, a reviewed contract, an implementation and conformance evidence. Future operations can have their own interfaces. Additional algorithms, event kinds and transports can acquire registered string values. A name alone MUST NOT authorize execution.

## 4.1 Versions and compatibility

The manifest generation selects the ABI. WIT package versions identify component imports and exports. Authors independently version the plugin using SemVer. Components MUST use the exact rc.1 interface identities. Production rejects v4 until freeze. ABI v3 remains available under its frozen contract.

After freeze, adding an interface, a registered value or a higher limit is an additive change. Altering an existing record, variant, function signature, meaning, digest or evidence encoding requires a new generation. Security tightening within a generation calls for corpus testing, identifying affected packages, notice and patched releases. Retirement requires draining active packages and every outstanding order that can still need queries, refunds or verification. Authors MUST retain a stable package code. Adding a required credential, config field or attribute requires at least a minor plugin release.

## 4.2 Capability negotiation and admission

`GetHostInfo` reports the instance's capabilities and limits. `pluginctl capabilities` lists the compiled registry and supports tier, risk, reviewer and unreviewed filters. A remote `pluginctl host-info` command is not yet implemented in rc.1. Apply the following order when interpreting an admission error.

1. Read a strict, size-bounded JSON object and identify generation 4. Invalid input yields `manifest_invalid`. For an identified v4 manifest, production returns `abi_not_frozen` before examining its declarations.
2. Read `type`, `operations` and `requires`. Each operation implies `op.<operation>@1`. A type other than the two current roles requests `type.<type>@1`. Malformed or repeated capability declarations yield `manifest_invalid`. Explicit `requires` MUST NOT use the `op.`, `type.` or `abi.` namespaces.
3. Compare the declared names with the registry before decoding remaining fields. In priority order, `capability_unknown` identifies unknown base names, `capability_missing` identifies known base names with an unavailable major, and `capability_not_implemented` identifies stubs or reserved names. The rejection includes the sorted names in the first applicable category. For `capability_not_implemented`, the message appends `(promotion: …)`. Each draft work item lists its rejected names followed by `about <days> person-days for <work>` (singular `person-day` for 1). Reserved names share one group ending in `reserved without a draft`. Names are sorted within each group. Groups are ordered by first name and separated by `; `.
4. Parse the complete manifest, check canonical bytes and validate fields and their relationships (`manifest_invalid`). Check that every implied feature is declared (`capability_undeclared`), then that every declared capability is enabled (`capability_not_enabled`). Registration also checks role, source policy, component and replay. A cached or previously approved package must pass current loading policy.
5. On load the host checks the allowed import identities and types, and compares **all** operation exports and their complete interfaces against the manifest. Imports MAY use a subset of functions with matching signatures. Foreign imports, extra/missing exports and incompatible types yield `component_import`, `component_export` or `component_type`. Importing crypto requires at least one `crypto.` declaration. Actual algorithm families are checked on the host call.

Declare the capability for each instruction, secret location and transform, callback routing mode/event, extended callback method/body/status, large class, order state, offline create and lazy close. Creating with an empty instruction list implies `create.deferred@1`. Runtime shapes can require further declarations, including late upstream IDs, a pending create without instructions, inferred close and refusal on 409 or 500.

The default instance policy selects reviewed, implemented non-R2 capabilities and the frozen `abi.v3@1` exception. ABI v3 carries `frozen_generation` and has no review record. Reviewed R2 capabilities require explicit operator consent.

A capability review records `id`, `reviewer`, `kind` (`human` or `session`), `date`, `commit`, `text` and `files`. The 40-character lowercase hexadecimal `commit` identifies the **docs repository commit** containing the review. The `text` field locates the review within that revision. This lets a gateway commit update its review record without having to name its own hash. The `files` list MUST contain 1–64 distinct, sorted ASCII paths to implementation files in the gateway checkout. Use repository-relative paths with slash separators, no leading slash and no `..`.

For each non-merge gateway commit, CI checks the implementation paths listed in its parent's reviews. A commit that changes any listed path MUST update or remove the corresponding capability's review in that same commit. Both sides of a rename count. A shared path requires an update or removal for every affected review. Removing a review withdraws production clearance until the capability is reviewed again. A commit that moves or deletes the capability registry fails the check. Merge commits are not checked; main accepts only rebased commits fast-forwarded onto it.

Operators SHOULD use the gateway's read-only `check --config` before narrowing the allowlist and drain affected channels first. A package unavailable at execution returns `package_unavailable`. [Admission and package codes](registry/codes.md)

## 4.3 Responsibilities

The plugin constructs requests, interprets the provider's bytes and status, defines signing operands, handles protocol quirks, and reports facts. It MUST NOT perform I/O, use WASI or threads, or depend on process memory surviving a step. Every step starts a fresh component instance. For HTTP operations the host calls `run` with the same operation input and the ordered responses so far. The guest requests the next exchange, returns a result, or reports a failure.

The host owns credential access, cryptography, egress, cancellation, resource limits, leak checks, dispatch journaling and evidence. It supplies time, random bytes and declared config. The owner supplies trusted inputs, schedules polling and controls idempotency, approval, payment, reconciliation and settlement. A plugin MAY paginate within one operation. `min_query_interval_seconds` is a hint for the owner. It does not schedule another invocation.

## 4.4 WIT interfaces and worlds

Export one interface per declared operation. A verification package MUST export `query-payment` and MAY also export `query-refund`. The `callback` interface contains both `route` and `verify`. Each order operation receives the platform ID and host-derived wire ID, amounts, timestamps and known references. Use registered outputs only. In rc.1 output `facts` and acknowledgement `fields` MUST be empty and `other` callback events are rejected.

The following are the complete interface sources for this release. [Upstream](../wit/v4/upstream.wit) · [Worlds](../wit/v4/worlds.wit) · [Crypto](../wit/v4/deps/crypto/crypto.wit)

```wit
package kaivo:upstream@4.0.0-rc.1;

interface types {
    record utc-time { seconds: s64, nanos: u32 }
    record money { amount: string, currency: string }
    record attribute { name: string, value: string }      // the name is registered or declared, the value is checked against its type
    type headers = list<tuple<string, list<string>>>;

    // transport is "http". Later transports are new registered values of the same shape.
    record request {
        transport: string,
        endpoint: string,              // endpoint name from the manifest, not a host
        method: string,
        target: string,                // path and query for http, starting with /
        headers: headers,
        body: list<u8>,
    }
    record response { transport: string, status: u16, headers: headers, body: list<u8> }

    // Order facts from the owner. Every operation on an order receives them.
    record order {
        order-id: string,              // platform order id
        wire-id: string,               // merchant order number the host derived with the declared identifier mapping
        money: money,
        created-at: utc-time,          // when the create was dispatched
        pay-before: option<utc-time>,  // when the payment instruction expires
        upstream-id: option<string>,   // upstream number, once known
        references: list<attribute>,   // public references, once known
        facts: list<attribute>,        // other registered order facts
        state: option<list<u8>>,       // opaque order state
    }

    // The kind, status and binding strings below are registered values. The host rejects any
    // other value. A new registered value does not change a shape.
    record movement {
        id: option<string>, kind: string,   // charge, refund, reversal, fee
        money: money, final: bool, occurred-at: option<utc-time>,
    }
    record instruction { kind: string, value: string, fields: list<attribute> }
    record payment {
        order-id: string, upstream-id: option<string>, references: list<attribute>,
        money: money,
        status: string,                // pending, paid, closed, reversed, failed, unknown
        binding: string,               // order-id, reference, none
        movements: list<movement>, instruction: option<instruction>,
        paid-at: option<utc-time>, expires-at: option<utc-time>,
        facts: list<attribute>,
    }
    record refund {
        order-id: string, refund-id: string, upstream-refund-id: option<string>,
        total: money, money: money,
        status: string,                // pending, succeeded, failed, unknown
        binding: string,               // refund-id, reference, none
        succeeded-at: option<utc-time>, facts: list<attribute>,
    }

    variant failure { rejected(string), unknown(string), failed(string) }
    record extra { code: option<string>, state: option<list<u8>> }   // standard or plugin code, and the new order state
}

interface runtime {
    use types.{utc-time};
    config: func(name: string) -> option<string>;
    now: func() -> utc-time;
    random: func(len: u32) -> list<u8>;
    log: func(level: string, message: string, fields: list<tuple<string, string>>);
}

interface create-payment {
    use types.{order, attribute, request, response, payment, extra, failure};
    record input { order: order, method: string, intent: string, callback-url: option<string>, attributes: list<attribute> }
    variant step { request(request), done(tuple<payment, extra>), fail(failure) }
    run: func(input: input, responses: list<response>) -> step;
}
interface query-payment {
    use types.{order, request, response, payment, extra, failure};
    variant step { request(request), done(tuple<payment, extra>), fail(failure) }
    run: func(order: order, responses: list<response>) -> step;
}
interface close-payment {
    use types.{order, request, response, payment, extra, failure};
    variant step { request(request), done(tuple<payment, extra>), fail(failure) }
    run: func(order: order, responses: list<response>) -> step;
}
interface create-refund {
    use types.{order, money, attribute, request, response, refund, extra, failure};
    record input { order: order, refund-id: string, wire-refund-id: string, total: money, money: money, reason: option<string>, callback-url: option<string>, attributes: list<attribute> }
    variant step { request(request), done(tuple<refund, extra>), fail(failure) }
    run: func(input: input, responses: list<response>) -> step;
}
interface query-refund {
    use types.{order, money, request, response, refund, extra, failure};
    record input { order: order, refund-id: string, wire-refund-id: string, upstream-refund-id: option<string>, total: money, money: money }
    variant step { request(request), done(tuple<refund, extra>), fail(failure) }
    run: func(input: input, responses: list<response>) -> step;
}
interface callback {
    use types.{utc-time, money, order, headers, payment, refund, attribute};
    record inbound {                   // the callback as received
        method: string, path-suffix: string, raw-query: list<u8>,
        headers: headers, body: list<u8>, source-ip: option<string>,
    }
    record subject { kind: string, wire-id: option<string>, wire-refund-id: option<string>, reference: option<string> }
    record ack { name: string, fields: list<attribute> }          // an ack from the manifest. fields must be empty
    record routing { subjects: list<subject>, ack: option<ack> }  // ack answers a callback that has no subject
    route: func(raw: inbound) -> result<routing, string>;

    record refund-binding { refund-id: string, wire-refund-id: string, upstream-refund-id: option<string>, total: money, money: money }
    record input { subject: subject, order: option<order>, refund: option<refund-binding>, raw: inbound }
    record other-event { kind: string, order-id: option<string>, fields: list<attribute> }  // another registered event
    variant event-body { payment(payment), refund(refund), other(other-event) }
    record event { event-id: string, occurred-at: option<utc-time>, body: event-body }
    record verified { events: list<event>, ack: ack }
    verify: func(input: input) -> result<verified, string>;
}
```

```wit
package kaivo:upstream@4.0.0-rc.1;

// Worlds are not part of a component's identity. A plugin includes one world for each
// operation it implements, and the host compares components with the all-operations world.
world imports { import runtime; import kaivo:crypto/crypto@1.0.0-rc.1; }
world op-create-payment { include imports; export create-payment; }
world op-query-payment { include imports; export query-payment; }
world op-close-payment { include imports; export close-payment; }
world op-create-refund { include imports; export create-refund; }
world op-query-refund { include imports; export query-refund; }
world op-callback { include imports; export callback; }
world all-operations {
    include op-create-payment;
    include op-query-payment;
    include op-close-payment;
    include op-create-refund;
    include op-query-refund;
    include op-callback;
}
```

```wit
package kaivo:crypto@1.0.0-rc.1;

interface crypto {
    variant operand { data(list<u8>), secret(string), node(u32) }
    record node {
        op: string,                    // digest, hmac, concat, encode, decode, sign
        algorithm: string,
        key: option<operand>,
        operands: list<operand>,       // concatenated in order
        encoding: string,              // raw, hex, hex-upper, base64, base64url
    }
    compute: func(nodes: list<node>) -> list<u8>;            // the result of the last node
    verify: func(algorithm: string, key: string, key-id: option<string>, data: list<operand>, signature: list<u8>) -> bool;
    equal: func(a: list<u8>, b: list<u8>) -> bool;
    open: func(algorithm: string, nodes: list<node>, key: operand, nonce: list<u8>, aad: list<u8>, sealed: list<u8>) -> result<list<u8>, string>;
}
```

## 4.5 Transport, endpoints and identifiers

A request MUST name a manifest endpoint. A fixed endpoint specifies an HTTPS base URL. A configurable endpoint specifies a `base_url` config key and a nonempty list of exact public hosts. An absent endpoint is `endpoint_unknown`. Missing runtime endpoint config is `config_unavailable`. Invalid channel configuration yields `config_invalid` before execution. A configured off-list host yields `domain_forbidden`.

Base URLs are at most 2,048 bytes. Use lowercase DNS labels, a public multi-label name or an allowed public IPv4 address, optionally a nonzero port and a path. IPv6 literals, credentials, queries and fragments in the base are unsupported. Packages MUST exclude loopback, private and special-use addresses and cluster names. In development, operators MAY specify `development_hosts` outside the package. The override matches the configured endpoint's exact authority, including port, and permits HTTP there subject to egress policy. Production disallows development hosts. A direct connection checks every resolved address. A configured CONNECT proxy owns destination resolution and filtering.

The host removes one trailing slash from the base and appends `target` byte for byte. The path MUST start with `/`. Segments admit RFC 3986 pchar and intact percent triplets, including empty segments. Literal dot and dot-dot segments are forbidden. Query bytes MUST be visible ASCII excluding double quote, hash, angle brackets and backslash. The combined URL limit is 65,534 bytes. Methods are HTTP tokens without lowercase letters, excluding CONNECT and TRACE. Further provider links MUST use the declared endpoint and a relative target. The host normalizes header names, rejects duplicate names and controls other than tab, and reserves framing, connection and proxy headers. A plugin MAY send `Accept-Encoding` only as `identity`. A response with a `Content-Encoding` other than a single `identity`, or a `Transfer-Encoding` other than a single `chunked`, yields `response_encoding` after dispatch; neither the guest nor the evidence receives its body. One exchange has a 10-second deadline, bounded reads, cancellation, and no redirect or automatic retry.

**Secret placements.** A plugin inserts `{{secret:name}}` in its template. The matching `secret_placements` entry MUST name a `shared` credential. The tuple of location kind, field and credential MUST be unique. Declare the corresponding `http.secret-…@1` capability.

| Location | Accepted template |
| --- | --- |
| `header` | Lowercase token name. Use one header value with one literal placeholder. Fixed text may surround it, for example `Bearer {{secret:api_key}}`. Framing, proxy and `content-type` headers are forbidden placements. |
| `query` | The decoded field name must match. The entire decoded field value must be the placeholder. A declared field can occur only once. |
| `form` | Same whole-field rule in an `application/x-www-form-urlencoded` body. The original bytes outside the substitution are preserved. |
| `json` | A nonempty RFC 6901 pointer beginning with `/` selects a string. Its complete contents must be the literal, unescaped placeholder. The host locates the original token, rejects duplicate object keys in the inspected JSON, and substitutes just that token. This works on non-form bodies independently of media type. |

An optional `transform` is an ordered array of 1–4 digest/encoding pairs and requires `crypto.digest@1`. Each step hashes the previous step's encoded bytes, starting with the credential. Choose a registered digest and `hex`, `hex-upper`, `base64` or `base64url`. An intermediate step MAY use `raw`. The host protects intermediate values as well as the final value. Paths, methods, fragments, undeclared positions and partial query/form/JSON values MUST NOT contain a secret marker.

Expansion takes place in trusted memory for the selected destination. With the marker removed, the host budgets three bytes per replacement byte for a URL or form, or six bytes per byte plus two quotes for JSON. This uses the transformed length when applicable. Budget overflow returns `request_limit`. Header expansion uses actual UTF-8 bytes, including fixed text, rejects invalid header bytes and caps aggregate name/value bytes at 16 KiB (`request_headers`). JSON replacement requires UTF-8. The journal retains the request template. A response containing a secret yields `secret_leak` and a receipt containing only the status.

The host scans for raw, hex (both cases), standard and URL-safe Base64 (padded and unpadded), percent/form and JSON-escaped representations, HTML/XML character references (decimal or hexadecimal, either case, leading zeros), and a view without zero bytes that covers UTF-16 and UTF-32 spellings of the ASCII forms, including decoded string and field contents. Base64 scanning covers embedded values at different alignments for secrets of at least 16 bytes. Authors MUST keep secrets out of all guest-visible outputs, logs and evidence. Scanning does not prove the absence of arbitrary nested encodings, fragments joined elsewhere, character references without their terminating semicolon, non-ASCII credential bytes in a wide charset, other charsets, or custom representations.

**Known residual for callback routing.** The gateway fingerprints stored credential values. An echo of a placement transform output, such as the hexadecimal MD5 digest of a shared credential, can still reach route (4.9) and appear in a returned reference, wire ID or diagnostic.

**Known residual: online instructions.** An online create MAY return a `redirect` to any HTTPS host or a free-text `qr`. The rule that a secret-derived value appears in a result only at the offline-create positions (4.13) is enforced by replay, not at runtime: the host does not screen public outputs against secret-derived results. A plugin that behaves differently from its fixtures could place a signing result or a buyer attribute in a buyer-facing link to a third-party host. Review and replay are the controls in v4.0; a manifest list of instruction hosts is planned after the freeze.

**Offline create.** Declare `offline_operations: ["create_payment"]` and `create.offline@1` for a create that can complete before dispatch. The result MUST be pending with binding `none`, no upstream ID, references or movements, and a `redirect` or `form_post` to a host of a resolved endpoint. The URL follows the instruction scheme rules in 4.7. Generate the provider's required signature using host crypto. Replay recognizes signatures only in the redirect query or form field values. The host validates the instruction shape. Protocol signing requirements need independent evidence. Other non-callback operations need an upstream response.

**Wire identifiers.** The host computes the order and refund wire numbers independently. `identity` accepts 1–100 ASCII letters, digits, hyphens or underscores. Other mappings require a canonical lowercase hyphenated UUID: `strip_hyphens` yields 32 lowercase hex digits, `hex_upper` yields 32 uppercase hex digits, `base36` yields 25 uppercase base-36 digits and `decimal` yields 39 decimal digits. Each mapping can prepend the value of a named `string` or `digits` config field. The complete result must fit `max_length` and the declared `digits`, `alnum`, `alnum_upper`, `token` or `visible` charset. Omitted rules use identity/token/100. An unrepresentable ID yields `identifier_unmappable` before dispatch. Callback restoration strips the prefix, inverts the mapping and checks that remapping reproduces every byte.

## 4.6 Cryptography

Use `compute` to describe a graph in evaluation order. An operand is public `data`, a named host-held `secret`, or the zero-based index of an earlier `node`. Operands concatenate in order. Every intermediate node must contribute to the result or the key for `open`. Only the final eligible value crosses the ABI.

| Operation | Contract |
| --- | --- |
| `digest` | Hash joined operands. Declare `crypto.digest@1`. |
| `hmac` | Authenticate joined message operands using the separate `key` operand. Declare `crypto.hmac@1`. |
| `sign` | Sign joined operands with a named `rsa-private` credential using PKCS#1 v1.5. Declare `crypto.rsa-sign@1`. |
| `concat` | Concatenate without conversion. Use empty algorithm, absent key and `raw` encoding. |
| `encode` | Encode joined bytes. Use empty algorithm and absent key. A sensitive earlier node cannot feed this operation. |
| `decode` | Decode one directly named shared credential, with empty algorithm and no key. Hex accepts pairs of either case. Standard and URL-safe Base64 accept their own alphabet with or without correct padding. Malformed or empty decoded data yields `crypto_decode`. |

Digest and HMAC algorithms are MD5, SHA-1, SHA-256, SHA-384 and SHA-512. RSA supports SHA-1, SHA-256 and SHA-512. Use the exact registered spellings. Output encodings are `raw`, `hex`, `hex-upper`, padded standard `base64` and unpadded `base64url`. A graph permits at most 16 nodes, 64 operands including keys, 1 MiB of operand reads including reused values, and 1 MiB per encoded node. The operation permits 128 host calls. The host retains eligible secret-derived compute results for log screening up to 16 KiB each and 1 MiB total. [Algorithm registry](registry/values.md)

Credentials, decoded keys and secret-only derived constants are secret-equivalent. A digest, HMAC or signature involving a secret can become returnable only when the **message** includes nonempty data. Data used solely in an HMAC key does not qualify. Empty data and its derivations do not qualify. Sensitive intermediates may feed subsequent digest, HMAC, signature or authenticated-open computations. A final sensitive value yields `crypto_secret`. To send a credential-only digest, declare a placement transform. The API provides no slicing or partial-key comparison.

`verify` requires `crypto.rsa-verify@1`. Supply ordered message operands and the signature bytes. A single `rsa-public` takes no key ID. With `rsa-public-set` an explicit ID selects one key (an unknown ID returns false), and an absent ID tries the approved set until a key verifies. A mismatch returns false. Invalid credential use or an invalid graph terminates the step. `equal` compares equal-length byte strings in constant time.

`open` requires `crypto.aead-open@1` and `aes-256-gcm`. Supply an optional derivation graph, 32-byte key operand, 12-byte nonce, AAD, and ciphertext including the authentication tag. Invalid nonce, oversized ciphertext or failed authentication returns `open_failed`. Invalid graph, algorithm, key length or detected leak is a host error. Successful plaintext enters the sandbox after scanning. Nonempty plaintext suppresses all plugin logs for the operation, including earlier logs. Plaintext contributes identity sightings only with a host-confined decryption key.

A shared credential is a string of 16–16,384 bytes. Authors MUST provision sufficient entropy. RSA private keys use PKCS#8 PEM, 2,048–8,192 bits. Public keys use SPKI PEM, at least 2,048 bits. A set is a canonical JSON object of 1–4 distinct IDs (1–128 graphic ASCII bytes) mapped to SPKI PEM strings. Certificate parsing, external signers and other draft algorithms are not yet implemented in rc.1.

## 4.7 Input attributes and payment instructions

Owners MUST supply approved order facts under declared names. Authors MUST declare the type, requiredness and applicable buyer privacy. Missing required data yields `attribute_unavailable`. Duplicates and invalid declared values yield `attribute_invalid`. Undeclared input names are filtered before guest execution. The host accepts new syntactically valid manifest names. The repository check warns for unregistered names. The `pluginctl` warning is not yet implemented in rc.1. [Attribute registry](registry/attributes.md)

The six types are `ip` (canonical IPv4 or IPv6 without port, zone or IPv4-mapped IPv6), `enum` (exact declared string), `token` (nonempty graphic ASCII), `digits` (ASCII digits), `https_url` (bounded HTTPS URL) and `text` (bounded Unicode scalar count, excluding control and bidi override/isolate controls). Token, digits and URL bounds use bytes. Buyer values MUST stay out of diagnostics, logs, codes and metric labels.

A payment can carry one declared instruction, only while pending. Only these shapes are implemented:

| Kind | Value | Fields |
| --- | --- | --- |
| `redirect` | URL up to 8,192 bytes, with a host, no userinfo, fragment, whitespace, backslash or malformed percent escape. Use HTTPS. The host also accepts HTTP for an explicitly listed development authority. Offline create additionally requires an endpoint host. | Empty |
| `qr` | 1–8,192 bytes of QR content without control characters. | Empty |
| `form_post` | URL under the same scheme rules, targeting a resolved endpoint host. | 1–64 fields, names of 1–128 bytes without control characters, at most 32 KiB of names and values combined |

The owner MUST be able to display the declared instruction kinds. A pending create without instructions requires `create.deferred@1`, except when the host applies a settlement delay. A later eligible query MAY return an instruction.


## 4.8 Results, dispatch and evidence

**Execution classification.** The gateway records dispatch durably before the first request byte can be written. A failure before any dispatch is `not_sent`. A failure after a dispatch, including an unconfirmed dispatch grant, is `unknown` unless the host can substantiate a terminal result. The same caller, idempotency key and request return the journaled result. Reusing the key for a different request is refused. Owners MUST query an uncertain money-moving operation before considering another action.

| Category | Evidence required |
| --- | --- |
| `completed` | Structurally and semantically valid result. Ordinary HTTP operations require at least one response in 200–299 or 400–500, excluding 408. Callback and offline-create rules are separate. |
| `rejected` | For an HTTP operation, a valid nonempty rejection code and at least one response. **All** responses must be 2xx or 4xx excluding 202, 408, 409. A declared `http.conflict-refusal@1` admits 409, and `http.fault-500@1` admits 500. The same stronger evidence applies to payment `closed`/`failed` and refund `failed`. Callback verification can reject without HTTP. |
| `not_sent` / `unknown` | Host validation failures use the dispatch boundary. Guest `unknown` and `failed` become `upstream_unknown` and `plugin_error` with an optional diagnostic. A failed lookup does not establish the order's status. |

A 3xx response ends the exchange with `redirect_forbidden`. A 202 can support a non-denying observation. A 408 cannot substantiate completion. A received 5xx above 500 cannot substantiate success or refusal on its own. Report upstream ambiguity as payment/refund status `unknown` when supported by a valid response. Execution category and financial status answer different questions.

**Identity, amount and time.** Echo the platform order ID exactly. An existing upstream ID MUST match. IDs returned as upstream IDs and movement IDs must be 1–128 graphic ASCII bytes. `paid` and `reversed` require an upstream ID. Other evidenced payments generally require one unless `create.late-upstream-id@1` permits its absence. Inferred close has its own exception. Lazy-create `failed` and non-inferred `closed` always require an upstream ID.

Order money uses positive canonical decimal minor-unit strings of at most 78 ASCII digits with no leading zeros, sign, exponent or decimal point. The currency MUST appear in the manifest. Return the exact order amount and currency. Record charges, fees and foreign amounts in movements. Inputs with invalid money or unsupported currency fail before the guest runs. The WIT carries UTC seconds and nanoseconds (Gregorian years 0001–9999, nanos below one billion). Invalid creation/deadline inputs yield `input_time`. A plugin MUST omit unknown timestamps. `paid-at` is allowed only on `paid`, `reversed` or `unknown`. `expires-at` requires a pending result with an instruction, strictly after host time and at most seven days ahead.

**Binding.** The host searches the bodies of 2xx responses for the host-derived merchant wire number. For verification callbacks it searches the raw query and body. Successful `open` plaintext can contribute only under the key rule in 4.6. Request bytes, response headers, callback headers and path suffixes do not count. The matcher accepts a whole token in raw, percent-decoded or JSON-string-decoded bytes. Adjacent ASCII letters, digits, hyphens or underscores invalidate the boundary. Percent escapes at a boundary are considered in their decoded form, including a preceding escape that would consume the start of the ID. Independently test the order and refund IDs. Equal, embedded or boundary-overlapping IDs, including overlaps across raw and percent-decoded forms, cannot independently identify the corresponding object.

Without an order sighting, `order-id` becomes `reference`. Without an upstream ID or public reference, `reference` becomes `none`. For a refund, `refund-id` becomes `reference` without a refund sighting, then `none` without an upstream refund ID. Downgrading binding preserves the reported status. A sighting establishes that the message contained the number. Plugins MUST still validate the provider's identity, record structure, status and payee. In particular, a provider can echo a request or mention several orders in one response. Base64-encoded IDs alone do not establish a sighting.

**Movements and status.** Report at most 64 movements. Each MUST name a registered kind, positive money and finality. An ID is optional and unique within its kind. Report partial charges as pending and include the charge. A partially returned payment with a remaining imbalance MUST carry the movements and use `unknown` when it cannot meet the paid or reversed rule. The owner MUST treat a charge as evidence against automatic cancellation.

| Status | Host checks and author obligations |
| --- | --- |
| `pending` | MAY carry one declared instruction. A pending create follows 4.7. |
| `paid` | With movements, final charges less final refunds/reversals in the order currency must equal the order amount. Any final refund or reversal in another currency fails the check. With `settle_delay_seconds`, at least one final charge and timestamps for every final charge are required. Count from the later of creation and the latest final charge. Until the delay elapses the host returns pending and removes `paid-at`. |
| `closed`, `failed` | Mean never paid. No `paid-at` or movements other than fees, including nonfinal movements. If a provider's close could also mean refunded, return `unknown` unless the evidence resolves it. |
| `reversed` | Requires `paid-at` or a charge, no nonfinal charges, and final charges exactly balanced by final refunds/reversals in **each** currency present. The gateway exposes `REVERSED` on gRPC. An owner unable to handle it MUST treat it as unknown. |
| `unknown` | Use for an unrecognized or ambiguous upstream state. Preserve available movements. |

**Inferred close.** Only a completed `query_payment` may return `closed` with `timeout_inferred_close`. Declare `query.inferred-close@1`, supply `pay-before` and a nonnegative integer `unpaid_timeout_seconds`, and wait until host time reaches deadline plus margin. Return no movements or instruction. The design calls for owners to enforce a margin of at least one hour. The rc.1 host uses the configured integer and does not impose that floor. With `lazy_create: true`, an upstream absence MUST NOT become `not_found`. Query, close and order-callback verification need a payment deadline. Even a genuine upstream close or failure before expiry is invalid. Before then, report pending where the facts permit it. The host rejects a premature closed notification instead of rewriting it.

**Refunds.** The owner supplies an immutable refund ID and amount. Use the mapped wire refund number for upstream idempotency. Require `0 < money ≤ total ≤ order.money` in one currency. Violations yield `input_refund`. Echo the order ID, refund ID, money and total exactly. Preserve a known upstream refund ID. A newly observed upstream refund ID is an untrusted reference for the owner to check. `succeeded-at` is valid only for `succeeded`. The other refund statuses are `pending`, `failed` and `unknown`. No standard result code is valid on a refund. A `rejected` refund query means the query was rejected. It MUST NOT authorize a second refund or establish that the first failed. The owner controls cumulative refunds and approvals. On the trade instance, revocation stops new creates of payments and refunds while allowing existing orders to be queried and closed and callbacks verified.

**Codes and evidence.** `not_found` is reserved for a supported, non-lazy rejected payment query explicitly reporting absence. `timeout_inferred_close` is reserved as above. Plugin codes MUST be 1–128 graphic ASCII bytes and MUST exclude standard-code collisions, upstream bodies and buyer data. Failure diagnostic strings use `^[a-z0-9_]{1,64}$`. Invalid or buyer-bearing diagnostics are discarded. The code check scans buyer-private inputs of at least four bytes from the current create, including recognized encodings. Authors remain responsible for rewritten and older values. Only standard codes are suitable as upstream result labels. [Code registry](registry/codes.md) · [Result values](registry/values.md)

The owner binds execution to a caller, credential reference, idempotency key and original order. A guest MUST NOT choose dispatch numbers, evidence IDs or credential versions. The gateway seals operation evidence and returns its identity and SHA-256 using the existing `aipay.upstream.exchange.v1` encoding. Authors MUST NOT tunnel opaque owner fields through arbitrary JSON, encoded blobs or configuration.

## 4.9 Callbacks

Declare `callback` exactly when exporting the callback operation.

| Member | Meaning |
| --- | --- |
| `methods` | Nonempty unique subset of GET, POST, PUT, PATCH, DELETE, HEAD and OPTIONS. Methods beyond GET/POST require `callback.any-method@1`. |
| `body` | `"none"` requires an empty body. `{"content_types":[…]}` lists nonempty normalized lowercase media types without parameters. An incoming Content-Type must parse to an allowed base type, and may be absent with an empty body. `"any"` requires `callback.any-body@1`. |
| `allow_query` | Whether raw query bytes may be present. |
| `headers` | Up to 16 unique lowercase token names. Cookie, Authorization, Forwarded, X-Real-IP and prefixes X-Forwarded-, X-Kaivo- and X-Aipay- are forbidden, case-insensitively. |
| `routing` | `content` runs `route` without credentials. `url` uses the owner's URL binding and skips `route` (including for encrypted notifications). Declare `callback.route-content@1` or `callback.route-url@1`. |
| `events` | A nonempty subset of `payment` and `refund`. Declare the capability for each event. |
| `acks` | Nonempty map of named static responses. Each declares `status` (200–599), `body` (0–1,024 bytes) and optional ASCII `content_type` (valid media type, at most 256 bytes). Outside 2xx requires `callback.any-ack-status@1`. For 204, 205 and 304 the body MUST be empty and the content type absent. Select the ack by name and return empty `fields`. |

The public ingress owner resolves the channel before routing, enforces explicitly approved source networks, and passes the original order's plugin, config and credentials to verify each candidate. The channel-account URL convention is `/callback/c/{callback_key}[/{order_id}]`. The key is a public account identifier. The owner maintains legacy URL bindings for outstanding orders. Source-network approval and a uniform external response belong to the ingress service. Where an upstream reports merchant, application, seller or other payee identifiers, the plugin MUST compare each against trusted config. Verify the provider's authentication and SHOULD enforce its timestamp tolerance where available.

1. **Ingress.** Before guest execution the host checks method, query permission, raw query ≤16 KiB, body ≤64 KiB and source IP syntax. A nonempty path suffix is allowed only for URL routing, at most 200 bytes and with endpoint path-segment syntax. Invalid input yields `callback_request`. Normalize and validate incoming headers before filtering. Validate Content-Type (`callback_content_type`), then retain only declared headers. Verify additionally compares the original routed wire ID(s) against IDs derived from owner facts (`input_subject`). The owner MUST pass the wire IDs from routing unchanged.
2. **Route.** Return at most 16 distinct subject tuples. An `order` requires a wire order ID, no refund ID and a declared payment event. A `refund` requires a wire refund ID and a declared refund event. References are optional. The host rejects malformed or repeated tuples (`output_structure`), restores mapped IDs and drops unmappable candidates. An originally empty list MUST include a declared ack and completes without a state change. An originally nonempty list MUST omit the ack. If all of its candidates are dropped the result is `rejected/no_subject`. An invalid acknowledgement yields `callback_ack`. Route cannot call crypto or dispatch HTTP.
3. **Verify.** Return 1–16 events and a declared ack. Event IDs are distinct, 1–128 graphic ASCII bytes. Times must be valid. Only the subject's event kind can pass (`output_identity`). Payment events obey payment-query checks and MUST omit instructions. Refund events obey refund checks. A guest verification refusal becomes `rejected/callback_invalid` and may carry a short diagnostic. Dispatch is impossible in either callback function.

Before either ABI generation runs a callback, the gateway screens callback fields and config values against keyed fingerprints of stored credentials in raw, hex and Base64 form. It checks the original bytes and separate percent-decoded, form-decoded, character-reference-decoded and zero-byte-stripped views. Each view also undergoes JSON string escape matching. A match yields `secret_leak`. The v4 route step loads no credentials and withholds all guest logs.

Owners MUST return the same byte-for-byte HTTP 404 for every rejected or not-sent callback, including `secret_leak` and `no_subject`. This is the public ingress owner's responsibility. A successful, representable ack is a separate outcome. Deduplicate event IDs. A verified event triggers the corresponding active query. It MUST NOT settle, release funds or change the financial status directly. The current gateway RPC projection handles one order subject or one payment event. See 4.14 for its treatment of other results.

## 4.10 Resources

| Resource | Limit |
| --- | --- |
| Guest fuel and step wall clock | Standard: 50,000,000 fuel and 1 second. Large: 250,000,000 and 5 seconds. `resource.large@1` is a stub and admission rejects it. |
| Concurrency | A shared permit pool across ABI generations, sized to available parallelism and capped at 32. Large steps also need a permit from a pool of at most half the shared capacity, with a minimum of one. |
| Component, memory, step I/O | 4 MiB component, 32 MiB total linear memory per step, 1 MiB measured input and 1 MiB output per step. |
| Operation | At most four requests, five steps and 30 seconds. Each HTTP request has at most 10 seconds and must fit the remaining operation deadline. |
| HTTP sizes | Each request and response body ≤256 KiB. Authors MAY reduce the response bound. Each set of header names and values ≤16 KiB. |
| Host calls, logging, entropy | 128 calls per operation, 32 log records and 8 KiB cumulative, 64 KiB random per call and 256 KiB per operation. |

Fuel exhaustion (`fuel_exhausted`) is deterministic. The watchdog includes host calls (`sandbox_timeout`). Cancellation or operation deadline yields `cancelled`, and inability to acquire a permit can yield `host_busy` without running the guest step. See 4.13 for conditions that invalidate a replay. Conformance measures peak single-step fuel, including boundary probes. Twice the measured peak must fit the declared class. Engine upgrades require corpus regression checks.


## 4.11 Manifest v4

A role's source `manifest.json` MAY be formatted for editing and omit `build`. The builder adds provenance and serializes the packaged manifest. A packaged manifest MUST contain `build` and MUST already be canonical UTF-8 JSON of at most 65,536 bytes. The root and each record are named objects. Reject unknown members, duplicates at any depth, explicit null options, fractional or exponential numbers and nesting beyond 64 containers. Omit absent options. Sort object keys lexicographically, preserve array order, and use no insignificant whitespace or final newline. Escape quotes and backslashes, encode U+0000–001F as lowercase four-digit `\u` escapes and emit other Unicode directly. The gateway compares the typed record's canonical serialization to the original bytes. [Manifest schema](manifest.schema.json)

| Required in a package | Meaning and constraints |
| --- | --- |
| `type`, `code`, `version` | `payment` or `verification`, immutable plugin code, and plugin SemVer including optional prerelease/build metadata. See Appendix A. |
| `abi_version`, `abi_rc` | Integer 4 and integer 1, respectively. |
| `operations` | Nonempty unique list from `create_payment`, `query_payment`, `close_payment`, `create_refund`, `query_refund`, `callback`. See 4.0 and 4.4 for refund and role dependencies. |
| `requires` | Unique explicit capability names. An empty list is valid when no additional capabilities are needed. See 4.2. |
| `endpoints` | Named `{"fixed":"https://…" }` or `{"config":"gateway","hosts":[…]}` records. Configured hosts must be distinct. A callback-only role can have an empty map. See 4.5. |
| `credentials` | Up to 32 names mapped to `shared`, `rsa-private`, `rsa-public` or `rsa-public-set`. Names MUST be disjoint from config keys. Only the host resolves their values. |
| `secret_placements` | Up to 64 placement records as defined in 4.5. Use `in` plus `credential` and either `name` or `pointer`, with optional `transform`. |
| `config` | Map of field declarations. Each has `type` and Boolean `required` and the bounds appropriate to its type (below). |
| `attributes` | Map of dotted names to `type`, Boolean `required`, type-specific `max` or `values`, and optional `privacy: "buyer"`. See 4.7. |
| `payment_methods` | Unique simple names. Nonempty exactly when `create_payment` is declared. Create accepts only a declared method and the `sale` intent. |
| `currencies` | Nonempty map of currency code to decimal scale 0–36. Codes match `^[A-Z][A-Z0-9]{2,11}$`. |
| `instructions` | Unique registered instruction kinds. Only roles declaring create can declare instructions. A create role MAY declare an empty list with the required capability. |
| `resource_class` | `standard` or `large`. Declaring `large` requires an inactive capability in rc.1. |
| `critical` | Unique names of top-level members actually present. An owner MUST refuse any name it cannot interpret, including a known name whose semantics it cannot enforce. |
| `build` | Builder provenance. Required in a package. The build record below is closed. |

| Optional member | Meaning |
| --- | --- |
| `callback` | Required exactly when `callback` is in `operations`. See 4.9. |
| `identifiers` | Contains at least one of `order` or `refund`. Each specifies `mapping`, `max_length` (1–255), `charset` and optional `prefix` (config key). Refund mapping requires `query_refund`. See 4.5. |
| `state` | Positive `schema` (1–65,535) and nonempty unique `write` list of eligible declared operations. See 4.18. |
| `lazy_create` | Only the value `true` can be present. Requires `query_payment`, mandatory integer config `unpaid_timeout_seconds` and `query.inferred-close@1`. |
| `settle_delay_seconds` | 1–31,622,400 seconds. The host checks final charge timestamps as specified in 4.8. |
| `offline_operations` | Exactly `["create_payment"]` for a role declaring create. See 4.5. |
| `min_query_interval_seconds` | Owner polling hint, 1–31,622,400 seconds. |
| `max_response_bytes` | Lower HTTP response body limit, 1–262,144 bytes. |

A runtime config is a canonical string-to-string object. Extra keys and missing required values are invalid. Config `string` and `digits` declarations require a `max` of 1–8,192 bytes. Values are nonempty. Strings allow tab, CR and LF but no other controls. Digits are ASCII. `integer` requires signed 64-bit `min` and `max` in order and accepts only canonical decimal spelling. `enum` requires a nonempty unique `values` list of strings, each 1–256 bytes. `boolean` accepts the strings `true` and `false`. `base_url` uses the endpoint syntax. `timezone` accepts `Z` or a signed `HH:MM` offset up to 14:00. The last three types take no bounds. A declared `unpaid_timeout_seconds` MUST be an integer.

For attributes, `ip` takes no bounds, `enum` takes the same form of `values` list, and each other type requires `max` of 1–4,096. Simple names for keys, endpoints, credentials, methods and acknowledgements match `^[a-z][a-z0-9_]*$`, up to 64 bytes. Attribute names have at least two such segments separated by dots, at most 64 bytes total. Rust string limits generally count UTF-8 bytes. JSON Schema string lengths count Unicode code points.

A `build` contains exactly `builder` (lowercase letters, digits or hyphens, slash, decimal revision), `sdk`, `rust` and `wasm_tools` (SemVer), `target` (`wasm32-unknown-unknown`), `source_commit` (40 or 64 lowercase hex digits, or `uncommitted` for explicit development use), and `source_tree_sha256` (64 lowercase hex digits). The rc.1 builder uses `pluginctl/4` and the checkout's pinned tools. The gateway validates v4 build field syntax, role and uncommitted-source policy.

At registration only, before replay, the gateway MUST match the exact `(builder, sdk, rust, wasm_tools)` tuple against its allowlist. The default contains only `("pluginctl/4", "0.1.0", "1.99.1", "1.263.0")`. The gateway configuration member `v4_toolchains` accepts up to 16 additional tables with exactly these four fields. Both modes reject malformed tuples and duplicates, including a repetition of the default. A tuple outside the allowlist yields `FailedPrecondition` with the bare package code `toolchain_not_allowed`. Stored packages continue to load and serve with historical tuples, and the predeployment `check` skips this registration rule.

An owner MUST parse the fields it consumes: `type`, `code`, `version`, `abi_version`, `operations`, credential names/kinds, `config`, `attributes`, `instructions`, `payment_methods`, `callback` and `build.source_commit`. Preserve the original manifest and all other members in the approval material. Check `critical` before enabling the package. Authors MUST list a field there if safe use depends on the owner's understanding it. The gateway validates the entire manifest, including fields an owner only preserves. A manifest carries no channel code. Draft fields such as `sessions` and `signers` are unknown members in rc.1.

## 4.12 Packages, source and distribution

A package contains `manifest.json`, `plugin.wasm` and `fixtures/`. Use safe relative fixture paths below `fixtures/` ending in `.json`. The package permits up to 256 fixtures, 1 MiB per file and 3 MiB total. A role needs its required scenarios to pass replay. A source role awaiting fixtures cannot supply a passing registration report.

The package SHA-256 covers the exact canonical manifest bytes followed immediately by the component bytes. For the fixture-set SHA-256, hash a length-prefixed `aipay.plugin.fixtures.v1` domain, followed by each sorted path and its file bytes, each prefixed with a four-byte big-endian length. The report SHA-256 covers the canonical replay report. Approval MUST bind all three, and registration MUST use the approved bytes.

The `kaivo.plugin.source-closure.v4` digest binds the role build inputs and rules, lockfile, shared family code, reviewed vendor inputs, SDK and WIT. Another family's source does not enter the closure. Each family owns its dependency allowlist, lockfile and vet/deny policy. Release builds MUST use the pinned toolchain, reviewed offline inputs, no Git dependencies, and a clean committed source. Verify the published bytes by rebuilding the commit. Use the canonical release platform for byte-for-byte comparisons. [Build and verification commands](../README.md#abi-v4-family-authoring)

A `code` and `version` pair identifies a release and MUST NOT be reassigned within an owner. A storage backend alone cannot attest to its contents. The proposed `release.json` inventory of file sizes, hashes and provenance is not yet implemented in rc.1. Use the package files, source commit and three digests for approval.

## 4.13 Recording and replay

**Sample format.** Each fixture is one strict canonical JSON object (same byte encoding as 4.11). Duplicate keys, unknown members and explicit nulls are rejected. A case name is unique across the fixture set. Filenames are independent of case names. Use snake_case JSON fields, standard padded Base64 for byte strings and UTC timestamps ending in `Z` with optional 1–9 fractional digits. Omit absent options. [Fixture schema](fixture.schema.json)

| Member | Meaning |
| --- | --- |
| `name`, `source`, `operation` | `operation/scenario` with a 1–64 character `[a-z0-9_]` scenario, a nonempty provenance string, and an operation the package declares. Split callbacks into `route_callback` and `verify_callback`. |
| `time`, `random_seed` | Guest clock and 32 bytes of public test entropy encoded in Base64. Guest random reads advance through the deterministic stream. Host deadlines continue on a real clock. |
| `config` | Map of public string values satisfying the manifest. |
| `credentials` | Optional map of generation specifications. Omission selects defaults. Actual credentials MUST NOT appear. |
| `slots` | Optional array of independent inbound computations. Defaults to empty. |
| `signatures` | Required ordered array of outbound compute descriptors, even if empty. |
| `unplaced_signatures` | Optional ordered list of all and only descriptor numbers absent from allowed placements, in ascending order. Defaults to empty. |
| `input` | Operation-specific projection described below. |
| `exchanges` | Ordered array of transport templates and outcomes. Callbacks MUST use an empty array. |
| `expected` | Required `category`, integer `requests` and `responses`, optional `code` and `diagnostic`, and `result` exactly for `completed`. Compare the whole validated projection. |

| Operation | Input | Completed result |
| --- | --- | --- |
| `create_payment` | `order`, `method`, `intent`, `attributes` and optional `callback_url` | `payment` with optional `code` and Base64 `state` |
| `query_payment`, `close_payment` | The order record itself | Same payment projection |
| `create_refund` | `order`, `refund_id`, `total`, `money`, `attributes`, optional `reason` and `callback_url` | `refund` with optional `code` and Base64 `state` |
| `query_refund` | `order`, `refund_id`, `total`, `money`, optional `upstream_refund_id` | Same refund projection |
| `route_callback` | `method`, `path_suffix`, Base64 `raw_query`, `headers`, Base64 `body`, optional `source_ip` | `subjects` with restored and original wire IDs, optional resolved `ack` |
| `verify_callback` | `subject`, `raw` inbound record, optional `order` and `refund` records as applicable to the subject | `events` and resolved `ack`. Each event body has one `payment` or `refund` member. |

An order contains `order_id`, `money`, `created_at`, `references` and `facts`, plus optional `pay_before`, `upstream_id` and Base64 `state`. Lists are present even when empty. Host-derived wire IDs MUST be omitted in order/refund facts. In a verify subject preserve the original routed `wire_id` and/or `wire_refund_id`. Headers are objects mapping a name to an array of strings. Case-insensitive duplicate names are invalid. A resolved ack contains `status`, `body` and optional `content_type`.

**Exchanges.** Each contains `request` with `method`, full `url`, `headers` and Base64 `body`. Record credential templates before expansion. Add exactly one of `response` (integer `status`, `headers` and Base64 `body`) or `error` (`connect`, `no_response` or `transport`). On connect the host compares the template and consumes a recorded connect failure there. Other exchanges are consumed at send. The host checks that wire expansion occurred. Extra, missing, reordered or mismatched exchanges fail the case.

**Fresh credentials.** Every complete replay generates new key material. Within that run matching names and specifications reuse the same credentials. Shared credentials default to 32 alphanumeric bytes. An explicit spec has `format` (`alnum`, `hex`, `base64`) and `bytes` before encoding. Encoded length must be 16–16,384. RSA uses fresh 2,048-bit keys. A public set may specify `{"ids":["current","previous"]}`, 1–4 distinct IDs, otherwise it uses `default`. The host retains the matching upstream private keys for independently producing test signatures.

**Outbound signing.** Number secret-derived compute values from one in first-seen order across steps of a case. Equal values reuse the number. Descriptors record the final node's `op`, `algorithm`, `encoding`, ordered `parts` and applicable `key`. Optional `prefix` contains 1–15 earlier nodes in this graph. Atoms are `{"secret":name}`, `{"value":n}` (earlier descriptor), `{"node":i}` (earlier graph node) and `{"sha256":hex}` (public input bytes). A single data operand containing a previous result can use an array of at least two `value`/`sha256` fragments, with no adjacent public hashes. Replay compares the complete graph, operand boundaries, order and placement.

Write `TEST_SIGNATURE_REGENERATED_AT_REPLAY_<n>` for the raw spelling. In the URL query or URL-encoded form body only, append `_PCT`, `_PCT_LOWER`, `_FORM`, `_FORM_LOWER`, `_PCT_ALL`, `_PCT_ALL_LOWER` or `_MIX_<digits>_` (per-byte decisions, digits 0–5) for the observed spelling. An encoding identical to raw has no suffix. Headers, paths and other bodies accept only raw spelling. A literal marker collision fails the case. For a validated offline-create result the same mechanism applies to the redirect query or raw form field values. Other result locations cannot carry regenerated secrets or signatures. A rejected create result that contains a regenerated value aborts replay, even when validation discards that result.

**Inbound computations.** Slots are zero-based. Each has `op`, `algorithm`, `encoding` and ordered `parts`. `digest` hashes the parts. `hmac` adds a `key` part. `rsa-sign` names a public `credential` and, for a public set, one `key_id`. `aead-seal` adds a 32-byte `key` operand, Base64 12-byte `nonce` and Base64 `aad`. Encodings are the five output encodings in 4.6. A part or symmetric key is `{"data":"<Base64>"}`, `{"secret":"<name>"}` or `{"slot":n}` referring backwards. Optional `decode` on a shared-secret part accepts `hex` or padded standard `base64`, must match the credential spec, and decodes the entire credential to its declared byte length. The decoded material is protected. A wholly public computation is reproducible public data.

Place `{{slot:N}}` (raw bytes), `{{slot:N:query}}` (percent encoded), or `{{slot:N:json}}` (JSON-string escaped, without quotes) in response body/header values or callback raw query/body/header values. Inside Base64 byte fields, insert the marker **before** Base64 encoding the field. A wholly public slot can use its known bytes wherever they satisfy the selected text/escape format. A secret-dependent raw slot in a header requires query encoding and cannot use JSON-string placement anywhere. Use raw placement in byte fields or query encoding. Every slot MUST be referenced or placed. Total slot input, total output and total expanded bytes across permitted locations each have a separate 1 MiB budget. Expected results MUST NOT contain inbound slot markers.

**Evidence.** Compare every validated outcome and consume the entire exchange sequence. The canonical report has `version: 4`, `package_sha256`, `passed` and sorted `cases`, each with `path`, `fixture_sha256`, `actual` and `passed`. `actual` has the same shape as `expected`. Only a passing report exposes the three approval digests. Host-originated `sandbox_timeout`, `host_busy`, `cancelled`, `host_service`, `credential_unavailable`, `transport_unavailable` or an unrecorded `transport_error` abort the **whole run**. A guest rejection bearing the same text remains a case result. A protected value in the projected actual also aborts replay.

For each completed fixture with a response or forwarded callback, conformance reflects each freshly generated `shared` credential into the first response body or the forwarded callback body (query if empty) and requires the host's `secret_leak` with no credential in output. Callback routing is not applicable because it loads no credentials (4.9).

Every declared operation MUST supply these named replay scenarios:

| Operation | Required scenario suffixes |
| --- | --- |
| `query_payment`, `query_refund` | `success`, `rejected`, `timeout`, `signature_error`, `amount_mismatch` |
| `create_payment`, `create_refund` | `success`, `rejected`, `timeout`, `signature_error` |
| `create_payment` allowing offline create | `success` |
| `close_payment` | `success`, `rejected`, `timeout` |
| `route_callback` (content routing only) | `success`, `malformed` |
| `verify_callback` | `success`, `signature_error` |

`success` MUST complete. `rejected` must reject with at least one response. `timeout` must be unknown with at least one dispatched request. A verification `signature_error` must be rejected with `callback_invalid`, and other signature-error scenarios must not complete. `amount_mismatch` requires the matching code and `not_sent` on callback verification or `unknown` otherwise. `malformed` must fail to complete or complete with empty subjects. These classifications also apply to optional scenarios bearing those suffixes. Additional names are allowed. For every case responses ≤ requests ≤ 4, not-sent has no dispatched request, and callbacks have no exchanges or requests.

**Recorder recipe.** Use `plugins/<family>/record/<role>.json`, version 1. Declare the public endpoint bindings, identity literals, credential sources, synthetic buyer inputs, message shapes and ordered scenario actions. The recorder interprets the recipe and connects to the selected loopback simulator. Supply secrets from named `KAIVO_RECORD_*` variables or the simulator test credential endpoint. Only the simulator control requests use `UPSTREAM_SIM_CONTROL_TOKEN`. Declare expected public identity values and verify them byte for byte. Independent selectors MUST derive signing and encryption inputs from the observed wire message. A recipe header selector can declare a public `prefix` of 1–64 printable ASCII bytes (space through `~`). The selected header value MUST start with that exact, case-sensitive prefix. Only the remainder is selected, and a slot marker follows the verbatim prefix in the fixture. Omitting `prefix` selects the whole value. The recorder verifies signatures or opens ciphertext before generating slots. The complete set stays in memory until buyer replacement, whole-set scanning and fresh-key replay succeed, then publishes atomically to a new directory. Use synthetic or explicitly approved recordings. [Recorder recipe, commands and worked examples](../crates/pluginctl/templates/payment/record.md)


## 4.14 gRPC contract

Plugins implement WIT. Owners use `aipay.upstream.v1`. The checked-in proto is a versioned copy of the service contract. Preserve published field numbers, meanings and request/evidence encodings. Roll out additive changes in contract, gateway, then owner order. [Service definitions](../proto/aipay/upstream/v1/upstream_service.proto)

Order-bound v4 requests require `OrderFacts` with `created_at`. Absence yields `not_sent/order_facts_unavailable`. Create merges legacy `client_ip` and `device` into `buyer.ip` and `buyer.device`. Conflicting values yield `attribute_invalid`. Intent defaults to `sale`. Legacy create `bank_mode` and `instruction` are unsupported for v4. Supplying a previously known upstream ID or references on create is also unsupported. Refund `total` defaults to the requested money when omitted. V3 callers retain their established input projection. Inputs requiring v4 features can yield `input_unsupported` on a v3 package.

Payment outputs carry binding, references, movements, instruction and facts. The gateway also writes redirect/QR values into the legacy `url`/`qrcode` fields. An absent upstream ID projects to an empty legacy string. `reversed` maps to the protobuf `REVERSED` value. Refund outputs include total, binding and optional success time. Diagnostics are separate from the financial result. StoreCredentials can supply credential kinds for strength/format checks. GetHostInfo reports ABI support, capabilities, tiers, enablement and limits. ReplayPackage returns a descriptor for review. Approvals bind original bytes and digests.

The current RouteCallback/VerifyCallback RPCs project one order subject and one payment event, respectively. Ack-only routes, multiple subjects/events and refund events cannot be represented and return `not_sent/route_unsupported`. New multi-event RPCs and draft operations are not yet implemented in rc.1.

## 4.15 Author workflow and conformance

`pluginctl new --family demo-pay --type payment` creates both roles and the protocol crate. Use `lint --plugin` on source, then `build --plugin` and `package --dir`. Use `lint --dir` on the component, `verify --dir … --repo …` to rebuild a committed release, `record` for capture, and `replay --dir … --out …` for offline replay. `inspect` presents the package surface and provenance, and `--previous` selects an explicit predecessor for inspection or lint's compatibility check. `capabilities` lists local registry and simulator evidence. [Copyable author commands](../README.md#abi-v4-family-authoring)

Start with the named replay scenarios and classifications in [section 4.13](#413-recording-and-replay). Conformance adds the following checks to that baseline.

Run `pluginctl conformance --dir PACKAGE --repo .` for each role. With a recipe use `--recipe FILE` for linked scenarios. Conformance checks component structure, repeats baseline replay with fresh keys, and exercises the following evidence:

- Mutate the incoming messages of **completed** fixtures. Empty, truncated and malformed payloads, 502 and 302 responses, wrong payee or object identity, altered amounts, signatures and ciphertext challenge parsing and classification. Missing, duplicate and altered fields take their declared semantics into account. A field irrelevant to the decision may yield an identical validated result. Removing a binding witness requires refusal or an observable downgrade. A mere trap or an unrelated host containment error cannot establish a plugin-level identity check.
- Exercise wrong-payee, missing-order-ID and closed-with-paid-time controls where applicable. Cover changes to the signed message with independent verification or document an unsigned protocol. Query/callback facts and evidence can make particular controls inapplicable. Conformance checks the declared facts against the actual messages. A verification plugin's cases SHOULD receive an independent review of the protocol mapping.
- Measure maximum single-step fuel and memory on baselines, responses padded to the limit and one byte beyond it, and maximum declared attributes. Review partially measured probes and supply missing witnesses. Challenge queries with absent, stale and foreign state. A definite successful query must still reproduce its facts.
- Exercise duplicate and reordered callbacks, partial/repeated refunds, and an unknown create-refund followed only by queries for the same order and refund with matching config and credentials. Protocol limits require evidence, including actual refusals for restricted refunds. Verification routes must cover exercised method, endpoint, path, action and credential use and disclose the credential's authority.
- Check registry tiers and map implemented capabilities to simulator evidence. Rc.1 reports coverage gaps. Requiring a simulator mapping for every implemented capability in CI is not yet implemented. Maintain compatibility by running published package bytes against their original corpus reports when changing the host.

Use the optional public `plugins/<family>/<role>/conformance.json` sidecar for selectors and classifications (`fields`), `unsigned_messages`, `routes`, `credential_authority`, per-class `query`/`callback` evidence, and `refunds`/`events` limits. Use whole path segments `{order_wire_id}` or `{refund_wire_id}` for host-mapped IDs on declared routes. `--declarations FILE` selects a sidecar for a detached build. Its digest covers its exact bytes independently of the package digest. [Declaration schema](../crates/plugin-conformance/schema/declarations.v1.json) · [Worked declarations](../crates/plugin-conformance/examples/declarations.json)

The conformance report records checks, findings and exercised evidence. A direct run exits 1 for a failed or incomplete required check. The repository gate checks structure, lint, baseline and registry and reports family findings. Enable `CONFORMANCE_STRICT_FAMILIES=1` to make those findings fail that gate. The registration gateway runs replay. [Conformance report schema](../crates/plugin-conformance/schema/conformance.v1.json) · [Example report](../crates/plugin-conformance/examples/conformance.json)

## 4.16 Adding an upstream

1. Generate a family and implement its protocol parser and unit tests. Select a WIT export for each supported operation. Keep the verification role query-only.
2. Declare endpoints, config, credentials, attributes, money conventions, callbacks and capabilities. Build both roles with the pinned SDK and tools.
3. Record approved scenarios, independently verify cryptographic inputs and inspect sanitized fixtures. Run replay and conformance for each role and inspect the differences from its predecessor.
4. Keep a family change within `plugins/<family>/`. The commit gate disallows a family change mixed with shared vendor or infrastructure changes. Submit a needed shared dependency change separately.
5. Rebuild the committed package, verify its source and digests, and submit those bytes for independent review and approval. Configure the channel's endpoints, credential versions and approved callback sources. Independently approve and enable the verification package and its credentials.
6. Arrange reviewed egress access for the selected public hosts. A new payment method, checkout instruction or financial flow also needs explicit support in the consuming products.

## 4.17 Owner enablement and fallback

Admission establishes which operations the gateway can execute. The payment owner decides how to offer a payment method, and reconciliation controls independent verification. Compare required attributes, supported instructions, currencies, operations, binding strength and credential scope before enabling a channel. Separate the trade and verification instances, credentials, databases and approvals.

| Missing capability or evidence | Owner behavior |
| --- | --- |
| Active payment query or independent verification | Do not enable collection on callback-only evidence. A notification can trigger an active query. |
| Strong order/refund binding | Require `order-id` for independent payment evidence and `refund-id` for refund evidence. A weaker reference requires explicit upstream-specific approval. |
| Close | Use an approved expiry/inferred-close policy or manual resolution. Do not interpret absence upstream as proof of cancellation. |
| Queryable automated refund | Use the owner's manual refund workflow. Never resend solely because a refund result was unknown. |
| Partial charge, partial return or ambiguous status | Preserve movements and escalate under the owner's rules. Do not automatically cancel an order with a charge or release against an unverified balance. |
| Late upstream ID, offline create, form submission or new callback shape | Enable only when the owner can persist, render and verify the shape involved. |
| Draft operations or instructions | Defer integration or use a separately approved business process. The host rejects the requested capability. |

The host returns `not_sent/unsupported_operation` for an undeclared operation. A manifest declaration MUST NOT itself enable money movement, partial or multiple refunds, or a weaker reconciliation policy.

## 4.18 Order state

A trade plugin MAY return up to 4,096 opaque bytes in `extra.state` with a successful declared writer operation. Declare `order.state@1` and `state: {"schema":1,"write":["create_payment"]}`. Eligible writers are `create_payment`, `close_payment` and `create_refund`. Query and callback writes fail with `output_structure`. Absent state means no new version. A present empty byte list writes an empty version.

The storage key contains role, channel, platform order ID, plugin code and the declared state schema. The gateway encrypts state with authenticated data binding the key and version and appends it in the same transaction as the terminal operation record. Writers on a physical order serialize under a deadline-bound advisory lock. Readers take the latest committed version for the exact key without taking the writer lock. After a dispatched crash with no committed terminal record the outcome is uncertain and the previous state remains current. In development, persistence requires the draft migration and storage permissions. A failed state read before guest execution yields `not_sent/state_unavailable`.

Queries MUST work when state is absent, stale or belongs to an incompatible schema. State MUST NOT contain host credentials. Public results, errors and acks that echo protected state of at least 16 bytes fail with `secret_leak`. Shorter state MUST NOT carry secrets. Evidence protects matching wire fragments with a digest irrespective of state length. Logs containing state are suppressed. An individual state's recognized raw/encoded spellings govern matching, including embedded Base64 where its bytes determine observable characters. The state bytes themselves do not enter owner RPC outputs. Per-order invalidation and query writers are not yet implemented in rc.1.

Verification uses a separate instance and cannot read the trade state. Carry public references as at most four uniquely named, nonsecret identifiers of 1–128 graphic ASCII bytes in the owner's order facts. Value provenance remains the trade plugin. A lookup by reference still needs an independent sighting for strong binding under 4.8.

## 4.19 Signer components (stub)

Separately approved signer components for future algorithms are not yet implemented in rc.1. Requesting the registered signer tier fails admission. Authors MUST use built-in crypto for current packages. Promotion would require its own isolated interface, credential scope and security review, including independent implementations for production. [Signer capability status](registry/capabilities.md)

## 4.20 Transport layer

The only accepted `request.transport` is `http`. The gateway performs an HTTP/1.1 request/response exchange. The body can carry a provider's form, JSON, XML, SOAP or other protocol representation. Pagination is subject to the per-operation budget, and long polling must fit the per-request deadline. This interface has no persistent session, WebSocket, streaming, file-transfer or non-HTTP message channel. Consult the registry before designing for a future transport. [Transport values](registry/values.md) · [Inactive capabilities](registry/capabilities.md)

Even when an upstream can deliver notifications or statements, funds release requires an active, independently verifiable query or a separately approved owner policy. Changing a wire protocol does not change those evidence requirements.

## 4.21 Extension levels and boundaries

| Level | Change | Approval and compatibility |
| --- | --- | --- |
| 0 | Implement parsing, signing composition, encodings and status mapping in the family. | Review the new plugin release and its enablement. Existing packages continue to run. |
| 1 | Declare an implemented capability, placement, mapping, attribute or callback shape. | Review the package and any instance-policy or owner change. Enabling capabilities can require redeployment. |
| 2 | Add a separately approved signer component. | Not yet implemented in rc.1. Requires independent cryptographic review. |
| 3a | Promote a registered stub. | Add reviewed host support, capabilities, simulator/fixture evidence and any necessary owner support. |
| 3b | Introduce a new operation, transport or capability without a draft. | Define dispatch, failure, evidence and replay first, then review and release host and consumer support. |
| 4 | Change an existing interface shape, meaning or evidence encoding incompatibly. | Introduce a new generation and plan coexistence and retirement. |

Hardware-held keys, interactive browser challenges, human approval, persistent connections and new financial concepts require explicit integration design. A plugin cannot implement those by tunneling arbitrary JSON between owner and guest. Preserve domain restrictions, two-person approval, exact monetary checks and independent verification when extending the system.

## Appendix A. Naming (Chinese 3.2)

| Object | Rule and example |
| --- | --- |
| Plugin family | Lowercase letters/digits and single hyphens between nonempty segments, starting with a letter. The paired-role scaffold and commit gate accept 2–25 bytes, leaving room for the verify suffix. Example: `plugins/epay-v1/`. |
| Manifest code | Immutable, 2–32 ASCII lowercase letters, digits or underscores. For a family trade role replace hyphens with underscores (`epay_v1`), then append `_verify` for verification. Package output is identified by the manifest code. |
| Crates and files | `<family>-trade`, `<family>-verify` and `<family>-protocol`. Use hyphenated directory/crate names, verb-first scripts and descriptive snake_case Rust modules/tests. |
| Release tags | Gateway `vX.Y.Z`. Plugin `plugins/<code>/vX.Y.Z`. The tag identifies the release whose bytes are submitted for approval. |
| WIT | `kaivo:<domain>@<semver>`. Use lowercase hyphenated interfaces and one per operation, for example `kaivo:upstream/query-payment@4.0.0-rc.1`. |
| Capabilities | `namespace.name@major`, at most 64 bytes. Each segment starts with a lowercase letter and may contain lowercase letters, digits and underscores. Name segments may also contain hyphens and additional dot-separated segments. Major is 1–4 digits with no leading zero. Example: `crypto.rsa-verify@1`. |
| Codes | Host error names use lowercase ASCII letters and underscores (1–64). Standard result names use lowercase snake_case from the code registry. Upstream plugin codes and optional diagnostics follow the distinct limits in 4.8. |


## Appendix B. Host stability promise (Chinese 5.4)

The promise covers released generations. Release candidates, including this rc.1, are outside it: production gateways reject them (`abi_not_frozen`), they never enter the corpus, and they are discarded at the freeze gate.

1. Upgrading the gateway MUST NOT require any registered plugin to be rebuilt, re-signed or re-registered.
2. Startup and upgrade MUST NOT rewrite a plugin's registration state.
3. After the freeze gate, the meaning of published WIT, manifest fields, standard codes, error codes, digests and evidence encodings never changes.
4. Within a generation, each released package's corpus replay report stays byte-for-byte identical.
5. A new capability MUST NOT require changes to any existing plugin.
6. A new plugin MUST NOT require changes to `crates/`, `wit/`, `proto/` or `sdk/`. The commit gate keeps a family change within `plugins/<family>/`.
7. Supported ABI generations are removed only under the retirement conditions in 4.1.
8. A stub capability fails closed until it is promoted. It never returns a fabricated result.
9. The only exception is a security fix, handled by the tightening procedure in 4.1 and announced.
