Draft: no fixtures, not registrable

# JSON/RSA simulator family (`sim_json_rsa`, `sim_json_rsa_verify`)

This family ports the frozen ABI v3 packages `sim_json_rsa` 0.3.2 and `sim_json_rsa_verify` 0.3.2 (`guest/plugins/`) to ABI v4 (`kaivo:upstream@4.0.0-rc.1`, `abi_rc` 1). The protocol code lives in `protocol/`, the trading component in `trade/` and the read-only verification component in `verify/`. Both v4 packages use version 1.0.0, because `code` plus `version` can be registered only once per owner.

The protocol is the fictional `json-rsa` style of upstream-sim. No real upstream speaks it. Under standard 7.3 this family is the simulator coverage for closing, refunds and refund queries.

This is A159 S7a phase one. It contains protocol code, both manifests and native unit tests. It has no fixtures or recording recipes, so it cannot be packaged, replayed or registered. Recipes and fixtures follow when the S4a2 recorder lands. `ci/check.sh` runs only the protocol tests, Clippy and the component builds.

## Provenance labels

Each behaviour below carries one label.

| Label | Meaning |
| --- | --- |
| `verified` | Checked against an upstream's official text. |
| `recalled` | Written from memory of public documentation. Not checked. |
| `backend` | Taken from Kaivo's own merchant-side implementation. |
| `simulator convention` | Defined by upstream-sim. A real upstream may differ. |
| `unmeasured` | Not observed on any real upstream. |

Every behaviour of this family is `simulator convention`: upstream-sim defines the `json-rsa` protocol and nothing else implements it. The upstream-sim README has no "to confirm with a real upstream" table for this style for the same reason.

## Protocol summary

All rows are `simulator convention`.

| Topic | Rule |
| --- | --- |
| Endpoint | One endpoint `api`. Its base URL is channel config `gateway`, whose host must be listed in the manifest `hosts`. Every operation is `POST /api/{account_id}/{operation}` with operations `create`, `query`, `close`, `refund` and `refund-query`. URL queries are not accepted. |
| Request body | `application/json` serialized exactly like Go `encoding/json.Marshal` of the simulator's request struct: members `account_id`, `operation`, `order_id`, then `amount` and `currency` when money applies, then the nonempty `method`, `callback_url` and `refund_id`. The simulator's struct also has `bank_mode` and `instruction`, which v4 never sends. `<`, `>`, `&`, U+2028 and U+2029 are escaped. |
| Request signature | RSA PKCS#1 v1.5 with SHA-256 over the exact body bytes, standard padded Base64 in header `X-Signature`. Requests use the platform private key. Notifications use the upstream's private key and are checked with its public key. |
| Responses | Unsigned JSON `{"result": "accepted" \| "rejected" \| "unknown", "code": ..., "order": {...} \| null, "refund": {...} \| null}`. Business results use HTTP 200, signature, parameter and format errors 400, unknown routes or accounts 404. |
| Order and refund numbers | `order_id` is the wire ID and `refund_id` the wire refund ID. The family declares no `identifiers`, so the host's default identity mapping applies: 1–100 ASCII letters, digits, `-` or `_`. The simulator's `upstream_id` is `sim_` plus 32 lowercase hexadecimal digits. |
| Amount and currency | Integer fen as JSON integers, CNY only (`currencies: {"CNY": 2}`), 1 to 9223372036854775807. |
| Times | `paid_at` and the create expiry are UTC RFC 3339 with up to nanoseconds. A pending create expires after 15 minutes. |
| Notification | JSON POST to the create `callback_url` with one `X-Signature` header. Members `event_id`, `account_id`, `order_id`, `upstream_id`, `amount`, `currency`, `status`, `sequence` and `paid_at`; string members may be null. The receiver answers HTTP 2xx with `success`; anything else is retried (three attempts by default). |

## Manifest

### Operations and capabilities

| Item | Role | Purpose |
| --- | --- | --- |
| `create_payment` | trade | `create`; returns a payment URL or QR content. |
| `query_payment` | trade, verify | `query`. |
| `close_payment` | trade | `close`. |
| `create_refund` | trade | `refund` (full refunds only). |
| `query_refund` | trade, verify | `refund-query`. |
| `callback` | trade | Route and verify payment notifications. |
| `crypto.rsa-sign@1` | trade, verify | Request signatures. |
| `crypto.rsa-verify@1` | trade | Notification signatures. |
| `callback.route-content@1` | trade | Find the order from the notification body. |
| `callback.event-payment@1` | trade | A notification yields one payment event. |
| `instruction.redirect@1` | trade | `url` becomes a redirect instruction. |
| `instruction.qr@1` | trade | `qrcode` becomes a QR instruction. |

The family declares no `create.deferred@1`, `create.offline@1` or `query.inferred-close@1`: every pending create carries an instruction, nothing is created without a request, and the simulator closes orders itself. The trade package declares no refund events.

### Credentials

| Credential | Kind | Role | Use |
| --- | --- | --- | --- |
| `platform_private` | `rsa-private` | trade | Signs requests. |
| `upstream_public` | `rsa-public` | trade | Checks notification signatures. v3 listed it under `public_keys`; the name is unchanged. |
| `query_private_key` | `rsa-private` | verify | Independent read-only key pair. The simulator answers any non-query operation signed with it exactly like a bad signature (HTTP 400, `invalid_signature`) and changes no state. |

No credential is placed in a request (`secret_placements` is empty). Names and kinds match v3, so channels need not re-enter them.

### Configuration and attributes

| Key | Type | Use |
| --- | --- | --- |
| `gateway` | `base_url`, required | Base URL of endpoint `api`. |
| `account_id` | `string`, required, at most 100 bytes | Simulator account, used in the path and body. |

No attributes are declared. Payment methods are `alipay` and `wxpay`. The simulator's `bank` method needs `bank_mode`, which the v4 interface does not carry and payment never sent.

### Callback

POST only, body `application/json`, no query, forwarded header `x-signature`, content routing, `payment` events, one acknowledgement `ok`: HTTP 200, `text/plain`, `success`.

The manifest `hosts` lists `sim.beta.kaivoo.ai`, the public beta simulator (standard 4.5 item 4: only `sim_*` manifests may carry it). Local and dev simulators use the gateway's `development_hosts`. Stable never enables `sim_*` packages.

## Behaviour

All rows are `simulator convention`.

### Requests

- Requests send the wire order ID and, for refunds, the wire refund ID. Results carry the platform IDs.
- `create` sends `method`, the order amount and `callback_url`. A missing URL fails with `callback_url` before signing. The host, not the plugin, decides which URL schemes are allowed.
- `refund` sends the refund amount of this request; the simulator accepts only the full order amount and answers `full_refund_required` otherwise. `refund-query` sends `refund_id`. `query` and `close` send only the common fields.
- The amount must be positive CNY fen that fits a signed 64-bit integer, otherwise the plugin fails with `amount` before dispatch.

### Responses

- The envelope and the `order` or `refund` object have closed schemas: an unknown member, a wrong type, a duplicate key or a non-integer number makes the response unreadable (`response_json`). String and integer members may also be null; the simulator's Go decoding quirks are honoured (an unpaired escaped surrogate becomes U+FFFD and a bare `-0` integer becomes 0, only after strict parsing fails).
- An `accepted` response requires HTTP 200 and a single matching record with the configured `account_id`, a positive upstream amount and currency `CNY`. Missing money or another currency is malformed (`payment_response` or `refund_response`).
- A rejection requires HTTP 200–299 or 400–499, excluding 202, 408 and 409. A missing or invalid code yields `rejected_without_code`, and reserved codes take the `upstream_` prefix except for `not_found` on payment queries. The simulator signs no response, so a rejection rests on TLS alone and is accepted only for the codes listed below.
- `create` can return a rejection only for `channel_rejected`, `invalid_signature`, `invalid_identity_or_operation`, `unexpected_field`, `unsupported_method`, `positive_integer_amount_and_CNY_required` and `absolute_http_callback_url_required`. An `idempotency_conflict` leaves the outcome unknown because an order with this wire ID may exist and still be paid.
- `close` can return a rejection only for `not_found`, `close_unsupported`, `already_paid`, `invalid_signature`, `invalid_identity_or_operation` and `unexpected_field`.
- `refund` can return a rejection only for `not_found`, `not_paid`, `full_refund_required`, `refund_already_exists`, `invalid_signature`, `invalid_identity_or_operation`, `unexpected_field`, `refund_id_required` and `positive_integer_amount_and_CNY_required`. An `idempotency_conflict` leaves the outcome unknown because the refund may already exist.
- `query` and `refund-query` keep any visible code as a rejection, because a refused query moves no money.
- An `unknown` result is unknown. The upstream code is kept as the diagnostic only when it matches `^[a-z0-9_]{1,64}$`; otherwise the diagnostic is `upstream_unknown`. A rejection that is not certain becomes unknown in the same way, with `upstream_rejection_uncertain` as the fallback.
- Payment records must echo the wire `order_id` and include a nonempty `upstream_id` that matches the order's upstream ID when known. An identity mismatch yields `response_identity`.
- Status maps `pending`, `paid`, `closed`, `failed` and `unknown` one to one. The amount and currency are reported as observed and the host compares them with the order. Binding is `order-id`. Only a pending payment carries an instruction (`url` → redirect, `qrcode` → QR; both → `response_instruction`). A pending create without an instruction is `response_instruction`. Only a pending create reports its expiry. The verification component never reports an instruction, because its manifest declares none.
- Only a paid record may carry `paid_at`. Any other status with `paid_at` contradicts itself and yields `response_paid_at`.
- Refund records must echo both wire IDs and match the requested refund amount and currency. An ID mismatch yields `response_identity`, and a mismatch between valid upstream money and the request yields `response_amount`.
- An `accepted` refund permits `pending`, `success` and `succeeded`. A conflicting status yields `response_status`.
- On both `refund` and `refund-query`, HTTP 200 with `rejected` and code `refund_failed` reports a failed refund only when the validated record has status `failed`. Missing or conflicting evidence leaves the outcome unknown.
- A `refund-query` rejection means the upstream refused the query. The refund's status remains unknown to the caller.
- Refund results carry the requested total, observed money and binding `refund-id`. The simulator supplies no separate upstream refund ID or success time.

### Notifications

- `route` accepts a POST without query and returns one order subject from `order_id`; an empty `order_id` is refused.
- `verify` checks the signature first, then the closed field set, positive `amount` and `sequence`, the configured `account_id`, CNY and a nonempty `event_id`, then the status. The order must be present, `order_id` must equal its wire ID and the routed subject, and `upstream_id` must be nonempty and match any known upstream ID (`callback_identity`). A notification whose status is not `paid` must not carry `paid_at` (`callback_status`). The event ID is `event_id`. The payment carries the notified status, amount and upstream ID with binding `order-id` and no paid time.

## Required scenarios

Phase two records these against a loopback upstream-sim (`UPSTREAM_SIM_ENV=test`). Switches are simulator scenario fields (`PUT /__test/scenarios/{account}[/{order}]`). Where the simulator has no switch for this style, the v3 fixtures were constructed from a recorded exchange, as noted.

| Operation | Scenario | How it is produced |
| --- | --- | --- |
| `create_payment` | `success` | No scenario. |
| `create_payment` | `rejected` | `create_fault=reject`. |
| `create_payment` | `timeout` | `create_fault=timeout` with `fault_delay_ms` above the gateway timeout. |
| `create_payment` | `signature_error` | The recorder corrupts the outgoing signature; the simulator answers HTTP 400 `invalid_signature`. |
| `query_payment` (both roles) | `success` | Pay through the cashier page (POST). |
| `query_payment` (both roles) | `rejected` | `query_not_found`. |
| `query_payment` (both roles) | `timeout` | No switch for queries; constructed from a recorded exchange (v3). |
| `query_payment` (both roles) | `signature_error` | Corrupted signature, HTTP 400. |
| `query_payment` (both roles) | `amount_mismatch` | No switch; constructed from a recorded response (v3). |
| `close_payment` | `success` | Close a pending order. |
| `close_payment` | `rejected` | Close a paid order, or `close_unsupported`. |
| `close_payment` | `timeout` | Constructed from a recorded exchange (v3). |
| `create_refund` | `success` | Refund a paid order in full. |
| `create_refund` | `rejected` | Request a partial amount (`full_refund_required`). |
| `create_refund`, `query_refund` | failed refund | Set `refund_result=failed`, then create and query the refund. |
| `create_refund` | `timeout` | Constructed from a recorded exchange (v3). |
| `create_refund` | `signature_error` | Corrupted signature, HTTP 400. |
| `query_refund` (both roles) | `success` | Query a refund. |
| `query_refund` (both roles) | `rejected` | Query an unknown refund. |
| `query_refund` (both roles) | `timeout` | Constructed from a recorded exchange (v3). |
| `query_refund` (both roles) | `signature_error` | Corrupted signature, HTTP 400. |
| `query_refund` (both roles) | `amount_mismatch` | Constructed from a recorded response (v3). |
| `route_callback` | `success` | Cashier payment notification. |
| `route_callback` | `malformed` | A constructed malformed body. |
| `verify_callback` | `success` | Cashier payment notification. |
| `verify_callback` | `signature_error` | `callback_invalid_signature`. |
| `verify_callback` | `amount_mismatch` (additional) | `callback_amount`. |

Other cases from standard 4.15 item 5: disconnect and truncation at creation (`create_fault=disconnect`, `malformed`), duplicate events (`callback_copies`), out-of-order events (`callback_out_of_order`), delayed events (`callback_delay_ms`), payment after closing (`late_payment`), status sequences (`query_sequence`), long unknown results (`query_unknown`, `refund_result=unknown`). The simulator has no switch for identity mismatches in this style (left to conformance mutation) and no `refund_sequence` for it, so "refund succeeds, then fails" is not covered here; the new simulator styles cover it. Certificate serial mismatch does not apply.

## Differences from v3

- Requests go to the manifest endpoint `api`; the plugin no longer reads `gateway`. A missing `account_id` fails with `config`.
- `create` requires a callback URL. v4 has no `bank_mode` or `instruction` input, so neither is sent, and `bank` is no longer a payment method.
- Requests and echo checks use wire IDs; results use platform IDs. Echoed order and refund numbers and a known upstream ID are checked (`response_identity`, `callback_identity`). Payments and notifications require a nonempty upstream ID.
- Rejections follow the v4 host rule on HTTP status, reserved standard codes are prefixed, and empty codes are unknown.
- Instructions appear only on pending payments and never in the verification component. A pending create needs one. Only pending creates report an expiry.
- Refund results carry the requested total, binding `refund-id` and no upstream refund ID. v3 reported our refund number as the upstream refund ID.
- `route` refuses an empty `order_id`. `verify` checks the order, the routed subject and the known upstream ID.

## Known gaps

- No fixtures or recipes yet, so the packages cannot be replayed or registered. Without fixtures `pluginctl build` yields only the manifest and component. Package and verify need a passing fixture set.
- When the order has no recorded upstream ID, the first query or notification supplies it, so any nonempty `upstream_id` is accepted. Later results must match it.
- The simulator has no query, close or refund timeout switch and no query amount switch for this style. Phase two either constructs those cases as v3 did or needs new simulator switches.

## SDK gaps

None open. SDK commit `c9daf15` filled the gaps reported on 2026-12-03, and `pluginctl build` now accepts a role without fixtures. The protocol uses `json::Value::members`, `is_null` and `as_i64`, and `encoding::base64_decode`.

The request body keeps its own string quoting. The simulator expects Go `encoding/json.Marshal` spelling, which escapes `<`, `>`, `&`, U+2028 and U+2029. `json::quote` follows canonical serialization and does not.
