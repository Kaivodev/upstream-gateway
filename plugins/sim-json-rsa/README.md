# JSON/RSA simulator family (`sim_json_rsa`, `sim_json_rsa_verify`)

This family ports the frozen ABI v3 packages `sim_json_rsa` 0.3.2 and `sim_json_rsa_verify` 0.3.2 (`guest/plugins/`) to ABI v4 (`kaivo:upstream@4.0.0-rc.1`, `abi_rc` 1). The protocol code lives in `protocol/`, the trading component in `trade/` and the read-only verification component in `verify/`. Both v4 packages use version 1.0.0, because `code` plus `version` can be registered only once per owner.

The protocol is the fictional `json-rsa` style of upstream-sim. No real upstream speaks it. Under standard 7.3 this family is the simulator coverage for closing, refunds and refund queries.

This is A159 S7a phase two. The fixtures in `trade/fixtures/` and `verify/fixtures/` are recorded with `pluginctl record` from `record/trade.json` and `record/verify.json`. `ci/check.sh` runs the protocol tests, Clippy, lint, the component builds, packaging, replay, `pluginctl conformance` with each role's `conformance.json` and recipe and, for committed sources, reproducible verification. See `record/README.md` for how to record again.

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
- Every operation can return a rejection for the codes the simulator gives while reading the request, before it looks up or changes anything: `query_parameters_not_allowed`, `invalid_or_oversized_body`, `invalid_content_type`, `expected_json`, `invalid_json`, `duplicate_or_invalid_json_field`, `invalid_json_fields`, `invalid_signature` and `invalid_identity_or_operation`.
- `create` can also return a rejection for its validation and channel codes: `channel_rejected`, `positive_integer_amount_and_CNY_required`, `unsupported_method`, `bank_mode_required`, `unsupported_bank_mode`, `bank_mode_only_for_bank`, `invalid_instruction`, `absolute_http_callback_url_required` and `unexpected_refund_id`. An `idempotency_conflict` leaves the outcome unknown because an order with this wire ID may exist and still be paid.
- `close` can also return a rejection for `not_found`, `close_unsupported`, `already_paid` and `unexpected_field`.
- `refund` can also return a rejection for `not_found`, `not_paid`, `full_refund_required`, `refund_already_exists`, `unexpected_field`, `refund_id_required` and `positive_integer_amount_and_CNY_required`. An `idempotency_conflict` leaves the outcome unknown because the refund may already exist.
- `query` and `refund-query` keep any code matching `^[a-z0-9_]{1,64}$` as a rejection, because a refused query moves no money. Other text may be an error page or a message rather than a refusal code, so it is unknown with `upstream_rejection_uncertain`.
- An `unknown` result is unknown. The upstream code is kept as the diagnostic only when it matches `^[a-z0-9_]{1,64}$`; otherwise the diagnostic is `upstream_unknown`. A rejection that is not certain becomes unknown in the same way, with `upstream_rejection_uncertain` as the fallback.
- Payment records must echo the wire `order_id` and include a nonempty `upstream_id` that matches the order's upstream ID when known. An identity mismatch yields `response_identity`.
- Status maps `pending`, `paid`, `closed`, `failed` and `unknown` one to one. The amount and currency are reported as observed and the host compares them with the order. Binding is `order-id`. Only a pending payment carries an instruction (`url` → redirect, `qrcode` → QR; both → `response_instruction`). A pending create without an instruction is `response_instruction`. Only a pending create reports its expiry. The verification component never reports an instruction, because its manifest declares none.
- Only a paid or unknown record may carry `paid_at`. An unknown record keeps it as evidence (standard 4.8). Any other status with `paid_at` contradicts itself and yields `response_paid_at`.
- Refund records must echo both wire IDs (`response_identity`). The plugin reports the record's money as observed; the host compares it with the requested refund and reports `amount_mismatch` (standard 4.8).
- An `accepted` refund permits `pending`, `success` and `succeeded`. A conflicting status yields `response_status`.
- On both `refund` and `refund-query`, HTTP 200 with `rejected` and code `refund_failed` reports a failed refund only when the validated record has status `failed`. Missing or conflicting evidence leaves the outcome unknown.
- A `refund-query` rejection means the upstream refused the query. The refund's status remains unknown to the caller.
- Refund results carry the requested total, observed money and binding `refund-id`. The simulator supplies no separate upstream refund ID or success time.

### Notifications

- `route` accepts a POST without query and returns one order subject from `order_id`; an empty `order_id` is refused.
- `verify` checks the signature first, then the closed field set, positive `amount` and `sequence`, the configured `account_id`, CNY and a nonempty `event_id`, then the status. The order must be present, `order_id` must equal its wire ID and the routed subject, and `upstream_id` must be nonempty and match any known upstream ID (`callback_identity`). A notification whose status is neither `paid` nor `unknown` must not carry `paid_at` (`callback_status`). The event ID is `event_id`. The payment carries the notified status, amount and upstream ID with binding `order-id` and no paid time.

## Recorded scenarios

The recipes drive a loopback upstream-sim in its test environment with record mode on. Each recipe first resets the simulator, enables record mode and freezes its clock at 2026-12-01T08:00:00Z. Record mode removes the `Date` header and derives upstream IDs and cashier tokens from the account and order, so the responses are byte-for-byte stable. Queries, refunds and refund queries use paid orders and refunds restored with `PUT /__test/orders/rsa-demo/{order}`; that is test setup, not protocol behaviour. Switches are simulator scenario fields (`PUT /__test/scenarios/rsa-demo/{order}`). The simulator README section 录制模式 describes them. `simulator convention`

| Operation | Scenario | Simulator switch or setup | Recorded outcome |
| --- | --- | --- | --- |
| `create_payment` | `success` | None. | completed: pending, redirect instruction, 15-minute expiry |
| `create_payment` | `rejected` | `create_fault=reject` | rejected `channel_rejected` |
| `create_payment` | `timeout` | `api_fault=disconnect` | unknown `transport_response`, one request, no response |
| `create_payment` | `signature_error` | `reject_request_signature` | rejected `invalid_signature` (HTTP 400) |
| `query_payment` (both roles) | `success` | Restored paid order | completed: paid with `paid_at` |
| `query_payment` (both roles) | `rejected` | Unknown order | rejected `not_found` |
| `query_payment` (both roles) | `timeout` | Restored order, `api_fault=disconnect` | unknown `transport_response` |
| `query_payment` (both roles) | `signature_error` | Restored order, `reject_request_signature` | rejected `invalid_signature` |
| `query_payment` (both roles) | `amount_mismatch` | Restored order of 100 fen queried as 200 | unknown `amount_mismatch` (host) |
| `query_payment` (both roles) | `closed_with_paid_at` (additional) | Restored paid order, `content_query_closed_with_paid_time`: the unsigned response reports `closed` with the original `paid_at` | unknown `upstream_unknown` (`response_paid_at`) |
| `close_payment` | `success` | Create, then close | completed: closed |
| `close_payment` | `rejected` | Restored paid order | rejected `already_paid` |
| `close_payment` | `timeout` | Create, then `api_fault=disconnect` | unknown `transport_response` |
| `create_refund` | `success` | Restored paid order, full refund | completed: succeeded |
| `create_refund` | `rejected` | Partial amount | rejected `full_refund_required` |
| `create_refund` | `timeout` | Restored order, `api_fault=disconnect` | unknown `transport_response` |
| `create_refund` | `signature_error` | Restored order, `reject_request_signature` | rejected `invalid_signature` |
| `create_refund` | `failed` (additional) | Restored order, `refund_result=failed` | completed: failed refund |
| `create_refund` | `already_exists` (additional) | Restored paid order, a full refund, then a second refund ID | rejected `refund_already_exists` |
| `query_refund` (both roles) | `success` | Trade: the refund above. Verify: restored refund | completed: succeeded |
| `query_refund` (both roles) | `rejected` | Unknown refund | rejected `upstream_not_found` |
| `query_refund` (both roles) | `timeout` | Restored refund, `api_fault=disconnect` | unknown `transport_response` |
| `query_refund` (both roles) | `signature_error` | Restored refund, `reject_request_signature` | rejected `invalid_signature` |
| `query_refund` (both roles) | `amount_mismatch` | Refund of 100 fen queried as 50 | unknown `amount_mismatch` (host) |
| `query_refund` (both roles) | `failed` (additional) | Trade: the failed refund above. Verify: restored failed refund | completed: failed refund |
| `query_refund` | `after_unknown_create` (additional) | Restored paid order, refund create with `api_fault=disconnect`, switch cleared, same refund queried | completed: succeeded |
| `route_callback` | `success` | Cashier payment notification | completed: one order subject |
| `route_callback` | `malformed` | `content_missing_order_id` | not_sent `plugin_error` (`route_json`) |
| `verify_callback` | `success` | Cashier payment notification | completed: paid event, ack `success` |
| `verify_callback` | `signature_error` | `callback_invalid_signature` | rejected `callback_invalid` (`callback_signature`) |
| `verify_callback` | `wrong_payee` (additional) | `content_payee_mismatch`, correctly signed | rejected `callback_invalid` (`callback_identity`) |
| `verify_callback` | `closed_with_paid_at` (additional) | `content_closed_with_paid_time`, correctly signed | rejected `callback_invalid` (`callback_status`) |
| `verify_callback` | `amount_mismatch` (additional) | `callback_amount=99` | not_sent `amount_mismatch` (host) |
| `verify_callback` | `out_of_order` (additional) | `callback_out_of_order`: after the paid event the simulator sends a stale pending event with sequence 1 | completed twice: the paid event, then the pending event |

The recorder treats its own read deadline as a failure, not as a timeout fixture, so every timeout is a dispatched request whose connection the simulator closes without a response (`api_fault=disconnect`). The trade set has 34 scenarios and 54 fixture files; 20 are driver steps (`*_driver_*`) such as the create before a close or a notification. The verification set has 12 scenarios. The `verify_callback` controls `wrong_payee` and `closed_with_paid_at`, correctly signed with wrong content, and `query_payment/closed_with_paid_at` in both roles are the authenticated semantic controls of S4b conformance. A notification without `order_id` is refused while routing (`route_callback/malformed`), so verification never sees it.

The three scenarios `create_refund/already_exists`, `query_refund/after_unknown_create` and `verify_callback/out_of_order` supply S4b conformance evidence. `trade/conformance.json` declares full refunds only, at most one per order (`{"refunds":{"partial":false,"per_order":1}}`), as the simulator enforces with `full_refund_required` and `refund_already_exists`. `pluginctl conformance` therefore asks for the two refusals (`create_refund/rejected` and `create_refund/already_exists`) instead of a partial-refund chain.

Both recipes declare `account_id` (`rsa-demo`) as a public identity, read from the simulator's credential reply. The query responses carry it, so conformance substitutes it there to check the payee binding of the unsigned query (`query_payment/wrong_payee` is covered by those mutations), and the callback control must change it. The trade sidecar names the notification's `account_id` as the payee field of `verify_callback/wrong_payee`.

The verification sidecar declares both signed query routes and the read-only authority of the query key. [Trade declarations](trade/conformance.json) · [Verify declarations](verify/conformance.json)

Not recorded: duplicate notifications (`callback_copies`), delayed notifications, payment after closing (`late_payment`), status sequences (`query_sequence`) and long unknown results (`query_unknown`, `refund_result=unknown`). The simulator has these switches; the protocol tests cover the plugin side.

## Differences from v3

- Requests go to the manifest endpoint `api`; the plugin no longer reads `gateway`. A missing `account_id` fails with `config`.
- `create` requires a callback URL. v4 has no `bank_mode` or `instruction` input, so neither is sent, and `bank` is no longer a payment method.
- Requests and echo checks use wire IDs; results use platform IDs. Echoed order and refund numbers and a known upstream ID are checked (`response_identity`, `callback_identity`). Payments and notifications require a nonempty upstream ID.
- Rejections follow the v4 host rule on HTTP status, reserved standard codes are prefixed, and empty codes are unknown.
- Instructions appear only on pending payments and never in the verification component. A pending create needs one. Only pending creates report an expiry.
- Refund results carry the requested total, binding `refund-id` and no upstream refund ID. v3 reported our refund number as the upstream refund ID.
- `route` refuses an empty `order_id`. `verify` checks the order, the routed subject and the known upstream ID.

## Known gaps

- When the order has no recorded upstream ID, the first query or notification supplies it, so any nonempty `upstream_id` is accepted. Later results must match it.
- Callback fixtures carry the recorder's loopback `callback_url`, including its port, as the create input. Replay uses the recorded bytes, so this does not affect results.

## SDK gaps

None open. SDK commit `c9daf15` filled the gaps reported on 2026-12-03, and `pluginctl build` now accepts a role without fixtures. The protocol uses `json::Value::members`, `is_null` and `as_i64`, and `encoding::base64_decode`.

The request body keeps its own string quoting. The simulator expects Go `encoding/json.Marshal` spelling, which escapes `<`, `>`, `&`, U+2028 and U+2029. `json::quote` follows canonical serialization and does not.
