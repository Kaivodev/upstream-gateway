# EPay V2

## Protocol summary

Both ABI v4 RC1 packages speak the simulator's EPay V2 merchant API. Each operation sends one POST to the configured `api` endpoint with an `application/x-www-form-urlencoded` body and an empty URL query.

| Operation | Path | Business fields sent | Successful observation |
| --- | --- | --- | --- |
| Create payment | `/api/pay/create` | `type`, `method`, `out_trade_no`, `notify_url`, `name`, `money`, `clientip`, optional `device` | Pending with `trade_no` and one instruction. `jump` gives a redirect and `qrcode` gives QR content. An unsupported `pay_type` leaves the outcome unknown. |
| Query payment | `/api/pay/query` | `out_trade_no` | Requires signed `money`. The status, cumulative refund and payment time are interpreted together as shown below. |
| Close payment | `/api/pay/close` | `out_trade_no` | Closed with the upstream transaction number. A later query for an unpaid closed order can still report pending. |
| Create refund | `/api/pay/refund` | `out_trade_no`, `money`, `out_refund_no` | Pending with `refund_no`. The creation reply acknowledges the request. |
| Query refund | `/api/pay/refundquery` | `out_refund_no` | Requires signed refund `money`. Status 0, 1 and 2 mean pending, succeeded and failed respectively. Other values mean unknown. |

For a signed payment query, “none” covers absent, null and zero `refundmoney`. The payment amount is the signed `money` in each row.

| Upstream `status` | Cumulative `refundmoney` | Payment status | `paid_at` | Final movements |
| --- | --- | --- | --- | --- |
| 0 | None | pending | Absent | None |
| 0 with a nonempty `endtime` | None | unknown | From `endtime` | None |
| 0 | Positive | unknown | From `endtime` if present | None |
| Unrecognized value | Any | unknown | Absent | None |
| Any | Greater than `money` | unknown | Absent | None |
| 1 | None | paid | From `endtime` if present | None |
| 1 | Positive, below `money` | unknown | From `endtime` if present | Charge for `money`, refund for `refundmoney` |
| 1 | Positive, equal to `money` | unknown | From `endtime` if present | None |
| 2 | Positive, equal to `money` | reversed | From `endtime` if present | Charge for `money`, refund for `refundmoney` |
| 2 | None or positive below `money` | unknown | From `endtime` if present | None |

For a partial refund, standard 4.8 represents the two final movements under `unknown`. The host's `check_status` requires final movements on a `paid` result to net to the order amount. Subtracting a partial refund leaves a smaller net charge.

Every POST adds `pid`, a ten-digit Unix-seconds `timestamp`, `sign_type=RSA` and `sign`. Sort the decoded field names by byte order, omit `sign`, `sign_type` and empty values, then join the raw UTF-8 `name=value` pairs with a single `&` between pairs. The plugin rejects a raw `&` in the callback URL before signing with `callback_url_invalid`. A value may contain `=` because each pair splits at its first `=`. API create sends `notify_url` and omits `return_url`. The host signs these bytes using SHA-256 and RSA PKCS#1 v1.5. The standard padded Base64 signature goes in `sign` before the plugin form-encodes the complete body.

An HTTP 200 success has numeric `code: 0`. Its signature covers all top-level members under the same rules, including new member names. Nulls are omitted, strings contribute decoded UTF-8 and integers retain their exact decimal spelling, including zero. Objects, arrays and booleans cannot be verified as field values. Verification requires canonical standard Base64 and an RSA signature from the approved public key set. Messages carry no key ID. A signed response timestamp must be within 300 seconds of the supplied clock in either direction.

EPay V2 never signs error responses. The plugin recognizes an unsigned refusal only on HTTP 200 with exactly two JSON members, integer `code` equal to -1 and string `msg`. For `close_payment` and `create_refund`, the plugin accepts the following refusals on the strength of TLS alone. It matches the decoded `msg` verbatim for the requested operation.

| Operation | Exact `msg` (simulator convention) | `Rejected` code |
| --- | --- | --- |
| `close_payment` | `订单已支付` | `order_paid` |
| `close_payment` | `订单不存在` | `order_not_found` |
| `create_refund` | `退款失败` | `refund_failed` |
| `create_refund` | `订单未支付` | `order_unpaid` |
| `create_refund` | `退款金额超过可退金额` | `refund_exceeds_refundable` |
| `create_refund` | `订单不存在` | `order_not_found` |

Every other `msg` on those two operations gives `Unknown("unsigned_refusal")`, including system errors, retry messages and conflicts. In particular, `退款单号已存在` can mean the refund already exists. For `create_payment`, `query_payment` and `query_refund`, the same two-member envelope always gives `Rejected("upstream_refused")`, regardless of the message. A query refusal leaves the existence of the order or refund unresolved. Other HTTP statuses and unrecognized error envelopes leave the outcome unknown on all five operations.

Order and refund identifiers use `identity` mapping with a 64-byte `token` limit. Close, both refunds and payment query require the matching `out_trade_no` and a valid `trade_no`. Both refunds also require the matching `out_refund_no` and a valid `refund_no`. Known upstream numbers must match. A create-payment reply can omit `out_trade_no`. Payment query and notification require the configured `pid`. Other synchronous replies check it whenever supplied.

All amounts use CNY. Requests encode minor units as yuan with two fractional digits. Returned yuan strings accept up to two fractional digits and convert to canonical minor units. Payment query, payment notification and refund query require signed `money`. Absent or null query money gives `Unknown("malformed")`, and missing notification money gives `Err("malformed")`. Reported amounts reach the host for mismatch detection. Create payment, create refund and close payment can echo their input when the response omits `money`. An explicit null on those operations is invalid. The ABI also carries the original order total on refund results. Its source is documented under Known gaps.

Business timestamps use `YYYY-MM-DD HH:MM:SS` in fixed UTC+08:00. Only `endtime` supplies a payment time. A missing, empty or null time stays absent. Refund `addtime` describes creation and leaves `succeeded_at` absent.

The trade callback receives a GET with an empty body. Routing takes one `out_trade_no` and `trade_no` from the query. Verification authenticates the nonempty protocol fields listed under Provenance. Extra query parameters from the original callback URL are ignored. Repeated protocol fields are malformed. A signed `TRADE_SUCCESS` for the routed order with a valid `money` gives a paid event with `trade_no` as its event ID and no event occurrence time. The host acknowledges it with HTTP 200 and the plain text `success`. The event triggers an active query by the owner.

## Manifest

`epay_v2` is the trade package. `epay_v2_verify` is the verification package and exports the two queries. Both declare ABI 4, RC 1, version 0.1.0 and the standard resource class.

| Declaration | Roles | Use |
| --- | --- | --- |
| `crypto.rsa-sign@1` | Both | Sign each merchant request in the host. |
| `crypto.rsa-verify@1` | Both | Authenticate successful API replies. Trade also authenticates notifications. |
| `instruction.qr@1` | Trade | Publish `pay_info` for `qrcode`. |
| `instruction.redirect@1` | Trade | Publish the cashier URL for `jump`. |
| `callback.route-content@1` | Trade | Resolve one candidate order from the GET query. |
| `callback.event-payment@1` | Trade | Emit one payment event after signature and identity checks. |
| `merchant_private_key` | Trade | Sign the five trade-role request types. |
| `query_private_key` | Verify | Sign the two read-only queries for the same merchant. |
| `epay_public_keys` | Both | Select an approved upstream signer through key-less set verification. |
| `secret_placements` | Both | Empty. Requests carry the generated signature. |
| `gateway` | Both | Required base URL for endpoint `api`. Its production host list contains the placeholder `epay.example.com`. The host controls development HTTP. |
| `pid` | Both | Required digits, maximum 19 bytes. The simulator uses the canonical decimal spelling of a positive signed 64-bit merchant number. |
| `product_name` | Trade | Required create `name`, 1–127 UTF-8 bytes. The parser rejects `&` and `=` because the signing format uses these delimiters. |
| `api_method` | Trade | Required create `method`, either `jump` or `web`. |
| `buyer.ip` | Trade | Required buyer-private IP address sent as `clientip`. |
| `buyer.device` | Trade | Optional buyer-private device sent as `device`. Allowed values are `alipay`, `mobile`, `pc`, `qq` and `wechat`. |

The trade manifest accepts the payment methods `alipay` and `wxpay`. The callback declares content routing, query access, no forwarded headers, payment events and the static `success` acknowledgement. Neither role stores order state.

## Credentials

| Name | Kind | Role |
| --- | --- | --- |
| `merchant_private_key` | `rsa-private` | Trade |
| `query_private_key` | `rsa-private` | Verify |
| `epay_public_keys` | `rsa-public-set` | Trade and verify |

## Provenance

| Field or behavior | Basis | Evidence and interpretation |
| --- | --- | --- |
| Request canonical string | backend | Kaivo IAM `normalizeEpay` sorts decoded names by bytes, drops `sign`, `sign_type` and empty values, and joins raw pairs with `&`. |
| Request signature and Base64 | backend | Kaivo IAM `verifyV2` uses RSA PKCS#1 v1.5 with SHA-256 and canonical padded standard Base64. Form encoding follows signing. |
| Delimiters in values | backend | Kaivo IAM rejects a raw `&`. The plugin checks the callback URL before signing. The simulator accepts that character. The configured product name excludes both `&` and `=`. |
| Success envelope | backend | The merchant-side EPay gateway supplies `code`, `msg`, `timestamp`, `sign_type` and `sign`. The plugin requires HTTP 200 and integer code 0 for a successful reply. |
| Response signing members | simulator convention | Every top-level scalar member participates, including unknown names. The canonical string omits nulls, empty strings and the two signature fields. Objects, arrays and booleans fail verification. |
| Response number spelling | simulator convention | Signed integers contribute their original decimal token, including zero and integers outside the signed 64-bit range. Strings contribute decoded UTF-8. |
| Synchronous timestamp window | backend | Kaivo IAM uses ten decimal Unix-second digits and an inclusive ±300-second check. |
| Unsigned `code:-1` envelope and refusal messages | simulator convention | HTTP 200 with only integer `code` equal to -1 and string `msg`. EPay V2 never signs errors. Close payment and create refund rely on TLS alone for the verbatim messages in the protocol summary. Other messages yield `unsigned_refusal`. Create payment and both queries always yield `upstream_refused` for this envelope. |
| Create and refund-query paths | backend | Kaivo's merchant implementation supplies the create, browser submit and refundquery paths. |
| Create `pay_type`, `pay_info` | simulator convention | `jump` gives a redirect, `qrcode` gives QR content and other values, including `urlscheme`, yield `pay_type_unsupported`. The backend's `renderCreate` uses `url` for redirects. Configured create methods are `web` and `jump`. |
| Payment query `trade_no` | recalled | Upstream transaction number. Require it and match the recorded number once known. |
| Payment query `out_trade_no` | recalled | Merchant order number. Require an exact match to the wire order ID. |
| Payment query `status` | recalled | Values 0, 1 and 2 denote unpaid, paid and fully refunded. Interpret each with cumulative refund evidence using the table above. |
| Payment query `money` | recalled | Original payment amount in yuan. Require the signed value even for a pending observation. |
| Payment query `refundmoney` | recalled | Cumulative returned amount. The simulator treats absent, null and zero as no refund. The plugin compares positive amounts in canonical minor units. |
| Payment query `endtime` | recalled | Local payment time at UTC+08:00. Use it with status 0, 1 or 2 and a refund within the charge. Status 0 with a payment time is contradictory and yields unknown. |
| Payment query `pid` | recalled | Require the configured merchant number as a string or integer in canonical decimal spelling. |
| Close and refund order identity | simulator convention | Success contains `out_trade_no` and `trade_no`. Both are required. Returned `pid` must match. |
| Refund `refund_no` | recalled | Required upstream refund number. Match any number already known to the owner. |
| Refund `out_refund_no` | recalled | Required merchant refund number. Both refund operations must match the wire refund ID. |
| Refund `money` | recalled | This refund's yuan amount. Query requires it. Create may echo the requested amount when omitted. |
| Refund `reducemoney` | recalled | Merchant deduction. It participates in the signature when present and supplies neither the refund amount nor the order total. |
| Refund `status` | recalled | Query values 0, 1 and 2 mean processing, succeeded and failed. Other values yield unknown. Create acknowledges submission as pending. |
| Refund `addtime` | recalled | Refund creation time. A success timestamp remains absent. |
| Notification signing field set | simulator convention | `notifyEPay2` appends `pid`, `trade_no`, `out_trade_no`, `api_trade_no`, `type`, `trade_status`, `addtime`, `endtime`, `name`, `money`, `param`, `buyer` and `timestamp`. Only nonempty values in this list enter the canonical string. The `sign` and `sign_type` fields are appended separately. The rows below identify the recalled business meanings. |
| Notification transport | recalled | Signed payment GET. Refund outcomes require an active query. |
| Notification `pid`, `out_trade_no`, `trade_no` | recalled | Require merchant and order identity, bind the routed subject and match a known upstream number. The transaction number supplies the event ID. |
| Notification `trade_status` | recalled | Only `TRADE_SUCCESS` produces a paid event. |
| Notification `money`, `endtime` | recalled | Require the signed yuan amount. A valid optional end time supplies the payment time. |
| Notification `api_trade_no`, `type`, `addtime`, `name`, `param`, `buyer` | simulator convention | Include each nonempty value in the signature. These fields supply no event amount, ID or payment time. |
| Notification `timestamp`, `sign_type`, `sign` | simulator convention | Require a signed ten-digit timestamp and an approved RSA signature. An identical delayed delivery can reuse its original timestamp. |
| Notification acknowledgement `success` | recalled | After verification, acknowledge with HTTP 200 and the literal plain-text body `success`. |
| Close behavior | unmeasured | A closed unpaid order can still query as 0. Repeated close can succeed. |
| Refund creation and lookup | unmeasured | Omitting the merchant refund number can create a fresh refund per request. Sending both refund numbers can prioritize the upstream number. Always create and query using the stable merchant refund number. |
| Normalization and account isolation | simulator convention | V2 reuses V1 amount and field normalization. Lookups are scoped to the account. |
| Browser submit | simulator convention | Submit defaults to the account’s first method and preserves the return link. The current family supports API create. |
| Role credentials, expiry and simulator faults | simulator convention | A PID can have a separate query key and two approved upstream signers without serials. The cashier lifetime is two hours. Scenarios vary signed amounts and IDs, query sequences and notification delivery. |

## Required scenarios

Trade has 68 recorded fixtures covering 33 named scenarios and 35 setup operations. Verify has 13 recorded queries. Each scenario override is a whole-object PUT to `/__test/scenarios/epay2-demo/<wire-order-id>`. The identity mapping uses the synthetic order ID verbatim. “Both” applies separately to trade and verify. See the recording instructions for the frozen clock, order setup and reproduction commands. [Recording instructions](record/README.md)

| Role | Scenario | Recorded category / code (diagnostic) | Simulator switch or action |
| --- | --- | --- | --- |
| Trade | `create_payment/success` | completed | Create a new order with `pay_instruction=qrcode` and `api_method=jump`. |
| Trade | `create_payment/rejected` | rejected / upstream_refused | Set `create_fault=reject` before create. |
| Trade | `create_payment/timeout` | unknown / transport_response | Set `create_fault=disconnect` before create. |
| Trade | `create_payment/signature_error` | unknown / upstream_unknown (signature_error) | Set `response_invalid_signature=true` before create. |
| Both | `query_payment/success` | completed | Create an unpaid order, then PUT `{}` and query it. |
| Both | `query_payment/rejected` | rejected / upstream_refused | Set `query_not_found=true` on an existing order. |
| Both | `query_payment/timeout` | unknown / transport_response | Set `api_fault=disconnect` on an existing order. |
| Both | `query_payment/signature_error` | unknown / upstream_unknown (signature_error) | Set `response_invalid_signature=true` on an existing order. |
| Both | `query_payment/amount_mismatch` | unknown / amount_mismatch | Set `query_amount=301` and query an order for 300 CNY minor units. |
| Trade | `close_payment/success` | completed | PUT `{}` and close an unpaid order. |
| Trade | `close_payment/rejected` | rejected / order_paid | Pay via POST to the cashier URL in `/pay_info`, then PUT `{}` and close the paid order. |
| Trade | `close_payment/timeout` | unknown / transport_response | Set `api_fault=disconnect` on an unpaid order before close. |
| Trade | `create_refund/success` | completed | Pay the order, then set `refund_result=success` and refund 100 minor units. |
| Trade | `create_refund/rejected` | rejected / refund_failed | Set `refund_result=failed` on a paid order. |
| Trade | `create_refund/timeout` | unknown / transport_response | Set `api_fault=disconnect` on a paid order before refund. |
| Trade | `create_refund/signature_error` | unknown / upstream_unknown (signature_error) | Set `response_invalid_signature=true` on a paid order before refund. |
| Both | `query_refund/success` | completed | Query a recorded refund with `refund_sequence=["success"]`. |
| Both | `query_refund/rejected` | rejected / upstream_refused | PUT `{}` and query a synthetic refund ID that was never created. |
| Both | `query_refund/timeout` | unknown / transport_response | Set `api_fault=disconnect` on the existing refund’s order. |
| Both | `query_refund/signature_error` | unknown / upstream_unknown (signature_error) | Set `response_invalid_signature=true` on the existing refund’s order. |
| Both | `query_refund/amount_mismatch` | unknown / amount_mismatch | PUT `{}` and query a 100-minor-unit refund with an expected amount of 101. |
| Trade | `route_callback/success` | completed | Enable delivery with `callback_disabled=false`, pay via cashier POST and route the signed GET. |
| Trade | `route_callback/malformed` | not_sent / plugin_error (malformed) | Set `callback_disabled=false` and `content_missing_order_id=true` before paying. The simulator omits `out_trade_no` before signing the GET. |
| Trade | `verify_callback/success` | completed | With `callback_disabled=false`, pay, wait for the GET, route it and verify it against the same order. |
| Trade | `verify_callback/signature_error` | rejected / callback_invalid (signature_error) | Set `callback_invalid_signature=true` before paying. Route the GET and verify it against the same order. |
| Both | `query_payment/wrong_payee` | unknown / upstream_unknown (identity_mismatch) | Pay the order, then set `identity_mismatch=true`. Both roles query the same signed response with PID 1001. |
| Both | `query_payment/closed_with_paid_at` | completed (unknown, order-id binding, `paid_at` from `endtime`, no movements) | Pay the order, then set `content_closed_with_paid_time=true`. Both roles receive signed integer `status=0` with a nonempty `endtime`. |
| Trade | `verify_callback/wrong_payee` | rejected / callback_invalid (identity_mismatch) | Set `identity_mismatch=true` and `callback_disabled=false` before the cashier POST. Wait for the signed GET with PID 1001, route it by content and verify the routed order. |
| Trade | `query_refund/after_create_timeout` | completed (succeeded, refund-id binding) | Replace the override on `test-epay-cr-timeout` with `{}`. Query the existing refund `test-refund-cr-timeout`. |
| Trade | `query_refund/after_create_signature_error` | completed (succeeded, refund-id binding) | Replace the override on `test-epay-cr-signature-error` with `{}`. Query the existing refund `test-refund-cr-signature-error`. |
| Both | `query_payment/missing_order_id` | unknown / upstream_unknown (invalid_response) | Pay a new order, then set `content_query_missing_order_id=true`. Both roles query that order and receive a signed response without `out_trade_no`. |
| Trade | `verify_callback/closed_with_paid_at` | rejected / callback_invalid (unsupported_event) | Set `content_callback_closed_with_paid_time=true` and `callback_disabled=false` before payment. Wait for the signed `TRADE_CLOSED` GET with `endtime`, route by `out_trade_no` and verify against the same order. |
| Trade | `query_refund/after_unknown_create` | completed (succeeded, refund-id binding) | On a paid order, set `refund_result=success` and `api_fault=disconnect`. After the unknown refund create, PUT `{}` and query the same order and refund ID. |

| Other protocol cases | Simulator control or input variation | Observation |
| --- | --- | --- |
| Timeout, disconnect, truncated JSON and server error across all HTTP operations | `create_fault` on new create, `api_fault` on query, close, refund and refundquery. Each supports `timeout`, `disconnect`, `malformed` and `server_error`. Set `fault_delay_ms` above the client timeout. | A request may already have taken effect. No retry occurs inside the plugin. |
| Lost create and pre-dispatch failure | Set test account `next-create` to `create_fault=lost` and query the new order. Pause the test listener and use a fresh connection for the pre-dispatch case. | A strict unsigned refusal on the follow-up query yields `Rejected("upstream_refused")` even for `订单不存在`. The original create outcome remains unresolved. Connection refusal before dispatch is a host outcome. |
| Instruction variants and late payments | `pay_instruction=jump`, `qrcode` or `urlscheme`. Use `late_payment=true` to pay after close or expiry. | Redirect, QR or unknown respectively. A later paid event and query can follow a successful close. |
| Missing order, unknown response and out-of-order observations | `query_not_found=true`, `query_unknown=true`, or `query_sequence=["1","0","2"]`. | The unsigned query refusal yields `Rejected("upstream_refused")` and leaves order existence unresolved. Empty 502 is unknown. Each signed status is interpreted with its reported refund amount. |
| Partial and full refunds | Pay once, use `refund_result=success` and create distinct partial refunds. Query after a partial refund and again after the cumulative amount reaches the charge. | Unknown with movements for the partial refund, reversed with balanced final movements for the full refund. |
| Missing amount | In signed samples, omit `money` from payment query, refund query (leave `reducemoney` present) and notification. | Each yields `malformed`. The notification cannot produce an event or acknowledgement. |
| Contradictory refund evidence | Pair status 0 with a refund, 1 with a full refund, 2 with a missing or partial refund, or any status with an excessive refund. Also try an unknown numeric status. | Unknown with no movements. Status 0, 1 or 2 retains `endtime`, and an excessive refund suppresses it. |
| Null cumulative refund | Sign a payment query with null `refundmoney`, then repeat with zero and with the field omitted. | The three inputs select the same no-refund row in the payment query table. |
| Required identifiers | Remove each order identifier from a signed close or refund success. Remove each refund identifier from refund create and query. | Missing identifiers invalidate the observation. |
| Refund success followed by failure and unknown create outcome | `refund_sequence=["processing","success","failed"]` on the same refund. Separately use `refund_result=unknown`, then clear the transport fault and query the same refund number. | Report each query observation, including success followed by failure. Recover an ambiguous refund create by querying its number. |
| Duplicate and delayed events | `callback_copies=2`, `callback_delay_ms` and optionally `callback_disabled=true`. Query a paid or refunded order before a delayed copy arrives. Inspect test deliveries for acknowledgement and event ID. | Copies keep their event ID and signed timestamp. A payment event can arrive after newer query evidence. |
| Identity and amount mismatches | `identity_mismatch=true` changes query/notification PID. `query_amount` and `callback_amount` replace reported amounts. For other endpoints vary the expected wire order or refund identifier against a signed sample. | Wrong identities fail. Reported amounts reach the host for comparison with the input. |
| Key rotation and signature failures | `signing_key=secondary` on replies and notifications. Use `response_invalid_signature=true` or `callback_invalid_signature=true` to damage the corresponding signature. For an unapproved signer, omit that public key from the test set. | Either approved key can verify. An invalid signature or unapproved signer produces `signature_error`. Certificate serial mismatch is inapplicable because these messages carry no serial. |

### Conformance evidence

Both query roles refuse a signed response with the wrong PID (`identity_mismatch`) or a missing `out_trade_no` (`invalid_response`). A signed query with `status=0` and a nonempty `endtime` completes with payment status `unknown`, the observed `paid_at` and no movements.

Trade routes both signed notifications to their orders. Verification rejects the wrong PID with `identity_mismatch`. It rejects a `TRADE_CLOSED` notification that retains `endtime` with `unsupported_event`. For `verify_callback/missing_order_id`, content routing refuses the notification at `route_callback/malformed`, so conformance treats verification as not applicable.

Both sidecars declare `pid` as the payee of the query response, and trade also of the notification query string. The trade sidecar declares `events.per_order: 1`, because EPay V2 sends one payment notification per order, and the payment statuses each message class can express: queries report pending, paid, reversed or unknown, and notifications only paid. The `query_refund/after_unknown_create` scenario supplies the in-sequence follow-up query for `unknown_dispatch_queries`. The refund create loses its response, and the query observes the same refund as succeeded.

Recipe v1 generates the buyer-private values `clientip=127.0.0.2` and `device=alipay`. Under the updated conformance rules, an attribute probe that stops at a changed create request counts as a partial measurement.

The verification sidecar declares both query routes, the query statuses and credential authority, including the unknown production scope of the query signing key. [Trade declarations](trade/conformance.json) · [Verification declarations](verify/conformance.json)

## Known gaps

- The browser `/api/pay/submit` entry is not implemented. On 2026-12-03 phase one was limited to API create (the standard's simulator coverage for EPay V2 does not list it). Adding it later needs `create.offline@1`, `lazy_create` with its inferred-close rules, and an owner decision on zero-request create (A136 ②).
- `epay.example.com` is a placeholder. The production host and its read-only credential arrangement need approval before registration.
- Refund query supplies no original order total. The mandatory ABI `Refund.total` still carries the owner’s input. Only the individual refund amount has upstream evidence. The merchant deduction `reducemoney` cannot establish the original total.
- EPay V2 never signs error responses or supplies a machine code for a specific refusal. Close payment and create refund therefore rely on TLS alone and the verbatim simulator messages listed in the protocol summary. Other wording, including a duplicate refund number, leaves dispatch unknown. Query the original order or refund number to resolve it. A refused query leaves absence or failure unconfirmed.
- Notifications have no ±300-second freshness window. The upstream resends the same signed notification, and replay for the same bound order is idempotent because it only triggers a query.
- Close, create and refund replies can omit `pid`. These synchronous replies arrive over TLS in production and are bound to our order number where the protocol returns it. Create payment can also omit `out_trade_no`. The host grades its binding from the available evidence. Payment queries and notifications require `pid`, and every supplied PID must match.
- Raw signing delimiters do not preserve every field boundary when values contain delimiters. The plugin restricts product names and rejects a raw `&` in `notify_url`. Upstream acceptance of these characters remains unmeasured.
- The simulator limits methods to `web` and `jump`, calls its redirect type `jump` and can return `urlscheme`. The manifest declares QR and redirect instructions. The simulator accepts identifiers up to 100 bytes, while the manifest limits them to 64.
- The simulator supports an account-specific time zone. This family interprets business timestamps at fixed UTC+08:00. The simulator's two-hour cashier lifetime supplies no signed expiry in the create response.
- The recorded cases use the primary upstream signer. Secondary-key rotation has protocol unit coverage.
