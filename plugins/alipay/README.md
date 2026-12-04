# Alipay upstream payment plugins

## Protocol summary

Both roles use endpoint `api`, with `gateway` as the base URL. Each online operation sends one `POST /gateway.do` with `Content-Type: application/x-www-form-urlencoded;charset=utf-8`. All parameters, including the compact UTF-8 JSON string `biz_content`, go in the body.

| Operation | Role | Alipay method | Successful observation |
| --- | --- | --- | --- |
| Create payment, precreate | Trade | `alipay.trade.precreate` | The returned merchant order number binds a pending QR instruction. Its expiry is the earlier of two hours after creation and the order deadline, when still in the future. |
| Create payment, page pay | Trade | `alipay.trade.page.pay` | Zero host requests. The payer's browser receives a signed GET redirect to `{gateway}/gateway.do`. The order is pending with binding `none`. |
| Query payment | Both | `alipay.trade.query` | An existing trade supplies its order IDs, total and status. A closed trade with no payment time or paid-amount fields gives unknown at any deadline. Evidence of payment also gives unknown, with any observed payment time and no movements. |
| Close payment | Trade | `alipay.trade.close` | A signed close identifying both the merchant order and the Alipay trade can establish closure after the deadline and margin. Before then it reports pending. |
| Create refund | Trade | `alipay.trade.refund` | `fund_change=Y` establishes success. A retry with `N` remains pending until queried. |
| Query refund | Both | `alipay.trade.fastpay.refund.query` | A matching refund record with absent or successful `refund_status` establishes success. The record must identify the order, trade and refund and supply both amounts. An empty success node gives `Unknown("malformed")`. |
| Route and verify notification | Trade | Inbound form POST to the supplied callback URL | Route returns one order subject. Verify checks its signed payment event and returns acknowledgement `success`. |

Refund creation omits `notify_url`. Alipay and the simulator deliver refund notifications to the original payment notification URL, where the trade role handles them as payment events with refund movements. This version declares only payment events.

**Signatures.** Requests carry `app_id`, `method`, `charset=utf-8`, `sign_type=RSA2`, `timestamp`, `version=1.0` and `biz_content`. Precreate requires `notify_url`. Page pay accepts `notify_url` and `return_url`. Certificate mode adds `app_cert_sn` and `alipay_root_cert_sn`. To sign, omit `sign` and empty values, sort field names by byte order, and join raw UTF-8 `name=value` pairs with `&`. Keep `sign_type`. The host signs with RSA PKCS#1 v1.5 and SHA-256. The plugin encodes the signature in standard Base64 for `sign`, then form-encodes the parameters.

For HTTP 200 JSON responses, verify the exact bytes of the method's response object, from its opening brace to its matching closing brace. The outer `sign` authenticates that byte span, including its whitespace and escapes. A gateway error can use `error_response`. Certificate-mode responses require the outer `alipay_cert_sn`. The plugin passes `Some(alipay_cert_sn)` to `graph::verify` for that key only. A missing serial or failed verification yields `Unknown("signature_error")`. For public-key-mode responses and all notifications, the plugin passes `None` so the host tries the approved keys of the set in stored order. Notifications omit the certificate serial in both modes. Their signing input excludes `sign`, `sign_type` and empty values. The trade manifest sets `callback.allow_query=false`. The host rejects a callback URL with a query string before routing. Route and verify read the POST body.

**Identifiers, amounts and time.** For both `order` and `refund`, the host uses `strip_hyphens`, `max_length=32` and `charset=alnum`. The plugin sends the supplied wire numbers as `out_trade_no` and `out_request_no`. Alipay supplies `trade_no` after the trade exists. There is no upstream refund ID. The plugin reports observed binding and the host checks the wire number independently. CNY amounts travel as JSON strings in yuan with two decimal places. Results carry integer fen. Refund creation echoes the requested refund amount because `refund_fee` is cumulative. Times use `yyyy-MM-dd HH:mm:ss` at fixed UTC+08:00 and become UTC seconds in results. Missing timestamps stay absent.

**Identity and amount evidence.** Successful payment queries, closes and refunds require `out_trade_no` and a visible `trade_no`. The merchant number must match the wire order, and an allocated trade number must match the stored ID. Refund lookup also requires the matching `out_request_no`. Notifications require the configured `app_id` and `seller_id` as well as both order identifiers. API responses can omit app and seller IDs. Every supplied identity is checked against its known value, including in signed errors.

An existing payment query and every verified notification require signed `total_amount`. Refund lookup requires signed `refund_amount` and `total_amount`, including for an unfamiliar refund status. Missing amounts yield `malformed`. Precreate and close can carry the input amount when the response omits it. Refund creation returns the requested amount and input total. Its signed cumulative `refund_fee` must be between this request's amount and the full order amount, inclusive, for both `fund_change=Y` and `N`. A missing, invalid or out-of-range fee yields `Unknown("refund_amount_mismatch")`. With a valid fee, a missing or unfamiliar fund-change flag gives an unknown refund status.

**Expiry.** Precreate and page pay sign the absolute `biz_content.time_expire` when the order has a future `pay_before`. The wire time is the deadline rounded down to whole seconds in UTC+08:00. A deadline whose rounded wire time is at or before the current instant gives `Failed("input_time")` before signing. Without a deadline, both methods omit `time_expire`. An unpaid lazy order stays pending until the owner acts. Inferred closure uses the original nanosecond deadline plus the configured margin of at least 3600 seconds.

An unscanned order can still close by inference. A signed payment-query `40004/ACQ.TRADE_NOT_EXIST` for an unallocated order gives pending until that boundary, then closed with `timeout_inferred_close`. Both have binding `none` and no movements. This absence observation carries the signed total if supplied, otherwise the ABI's required money field carries the order amount. A known or simultaneously returned trade number conflicts with absence and yields `Unknown("inconsistent_trade")`.

**Payment evidence.** For `TRADE_CLOSED`, a payment time or a positive buyer-paid or receipt amount proves payment. Without a positive refund fee the result stays unknown with the observed `paid_at` and no movements, even after expiry. Only a notification with a closed status and a cumulative fee equal to the positive signed total produces reversed. A positive partial fee produces unknown with final charge(total) and refund(fee) movements. A fee above the sale total produces unknown with no movements. Payment queries provide no refund movements. When a closed query omits all three of `send_pay_date`, `buyer_pay_amount` and `receipt_amount`, the payment status is unknown before and after the deadline. An explicitly reported zero paid or receipt amount with no contrary payment evidence retains the pending/expired rule. A positive unexpected query fee, a waiting status contradicted by payment evidence, or a zero sale total also gives unknown. The owner decides settlement and deduplicates notification IDs.

**Signed refusals.** Every method accepts `40001/isv.missing-*` with a well-formed missing-field code and `40002` with exactly `isv.invalid-signature`, `isv.invalid-app-id`, `isv.invalid-timestamp` or `isv.invalid-parameter` as definite refusals. The method-specific `40004` refusals below use the `ACQ.` prefix.

| Method | Definite business refusals |
| --- | --- |
| Precreate | `ACCESS_FORBIDDEN`, `INVALID_PARAMETER` |
| Payment query | `INVALID_PARAMETER`. `TRADE_NOT_EXIST` follows the lazy-query rule above. |
| Close | `TRADE_NOT_EXIST`, `TRADE_STATUS_ERROR` |
| Create refund | `TRADE_NOT_EXIST`, `TRADE_STATUS_ERROR`, `REFUND_AMT_NOT_EQUAL_TOTAL`, `SELLER_BALANCE_NOT_ENOUGH`, `INVALID_PARAMETER` |
| Refund query | `TRADE_NOT_EXIST` |

All other authenticated error pairs, including `20000`, system errors, retry codes and conflicts, yield unknown. A well-formed subcode becomes a lowercase diagnostic with punctuation mapped to underscores. An absent or malformed subcode yields `upstream_unknown`. An unsigned refusal cannot establish a dispatch outcome. After an uncertain refund, query the original refund number.

## Manifest

The ABI v4 RC1 packages are `alipay` (trade) and `alipay_verify` (verification), version `0.1.0`. Both use the standard resource class and CNY scale 2. The configured `api` endpoint allows `openapi.alipay.com`. Simulator addresses go through the host's development configuration.

| Capability | Role | Use |
| --- | --- | --- |
| `create.late-upstream-id@1` | Both | A pre-scan query can report pending before a trade number exists. Precreate also returns a QR before allocation. The host checks this capability on query results even in a verification package. |
| `create.offline@1` | Trade | Page pay completes `create_payment` with a signed redirect and zero exchanges. |
| `crypto.rsa-sign@1` | Both | Sign the outgoing form using the role's application key. |
| `crypto.rsa-verify@1` | Both | Authenticate upstream JSON responses. Trade also authenticates notifications. |
| `instruction.qr@1` | Trade | Return the precreate QR payload. |
| `instruction.redirect@1` | Trade | Send the payer to the signed page-pay URL. |
| `query.inferred-close@1` | Both | Report an absent lazy trade as closed after the deadline and margin. |
| `callback.route-content@1` | Trade | Read the candidate wire order number from the POST body. |
| `callback.event-payment@1` | Trade | Return a verified payment event, including movements on refund notifications. |

| Credential | Role | Use |
| --- | --- | --- |
| `app_private_key` | Trade | Sign as the trading application. |
| `query_private_key` | Verify | Sign either query as the independently provisioned read-only application. |
| `alipay_public_keys` | Both | Approved public key set for upstream response and notification verification. |

Both `secret_placements` arrays are empty. Private keys are inputs to host crypto by credential name.

| Config key or attribute | Role | Use |
| --- | --- | --- |
| `gateway` | Both | Required base URL for `api`. Page pay also uses it as the redirect base, stripping one trailing slash. |
| `app_id` | Both | Required trade app ID, up to 32 digits. Trade signs with it. Both roles check it when returned. |
| `query_app_id` | Verify | Required read-only request app ID, up to 32 digits. |
| `seller_id` | Both | Required seller identity, up to 32 digits. Compare any returned seller to this value. |
| `cert_mode` | Both | Required boolean selecting certificate serial handling. |
| `app_cert_sn` | Both | Request signer's application serial, up to 128 bytes. Required in certificate mode and omitted in public-key mode. |
| `alipay_root_cert_sn` | Both | Request root serial, up to 1024 bytes, with the same mode constraint. |
| `create_mode` | Trade | Required choice of `page_pay` or `precreate`. |
| `product_name` | Trade | Required UTF-8 payment subject, up to 256 bytes. |
| `unpaid_timeout_seconds` | Both | Required safety margin after `pay_before`, from 3600 through 2592000 seconds. |
| `order.return_url` | Trade | Optional HTTPS attribute, up to 2048 bytes, signed as the page-pay browser return URL. |

## Credentials

| Role | Name | Kind |
| --- | --- | --- |
| Trade | `app_private_key` | `rsa-private` |
| Verify | `query_private_key` | `rsa-private` |
| Both | `alipay_public_keys` | `rsa-public-set` |

## Provenance

The evidence labels follow the simulator README's Alipay comparison table. The mixed signature row is split by evidence type. “Verified” refers to the published text recorded by that comparison or the standard's appendix.

| Evidence | Behaviour and plugin dependency |
| --- | --- |
| verified | Precreate returns the QR and merchant order number before a trade number exists. The QR lasts two hours. Merchant order numbers permit letters, digits and underscores. The manifest's mapped UUIDs fit this alphabet. |
| verified | Website payments are submitted by the browser, so page pay signs an offline instruction. Only waiting trades can be closed. A full refund can produce `TRADE_CLOSED`. Partial and multiple refunds are supported, so a paid trade can have return movements. |
| verified | RSA2 authenticates raw response-node bytes. Certificate responses select the public key by serial. The plugin retains the raw JSON span and pins verification to that key. |
| recalled | Decoded nonempty request fields retain `sign_type`. Notifications and synchronous returns exclude it. Names are sorted by bytes, values stay raw and encoding happens after signing. The plugin implements the request and notification directions. |
| verified | Notifications are POST forms, require the text `success`, and reuse `notify_id` on retries. Verification requires both merchant identities, both order identifiers and the signed total. The manifest admits only callbacks without a URL query. |
| recalled | An SDK may split common parameters into the query and business JSON into the body. Real JSON responses may use `text/html`. This plugin sends a single form body and verifies the signed object independently of response media type. The signed pair and operation determine whether the refusal table applies. System errors and unrecognised pairs give unknown. |
| recalled | Seller mismatch uses `ACQ.INVALID_PARAMETER`, channel refusal uses `ACQ.ACCESS_FORBIDDEN` and duplicate creates distinguish conflicting fields, paid and closed trades. Conflicting context, a completed trade and a closed trade all require a query after precreate. |
| recalled | Refund numbers are unique within a trade, can contain hyphens, and default to the merchant order number when omitted. Reusing a number with a different amount conflicts. Excess cumulative refunds give `ACQ.REFUND_AMT_NOT_EQUAL_TOTAL`. The plugin supplies an explicit mapped refund number and queries it within the original trade. |
| recalled | `fund_change=Y` denotes a newly effective refund. An idempotent repeat can return `N` and the original cumulative fee. For both flags the plugin checks the cumulative fee against the requested refund and order total. An unfamiliar flag leaves the status unknown. The owner confirms a repeat by querying the same refund number. |
| recalled | An unsuccessful or missing refund can produce a success code without refund data. An empty or incomplete record gives `Unknown("malformed")`. A record with both amounts and IDs can report success with an absent status or `REFUND_SUCCESS`. A zero refund or one above the observed total leaves the status unknown. |
| recalled | Payment and each effective refund generate notifications. Refund fields include a cumulative amount and a close time on full refund. Notifications omit certificate serials. The plugin passes `None` for notification verification and preserves refund movements. The documented synchronous return fields and signature apply to browser display. |
| unmeasured | Request timestamps tolerate ±15 minutes. Business and parameter errors are signed. Repeating an unpaid precreate reuses the same QR even after expiry. The plugin timestamps each outgoing request, verifies errors and derives expiry from the original create time. |
| unmeasured | By default a trade appears at scan or payment. An unscanned order cannot be queried or closed and remains payable until the instruction expires. `eager_trade` changes this timing. Repeating an explicit close can still succeed. Lazy expiry protects both query and close. |
| simulator convention | The gateway rejects unknown or duplicate fields, accepts amounts as JSON strings, and controls the effects of `timeout_express` and `query_options`. The plugin signs absolute `time_expire` on both create modes when the owner supplies a deadline. The simulator accepts a future absolute deadline and checks it at whole-second precision. |
| simulator convention | The query app and its separate key are read-only. Registered serials map directly to keys. Query adds the **trade** `app_id` and `seller_id` for identity tests. Browser return links preserve their original query. The plugin checks optional query merchant identities, requires both order identifiers for a trade and requires the refund number for a refund lookup. It signs the full browser return URL. |
| simulator convention | An unsigned 502 represents an upstream proxy. Instruction lifetimes, synthetic buyers, per-order delivery reordering, retry counts, identity and amount overrides, key rotation, refund sequences and other fault controls support local acceptance. The plugin treats a lost or invalid response as uncertain and omits buyer details from results. |
| simulator convention | The account timezone defaults to Asia/Shanghai. This family uses fixed UTC+08:00 for request timestamps, payment times and event times. |
| simulator convention | To distinguish the two meanings of `TRADE_CLOSED`, simulator queries retain payment time or positive paid/received amounts after a full refund. Notifications use `gmt_payment`. Payment time and nonzero buyer or receipt amounts establish payment only. An existing closed trade that omits all three query fields remains unknown. An unscanned trade can close through the signed `ACQ.TRADE_NOT_EXIST` inference. Reversal requires a closed notification with a full cumulative refund. A partial fee supplies movement evidence. A contradictory excess fee supplies none. |

## Required scenarios

The recipes record 35 trade scenarios (76 fixtures) and 13 verification scenarios (13 fixtures). Trade includes all 22 required cases, four additional precreate cases and nine conformance scenarios. Both roles query the same simulator orders and refunds. Apply each switch using `PUT /__test/scenarios/alipay-demo/<wire-order-id>`. “Pay” means POST the QR cashier URL. The recording guide includes the simulator configuration and commands. [Recording guide](record/README.md)

The table gives the dispatch category and includes the code and diagnostic when present.

| Role | Scenario | Recorded category, code and diagnostic | Simulator switch or action |
| --- | --- | --- | --- |
| Trade | `create_payment/success` | completed, pending redirect | Use `create_mode=page_pay`. Set `order.return_url` to `https://x/` followed by 2,038 lowercase `x` bytes (2,048 bytes total). The signed redirect completes with zero exchanges. |
| Trade | `create_payment/precreate_success` | completed, pending QR | Normal precreate with `callback_disabled=true`. |
| Trade | `create_payment/precreate_rejected` | rejected / `acq_access_forbidden` | `create_fault=reject`. |
| Trade | `create_payment/precreate_timeout` | unknown / `transport_response` | `create_fault=disconnect`. |
| Trade | `create_payment/precreate_signature_error` | unknown / `upstream_unknown` (`signature_error`) | `response_invalid_signature=true`. |
| Both | `query_payment/success` | completed, paid | Pay 300 and query with no fault. |
| Both | `query_payment/rejected` | rejected / `isv_invalid_signature` | Set `reject_request_signature=true` after payment. The simulator signs the refusal. |
| Both | `query_payment/timeout` | unknown / `transport_response` | `api_fault=disconnect` on the paid order. |
| Both | `query_payment/signature_error` | unknown / `upstream_unknown` (`signature_error`) | `response_invalid_signature=true` on the paid order. |
| Both | `query_payment/amount_mismatch` | unknown / `amount_mismatch` | `query_amount=301`, input 300. |
| Trade | `close_payment/success` | completed, pending | Precreate with `eager_trade=true`, then close the waiting trade. The clock is before the order deadline. |
| Trade | `close_payment/rejected` | rejected / `acq_trade_status_error` | Pay before close. |
| Trade | `close_payment/timeout` | unknown / `transport_response` | `eager_trade=true` at precreate, then `api_fault=disconnect` at close. |
| Trade | `create_refund/success` | completed, succeeded | Pay 300 and refund 75 with `refund_result=success`. |
| Trade | `create_refund/rejected` | rejected / `acq_seller_balance_not_enough` | `refund_result=failed` on a paid trade. |
| Trade | `create_refund/timeout` | unknown / `transport_response` | `api_fault=disconnect` after payment. |
| Trade | `create_refund/signature_error` | unknown / `upstream_unknown` (`signature_error`) | `response_invalid_signature=true` after payment. |
| Both | `query_refund/success` | completed, succeeded | Pay, refund 75, then set `refund_sequence=["success"]`. |
| Both | `query_refund/rejected` | rejected / `acq_trade_not_exist` | Leave a lazy precreate unscanned. Refund lookup on that unallocated trade returns a signed refusal. |
| Both | `query_refund/timeout` | unknown / `transport_response` | `api_fault=disconnect` on an existing refund's order. |
| Both | `query_refund/signature_error` | unknown / `upstream_unknown` (`signature_error`) | `response_invalid_signature=true` on an existing refund's order. |
| Both | `query_refund/amount_mismatch` | unknown / `amount_mismatch` | Query a real 75-fen refund with input 76 and the original refund ID. |
| Trade | `route_callback/success` | completed, one order subject | Enable `callback_disabled=false`, pay, wait for the form and route it. |
| Trade | `route_callback/malformed` | not_sent / `plugin_error` (`malformed`) | Enable delivery and set `content_missing_order_id=true` before payment. The signed form omits `out_trade_no`. |
| Trade | `verify_callback/success` | completed, one payment event and success acknowledgement | Enable delivery, pay, route the form and verify against the same order. |
| Trade | `verify_callback/signature_error` | rejected / `callback_invalid` (`signature_error`) | Enable delivery with `callback_invalid_signature=true` before payment. Route normally, then verify. |
| Both | `query_payment/wrong_payee` | unknown / `upstream_unknown` (`identity_mismatch`) | Set `identity_mismatch=true` after payment. The signed query increments the last digit of both `app_id` and `seller_id`. |
| Both | `query_payment/closed_with_paid_at` | completed, payment status `unknown`, binding `order-id` | Set `content_closed_with_paid_time=true` after payment. The signed query returns `TRADE_CLOSED` with `send_pay_date` and omits `buyer_pay_amount` and `receipt_amount`. The result retains `paid_at` and has no movements. |
| Trade | `verify_callback/wrong_payee` | rejected / `callback_invalid` (`identity_mismatch`) | Set `callback_disabled=false` and `identity_mismatch=true` before payment. Wait for the signed form, route it by content, then verify against the same order. |
| Trade | `verify_callback/refund_notification` | completed, payment status `unknown`, final charge 300 and refund 75 CNY fen | Set `callback_disabled=false` and `refund_result=success`. Precreate, pay, then wait for, route and verify the payment form. Refund 75 of 300 fen, then wait for, route and verify the refund form on the original path. |
| Trade | `query_refund/after_create_timeout` | completed, refund status `succeeded`, binding `refund-id` | Replace the `create_refund/timeout` order override with `{"callback_disabled":true}` to clear `api_fault=disconnect`. Query its original 75-fen refund ID. |
| Trade | `query_refund/after_create_signature_error` | completed, refund status `succeeded`, binding `refund-id` | Replace the `create_refund/signature_error` order override with `{"callback_disabled":true}` to clear `response_invalid_signature=true`. Query its original 75-fen refund ID. |
| Both | `query_payment/missing_order_id` | unknown / `upstream_unknown` (`malformed`) | Pay, then set `content_query_missing_order_id=true`. Both roles query the same order. The signed response omits `out_trade_no` and retains `trade_no`. |
| Trade | `verify_callback/closed_with_paid_at` | completed, one payment event with status `unknown`, binding `order-id`, observed `paid_at` and no movements | Set `callback_disabled=false` and `content_callback_closed_with_paid_time=true` before payment. The signed `TRADE_CLOSED` form keeps `out_trade_no` and `gmt_payment` and omits refund fields. Wait for it, route by content and verify against the same order. |
| Trade | `query_refund/after_unknown_create` | completed, refund status `succeeded`, binding `refund-id` | Pay 300 fen, then create a 75-fen refund with `api_fault=disconnect`. After the unknown dispatch, clear the fault and query the same order and refund ID. |

### Conformance evidence

Both roles returned `unknown` for signed queries with the wrong payee (`identity_mismatch`) or a missing order ID (`malformed`). Trade rejected the signed wrong-payee callback with `identity_mismatch`. Both the closed query and the closed payment notification completed with payment status `unknown`, the observed `paid_at` and no movements. For `verify_callback/missing_order_id`, content routing refuses the form in `route_callback/malformed`, so conformance treats verification as not applicable.

Trade recorded two distinct verified payment events for one partially refunded order. `query_refund/after_unknown_create` supplies the in-sequence follow-up query for `unknown_dispatch_queries`. The refund create returned `unknown` with `transport_response`, and the next dispatch queried the same refund ID and observed `succeeded`. The two `query_refund/after_create_*` scenarios also confirm their original refunds succeeded.

Offline page pay records the full 2,048-byte `order.return_url`, so the attribute probe reproduces the signed redirect at the declared maximum.

The trade sidecar identifies both read-only query actions on `POST /gateway.do` by their form method declares `seller_id` as the payee of the query response and the notification, and declares the payment statuses each message class can express: queries report pending, paid, closed or unknown, and notifications also reversed. The verify sidecar declares the same two routes, the query statuses and the authority of each verification credential. [Trade declarations](trade/conformance.json) · [Verify declarations](verify/conformance.json)

### Additional protocol coverage

These cases describe other simulator exercises and synthetic protocol tests.

| Operation | Role | Case | Setup and expected observation |
| --- | --- | --- | --- |
| `verify_callback` | Trade | `amount_mismatch` | `callback_amount` differs from the owner's fen amount. The event carries the signed value for the host's check. |
| Online writes and queries | As declared above | Lost response, malformed response, proxy failure | Use `create_fault=disconnect`, `malformed` or `server_error` for precreate. Use the same values on `api_fault` for the four other online methods. Each can fail after the operation took effect. |
| Precreate, then payment query | Trade create, both queries | Lost versus unsent create | Account `next-create` with `create_fault=lost` consumes one new precreate before persistence. Use a fresh TCP connection during `/__test/listener/pause` for a connect failure. Query the original wire ID after each. |
| Payment query and callback | Both queries, trade callback | Identity mismatch | `identity_mismatch=true` replaces the trade app and seller. Also mutate each independently in signed synthetic samples, keeping a valid signature. |
| Online operations and callback | As declared above | Rotation and serial mismatch | Approve both keys in the set and select `signing_key=secondary`. Public-key responses and notifications in either mode use `None`. With `cert_mode=true`, `serial_mismatch=true` on an API response must yield `Unknown("signature_error")` when the named key fails. |
| Payment query and close | Both queries, trade close | Lazy create, expiry and late payment | Use `eager_trade=false` and `query_not_found=true`, then compare the instants immediately before and at deadline plus margin. `eager_trade=true` creates a waiting trade. Set `instruction_ttl_ms` on create and use `late_payment=true` to exercise a later payment. |
| Payment query | Both | State and ordering | Use `query_sequence=["WAIT_BUYER_PAY","TRADE_SUCCESS","TRADE_FINISHED","TRADE_CLOSED","NOT_EXIST","UNKNOWN"]`. Query real unpaid-expired and fully refunded trades to distinguish both closed states. `query_unknown=true` supplies an unknown observation. |
| Payment and refund notifications | Trade | Duplicate, delayed, out-of-order or absent | Set `callback_copies=3` and check stable IDs. With `callback_delay_ms` and `callback_out_of_order=true`, pay then partially and fully refund within the window. Check movements and per-event times. With `callback_disabled=true` recover by query. |
| Refund creation and lookup | Trade create, both queries | Unknown dispatch, success then failure | `refund_result=unknown` records the refund before returning uncertainty. Only query it thereafter. `refund_sequence=["processing","success","failed"]` or `["success","failed"]` yields an empty success node on the failed observation. An empty signed record yields `Unknown("malformed")` without a refund result. |
| Multiple refunds on one trade | Trade create and callback, both queries | Partial then full refund | Use normal `refund_result=success` twice with distinct refund IDs. Check per-refund query amounts, cumulative notification fees and final reversed payment evidence. |
| Both create modes | Trade | Absolute expiry | Use a fractional-second deadline across a local date boundary. Inspect the signed form for the floored UTC+08:00 instant. Repeat with equal and past deadlines (local failure before signing) and no deadline (field omitted, no inferred closure). |
| Online operations | Both as applicable | Refusal classification | Sign each common and method-specific allow-list pair, then send a wrong-method refusal, retry, conflict, system error and malformed subcode. Only allow-listed pairs establish refusal. |
| Payment, refund and callback | Both as applicable | Missing evidence | Remove each required amount and identifier in turn and re-sign. Verify that an existing payment, notification or refund lookup cannot complete with missing evidence. Omit merchant IDs on a payment query and then on a notification. Only the query permits that omission. |
| Create refund | Trade | Cumulative fee boundaries | For both fund-change flags, test a missing fee, values below the request and above the order total, and both inclusive endpoints. A valid fee with a missing or unrecognised flag gives unknown. |
| Payment query and notification | Both as applicable | Closed and contradictory evidence | Test paid time alone, positive receipt alone, and partial, full and excess notification fees. Only the closed full-refund notification reverses. A zero sale, waiting label with payment evidence, or query with an unexpected positive fee stays unknown. |
| Refund query | Both | Inconsistent amounts | A zero refund or a refund above the signed total gives unknown with the observed amounts and no success time. |
| Lazy payment query | Both | Conflicting identity or signed amount | Add a trade number to the signed missing-trade response and expect `inconsistent_trade`. Supply a signed total on an otherwise consistent absence response and verify its exact fen value. |

## Known gaps

**SDK gaps**

SDK gaps: none remaining. The gaps reported during phase one (strict `encoding` codecs, `json::Value` member iteration and typed accessors, `json::quote`, `form::single`/`all`/`set`, `pluginctl build` without fixtures, and verification against an `rsa-public-set` without a key ID) were filled in gateway commit `c9daf15`, and this family uses those SDK and host versions.

**Protocol and validation gaps**

- Real Alipay may leave some errors unsigned. This plugin requires a valid response signature even on a business refusal. A real query can also omit the app and seller identities that the simulator supplies.
- The simulator models certificate selection with registered public keys and serials. Certificate-chain acquisition, validation and serial derivation happen outside the plugin. The account must provide the correct role's application serial.
- Only fixed UTC+08:00 is supported. The simulator can configure other account timezones. The request timestamp tolerance and QR reuse across expiry are unmeasured against the real service. Notifications may be retried with their original timestamp, so verification has no freshness cutoff.
- The plugin derives QR expiry from the two-hour default and the order deadline. The simulator's test-only `instruction_ttl_ms` override is absent from precreate responses. Page pay does not report a server-confirmed expiry.
- The simulator accepts `time_expire` on both create methods and refuses payment after it since upstream-sim `70f052d`. Simulator convention: after the deadline has passed, repeating a precreate with the same `time_expire` returns `isv.invalid-parameter` instead of the original result; the plugin never sends that retry because a past `pay_before` fails with `input_time` before signing. Orders without `pay_before` omit the field and have no inferred expiry.
- A signed missing-trade query normally supplies no amount. Its mandatory ABI money field represents the order amount in this one lazy-create case. Existing trade observations and refund lookups require upstream amounts.
- Payment queries omit cumulative refund evidence. A closed trade with evidence of payment stays unknown until a full-refund notification arrives. A partial refund may leave a trade at `TRADE_SUCCESS`. Use per-refund lookup or the signed cumulative notification fee to observe returns.
- A refund lookup without a record cannot distinguish processing, failure and absence. Real query and notification fields, error mappings, read-only app provisioning and closed-trade evidence need confirmation for targets beyond the simulator. The read-only role signs with its own app ID and validates returned identities against the trading app.
