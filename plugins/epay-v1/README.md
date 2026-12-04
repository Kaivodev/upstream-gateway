# EPay V1 family (`epay_v1`, `epay_v1_verify`)

This family ports the frozen ABI v3 packages `epay_v1` 0.4.1 and `epay_v1_verify` 0.3.1 (`guest/plugins/`) to ABI v4 (`kaivo:upstream@4.0.0-rc.1`, `abi_rc` 1). The protocol code lives in `protocol/`, the trading component in `trade/` and the read-only verification component in `verify/`. Both v4 packages use version 1.0.0, because `code` plus `version` can be registered only once per owner.

This is A159 S7a phase two. The fixtures in `trade/fixtures/` and `verify/fixtures/` are recorded with `pluginctl record` from `record/trade.json` and `record/verify.json`. `ci/check.sh` runs the protocol tests, Clippy, lint, the component builds, packaging, replay, `pluginctl conformance` with each role's `conformance.json` and recipe and, for committed sources, reproducible verification. See `record/README.md` for how to record again.

## Provenance labels

Each behaviour below carries one label.

| Label | Meaning |
| --- | --- |
| `verified` | Checked against the upstream's official text. |
| `recalled` | Written from memory of public EPay V1 documentation. Not checked. |
| `backend` | Taken from Kaivo's own EPay V1 merchant implementation: backend `internal/module/payment/transport/http/epay` and IAM `internal/identity/epay_crypto.go` and `notification_signing.go`. |
| `simulator convention` | Defined by upstream-sim's `epay-v1` style. A real upstream may differ. |
| `unmeasured` | Not observed on any real upstream. |

EPay V1 has no single official specification. Many sites run compatible clones. No behaviour here is labelled `verified`. Where the UG-7 live test against the test upstream on 2026-11-26 observed a behaviour, the text says so. That observation is not a check of official text, so the label stays as given.

## Protocol summary

| Topic | Rule | Label |
| --- | --- | --- |
| Endpoint | One endpoint `api`. Its base URL is channel config `gateway`. Its host must be listed in the manifest `hosts`. Requests are endpoint-relative: `POST /mapi.php` creates, `GET /api.php?act=order` queries. | `recalled` |
| Request signature | Decode the fields, drop `sign`, `sign_type` and empty values, sort by name bytes, join raw `name=value` pairs with `&`, append the merchant key directly (no separator) and take lowercase hexadecimal MD5. `sign_type=MD5`. Values are not percent-encoded inside the signed string. | `backend` |
| Query authentication | The merchant key itself travels as query field `key`. The host expands the placeholder only for transport. | `recalled` |
| Order numbers | `out_trade_no` is the wire ID. The family declares no `identifiers`, so the host's default identity mapping applies: the platform order ID, 1–100 ASCII letters, digits, `-` or `_`. `trade_no` is the upstream order number. | `recalled` |
| Amount and currency | CNY only (`currencies: {"CNY": 2}`). Requests send yuan with exactly two decimals. Responses and notifications may carry one or two decimals, without sign, exponent or leading zeroes. The plugin converts them to integer fen and the host compares them with the order. | `recalled` |
| Response format | JSON object with an integer or decimal-string `code`. `code` 1 is success, other values are refusals with `msg`. Responses may start with a UTF-8 BOM and use PHP escapes such as `\/`. | `recalled` |
| Times | `addtime` and `endtime` are Asia/Shanghai civil times `YYYY-MM-DD HH:MM:SS` (UTC+08:00, no daylight saving time since 1991). | `recalled` |
| Notification | Bodyless GET to the `notify_url` given at creation, with `pid`, `trade_no`, `out_trade_no`, `type`, `name`, `money`, `trade_status`, `param`, `sign`, `sign_type` in the query. Only `TRADE_SUCCESS` is a payment. The receiver answers `success`. | `backend` |

## Manifest

### Operations and capabilities

| Item | Role | Purpose |
| --- | --- | --- |
| `create_payment` | trade | mapi purchase that returns a payment URL or QR content. |
| `query_payment` | trade, verify | `act=order` query. |
| `callback` | trade | Route and verify the payment notification. |
| `http.secret-query@1` | trade, verify | Place the merchant key in query field `key`. |
| `crypto.digest@1` | trade | MD5 request signature and notification check. |
| `callback.route-content@1` | trade | Find the order from the notification query. |
| `callback.event-payment@1` | trade | The notification yields one payment event. |
| `instruction.redirect@1` | trade | `payurl` becomes a redirect instruction. |
| `instruction.qr@1` | trade | `qrcode` becomes a QR instruction. |
| `query.inferred-close@1` | trade, verify | Report `closed` with `timeout_inferred_close` for an order left unpaid past its threshold (A140). |

The family does not declare `close_payment`, `create_refund` or `query_refund`. EPay V1 has no close interface. Its `act=refund` has no refund query, so the standard (section 4.0) forbids `create_refund`. Refunds stay manual (A139). The family does not declare `create.offline@1`: the v3 package never created payments through `submit.php`, the owner has not enabled offline creation and A136 ② is not met (control decision 2026-12-03). Enabling it later needs its own change, reviewed by the owner and control.

### Credentials and placements

| Credential | Kind | Roles | Use |
| --- | --- | --- | --- |
| `merchant_key` | `shared` | trade, verify | MD5 signature of mapi requests and notifications (trade); query field `key` (both). |

Both roles declare one placement: `{"in": "query", "name": "key", "credential": "merchant_key"}`. EPay V1 issues no read-only key, so the verification instance seals the same merchant key as the trading instance, as approved per upstream under A136 ③. The verification component places it only in `act=order` queries. The same key can also authorize `act=refund` at the upstream, so approvers must treat the verification credential as a money-moving key. The credential name and kind match v3, so channels need not re-enter them.

### Configuration

| Key | Type | Roles | Use |
| --- | --- | --- | --- |
| `gateway` | `base_url`, required | trade, verify | Base URL of endpoint `api`. |
| `pid` | `digits`, required, at most 32 | trade, verify | Merchant ID. The plugin also rejects a leading zero, as v3 did. |
| `unpaid_timeout_seconds` | `integer`, required, 1–2592000 | trade, verify | Threshold for the inferred close (A140, A161 ①). |
| `product_name` | `string`, required, at most 127 bytes | trade | mapi `name`. The plugin also rejects an empty value. |

### Attributes

| Attribute | Type | Use |
| --- | --- | --- |
| `buyer.ip` | `ip`, required, privacy `buyer` | mapi `clientip`. |
| `buyer.device` | `enum` of `alipay`, `mobile`, `pc`, `qq` and `wechat`, optional, privacy `buyer` | mapi `device`. These are the values the upstream accepts; it defaults to `pc` when absent. `simulator convention` (upstream-sim README, `/mapi.php` fields), as for EPay V2. The plugin also keeps the v3 check (1–32 of `a-z`, `0-9`, `_`). |

### Callback

GET only, no body (`body: "none"`), query allowed, no forwarded headers, content routing, `payment` events, one acknowledgement `ok`: HTTP 200, `text/plain`, `success`.

## Behaviour

### create_payment

- Accepts methods `alipay` and `wxpay`. Requires a callback URL without `?` or `#`, because EPay signs only its own notification fields. `recalled`
- Sends `pid`, `type`, `out_trade_no`, `notify_url`, `name`, `money`, `clientip` and, when present, `device` as a signed form. `recalled` (field names), `backend` (signature)
- `code` 1 with a nonempty `trade_no` and exactly one nonempty `payurl` or `qrcode` gives a pending payment with that instruction and upstream ID. A response carrying only `urlscheme` is unknown (`urlscheme_unsupported`). Other combinations are unknown (`response_instruction`). `recalled`
- The mapi response carries no amount, so the result echoes the order amount (A163 ②). It does not echo `out_trade_no`, so the binding is `reference`. `simulator convention`; creation and a returned `trade_no` were also observed on the live test upstream.
- `code` other than 1 is a rejection `epay_code_<code>`. HTTP status other than 200 is unknown (`http_status`). An unreadable body is unknown (`response_json`). `recalled`

### query_payment

- `code` 1 requires a nonempty `trade_no`, `out_trade_no` equal to the wire ID and `pid` equal to the configuration (as a JSON integer, or a string that matches after leading zeroes). Otherwise the result is unknown (`response_identity`). If the order already has an upstream ID, `trade_no` must equal it. `recalled`
- `status` 1 is paid, with `endtime` as the paid time when present. `status` 0 is pending and needs a valid `addtime`; without one the result is unknown (`response_time`), because the inferred close below counts from it. Other values are unknown (`response_status`). `recalled`; an unpaid order was observed twice on the live test upstream.
- `status` 1 with `endtime` missing, null or empty is still paid, with no paid time. `status` 0 with a nonempty `endtime` is still pending, and the time is ignored. Both match v3. `recalled`
- After a refund the upstream still reports `status` 1. The plugin reports paid. `simulator convention`
- `code` -1 with the exact decoded message `订单号不存在` is the standard rejection `not_found` (A144 ②). Other refusals are `epay_code_<code>`. `simulator convention` for the message text; it was not observed live.
- Inferred close (A140): `status` 0 becomes `closed` with code `timeout_inferred_close` only when `addtime` is at most 300 seconds ahead of now, `now >= addtime + unpaid_timeout_seconds`, and the owner supplied `pay_before` with `now >= pay_before + unpaid_timeout_seconds`. Otherwise the order stays pending. EPay never reports a closure. `unmeasured`

### Notification (callback)

- `route` accepts a GET without body whose query parses strictly with single values. It returns one order subject whose wire ID is `out_trade_no`. `backend`
- `verify` requires every signed field, `sign_type=MD5`, a 32-digit lowercase hexadecimal signature that matches in constant time, the configured `pid`, `trade_status=TRADE_SUCCESS`, method `alipay` or `wxpay`, and a valid amount. The signed string covers every received field, including unknown ones. `backend`
- `out_trade_no` must equal the order's wire ID and the routed subject. If the order already has an upstream ID, `trade_no` must equal it. The event ID is `trade_no`. The payment is paid with binding `order-id` and no paid time. The amount comes from the notification and the host compares it with the order. `backend`
- The upstream retries until it receives `success`. `recalled`

### JSON reading

EPay responses are read pair by pair with the tolerant rules of v3. Members other than the ones the operation needs may hold any JSON value, including floats, `1e999` and containers of any depth. A repeated member that the operation reads makes the response unknown (`response_json`), except that a repeated `msg` counts as absent. Other members may repeat. The SDK's strict JSON reader rejects floats and duplicate keys, so the family keeps its own reader (standard 4.3: upstream quirks stay in the plugin). A differential test against the v3 functions (outside the repository) found no difference on the 96 distinct v3 test bodies, 250,000 generated bodies and nesting depths up to 100,000, before repeated members became unknown (A159 S4b conformance). `recalled`

## Simulator conventions still to confirm with a real upstream

From the `epay-v1` section of the upstream-sim README:

- The simulator rejects undefined parameters and limits merchant order numbers to ASCII as above. A repeated merchant order number has three selectable modes and is reused by default when the normalized business fields match. `simulator convention`
- Unpaid orders report `endtime`, `api_trade_no` and `buyer` as JSON null. The plugin accepts null and empty strings. `simulator convention`
- The simulated channel refunds only in full and keeps the paid fact, so a query still reports `status` 1. `simulator convention`
- `urlscheme` is an unopenable test instruction. The plugin treats it as unknown. `simulator convention`
- `act=query`, `settle` and `orders` are not implemented and return 404. The plugin does not use them. `simulator convention`

Other open points from UG-7: the upstream's order lifetime (which sets `unpaid_timeout_seconds` per channel), its notification retry policy and the exact `订单号不存在` text. Payment arrival, notifications and the inferred close have not been observed on a real upstream.

## Recorded scenarios

The recipes drive a loopback upstream-sim in its test environment with record mode on. Each recipe first resets the simulator, enables record mode and freezes its clock at 2026-12-01T08:00:00Z (16:00 in Asia/Shanghai). Record mode removes the `Date` header and derives `trade_no` suffixes and cashier tokens from the account and order, and takes the time part of `trade_no`, `addtime` and `endtime` from the frozen clock, so the responses are byte-for-byte stable. Queries use paid orders restored with `PUT /__test/orders/epay-demo/{order}`; that is test setup, not protocol behaviour. `simulator convention`

The manifest lists only `niuniuapi.qihongmy.cn`, so the recipes use `https://niuniuapi.qihongmy.cn` as the logical gateway and the fixtures carry that host. The recorder never resolves it: every connection goes to the pinned loopback simulator. Nothing contacts the real site.

Every create carries both declared buyer attributes with the recorder's synthetic values: `buyer.ip` 127.0.0.2 and `buyer.device` `alipay`, the first enum value. The conformance attribute probes need each attribute in the baseline request.

| Operation | Scenario | Simulator switch or setup | Recorded outcome |
| --- | --- | --- | --- |
| `create_payment` | `success` | None | completed: pending, redirect instruction from `payurl`, binding `reference`, order amount echoed |
| `create_payment` | `rejected` | `create_fault=reject` | rejected `epay_code_-1` (`通道拒绝下单`) |
| `create_payment` | `timeout` | `create_fault=disconnect` | unknown `transport_response`, one request, no response |
| `create_payment` | `signature_error` | `reject_request_signature` | rejected `epay_code_-1` (`签名校验失败`) |
| `query_payment` (both roles) | `success` | Restored paid order | completed: paid, `paid_at` from `endtime` |
| `query_payment` (both roles) | `rejected` | Unknown order | rejected `not_found` (`订单号不存在`) |
| `query_payment` (both roles) | `timeout` | Restored order, `api_fault=disconnect` | unknown `transport_response` |
| `query_payment` (both roles) | `signature_error` | Restored order, `reject_request_signature` | rejected `epay_code_-1` (`商户密钥错误`) |
| `query_payment` (both roles) | `amount_mismatch` | Restored order of 1.00 queried as 2.00 | unknown `amount_mismatch` (host) |
| `query_payment` (both roles) | `unpaid_closed` (additional) | Restored order created two hours earlier, `query_sequence=["pending"]`, `pay_before` plus the 3600-second threshold passed | completed: closed with `timeout_inferred_close` |
| `route_callback` | `success` | Cashier payment notification (GET) | completed: one order subject |
| `route_callback` | `malformed` | `content_missing_order_id` | not_sent `plugin_error` (`route_query`) |
| `verify_callback` | `success` | Cashier payment notification | completed: paid event with `trade_no` as event ID, ack `success` |
| `verify_callback` | `signature_error` | `callback_invalid_signature` | rejected `callback_invalid` (`callback_signature`) |
| `verify_callback` | `wrong_payee` (additional) | `content_payee_mismatch` (`pid=0`), correctly signed | rejected `callback_invalid` (`callback_identity`) |
| `verify_callback` | `amount_mismatch` (additional) | `callback_amount=99` | not_sent `amount_mismatch` (host) |

The recorder treats its own read deadline as a failure, not as a timeout fixture, so the timeouts are dispatched requests whose connection the simulator closes without a response. The EPay V1 notification has no time field, so the "closed with a payment time" content control does not exist for this family. Not recorded: duplicate notifications (`callback_copies`), delayed notifications and malformed responses (`api_fault=malformed`). The protocol tests cover those paths.

The trade sidecar declares one payment event per order (`events.per_order: 1`): only `TRADE_SUCCESS` is a payment, and the simulator's EPay V1 style refuses `callback_out_of_order`. The verification sidecar declares the `act=order` query route and records the merchant key as money-moving, with the exception that no read-only key exists. Both sidecars declare that the query reports only `pending` and `paid` (`query.statuses`), so `query_payment/closed_with_paid_at` does not apply, and classify the query's `endtime` as `paid_time` and `status` as `native_status` for the mutation checks. The trade sidecar also declares that the notification reports only `paid` (`callback.statuses`) and names its `pid` as the payee field of `verify_callback/wrong_payee`. [Trade declarations](trade/conformance.json) · [Verify declarations](verify/conformance.json)

## Differences from v3

- The inferred close also needs the owner's `pay_before`. The v4 host refuses `timeout_inferred_close` before `pay_before + unpaid_timeout_seconds`, or without `pay_before`, and the refusal would fail the whole query (standard 4.8, A161 ①). In v3 the threshold counted from `addtime` alone. The standard counts it from the payment deadline, so the configured value should shrink by the instruction lifetime for the same total wait. If payment does not send `pay_before` for EPay orders, they stay pending until the owner closes them another way.
- Requests and comparisons use the host's wire ID. Results use the platform order ID.
- Results carry a binding: `reference` for creation, `order-id` for queries and notifications.
- The owner's upstream ID is compared with `trade_no` in queries and notifications.
- The endpoint base URL is validated by the host from the `base_url` configuration type, not by the plugin.
- `bank_mode` and `instruction` inputs no longer exist. The method list stays `alipay` and `wxpay`.
- A repeated member that the operation reads, other than `msg`, makes a creation or query response unknown (`response_json`). v3 kept the last value.
- `status` 0 without a valid `addtime` is unknown (`response_time`). v3 reported it as pending and never inferred a close.
- `buyer.device` is an enum of the five values the upstream accepts: `alipay`, `mobile`, `pc`, `qq` and `wechat`. v3 accepted and sent any 1–32 characters of `a-z`, `0-9` and `_`, which the upstream would refuse. The v4 host now refuses any other value before dispatch.

## Known gaps

- The manifest `hosts` lists only `niuniuapi.qihongmy.cn`. Local and dev simulators use the gateway's `development_hosts`. Until the user approves moving hosts into channel configuration (item ③ in section 九 of the standard), each new EPay V1 site needs a manifest change and a new version.
- Callback fixtures carry the recorder's loopback `notify_url`, including its port, in the create request. Replay uses the recorded bytes, so this does not affect results.

## SDK gaps

None open. SDK commit `c9daf15` filled the gaps reported on 2026-12-03, and `pluginctl build` now accepts a role without fixtures. The protocol uses `form::{set, single}`.

The tolerant EPay JSON reader is a protocol quirk, not an SDK gap. It stays in `protocol/src/response.rs`, as agreed with the SDK owner.
