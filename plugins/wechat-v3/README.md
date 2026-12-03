Draft: no fixtures, not registrable

## Protocol summary

The trade package implements WeChat Pay v3 Native QR sales in CNY. The verification package reads the same transaction and refund reports using a separately provisioned query credential. Payment and reconciliation own settlement decisions.

| Operation | Method and request target | Interpretation |
| --- | --- | --- |
| Create payment | `POST /v3/pay/transactions/native` | Send the application, merchant, description, wire order number, required callback URL and amount. The URL must have no query or fragment. An HTTPS gateway requires an HTTPS callback. An HTTP development gateway accepts HTTP or HTTPS. Include `time_expire` when the order has a deadline. A signed 200 with `code_url` yields a pending QR instruction. The QR expires at the earlier of creation plus two hours and the payment deadline, when that time is still in the host's permitted window. |
| Query payment | `GET /v3/pay/transactions/out-trade-no/{out_trade_no}?mchid={mchid}` | `SUCCESS` is paid and `REFUND` indicates a prior payment. Both require a transaction ID. `NOTPAY` and `USERPAYING` are pending. `CLOSED` is an unpaid closure. A success time on any of these three unpaid states makes the status unknown. `REFUND`, `PAYERROR`, `REVOKED` and unrecognized states are unknown. |
| Close payment | `POST /v3/pay/transactions/out-trade-no/{out_trade_no}/close` | Send the merchant ID. A signed, empty 204 confirms closure. Signed 400 `ORDERPAID` rejects close and leaves a create outcome unknown. |
| Create refund | `POST /v3/refund/domestic/refunds` | Send both merchant numbers, the original total and requested refund amount. Include the reason when supplied. Query the refund for its subsequent outcome. |
| Query refund | `GET /v3/refund/domestic/refunds/{out_refund_no}` | Both refund operations require the merchant order and refund numbers, WeChat transaction ID and WeChat refund ID. Map `SUCCESS` to succeeded, `PROCESSING` to pending, `CLOSED` to failed and `ABNORMAL` or unfamiliar states to unknown. A success time on a non-success state or a refund above its reported order total makes the status unknown. A refused query describes the lookup. |
| Payment notification | `POST` to the order's callback URL | Verify the `TRANSACTION.SUCCESS` envelope, decrypt its transaction and check the identities, including the transaction ID. Report paid only for decrypted `SUCCESS` with a valid success time. A conflicting state or absent success time yields one unknown payment event with the envelope ID. The `ok` acknowledgement is an empty 204. |

Each API request uses endpoint `api`. The plugin signs `METHOD\nREQUEST_TARGET\nTIMESTAMP\nNONCE\nBODY\n` with RSA PKCS#1 v1.5 and SHA-256. Each `\n` is one LF byte. The request target includes the escaped path and the raw query exactly as sent. The body is the transmitted JSON, or zero bytes for GET. The clock supplies decimal Unix seconds and 16 random bytes supply 32 uppercase hexadecimal characters. The standard Base64 signature goes in the `signature` parameter of the `WECHATPAY2-SHA256-RSA2048` Authorization header alongside `mchid`, `nonce_str`, `timestamp` and `serial_no`. All requests send `Accept: application/json` and `User-Agent: kaivo-upstream-gateway`. Requests with bodies also set the JSON content type.

Responses and notifications sign `TIMESTAMP\nNONCE\nBODY\n` over the original bytes. The public key ID comes from `Wechatpay-Serial`. Each required signing header must occur once, and the optional signature type must match the scheme. API responses have a 300-second clock window. Notifications retain their original signature headers across retries. The plugin opens the Base64-decoded ciphertext and tag with the APIv3 key, the resource's 12 ASCII nonce bytes and the exact AAD bytes `transaction`.

The host strips hyphens from the platform order UUID for `out_trade_no` (alphanumeric, at most 32 characters). It passes the platform refund number through for `out_refund_no` (token, at most 64 characters). Results retain platform IDs. Queries check the merchant numbers returned by the upstream. Native create and close report order binding subject to the host's independent check for the wire ID in response evidence.

Wire amounts are non-negative JSON integers in fen, up to the signed 64-bit maximum. A CNY unit contains 100 fen. Payment queries and verified callbacks require upstream `amount.total` and `amount.currency`. Both refund operations also require `amount.refund`. A missing or invalid field yields `malformed`. Complete upstream amounts and currencies reach the host for comparison. Only a Native create that omits the entire `amount` field and an empty 204 close use the input amount. A partial amount on create is malformed. `payer_total` can reflect discounts. Business timestamps use RFC 3339 offsets and become UTC seconds and nanoseconds. Outgoing `time_expire` uses UTC+08:00 at whole-second precision. An absent settlement time stays absent.

### Authenticated refusal codes

A rejection requires the exact operation, HTTP status and business code below. The common pairs apply to all five API operations. A query rejection describes the lookup only.

| Operation | HTTP status and business code |
| --- | --- |
| All | 400 `PARAM_ERROR`, 401 `SIGN_ERROR`, 403 `NO_AUTH`, 429 `FREQUENCY_LIMITED` |
| Create payment | 400 `APPID_MCHID_NOT_MATCH` |
| Close payment | 400 `ORDERPAID`, 404 `ORDER_NOT_EXIST` |
| Create refund | 403 `NOT_ENOUGH`, 404 `RESOURCE_NOT_EXISTS` |
| Query payment | 404 `ORDER_NOT_EXIST` maps to the host's `not_found` |
| Query refund | 404 `RESOURCE_NOT_EXISTS` |

Unsigned errors, system errors, unlisted pairs, 202, 408, 409 and 5xx yield unknown. A signed refund `INVALID_REQUEST` yields `Unknown("invalid_request")` for both an unpaid order and conflicting reuse of an existing refund number. Query that number to resolve the outcome.

## Manifest

Both packages target ABI 4 RC 1, version 0.1.0, resource class `standard`, and currency map `{"CNY":2}`. Trade declares method `wxpay` and instruction `qr`. Verification declares both query operations. Both packages use the configured endpoint with the public hosts `api.mch.weixin.qq.com` and `api2.mch.weixin.qq.com`.

| Capability | Role | Use |
| --- | --- | --- |
| `create.late-upstream-id@1` | Both | Native create and an unpaid `NOTPAY` query can lack `transaction_id`. Verify needs this capability because the host returns `output_identity` for a pending result with response evidence and no upstream ID. |
| `crypto.rsa-sign@1` | Both | Sign each request with the role's private key. |
| `crypto.rsa-verify@1` | Both | Verify every protocol response. Trade also verifies notification envelopes. |
| `crypto.aead-open@1` | Trade | Decrypt authenticated transaction resources. |
| `instruction.qr@1` | Trade | Return the Native code URL to the payer. |
| `callback.route-url@1` | Trade | Accept the host's URL-routed order binding. The outbound notification URL uses a plain path. |
| `callback.event-payment@1` | Trade | Deliver verified payment events to the owner. |

| Config key | Role | Use |
| --- | --- | --- |
| `gateway` | Both | Required API base URL. Use an origin, optionally ending in a slash, so the host sends the signed request target unchanged. The host controls development HTTP and host admission. |
| `mchid` | Both | Required merchant identity for signing, requests and identity checks, up to 32 decimal digits. |
| `appid` | Both | Required application identity for Native create and transaction checks, up to 64 bytes. |
| `merchant_serial_no` | Trade | Required serial identifying the trade signer in Authorization, up to 64 bytes. |
| `query_serial_no` | Verify | Required serial identifying the independent query signer in Authorization, up to 64 bytes. |
| `product_name` | Trade | Required Native description, up to 127 UTF-8 bytes. |

Both roles have empty attribute and secret placement declarations. Authorization carries a computed signature. The trade callback accepts JSON and forwards the five declared Wechatpay signing headers. The inbound manifest permits a raw query for routing. Verification binds the decrypted identities to the routed order. The outbound `notify_url` validation runs before signing.

| Name | Kind | Role | Use |
| --- | --- | --- | --- |
| `merchant_private_key` | `rsa-private` | Trade | Sign trade requests. |
| `query_private_key` | `rsa-private` | Verify | Sign read-only transaction and refund queries. |
| `wechatpay_public_keys` | `rsa-public-set` | Both | Verify messages using the advertised platform serial. |
| `api_v3_key` | `shared` | Trade | Open AES-256-GCM notification resources. |

## Credentials

| Role | Credential names and kinds |
| --- | --- |
| Trade | `merchant_private_key` (rsa-private), `wechatpay_public_keys` (rsa-public-set), `api_v3_key` (shared) |
| Verify | `query_private_key` (rsa-private), `wechatpay_public_keys` (rsa-public-set) |

## Provenance

Evidence comes from the upstream plugin standard, WeChat merchant documentation and the simulator README. Phase one uses synthetic native tests.

| Evidence | Behavior and dependency |
| --- | --- |
| verified | Native create permits lookup by merchant order number before payment. The transaction ID arrives on payment. Both packages can report pending with an absent ID. |
| verified | A Native QR code lasts two hours and can be requested again after expiry. The order can live up to seven days. The plugin bounds its instruction lifetime and sends the order's payment deadline when available. |
| verified | The merchant order number accepts 6–32 upstream characters. Stripping hyphens maps the 36-character platform UUID into this space. |
| verified | Successful close returns an empty 204. The close parser checks status and body. |
| verified | Partial refunds are supported, with up to 50 refunds per order. Requests distinguish the order total, individual refund amount and refund number. The upstream enforces its limits. |
| verified | Authorization signs the method, original RequestURI, timestamp, nonce and exact body, including the final LF. The plugin signs the same target it places in the request. |
| verified | Responses and notifications sign timestamp, nonce and raw body. The platform serial selects the verification key, including during rotation. Parsing follows authentication. |
| verified | AES-256-GCM protects the notification resource with the APIv3 key, nonce and associated data. The merchant order number is inside the ciphertext, so verification compares the decrypted number with the routed order. |
| verified | A transaction can enter `REFUND` after payment. A transaction report alone gives no cumulative final refund amount. The plugin reports unknown and preserves any transaction ID and payment time. |
| verified | Any 2xx acknowledges a notification. The declared acknowledgement uses 204 with an empty body. |
| verified | Transactions report `amount.total` separately from the buyer's discounted total. The plugin requires the original total and currency for queries and callbacks. Refunds require the original total, individual refund and currency. A refund larger than the reported total retains both figures with unknown status. Only QR-only create and empty close use the order amount. Business timestamps carry an RFC 3339 offset. |
| recalled | The timestamp tolerance is ±300 seconds. The plugin applies this to synchronous responses. |
| simulator convention | The same refund `INVALID_REQUEST` covers unpaid orders and conflicting retries. The refusal table gives the exact signed pairs accepted by each operation. Unlisted pairs leave dispatch unknown. |
| verified | An `ABNORMAL` refund can still complete after manual handling. Both refund operations return unknown for it and failed for an otherwise consistent `CLOSED`. [Refund query](https://pay.wechatpay.cn/doc/v3/merchant/4012791884) |
| verified | Both refund reports carry `transaction_id`, `refund_id`, `out_trade_no` and `out_refund_no`. The two merchant numbers and any known WeChat IDs must match. A signed lookup error carrying a conflicting refund ID is unknown. [Refund application](https://pay.wechatpay.cn/doc/v3/merchant/4012791883) and [refund query](https://pay.wechatpay.cn/doc/v3/merchant/4012791884) |
| verified | The transaction ID is returned after payment. A query must return an already known ID. The plugin retains an observed payment time and reports unknown when an unpaid state contradicts it. For refunds a success time on a non-success state also yields unknown. [Payment query](https://pay.wechatpay.cn/doc/v3/merchant/4012791880) and [refund query](https://pay.wechatpay.cn/doc/v3/merchant/4012791884) |
| verified | The Native payment-success notification supplies a transaction ID, state and success time. The plugin requires agreement between the signed event type and decrypted evidence before reporting paid. Other event types return `unsupported_event`. [Payment notification](https://pay.wechatpay.cn/doc/v3/merchant/4012791882) |
| verified | WeChat requires a notification path without query parameters. The plugin rejects a literal `?` or `#` before signing and permits HTTP notifications only with an HTTP development gateway. [Native integration notes](https://pay.wechatpay.cn/doc/v3/merchant/4054257695) |
| recalled | The merchant client should supply a User-Agent. Every request uses `kaivo-upstream-gateway`. |
| unmeasured | The simulator defaults the order lifetime to seven days. After unpaid expiry the default query state is `NOTPAY`, optionally `CLOSED`. A repeated explicit close succeeds. The plugin follows the signed observation at each step. |
| unmeasured | Parameter errors, business errors and empty 204 responses carry signatures in the simulator. The plugin verifies each before trusting it. |
| simulator convention | The query serial is read-only. WeChat routes need a configured WeChat account. If merchant lookup fails, the first such account signs the error. Local notification URLs may use HTTP. Unknown request fields are rejected. A refund specifying both transaction locators must identify the same trade. The plugin uses the role's serial, submits only the required fields and locates refunds by merchant order number. |
| simulator convention | The order deadline is fixed at creation and each token's deadline at issue. Replaced tokens return 404. Refund numbers are unique per account and retries compare all supplied business fields. The simulator reports `AVAILABLE` even when accepting a funds account. Accepted refund counts and amounts continue to consume limits and simulated report states can change repeatedly. The plugin reuses the host's identifiers and reports the current signed observation. |
| simulator convention | The first refund response reports `PROCESSING` on acceptance. Only state changes generate notifications. A forced return to processing emits the extension `REFUND.PROCESSING`. The protocol also has `REFUND.CLOSED`, which the simulator's transitions cannot generate. Omitting the refund notification URL suppresses delivery. The plugin obtains outcomes by refund query. |
| simulator convention | The proxy 502 is unsigned. Fault controls cover amounts, identities, secondary keys, serial mismatches, damaged signatures, flipped ciphertext, out-of-order delivery and retries. These drive the planned negative cases. |
| simulator convention | Duplicate deliveries and retries retain the same event ID, envelope and signing headers. The plugin permits old signed notifications and gives the owner the stable event ID. |

## Required scenarios

**phase two: fixtures pending**

The table lists the required replay category for each operation and role (standard §4.13 item 10), followed by the lifecycle and boundary cases (§4.15 item 5). A normal operation uses the simulator's default scenario. Order-level scenario settings override account settings as a whole. Changing a sequence resets its cursor.

| Role | Operation | Required category and simulator control |
| --- | --- | --- |
| Trade | `create_payment` | **success** ordinary Native create. **rejected** `create_fault=reject` (403 `NO_AUTH`). **timeout** `create_fault=timeout` with `fault_delay_ms` above the transport deadline. **signature_error** `response_invalid_signature=true`. Create normally returns only the QR. |
| Trade, verify (each) | `query_payment` | **success** pay the Native order or use `query_sequence=["SUCCESS"]`. **rejected** `query_not_found=true` (404 `ORDER_NOT_EXIST`). **timeout** `api_fault=timeout`. **signature_error** `response_invalid_signature=true`. **amount_mismatch** set `query_amount` to a different fen total. |
| Trade | `close_payment` | **success** close an unpaid order (signed 204). **rejected** pay first, then close (400 `ORDERPAID`), or close a missing wire order. **timeout** `api_fault=timeout`. |
| Trade | `create_refund` | **success** refund a paid order (first response `PROCESSING`). **rejected** use a missing order (404 `RESOURCE_NOT_EXISTS`) or insufficient funds (403 `NOT_ENOUGH`). **unknown** use an unpaid order or reuse an existing refund number with conflicting fields (400 `INVALID_REQUEST`). **timeout** `api_fault=timeout`. **signature_error** `response_invalid_signature=true`. |
| Trade, verify (each) | `query_refund` | **success** query an accepted refund with `refund_result=success`. **rejected** query an absent refund number (404 `RESOURCE_NOT_EXISTS`). **timeout** `api_fault=timeout`. **signature_error** `response_invalid_signature=true`. **amount_mismatch** query an existing refund with a different owner expectation. The simulator has no refund-query amount switch. |
| Trade | Callback verify | **success** pay an order with its callback URL and accept its signed, encrypted POST. **signature_error** `callback_invalid_signature=true`. **amount_mismatch** set `callback_amount` to a different fen total. The host routes by URL and skips the content-routing operation. |

| Additional case | Simulator control and expected observation |
| --- | --- |
| Timeout and disconnect after dispatch | For create use `create_fault=timeout` or `disconnect`. For query, close and both refund operations use `api_fault=timeout` or `disconnect`. A lost response leaves an uncertain dispatch. Query the original number. |
| Create lost before the simulator records it | The account's one-shot `next-create` control accepts `create_fault=lost`. A subsequent query of the fresh order can return `not_found`. A listener pause with a new connection separately exercises a pre-dispatch refusal. |
| Signed truncation and unsigned proxy failure | `create_fault=malformed` or `api_fault=malformed` returns truncated signed JSON. The corresponding `server_error` fault returns unsigned 502. Both are unknown. |
| Uncertain business outcome | `query_unknown=true` yields signed 500 `SYSTEM_ERROR`. `refund_result=unknown` records the refund and returns 500. The owner queries the same refund number after an uncertain create. |
| Payment state changes and late payment | `query_sequence` covers NOTPAY, USERPAYING, SUCCESS, REFUND, PAYERROR, REVOKED and CLOSED. Use `order_ttl_ms`, `instruction_ttl_ms` and `expired_state` for unpaid expiry, then `late_payment=true` for a subsequent payment. Expiry alone supplies no close evidence. |
| Identity and binding | `identity_mismatch=true` changes signed transaction query and notification identities. Independent field changes and wrong merchant order/refund numbers require a synthetic signed mutation or a mismatched owner input. |
| Serial selection and key rotation | `signing_key=secondary` should verify for API responses and notifications with the secondary ID present in the public set. `serial_mismatch=true` should fail verification in either role's query and on trade callbacks. |
| Notification decryption | `callback_invalid_ciphertext=true` changes ciphertext before envelope signing. Verification reaches authenticated open and returns `decrypt_error`. |
| Duplicate and out-of-order events | `callback_copies=2` repeats the event ID. `callback_delay_ms` with `callback_out_of_order=true` reverses payment/refund events collected for the order. This package supplies only a payment URL, so observing two different event kinds on the wire requires a separate simulator refund receiver. |
| Refund success then abnormal | `refund_sequence=["success","success","failed"]` makes successive queries observe succeeded and then unknown. Initial settlement consumes the first entry while the create response still reports PROCESSING. `refund_result=failed` yields ABNORMAL after acceptance. Record both observations and the unchanged refund number. |
| Incomplete upstream amounts | In a synthetic signed query, decrypted callback or either refund response, omit the amount object, total, currency or applicable refund amount one at a time. Expect `malformed`. An unexpected partial amount on create also yields `malformed`. |
| Callback URL before dispatch | Try a bare query or fragment delimiter, a query parameter and an HTTP callback on an HTTPS gateway. Each yields `Failed("callback_url_invalid")` before signing. A plain HTTP callback works with an HTTP development gateway. |
| Refusal boundaries | Use synthetic signed errors to vary the HTTP status for every listed code. A wrong operation, status or signature leaves the outcome unknown. A signed 400 `ORDERPAID` rejects close only. |
| Missing or conflicting IDs | Omit each required merchant or WeChat ID or change a known ID in a signed report. Missing IDs yield `malformed` and conflicting values yield `identity_mismatch`. An unpaid query without a known transaction ID can report pending with no ID. |
| Contradictory state | Add a success time to an unpaid transaction or a non-success refund, or set the refund above its reported total. Expect unknown. Inside a signed success notification use a conflicting state or omit the success time. Expect an unknown payment event with no movements. A different event type yields `unsupported_event`. |
| Partial and full returns | On separate paid orders request less than the total or the entire total, with `refund_result=success`. Refund queries show the individual sums. The payment query reports REFUND in either case. |

## Known gaps

- Native create's signed 200 normally carries only `code_url`, and close's signed 204 carries an empty body. Neither response is cryptographically bound to its request. Substituting a response on the production connection requires breaking TLS.
- Callbacks have no signature time window. They trigger owner queries, and legitimate retries reuse the original signature headers and event ID. Synchronous responses keep their 300-second window.
- Live refusal codes and optional response fields may vary. Unlisted refusal pairs stay unknown. Missing required amounts or identities leave the owner without a usable observation. An abnormal refund can remain unresolved during manual handling.
- The simulator is the phase-one wire target. Its query-only serial, state overrides, local HTTP cashier option and deliberate fault responses are simulator conventions. Production credential permissions and signed error/204 behavior have no live measurements here.
- The transaction response supplies no refundable balance, final refunded sum or refund movements. A payment report cannot distinguish partial from full reversal. A refund query can describe its own amount and status.
- This version declares only payment events and omits the refund notification URL. The standard routes refund outcomes through queries until S5/S6b.
- The simulator has no direct refund-query amount override, no refund CLOSED transition, and no payment-only switch that emits two different payment events in reverse order. The scenario table identifies the owner-input or separate-receiver cases for phase two.
- The configured endpoint must have an empty path or a single trailing slash. The host appends the target verbatim, so a base path would invalidate the RequestURI signature.
- Phase-two replay and registration await fixtures. Production additionally gates this ABI release candidate on the ABI freeze.

### SDK gaps

SDK gaps: none remaining. The gaps reported during phase one (strict `encoding` codecs, `json::Value` member iteration and typed accessors, `json::quote`, `form::single`/`all`/`set`, `pluginctl build` without fixtures, and verification against an `rsa-public-set` without a key ID) were filled in gateway commit `c9daf15`, and this family uses those SDK and host versions.
