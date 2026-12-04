# Recording Alipay v4 fixtures

The recording recipes target the synthetic `alipay-demo` account on the local test simulator. The account uses public-key mode (`cert_mode=false`), the `Asia/Shanghai` time zone and cashier base URL `http://127.0.0.1:19471`. Both manifests use the logical gateway `https://openapi.alipay.com`. The recipe binds endpoint `api` to `sim`, and the recorder pins physical requests to `127.0.0.1:19471`.

| Public field | Expected test value | Config binding |
| --- | --- | --- |
| `app_id` | `2021000000710001` | Trading application, both roles |
| `query_app_id` | `2021000000710002` | Read-only signer, verify role only |
| `seller_id` | `2088000000730001` | Seller, both roles |
| `style` | `alipay` | Public simulator metadata |
| `cert_mode` | `false` | Public simulator metadata, configured separately as a boolean |

Trade signs with the simulator's generated platform application key and verify signs with its independent query application key. Both recipes assemble `alipay_public_keys` with `sim_set` from `upstream_public_key_pem` (primary) and `upstream_secondary_public_key_pem` (secondary). Each inbound RSA slot names the primary key. Public-key mode lets the plugin try the approved set. Both roles use a 3600-second unpaid margin. Trade defaults to `create_mode=precreate` and uses page pay only for the zero-request success case.

## Start a local simulator

Use upstream-sim main at `35594c8` or later for record mode and both identity-control switches, `content_query_missing_order_id` and `content_callback_closed_with_paid_time`. Supply a fresh test-only control token of at least 16 bytes in the caller's `UPSTREAM_SIM_CONTROL_TOKEN` environment variable. Start the simulator from its own checkout with the following public account configuration. The recorder and simulator processes must inherit the same token. The simulator generates the RSA keys in memory on startup.

```sh
export UPSTREAM_SIM_ENV=test
export UPSTREAM_SIM_LISTEN=127.0.0.1:19471
export UPSTREAM_SIM_BASE_URL=http://127.0.0.1:19471
export UPSTREAM_SIM_CONFIG_JSON='{"accounts":[{"id":"alipay-demo","style":"alipay","app_id":"2021000000710001","query_app_id":"2021000000710002","seller_id":"2088000000730001","cert_mode":false,"time_zone":"Asia/Shanghai"}]}'
GOWORK=off make run
```

## Build, record and replay

Run the following commands from the gateway checkout root with `target/debug/pluginctl` built from the same checkout (`cargo build -p pluginctl`). Rebuild after changing plugin source or manifests. The example enables uncommitted provenance for a development tree.

```sh
set -eu
export CARGO_BUILD_JOBS=4 CARGO_NET_OFFLINE=true
ctl=target/debug/pluginctl
family=plugins/alipay
sim=http://127.0.0.1:19471
out=$(mktemp -d)

nice -n 10 "$ctl" build --plugin "$family/trade" --out dist/build/alipay --allow-uncommitted
nice -n 10 "$ctl" build --plugin "$family/verify" --out dist/build/alipay_verify --allow-uncommitted
"$ctl" record --plugin "$family/trade" --recipe "$family/record/trade.json" --check-recipe
"$ctl" record --plugin "$family/verify" --recipe "$family/record/verify.json" --check-recipe
"$ctl" record --plugin "$family/trade" --recipe "$family/record/trade.json" --sim "$sim" --out "$out/trade" --allow-uncommitted --diagnose
"$ctl" record --plugin "$family/verify" --recipe "$family/record/verify.json" --sim "$sim" --out "$out/verify" --allow-uncommitted --diagnose
```

Trade resets the simulator, enables record mode, then freezes the clock. Each scenario sets `PUT /__test/clock {"now":"2030-01-02T03:04:05Z"}` before the first operation. Online order inputs have a deadline of `2030-01-02T05:04:05Z`, which supplies the owner fact required for a lazy-create lookup, close or callback verification. Use the same running simulator for verify so its lookups see the fixed order and refund IDs from trade.

Each recorder invocation publishes a new directory after its protected-value scan and fresh-key replay pass. Replace the contents of each role's `fixtures/` directory with the corresponding published JSON files, byte for byte. This includes `driver_` cases for setup operations. Run `sh plugins/alipay/ci/check.sh --allow-uncommitted` to package and replay both installed sets. CI also verifies clean-source packages when committed provenance is available.

## Scenarios and assertions

Each switch below is the JSON body of `PUT /__test/scenarios/alipay-demo/<wire-order-id>`, or a field in that body. Trade allocates distinct synthetic UUIDs for new orders and refunds. The recovery queries reuse the exact order and refund IDs of their earlier creates. Wire IDs omit the hyphens. Verify reuses trade's lookup IDs and queries all three signed payment controls with their trade overrides still in force. Ordinary setups set `callback_disabled=true`. “Pay” means POST the URL from the last precreate response at `/alipay_trade_precreate_response/qr_code`. All amounts below are CNY fen.

The table gives the dispatch category and includes the code and diagnostic when present. Recipe v1 generates buyer-private attribute values. A conformance probe that changes the create request counts as a partial measurement.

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

The callback listener registers `{{callback}}/callback` and acknowledges delivery with HTTP 200 and the plain text `success`. This gives the content-routed Alipay host the required empty `path_suffix`.

## Wire shapes

The record-mode simulator omits the HTTP `Date` header. API shapes retain `Cache-Control: no-store` and `X-Content-Type-Options: nosniff`. The fixed clock, wire order ID and per-order sequence determine the cashier token, trade number and notification ID.

The response slot covers the exact method-specific JSON object. The notification slot covers the decoded, sorted, nonempty form fields with `sign` and `sign_type` excluded. Negative-signature cases declare `defect=wrong-message`. Buyer fields use the recorder's synthetic digits and email generators. Ordinary refund setups set `callback_disabled=true` before payment and refund. In `verify_callback/refund_notification`, delivery stays enabled. The payment and partial refund each supply one form on the original `/callback` path, and the recipe consumes and verifies both.
