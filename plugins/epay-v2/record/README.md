# Recording EPay V2

Trade has 68 recorded fixtures covering 33 named scenarios and 35 setup operations. Verify has 13 recorded queries. Recording requires upstream-sim main at `35594c8` or later for record mode and both identity-control switches.

## Account and wire format

Use a test instance containing only `epay2-demo` with PID `1002`, style `epay-v2`, timezone `Asia/Shanghai` and payment method `wxpay`. Both recipes check the exact public `style` and `pid` values. Only `pid` binds to plugin config. The logical gateway is the manifest-approved `https://epay.example.com`. The recorder pins its physical connection to `http://127.0.0.1:19471`. The simulator's cashier base URL uses that same loopback origin.

| Role | Manifest credential | Simulator source |
| --- | --- | --- |
| Trade | `merchant_private_key` | `generated_platform_private_key_pem` |
| Verify | `query_private_key` | `generated_query_private_key_pem` |
| Both | `epay_public_keys` | `sim_set` maps `primary` to `upstream_public_key_pem` and `secondary` to `upstream_secondary_public_key_pem`. |

EPay messages carry no key ID. The recorder independently checks each RSA slot against the simulator's default primary signer. API shapes include the simulator's `Cache-Control: no-store` and `X-Content-Type-Options: nosniff` headers. Signed JSON selectors retain integer spelling, decode strings and skip nulls and empty values. For callback GETs, the selector sorts decoded query fields and skips empty values, `sign` and `sign_type`. Recipe v1 generates the buyer-private values `clientip=127.0.0.2` and `device=alipay` for create and substitutes `test-buyer` for buyer identifiers in paid queries and notifications. Under the updated conformance rules, an attribute probe that stops at a changed create request counts as a partial measurement.

## Capture order

Trade starts with `POST /__test/reset` and `PUT /__test/record-mode` with `{"enabled":true}`. Every scenario in both roles sets its recorder clock and issues `PUT /__test/clock` with `{"now":"2026-01-02T03:04:05Z"}` before any business operation. Shanghai business timestamps therefore read `2026-01-02 11:04:05`. Trade expects the deterministic transaction, refund and cashier IDs derived from the simulator's record-mode hash and per-identifier counter.

Trade creates orders for 300 CNY minor units and refunds for 100. It requests `method=jump` with `pay_instruction=qrcode`. A POST to the HTTP cashier URL in `/pay_info` pays the order. The content-routing listener uses the shared path `/callback` and acknowledges delivery with HTTP 200 and body `success`. For malformed routing, record mode omits `out_trade_no` before signing.

Run trade first, then verify against the same running simulator. Verify reapplies the clock and queries the orders and refunds left by trade. Its original lookups reapply the corresponding overrides. The three signed semantic queries inherit their paid orders and active overrides from trade. A trade rerun starts by resetting all accounts' business state.

## Start a local simulator

Supply a fresh test-only control token of at least 16 bytes in the caller's `UPSTREAM_SIM_CONTROL_TOKEN` environment variable; the simulator and the recorder must inherit the same token. Start the simulator from its own checkout with only this public account configuration. The simulator generates the RSA keys in memory on startup.

```sh
export UPSTREAM_SIM_ENV=test
export UPSTREAM_SIM_LISTEN=127.0.0.1:19471
export UPSTREAM_SIM_BASE_URL=http://127.0.0.1:19471
export UPSTREAM_SIM_CONFIG_JSON='{"accounts":[{"id":"epay2-demo","style":"epay-v2","pid":1002}]}'
GOWORK=off make run
```

## Build, record and replay

Run the following commands from the gateway checkout root with `target/debug/pluginctl` built from the same checkout (`cargo build -p pluginctl`). Rebuild after changing plugin source or manifests. The example enables uncommitted provenance for a development tree. Record trade first, then verify against the same running simulator.

```sh
set -eu
export CARGO_BUILD_JOBS=4 CARGO_NET_OFFLINE=true
ctl=target/debug/pluginctl
family=plugins/epay-v2
sim=http://127.0.0.1:19471
out=$(mktemp -d)

nice -n 10 "$ctl" build --plugin "$family/trade" --out dist/build/epay_v2 --allow-uncommitted
nice -n 10 "$ctl" build --plugin "$family/verify" --out dist/build/epay_v2_verify --allow-uncommitted
"$ctl" record --plugin "$family/trade" --recipe "$family/record/trade.json" --check-recipe
"$ctl" record --plugin "$family/verify" --recipe "$family/record/verify.json" --check-recipe
"$ctl" record --plugin "$family/trade" --recipe "$family/record/trade.json" --sim "$sim" --out "$out/trade" --allow-uncommitted --diagnose
"$ctl" record --plugin "$family/verify" --recipe "$family/record/verify.json" --sim "$sim" --out "$out/verify" --allow-uncommitted --diagnose
for role in trade verify; do
    mkdir -p "$family/$role/fixtures"
    rm -f "$family/$role/fixtures/"*.json
    cp "$out/$role/"*.json "$family/$role/fixtures/"
done
sh "$family/ci/check.sh" --allow-uncommitted
```

Each recorder invocation publishes a new directory only after its protected-value scan and fresh-key replay pass. Install the published JSON files byte for byte, including the `driver_` files for setup operations. CI also verifies clean-source packages when committed provenance is available.

## Required scenarios

The override action is `PUT /__test/scenarios/epay2-demo/<wire-order-id>`. PUT replaces the whole override. `{}` selects normal behavior for that order. `Both` means the recipe declares the case independently for each role.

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

## Recorded setup operations

Trade also records the driver operations that set up a later assertion. The recorder names them `<operation>/driver_<scenario-index>_<action-index>`, with zero-based indices into `trade.json`.

| Operation | Driver suffixes | Recorded category | Active order override |
| --- | --- | --- | --- |
| `create_payment` | `4_2`, `5_2`, `6_2`, `7_2`, `8_2`, `9_2`, `10_2`, `11_2`, `12_2`, `13_2`, `14_2`, `15_2`, `16_2`, `18_2`, `19_2`, `20_2`, `25_2`, `26_2`, `30_2`, `32_2` | completed | `{"callback_disabled":true,"pay_instruction":"qrcode"}` |
| `create_refund` | `16_5`, `18_5`, `19_5`, `20_5` | completed | `{"refund_result":"success"}` |
| `create_refund` | `32_5` | unknown / transport_response | `{"api_fault":"disconnect","refund_result":"success"}` |
| `create_payment` | `21_2`, `23_2` | completed | `{"callback_disabled":false,"pay_instruction":"qrcode"}` |
| `create_payment` | `22_2` | completed | `{"callback_disabled":false,"content_missing_order_id":true,"pay_instruction":"qrcode"}` |
| `route_callback` | `23_5` | completed | `{"callback_disabled":false,"pay_instruction":"qrcode"}` |
| `create_payment` | `24_2` | completed | `{"callback_disabled":false,"callback_invalid_signature":true,"pay_instruction":"qrcode"}` |
| `route_callback` | `24_5` | completed | `{"callback_disabled":false,"callback_invalid_signature":true,"pay_instruction":"qrcode"}` |
| `create_payment`, `route_callback` | `27_2` (create), `27_5` (route) | completed | `{"callback_disabled":false,"identity_mismatch":true,"pay_instruction":"qrcode"}` |
| `create_payment`, `route_callback` | `31_2` (create), `31_5` (route) | completed | `{"callback_disabled":false,"content_callback_closed_with_paid_time":true,"pay_instruction":"qrcode"}` |
