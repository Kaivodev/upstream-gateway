# Recording WeChat Pay v3 Native

The trade recipe exercises 23 required cases, including the two URL-routed callbacks. The verification role uses a separate read-only signer and exercises the 10 payment and refund query cases.

## Start the simulator

Use upstream-sim with test record mode (commit `65c376a` or compatible). Start it from its repository in a shell with `UPSTREAM_SIM_CONTROL_TOKEN` already set in the environment. The recorder shell must inherit the same token. This public configuration selects one account and lets the simulator generate its RSA credentials and APIv3 key in memory at startup.

```sh
export UPSTREAM_SIM_ENV=test
export UPSTREAM_SIM_LISTEN=127.0.0.1:19471
export UPSTREAM_SIM_BASE_URL=http://127.0.0.1:19471
export UPSTREAM_SIM_CONFIG_JSON='{
  "accounts": [
    {
      "id": "wechat-demo",
      "mchid": "1900007301",
      "appid": "wx7301000000000001",
      "merchant_serial_no": "7301AAAA000000000000000000000000000000A1",
      "query_serial_no": "7301BBBB000000000000000000000000000000B2",
      "upstream_serial_no": "PUB_KEY_ID_01107301000000000000000000000001",
      "upstream_secondary_serial_no": "PUB_KEY_ID_01107301000000000000000000000002",
      "style": "wechat-v3",
      "code_url_scheme": "http"
    }
  ]
}'
GOWORK=off make run
```

## Build and record

Run from the gateway repository root with `target/debug/pluginctl` built from the same checkout (`cargo build -p pluginctl`). The recipes use the approved WeChat gateway as their logical origin. The recorder pins physical connections to the simulator. Trade and verify select the two upstream public keys by their declared serials. Trade uses the APIv3 key bytes directly for AES-256-GCM.

```sh
set -eu
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=4
ctl=target/debug/pluginctl
family=plugins/wechat-v3
sim=http://127.0.0.1:19471
out=$(cd "$(mktemp -d)" && pwd -P)

nice -n 10 "$ctl" build --plugin "$family/trade" --out dist/build/wechat_v3 --allow-uncommitted
nice -n 10 "$ctl" build --plugin "$family/verify" --out dist/build/wechat_v3_verify --allow-uncommitted
for role in trade verify; do
    "$ctl" record --plugin "$family/$role" --recipe "$family/record/$role.json" --check-recipe
done

"$ctl" record --plugin "$family/trade" --recipe "$family/record/trade.json" \
    --sim "$sim" --out "$out/trade" --allow-uncommitted --diagnose
"$ctl" record --plugin "$family/verify" --recipe "$family/record/verify.json" \
    --sim "$sim" --out "$out/verify" --allow-uncommitted --diagnose
```

Use the same simulator process for both commands. Trade resets the simulator and prepares the orders and refunds. Verify continues the per-ID sequences and reads those orders and refunds. After both runs publish, replace each role's `fixtures/` contents with its published JSON files and run `sh plugins/wechat-v3/ci/check.sh --allow-uncommitted`.

## Scenarios

Trade starts with `POST /__test/reset`, then `PUT /__test/accounts/wechat-demo/record-mode` with `{"enabled":true}`. Each scenario sets `PUT /__test/clock` to `{"now":"2031-04-05T12:30:00Z"}`, matching the scenario clock. Order IDs are synthetic UUIDs. Scenario PUTs use the UUID stripped of hyphens. Refund numbers pass through unchanged.

The switches below replace the full per-order scenario at `/__test/scenarios/wechat-demo/<wire-order-id>`. Trade prepares fresh orders for the queries and uses a cashier POST to the preceding create response's `/code_url` for refunds, paid-order closure and payment notifications. Cashier payments used to prepare refunds or a paid close suppress delivery with `callback_disabled=true`. The two callback cases each wait for their own order’s delivery. Payment amounts are 150 fen. Accepted refunds are 25 fen. Both use CNY.

| Operation (role) | Scenario | Expected category and code | Simulator setup or switch |
| --- | --- | --- | --- |
| Create payment (trade) | success | completed, pending QR | Empty override, Native create |
| | rejected | rejected / no_auth | `create_fault=reject` |
| | timeout | unknown / transport_response | `create_fault=disconnect` |
| | signature_error | unknown / upstream_unknown | `response_invalid_signature=true` |
| Query payment (both) | success | completed, paid | `query_sequence=["SUCCESS"]` on an existing order |
| | rejected | rejected / not_found | `query_not_found=true` |
| | timeout | unknown / transport_response | `query_sequence=["SUCCESS"], api_fault=disconnect` |
| | signature_error | unknown / upstream_unknown | `query_sequence=["SUCCESS"], response_invalid_signature=true` |
| | amount_mismatch | unknown / amount_mismatch | `query_sequence=["SUCCESS"], query_amount=151` |
| Close payment (trade) | success | completed, closed | Empty override, close an unpaid order (signed empty 204) |
| | rejected | rejected / orderpaid | Empty override, pay before closing |
| | timeout | unknown / transport_response | `api_fault=disconnect` on an unpaid order |
| Create refund (trade) | success | completed, pending | `refund_result=success`, create against a paid order |
| | rejected | rejected / resource_not_exists | `refund_result=success`, submit a missing order number |
| | timeout | unknown / transport_response | `refund_result=success, api_fault=disconnect` |
| | signature_error | unknown / upstream_unknown | `refund_result=success, response_invalid_signature=true` |
| Query refund (both) | success | completed, succeeded | `refund_result=success`, query a previously accepted refund |
| | rejected | rejected / resource_not_exists | Query an absent refund number. The simulator has no matching order for the override and uses its account defaults. |
| | timeout | unknown / transport_response | `refund_result=success, api_fault=disconnect` on the owning order |
| | signature_error | unknown / upstream_unknown | `refund_result=success, response_invalid_signature=true` on the owning order |
| | amount_mismatch | unknown / amount_mismatch | `refund_result=success`, query the existing refund with owner input 26 fen |
| Verify callback (trade) | success | completed, paid event and empty 204 acknowledgement | `callback_invalid_signature=false`, create, pay, wait, verify the URL-bound order |
| | signature_error | rejected / callback_invalid | `callback_invalid_signature=true`, same sequence on a separate order |

Every signature-error case expects diagnostic `signature_error`. The RSA slot signs the timestamp, nonce and raw body with LF after each field. Only the defective RSA slot declares `wrong-message`. Callback slot 0 seals the approved transaction with AES-256-GCM, using the resource nonce and associated data directly. Slot 1 signs the envelope. Transaction shapes replace `payer.openid` with synthetic text, including in the decrypted callback. Refund shapes do the same for `user_received_account`.
