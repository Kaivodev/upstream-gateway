# Legacy form simulator

This ABI v4 family implements the fictional upstream-sim protocol in `docs/sim-legacy-form.md` at simulator commit `39d5b31`. The trade component creates, queries and closes CNY payments and processes order notifications. The verification component only queries payments. Both use the shared Rust protocol crate and the repository’s pinned SDK.

Configure the public `merchant_no` and set `base_url` to the account origin. The production host allowlist contains `sim.beta.kaivoo.ai`. The protocol exposes a single cashier flow. The trade manifest exposes it under the gateway’s `bank` sale method. `order.subject`, when supplied, becomes the optional description.

## Capabilities

| Role | Capability | Wire behavior |
| --- | --- | --- |
| Trade | `http.secret-form@1` | The host fills the `api_key` form field on the four `/gateway/` operations. |
| Verify | `http.secret-json@1` | The host fills `/auth/key` in `POST /api/v1/orders/query` with the independent `read_key`. |
| Trade | `http.fault-500@1` | A create refusal requires one of the three exact SOAP envelopes and its documented media type. An unlisted or damaged 500 leaves dispatch unknown. |
| Trade | `http.conflict-refusal@1` | The exact 409 response `ORDER_CONFLICT` rejects a changed resubmission. The original order remains queryable. |
| Trade | `instruction.form-post@1` | A waiting create returns the account’s `/gateway/cashier` action and two fields, `order_no` and `ticket`. A repeated create returning a terminal snapshot requires a query to confirm it. |
| Trade | `order.state@1` | Create alone writes schema 1. The state binds the session to the wire order number using their adjacent encoded form fields. Query and close use it directly. Missing, empty, malformed or foreign-order state triggers recovery, identity checks and the original operation. Neither reader writes state. |
| Trade | `callback.any-method@1`, `callback.any-body@1` | Receive PUT with sorted LF-terminated fields in a text body, or an empty body with form-encoded query fields. Merchant routing parameters are excluded from the HMAC. |
| Trade | `crypto.hmac@1`, `callback.route-content@1`, `callback.event-payment@1` | Route by the wire order number. Verification reads the single lowercase-hex digest from `X-Legacy-Sign`, computes HMAC-SHA256 with the hex-decoded notify key, checks merchant and order identity, and emits a payment hint carrying `notify_id`. The owner confirms payment by query. |
| Trade | `callback.any-ack-status@1` | Verification returns the closed event and the declared `410 GONE` acknowledgement together. A verified paid event selects `200 OK`. Both bodies are exact ASCII bytes without a newline. |

The client uses integer minor units and validates the fixed two-decimal representation on the wire. A paid query requires an order-bound snapshot and a millisecond UTC payment time. It returns the observed amount so the host can apply its independent amount-mismatch check. A contradictory closed snapshot, malformed success, bad session, service failure or missing transport response leaves the outcome unknown. A documented `401 BAD_KEY` rejects the request. A confirmed missing payment query returns `not_found`.

## Recording

Use the pinned tools and a dedicated test simulator at `127.0.0.1:19481`, with account `legacy-demo`, merchant `m_0000000000000159` and public origin `https://sim.beta.kaivoo.ai`. Set `UPSTREAM_SIM_CONTROL_TOKEN` in the environment. The seed command resets the simulator, enables record mode, freezes the clock, disables delivery and prepares waiting, closed, late-paid and conflict orders.

The trade recipe declares each successful create's state in `public_synthetic_state` and in its expected result. The public bytes encode `out_order_no=<wire order>&session_token=<record-mode session>`. The simulator derives that session from the first 16 bytes of SHA-256 over the NUL-separated strings `upstream-sim/record/v1`, `legacy-session`, account ID, merchant order number and `1`. It uses lowercase unpadded Base32 and the `ses_` prefix. The order and buyer-ticket literals are also deterministic record-mode identifiers. The guest always consumes the opaque session returned by the provider. Normal-mode sessions, merchant keys, actual MACs and the control token stay out of recipes and fixtures.

All eight callback shapes select the `x-legacy-sign` header and replace its value with a replay slot. For text, the sorted LF-terminated body is the signing input. For empty-body PUTs, the recipe decodes and sorts business query fields, excludes the merchant's `route` parameter, joins pairs with LF, and appends the final LF. A correctly authenticated contradiction is refused with `closed_with_paid_time`. The recorder’s static delivery receipt belongs to the test sender. Guest expectations separately assert the verified event and ack or the refusal.

Run from the repository root with new build and recording destinations.

```sh
set -eu
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=4
family=plugins/sim-legacy-form
ctl=${PLUGINCTL:-"$PWD/target/debug/pluginctl"}
sim=http://127.0.0.1:19481
out=$(python3 -c 'import pathlib,tempfile; print(pathlib.Path(tempfile.mkdtemp()).resolve())')

nice -n 10 "$ctl" build --plugin "$family/trade" --out dist/build/sim_legacy_form --allow-uncommitted
nice -n 10 "$ctl" build --plugin "$family/verify" --out dist/build/sim_legacy_form_verify --allow-uncommitted
for n in 1 2; do
    python3 -B "$family/record/seed.py" --sim "$sim"
    nice -n 10 "$ctl" record --plugin "$family/verify" --recipe "$family/record/verify.json" \
        --sim "$sim" --out "$out/verify-$n" --allow-uncommitted --diagnose
done
diff -rq "$out/verify-1" "$out/verify-2"
diff -rq "$family/verify/fixtures" "$out/verify-1"
python3 -B "$family/record/check_trade.py" --sim "$sim"
```

Verification has 12 recorded fixtures. `query_payment/closed_with_paid_at` enables `content_query_closed_with_paid_time` on the paid seed order, observes the contradictory JSON snapshot and expects an unknown dispatch. Its independent read key is placed only at `/auth/key`. Verification replay and strict conformance pass.

The trade wire check runs the API and two-step cashier exchanges twice from reset, with callback delivery disabled. It checks public wire bytes, counts and state attestations. The complete trade recording uses the normal recorder entry point.

```sh
python3 -B "$family/record/seed.py" --sim "$sim"
nice -n 10 "$ctl" record --plugin "$family/trade" --recipe "$family/record/trade.json" \
    --sim "$sim" --out "$out/trade" --allow-uncommitted --diagnose
```

## Trade recording and conformance dependencies

The trade recipe has 38 named scenarios. The first 29 exercise the API without invoking a cashier or a callback. On gateway commit `633b435`, the recorder preflights the complete role before publishing any fixture. Its first failure is the 410 receipt at zero-based scenario 29, action 3. The following table uses S4's checklist identifiers.

| Change | Scenarios and dependency |
| --- | --- |
| Recorder 2b | `route_callback/success`, `verify_callback/success` (same closed delivery), `verify_callback/closed_with_paid_at`, `verify_callback/wrong_payee`, `verify_callback/amount_mismatch`, and `route_callback/malformed` all use a closed delivery with a declared 410 test receipt. Only a valid verified event returns the guest ack. |
| Recorder 2d | `verify_callback/paid_query` and `verify_callback/signature_error` need the buyer to submit `order_no` and `ticket` to the instruction's `/gateway/cashier`, then submit those fields to the HTML confirmation action `/gateway/cashier/pay`. Only the second POST generates a paid event. |
| Both recorder changes | `verify_callback/late_paid_text` pays the same order after the preceding 410 closed event. The buyer must retain that order's original form across the close. The recipe's `cashier` action uses the existing `/form_action` pointer. The wire check exercises both actual submissions. |
| Conformance 3a | `query_payment/success`, `pending` and `closed` use cached state. Their same-order, same-facts recovery controls are `query_payment/stateless`, `stateless_pending` and `stateless_closed`, respectively. The unlisted create fault persists the order without writing owner state, so all three stateless calls really recover before querying. |
| Conformance 3b | The older-state control applies to the six positive query scenarios above. Repeated writes for the same order contain identical state. `create_payment/foreign_state` writes distinct, genuine state for a different order. |

The 3a and 3b changes affect evaluation after recording. The recorder changes govern publication of the whole trade role. Run the family gate with `CONFORMANCE_STRICT_FAMILIES=1 sh plugins/sim-legacy-form/ci/check.sh --allow-uncommitted`.
