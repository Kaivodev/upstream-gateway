# Recording REST Bearer

The trade recipe has 42 scenarios and produces 82 fixtures. The recorder publishes a fixture for each component call, including setup calls. The verification recipe produces 13 fixtures from 13 scenarios.

## Simulator setup

Use an isolated test instance of upstream-sim with deterministic REST Bearer record mode and the closed-with-paid-time controls added in `f183d30`. Configure account `rest-demo`, style `rest-bearer`, merchant account `acct_0000000000000159` and public base URL `https://sim.beta.kaivoo.ai`. Set `UPSTREAM_SIM_CONTROL_TOKEN` in the environment before starting the recorder. The recorder maps the public base URL and cashier paths to the explicitly supplied loopback socket.

The first trade scenario resets the instance, enables record mode and freezes its clock at `2026-01-02T03:04:05Z`. Each scenario pins its host clock and random seed. The simulator derives cashier URLs, resource IDs and event IDs from the merchant reference and operation sequence. Each callback shape includes the public delivery ID, timestamp, method, path suffix, headers and exact body bytes. The header selector preserves the literal `hmac-sha256=` prefix and replaces the MAC with `{{slot:0}}`. Replay computes the MAC with a fresh test key. The bad-signature fixture uses the recorder's `wrong-message` defect.

## Record both roles

Run from the repository root. The output parent must exist and its path must be free of symlinks. Each destination must be new.

```sh
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=4
family=plugins/rest-bearer
ctl=target/debug/pluginctl
sim=http://127.0.0.1:19480
out=$(python3 -c 'import pathlib, tempfile; print(pathlib.Path(tempfile.mkdtemp()).resolve())')

nice -n 10 "$ctl" build --plugin "$family/trade" --out dist/build/rest_bearer --allow-uncommitted
nice -n 10 "$ctl" build --plugin "$family/verify" --out dist/build/rest_bearer_verify --allow-uncommitted
for run in 1 2; do
    "$ctl" record --plugin "$family/trade" --recipe "$family/record/trade.json" \
        --sim "$sim" --out "$out/trade-$run" --allow-uncommitted --diagnose || exit 1
    python3 -B "$family/record/seed_verify.py" --sim "$sim" || exit 1
    "$ctl" record --plugin "$family/verify" --recipe "$family/record/verify.json" \
        --sim "$sim" --out "$out/verify-$run" --allow-uncommitted --diagnose || exit 1
done
```

For a verification-only capture, start from a reset instance and run the seed driver before recording. It freezes the same clock, cancels a charge, pays it through the original cashier link, and creates a second confirmed charge with two partial refunds. Verification reads the first refund after its sibling has settled. This distinguishes its individual amount and owner total from the current parent aggregate. The seed driver handles the trade credential in memory. The verification component uses only `read_token`.

Compare the fixture filenames and bytes across both runs. Verification fixtures are byte-identical. For trade, the recorder's ephemeral listener port can change in `input.callback_url` and the outgoing JSON body's `notify_url` on create calls. Check that replacing those two port values accounts for every differing byte, including the Base64 encoding of the request body. Install the recorder's original bytes.

## Conformance evidence

- Trade captures include a 200 response to an identical create after provisional payment. The guest returns pending with no buyer instruction. Successful creates exercise the maximum UTF-8 order subject used by the resource probes.
- Signed payment events cover valid and invalid HMACs, a wrong payee, an amount mismatch, duplicates and reverse delivery order. A signed refund hint carries the refund's own merchant reference. With a trusted parent ID the guest returns a payment hint. Without it the guest rejects the notification with `parent_id_required`.
- The unsigned query mutation tests remove the order reference. The signed-charge missing-reference case is covered by the protocol unit tests.
- Both payment query recipes enable `content_query_closed_with_paid_time`. The trade query reads the cancelled charge from the close scenario. Verification reads the seeded late payment with an expired wire status. The trade callback recipe enables `content_callback_closed_with_paid_time` before paying a new charge through its cashier. The simulator signs the expired snapshot. All three controls retain the observed `paid_at`, report `unknown` and return no movements or buyer instruction. The signed delivery receives the empty HTTP 204 acknowledgement.

Install the reviewed recorder output under `trade/fixtures/` and `verify/fixtures/`. Run `CONFORMANCE_STRICT_FAMILIES=1 sh plugins/rest-bearer/ci/check.sh --allow-uncommitted` for offline replay and strict conformance.
