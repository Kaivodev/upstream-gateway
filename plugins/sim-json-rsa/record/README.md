# Recording

`trade.json` and `verify.json` are `pluginctl record` recipes (Recipe v1). They need an upstream-sim build with record mode (commit `20b93e1` or later, which returns `account_id` in the credential reply and has `content_query_closed_with_paid_time`; see its README section 录制模式) running in the test environment on a loopback address.

Start the simulator with only this family's account, so the recorder does not treat other accounts' generated secrets as protected values, and with the base URL that the recipes use as the gateway, so cashier links stay on the bound origin:

```sh
export UPSTREAM_SIM_CONTROL_TOKEN=...   # at least 16 bytes, test only
UPSTREAM_SIM_ENV=test UPSTREAM_SIM_LISTEN=127.0.0.1:19480 \
UPSTREAM_SIM_BASE_URL=https://sim.beta.kaivoo.ai \
UPSTREAM_SIM_CONFIG_JSON='{"accounts":[{"id":"rsa-demo","style":"json-rsa"}]}' upstream-sim
```

Then, for each role (`trade` builds `sim_json_rsa`, `verify` builds `sim_json_rsa_verify`):

```sh
ctl=target/debug/pluginctl
"$ctl" record --plugin plugins/sim-json-rsa/trade --recipe plugins/sim-json-rsa/record/trade.json --check-recipe
"$ctl" build --plugin plugins/sim-json-rsa/trade --out dist/build/sim_json_rsa --allow-uncommitted
"$ctl" record --plugin plugins/sim-json-rsa/trade --recipe plugins/sim-json-rsa/record/trade.json \
    --sim http://127.0.0.1:19480 --out NEW_DIRECTORY --allow-uncommitted
```

Replace the role's `fixtures/` with the published files. Each recipe resets the simulator first, so roles can be recorded in either order against one simulator process. Two recordings differ only in the recorder's callback listener port.
