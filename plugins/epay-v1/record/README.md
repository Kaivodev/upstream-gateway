# Recording

`trade.json` and `verify.json` are `pluginctl record` recipes (Recipe v1). They need an upstream-sim build with record mode (commit `65c376a` or later; see its README section 录制模式) running in the test environment on a loopback address.

Start the simulator with only the EPay V1 account, so the recorder does not treat other accounts' generated secrets as protected values. Set the base URL to the recipes' logical gateway, so cashier links stay on the bound origin. The recorder connects only to the loopback simulator; it never resolves or contacts that host.

```sh
export UPSTREAM_SIM_CONTROL_TOKEN=...   # at least 16 bytes, test only
UPSTREAM_SIM_ENV=test UPSTREAM_SIM_LISTEN=127.0.0.1:19480 \
UPSTREAM_SIM_BASE_URL=https://niuniuapi.qihongmy.cn \
UPSTREAM_SIM_CONFIG_JSON='{"accounts":[{"id":"epay-demo","style":"epay-v1","pid":1001}]}' upstream-sim
```

Then, for each role (`trade` builds `epay_v1`, `verify` builds `epay_v1_verify`):

```sh
ctl=target/debug/pluginctl
"$ctl" record --plugin plugins/epay-v1/trade --recipe plugins/epay-v1/record/trade.json --check-recipe
"$ctl" build --plugin plugins/epay-v1/trade --out dist/build/epay_v1 --allow-uncommitted
"$ctl" record --plugin plugins/epay-v1/trade --recipe plugins/epay-v1/record/trade.json \
    --sim http://127.0.0.1:19480 --out NEW_DIRECTORY --allow-uncommitted
```

Replace the role's `fixtures/` with the published files. Each recipe resets the simulator first, so roles can be recorded in either order against one simulator process. Two recordings differ only in the recorder's callback listener port.
