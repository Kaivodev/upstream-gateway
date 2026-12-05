"""Exercise the trade recipe's API and cashier exchanges on the fixed loopback simulator."""
import argparse
import base64
import hashlib
import http.client
import json
from pathlib import Path
from urllib.parse import parse_qsl

from seed import ACCOUNT, MERCHANT, Simulator


def fields(body):
    return dict(parse_qsl(body.decode(), strict_parsing=True))


def check(sim, scenarios):
    sim.seed()
    digest = hashlib.sha256()
    sessions = {}
    forms = {}
    calls = cashiers = 0
    for scenario in scenarios:
        name = scenario["name"]
        actions = scenario["actions"]
        for action in actions:
            if "control" in action:
                ctl = action["control"]
                # This wire check drives only the simulator socket. Record mode
                # still validates any callback controls used to set up an order.
                opts = {**ctl["json"], "callback_disabled": True}
                sim.control(ctl["method"], ctl["path"].removeprefix("/__test/"), opts)
                continue
            if "cashier" in action:
                ref = next(a["verify"]["order"]["order_id"] for a in reversed(actions) if "verify" in a)
                payload = forms[ref]
                for path in ("/gateway/cashier", "/gateway/cashier/pay"):
                    status, _, _ = sim.request("POST", path, payload, form=True)
                    if status != 200:
                        raise ValueError(f"{name}: cashier returned HTTP {status}")
                cashiers += 1
                continue
            if "run" not in action:
                continue
            op, inp = action["run"], action["input"]
            order = inp.get("order", inp)
            ref = order["order_id"]
            expected = action["expect"]
            shapes = action.get("response_shape", [])
            if isinstance(shapes, dict):
                shapes = [shapes]
            requests = responses = 0

            def exchange(operation, **data):
                nonlocal requests, responses
                requests += 1
                status, headers, body = sim.trade(operation, ref, **data)
                observed = {"status": status, "headers": headers, "body": base64.b64encode(body).decode()}
                if responses >= len(shapes) or observed != shapes[responses]:
                    raise ValueError(f"{name}: {operation} response differs from its public declaration")
                responses += 1
                digest.update(json.dumps([name, operation, observed], sort_keys=True).encode() + b"\n")
                return status, body

            try:
                if op == "create_payment":
                    major, minor = divmod(int(order["money"]["amount"]), 100)
                    data = {"amount": f"{major}.{minor:02}", "currency": order["money"]["currency"],
                            "notify_url": inp["callback_url"].replace("{{callback}}", sim.origin)}
                    for attr in inp["attributes"]:
                        if attr["name"] == "order.subject":
                            data["description"] = attr["value"]
                    _, body = exchange("create", **data)
                    if expected["category"] == "completed":
                        f = fields(body)
                        raw = f"out_order_no={ref}&session_token={f['session_token']}".encode()
                        state = base64.b64encode(raw).decode()
                        if (state != scenario.get("public_synthetic_state")
                                or state != expected["result"].get("state")):
                            raise ValueError(f"{name}: writer state differs")
                        sessions[ref] = f["session_token"]
                        if f["status"] == "waiting":
                            forms[ref] = {"order_no": f["form_order_no"], "ticket": f["form_ticket"]}
                elif op in ("query_payment", "close_payment"):
                    token = sessions.get(ref)
                    if token is None:
                        # Shapes are compared before selecting any recovery material.
                        status, body = exchange("recover")
                        if status == 200 and len(shapes) == 2:
                            recovered = fields(body)
                            if recovered["merchant_no"] != MERCHANT or recovered["out_order_no"] != ref:
                                raise ValueError(f"{name}: invalid recovery identity")
                            token = recovered["session_token"]
                    if token is not None:
                        exchange(op.split("_")[0], session_token=token)
                else:
                    raise ValueError(f"{name}: unknown operation")
            except http.client.RemoteDisconnected:
                if expected["responses"] != responses or expected["category"] != "unknown":
                    raise ValueError(f"{name}: unexpected disconnect") from None
                digest.update(json.dumps([name, "disconnect"]).encode() + b"\n")
            if requests != expected["requests"] or responses != expected["responses"]:
                raise ValueError(f"{name}: unexpected exchange count")
            calls += 1
    return calls, cashiers, digest.hexdigest()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sim", required=True)
    sim = Simulator(parser.parse_args().sim)
    recipe = json.loads(Path(__file__).with_name("trade.json").read_bytes())
    if recipe["account"] != ACCOUNT:
        raise ValueError("Unexpected account in trade recipe")
    first = check(sim, recipe["scenarios"])
    if check(sim, recipe["scenarios"]) != first:
        raise ValueError("Two reset runs differ")
    print(f"Matched {first[0]} component API calls and {first[1]} two-step cashier visits twice. SHA-256 {first[2]}")
