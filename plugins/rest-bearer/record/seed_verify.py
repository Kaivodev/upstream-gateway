"""Prepare synthetic charges and partial refunds on the simulator for the GET-only recipe."""
import argparse
import http.client
import ipaddress
import json
import os
from urllib.parse import urlsplit


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sim", required=True, help="Local HTTP simulator origin")
    args = parser.parse_args()
    origin = urlsplit(args.sim)
    if (origin.scheme != "http" or origin.username is not None or origin.password is not None
            or origin.path not in ("", "/") or origin.query or origin.fragment
            or not ipaddress.ip_address(origin.hostname or "").is_loopback):
        parser.error("--sim must be an HTTP loopback IP origin")

    def exchange(method, path, token=None, body=None):
        conn = http.client.HTTPConnection(origin.hostname, origin.port, timeout=10)
        try:
            headers = {"Authorization": "Bearer " + token} if token else {}
            if body is not None:
                headers["Content-Type"] = "application/json"
            conn.request(method, path, body=json.dumps(body) if body is not None else None,
                         headers=headers)
            res = conn.getresponse()
            raw = res.read(65537)
            if len(raw) > 65536 or not 200 <= res.status < 300:
                raise SystemExit(f"Seed {method} request failed with HTTP {res.status}")
            if res.getheader("Content-Type", "").split(";")[0] == "application/json":
                return json.loads(raw)
        finally:
            conn.close()

    control = os.environ["UPSTREAM_SIM_CONTROL_TOKEN"]
    credentials = exchange("GET", "/__test/credentials", control)["rest-demo"]
    if credentials["merchant_account"] != "acct_0000000000000159":
        raise SystemExit("The public account must match record/verify.json")
    token = credentials["trade_token"]
    exchange("PUT", "/__test/record-mode", control, {"enabled": True})
    exchange("PUT", "/__test/clock", control, {"now": "2026-01-02T03:04:05Z"})
    for ref in ("rb-verify-charge", "rb-verify-parent"):
        def scenario(reference, **fields):
            exchange("PUT", "/__test/scenarios/rest-demo/" + reference, control,
                     {"callback_disabled": True, **fields})

        scenario(ref, late_payment=(ref == "rb-verify-charge"))
        # Use the same immutable content on retries. Only the simulator loopback
        # connection is used, including when its public checkout URL uses HTTPS.
        charge = exchange("POST", "/v1/payments", token, {
            "type": "charge", "merchant_reference": ref, "amount": "1.50", "currency": "CNY",
            "method": "bank", "description": "Verification sample", "notify_url": args.sim.rstrip("/") + "/callback"
        })
        if charge["status"] == "open":
            path = urlsplit(charge["checkout"]["url"]).path
            if not path.startswith("/cashier/") or "/" in path[len("/cashier/"):]:
                raise SystemExit("Unexpected local cashier path")
            if ref == "rb-verify-charge":
                snapshot, = exchange("GET", "/v1/payments?merchant_reference=" + ref, token)["data"]
                current = snapshot["id"]
                if not (current.startswith("pm_") and len(current) == 29 and current[3:].isalnum()):
                    raise SystemExit("Invalid synthetic payment ID")
                cancelled = exchange("POST", "/v1/payments/" + current + "/cancel", token, {})
                if cancelled["status"] != "cancelled":
                    raise SystemExit("Late-payment setup could not cancel the original charge")
            exchange("POST", path)
        charge, = exchange("GET", "/v1/payments?merchant_reference=" + ref, token)["data"]
        if (charge["account"] != credentials["merchant_account"]
                or charge["merchant_reference"] != ref or charge["status"] != "paid"
                or not charge["confirmed"]):
            raise SystemExit("Seed charge did not reach confirmed payment")
        if ref == "rb-verify-parent":
            # A later sibling changes the upstream aggregate. A query of the
            # original refund must retain that refund's own amount and owner total.
            for suffix, amount in (("-r1", "-0.25"), ("-r2", "-0.07")):
                refund_ref = ref + suffix
                scenario(refund_ref, refund_sequence=["success"])
                exchange("POST", "/v1/payments", token, {
                    "type": "refund", "merchant_reference": refund_ref, "parent_id": charge["id"],
                    "amount": amount, "currency": "CNY"
                })
                refund, = exchange("GET", "/v1/payments?merchant_reference=" + refund_ref, token)["data"]
                if refund["status"] != "succeeded" or refund["parent_id"] != charge["id"]:
                    raise SystemExit("Seed refund did not reach succeeded")
    print("Prepared the charges and partial refunds for the verification recipe.")


if __name__ == "__main__":
    main()
