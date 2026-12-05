"""Reset the loopback simulator and prepare public facts for replay recording."""
import argparse
import http.client
import json
import os
from urllib.parse import parse_qsl, urlencode, urlsplit

CLOCK = "2031-04-05T12:30:00.123Z"
ACCOUNT = "legacy-demo"
MERCHANT = "m_0000000000000159"
FORM = "application/x-www-form-urlencoded"


class Simulator:
    def __init__(self, origin):
        u = urlsplit(origin)
        if (u.scheme != "http" or u.hostname != "127.0.0.1" or u.port != 19481
                or u.username is not None or u.password is not None
                or u.path not in ("", "/") or u.query or u.fragment):
            raise ValueError("Expected the loopback test simulator on port 19481")
        self.origin = origin.rstrip("/")
        self.host, self.port = u.hostname, u.port
        self.control_token = os.environ["UPSTREAM_SIM_CONTROL_TOKEN"]

    def request(self, method, path, body=None, *, control=False, form=False):
        headers = {}
        if control:
            headers["Authorization"] = "Bearer " + self.control_token
        if body is not None:
            headers["Content-Type"] = FORM if form else "application/json"
            body = urlencode(body) if form else json.dumps(body)
        conn = http.client.HTTPConnection(self.host, self.port, timeout=5)
        try:
            conn.request(method, path, body=body, headers=headers)
            res = conn.getresponse()
            raw = res.read(65537)
            if len(raw) > 65536:
                raise ValueError("Response too large")
            return res.status, dict((k.lower(), [v]) for k,v in res.getheaders()
                                    if k.lower() not in {"content-length","connection"}), raw
        finally:
            conn.close()

    def control(self, method, path, data=None):
        status, _, body = self.request(method, "/__test/" + path, data, control=True)
        if status != 200:
            raise ValueError(f"Control request failed with HTTP {status}")
        return json.loads(body) if body else None

    def scenario(self, ref, **options):
        self.control("PUT", f"scenarios/{ACCOUNT}/{ref}", {"callback_disabled": True, **options})

    def seed(self):
        self.control("POST", "reset")
        self.control("PUT", "record-mode", {"enabled": True})
        self.control("PUT", "clock", {"now": CLOCK})
        creds = self.control("GET", "credentials")[ACCOUNT]
        if (creds["style"], creds["merchant_no"]) != ("sim-legacy-form", MERCHANT):
            raise ValueError("Wrong simulator test account")
        self.api_key = creds["api_key"]
        for ref, state in [("lf-paid","paid"), ("lf-waiting","waiting"),
                           ("lf-closed","closed"), ("lf-conflict","waiting")]:
            self.scenario(ref, late_payment=(ref=="lf-paid"))
            status, _, body = self.trade("create", ref, amount="1.50", currency="CNY",
                                         notify_url=self.origin + "/callback")
            if status != 200:
                raise ValueError(f"Seed create failed with HTTP {status}")
            fields = dict(parse_qsl(body.decode(), strict_parsing=True))
            if fields.get("status") != "waiting" or fields.get("out_order_no") != ref:
                raise ValueError("Invalid seed order")
            if state != "waiting":
                status, _, closed = self.trade("close", ref, session_token=fields["session_token"])
                if status != 200 or dict(parse_qsl(closed.decode())).get("status") != "closed":
                    raise ValueError("Seed close failed")
            if state == "paid":
                checkout = {"order_no": fields["form_order_no"], "ticket": fields["form_ticket"]}
                for path in ("/gateway/cashier", "/gateway/cashier/pay"):
                    status, _, _ = self.request("POST", path, checkout, form=True)
                    if status != 200:
                        raise ValueError("Seed cashier failed")

    def trade(self, operation, ref, **fields):
        return self.request("POST", "/gateway/" + operation, {
            "merchant_no": MERCHANT, "api_key": self.api_key, "out_order_no": ref, **fields
        }, form=True)

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sim", required=True)
    Simulator(parser.parse_args().sim).seed()
    print("Prepared waiting, paid-after-close, closed and conflict test orders.")
