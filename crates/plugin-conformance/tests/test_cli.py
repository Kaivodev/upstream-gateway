"""Exercise the shipped CLI against isolated copies of real role material."""
import base64
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from test_schemas import validate

ROOT = Path(__file__).resolve().parents[3]
CTL = ROOT / "target/debug/pluginctl"
ROLE = ROOT / "plugins/sim-form-md5/trade"
SCHEMA = "kaivo.plugin.declarations.v1"


def canonical(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()


class Commands(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.temp.cleanup)
        cls.root = Path(cls.temp.name)
        for name, source in [("sim", ROLE), ("verify", ROOT / "plugins/epay-v1/verify")]:
            subprocess.run([CTL, "build", "--plugin", source, "--out", cls.root / name,
                            "--allow-uncommitted"], check=True)
        # These tests need one fixture-free role. Every family now records fixtures, so drop them.
        shutil.rmtree(cls.root / "verify" / "fixtures", ignore_errors=True)

    def setUp(self):
        self.scratch = tempfile.TemporaryDirectory()
        self.addCleanup(self.scratch.cleanup)
        self.dir = Path(self.scratch.name)

    def invoke(self, *args, code=0, human=False, detached=False):
        if not detached and args[0] in {"capabilities","conformance"} and "--repo" not in args:
            args = (*args,"--repo",ROOT)
        result = subprocess.run([CTL, *args, *([] if human else ["--format", "json"])],
                                cwd=self.dir, capture_output=True)
        self.assertEqual(result.returncode, code, (args, result.stdout[:400], result.stderr[:400]))
        if code == 2:
            self.assertTrue(result.stderr)
            return
        if human:
            return result.stdout.decode()
        value = json.loads(result.stdout)
        self.assertEqual(result.stdout, canonical(value) + b"\n")
        if args[0] == "conformance":
            schema = json.loads((ROOT / "crates/plugin-conformance/schema/conformance.v1.json").read_bytes())
            validate(value, schema, schema)
        return value

    def test_checkout_and_detached_references(self):
        self.assertEqual(self.invoke("capabilities", "--repo", ROOT)["coverage_references"], "checked")
        self.assertEqual(self.invoke("capabilities", detached=True)["coverage_references"], "unchecked")
        self.invoke("capabilities", "--repo", self.dir, code=2)
        root_default = subprocess.check_output([CTL,"capabilities","--format","json"],cwd=ROOT)
        self.assertEqual(json.loads(root_default)["coverage_references"],"checked")

    def test_b1_metrics_and_boundaries(self):
        d = self.invoke("conformance", "--dir", self.root / "sim", code=1)
        self.assertIsNotNone(d["resource_peaks"])
        self.assertGreater(d["resource_peaks"]["fuel_per_step"]["value"], 0)
        self.assertTrue(0 < d["resource_peaks"]["memory_bytes"]["value"] < 32 << 20)
        probes = d["resource_probes"]
        self.assertTrue(any(p["variant"].startswith("response_max/") for p in probes))
        self.assertTrue(any(p["outcome"] == "response_limit" and p["response_bytes"] == (256 << 10)+1 for p in probes))
        self.assertTrue(all(p["steps"] for p in probes if p["variant"] == "baseline"))

    def test_the_temporary_pending_option_is_gone(self):
        self.invoke("conformance", "--dir", self.root / "sim", "--allow-pending", "mutations,identity_binding", code=2)
        report = self.invoke("conformance", "--dir", self.root / "sim", code=1)
        self.assertEqual(report["checks"]["mutations"], "passed")
        # The signed callback needs authenticated semantic controls that the family has not recorded.
        self.assertEqual(report["checks"]["identity_binding"], "uncovered")
        missing = {m["operator"] for m in report["mutations"] if m["verdict"]["status"] == "uncovered"}
        # Without a declarations sidecar no payee field is declared, so wrong_payee stays uncovered
        # whatever controls the family records. Every other gap is a semantic control too.
        self.assertIn("semantic_control:wrong_payee", missing)
        self.assertTrue(all(o.startswith("semantic_control:") for o in missing), missing)
        # The family routes callbacks by content: its recorded routing refusal stands in for the
        # callback missing_order_id control.
        routed, = [m["verdict"] for m in report["mutations"]
                   if m["fixture"] == "verify_callback/missing_order_id.json"]
        self.assertEqual(routed["status"], "not_applicable")
        self.assertIn("content routing refuses", routed["reason"])

    def starter(self):
        for path in ["sdk/rust", "third_party/cargo", "wit/v4"]:
            shutil.copytree(ROOT / path, self.dir / path, ignore=shutil.ignore_patterns("target"))
        for path in ["rust-toolchain.toml", "build-config.json", "scripts/generate-v4-sdk.sh", "scripts/build-v4.py"]:
            dest = self.dir / path
            dest.parent.mkdir(exist_ok=True)
            shutil.copyfile(ROOT / path, dest)
        subprocess.run(["git", "init", "-q"], cwd=self.dir, check=True)
        subprocess.run([CTL, "new", "--family", "demo-pay", "--type", "payment"], cwd=self.dir, check=True)
        env = dict(os.environ, PLUGINCTL=str(CTL), CONFORMANCE_REPO=str(ROOT))
        script = self.dir / "plugins/demo-pay/ci/check.sh"
        return lambda: subprocess.run([script, "--allow-uncommitted"], cwd=self.dir, env=env,
                                      capture_output=True, text=True)

    def test_generated_starter_passes_full_conformance(self):
        run = self.starter()()
        self.assertEqual(run.returncode, 0, run.stdout[-2000:] + run.stderr[-2000:])
        self.assertNotRegex(run.stdout, r"(?m)^  \w+  pending$")
        self.assertEqual(run.stdout.count("  mutations  passed\n"), 2)
        self.assertEqual(run.stdout.count("  identity_binding  passed\n"), 2)
        self.assertEqual(run.stdout.count('  DECLARED query message facts  {"evidence":'), 2)
        self.assertIn('"payee_on_wire":false', run.stdout)
        self.assertEqual(run.stdout.count("  replay  passed\n"), 2)

    def broken_starter(self, old, new, drop=()):
        check = self.starter()
        for role in ("trade", "verify"):
            for case in drop:
                (self.dir / f"plugins/demo-pay/{role}/fixtures/query_payment_{case}.json").unlink()
        protocol = self.dir / "plugins/demo-pay/protocol/src/lib.rs"
        source = protocol.read_text()
        self.assertIn(old, source)
        # Drop the family's own unit tests so that only conformance can notice the defect.
        broken = source.replace(old, new)
        protocol.write_text(broken[:broken.index("#[cfg(test)]")])
        return check()

    def test_catalogue_catches_a_plugin_that_ignores_the_order_number(self):
        # The recorded missing_order_id control already fails replay for this plugin. Drop it so
        # that the catalogue alone has to notice.
        run = self.broken_starter("    if parts.next()? != wire_id {\n        return None;\n    }\n",
                                  "    parts.next()?;\n    let _ = wire_id;\n", drop=("missing_order_id",))
        self.assertNotEqual(run.returncode, 0)
        self.assertIn("  mutations  failed\n", run.stdout)
        self.assertIn("order_number_substituted completed", run.stdout)
        # Without the order check the leading garbage of a malformed body is no longer noticed.
        self.assertIn("malformed completed", run.stdout)

    def test_host_contains_a_plugin_that_accepts_any_status(self):
        # A 502 cannot substantiate a result, so the host refuses on the plugin's behalf.
        run = self.broken_starter("        200 => (),\n        _ => return Err(Failure::Unknown(\"unexpected_response\".into())),",
                                  "        _ => (),")
        self.assertEqual(run.returncode, 0, run.stdout[-2000:])
        self.assertIn("  mutations  passed\n", run.stdout)

    def test_real_attribute_steps_and_missing_state_writers(self):
        pkg = shutil.copytree(self.root / "sim", self.dir / "stateful")
        manifest = json.loads((pkg / "manifest.json").read_bytes())
        manifest["max_response_bytes"] = 4096
        # The regenerated field and its marker have different byte lengths.
        fixture = pkg / "fixtures/query_payment_success.json"
        f = json.loads(fixture.read_bytes())
        response = f["exchanges"][0]["response"]
        body = json.loads(base64.b64decode(response["body"]))
        body["order"]["bank_mode"] = "{{slot:0}}"
        response["body"] = base64.b64encode(canonical(body)).decode()
        f["slots"] = [{"op":"digest","algorithm":"md5","parts":[{"data":"YQ=="}],"encoding":"hex"}]
        fixture.write_bytes(canonical(f))
        manifest["requires"].append("order.state@1")
        manifest["state"] = {"schema":1, "write":["create_payment"]}
        manifest["attributes"] = {"receipt.note":{"type":"text","max":32,"required":False}}
        (pkg / "manifest.json").write_bytes(canonical(manifest))
        report = self.invoke("conformance", "--dir", pkg, code=1)
        self.assertEqual(report["checks"]["replay"], "passed")
        self.assertEqual(report["checks"]["state"], "uncovered")
        self.assertEqual(report["checks"]["resources"], "passed",report["findings"])
        probe = next(p for p in report["resource_probes"] if p["fixture"].endswith(fixture.name)
                     and p["variant"] == "response_max/0")
        self.assertEqual(probe["response_bytes"],4096)
        self.assertTrue(all(any(p["variant"] == v and p["steps"][0]["fuel"] > 0
                                for p in report["resource_probes"])
                            for v in ["attribute/receipt.note","attributes_all"]))
        self.assertTrue(all(any(s["name"].endswith("/state/"+v) and s["status"] == "passed"
                                for s in report["scenarios"]) for v in ["absent","empty","malformed"]))

        # A bound recipe can attest the opaque bytes in a recorded synthetic read.
        # Keep the independently expected order facts and upstream evidence fixed.
        recording = json.loads((ROLE.parent / "record/trade.json").read_bytes())
        for filename, state in [("query_payment_success","b2xkLW9yZGVy"),("query_refund_success","b3RoZXItb3JkZXI=")]:
            witness = json.loads((pkg / "fixtures" / (filename+".json")).read_bytes())
            op = witness["operation"]
            witness["name"] = op+"/prior_state"
            witness["time"] = "2026-12-01T07:59:59Z"
            order = witness["input"].get("order",witness["input"])
            order["state"] = state
            (pkg / "fixtures" / (op+"_prior_state.json")).write_bytes(canonical(witness))
            original = next(s for s in recording["scenarios"] if s["name"] == op+"/success")
            recording["scenarios"].append(dict(original,name=witness["name"],clock=witness["time"],
                                               public_synthetic_state=state))
        recipe = self.dir / "state-recipe.json"
        recipe.write_bytes(canonical(recording))
        report = self.invoke("conformance","--dir",pkg,"--recipe",recipe,code=1)
        exercised = {s["name"].split("/")[-1] for s in report["scenarios"]
                     if s["name"].startswith("query_payment/success/state/") and s["status"]=="passed"}
        self.assertEqual(exercised,{"absent","empty","older","foreign","malformed"})

    def test_exercised_calls_and_broader_declared_authority(self):
        role = ROLE.parent / "verify"
        pkg = self.dir / "verify-sim"
        subprocess.run([CTL,"build","--plugin",role,"--out",pkg,"--allow-uncommitted"], check=True)
        sidecar = self.dir / "review.json"
        routes = [{"endpoint":"api","method":"POST","path":"/api/md5-demo/"+path,
                   "credential":"query_key","use":"signing","authority":"read_only"}
                  for path in ("query","refund-query")]
        authority = [{"credential":"query_key","scope":"money_moving","evidence":"Synthetic credential review",
                      "exception":"Synthetic read-only route exception"}]
        review = {"schema":SCHEMA,"routes":routes,"credential_authority":authority}
        sidecar.write_bytes(canonical(review))
        args = ("conformance","--dir",pkg,"--declarations",sidecar)
        # With every route declared, verification_only passes. The role's query responses are
        # unsigned and it has recorded no semantic controls yet, so only identity_binding remains.
        report = self.invoke(*args,code=1)
        self.assertEqual(report["checks"]["verification_only"],"passed")
        self.assertEqual({k for k, v in report["checks"].items() if v not in ("passed", "not_applicable")},
                         {"identity_binding"})
        self.assertTrue(all(m["operator"].startswith("semantic_control:") for m in report["mutations"]
                            if m["verdict"]["status"] == "uncovered"))
        access = report["verification_access"]
        self.assertEqual(access["credential_authority"],authority)
        # One call per recorded exchange, so recording another verify fixture changes no test.
        exchanges = sum(len(json.loads(f.read_bytes())["exchanges"]) for f in (pkg / "fixtures").glob("*.json"))
        self.assertEqual(len(access["calls"]),exchanges)
        self.assertTrue(all(c["classified"] and c["credential_use"] == [{"credential":"query_key","use":"signing"}]
                            for c in access["calls"]))
        routes.pop()
        sidecar.write_bytes(canonical(review))
        report = self.invoke(*args,code=1)
        self.assertEqual(report["checks"]["verification_only"],"failed")
        self.assertTrue(all(c["classified"] == (c["path"] == "/api/md5-demo/query")
                            for c in report["verification_access"]["calls"]))

    def test_usage_and_io(self):
        for args in [("lint",), ("inspect", "--dir", self.root / "absent"),
                     ("capabilities", "--risk", "high"), ("capabilities", "--tier"),
                     ("lint", "--plugin", ROLE, "--dir", self.root), ("inspect", "--nonsense", "x"),
                     ("capabilities", "--unreviewed", "--unreviewed")]:
            with self.subTest(args=args):
                self.invoke(*args, code=2)

    def test_source_lint_and_compatibility(self):
        source = self.dir / "plugins/sim-form-md5/trade"
        source.mkdir(parents=True)
        m = json.loads((ROLE / "manifest.json").read_bytes())
        previous = self.root / "sim"
        self.assertEqual(self.invoke("lint", "--plugin", ROLE)["compatibility"], "not_checked")
        for version, section, key, value, expected in [
            ("1.0.0+metadata", "config", "optional", {"type":"digits","max":8,"required":False}, 1),
            ("1.0.1", "config", "added", {"type":"digits","max":8,"required":True}, 1),
            ("1.0.1", "attributes", "buyer.token", {"type":"token","max":8,"required":True}, 1),
            ("1.0.1", "credentials", "extra", "shared", 1),
            ("1.1.0", "credentials", "extra", "shared", 0),
            ("1.0.1", "config", "account_id", {"type":"string","max":25,"required":True}, 0),
        ]:
            with self.subTest(section=section, key=key, version=version):
                current = dict(m, version=version)
                current[section] = {**m[section], key:value}
                (source / "manifest.json").write_bytes(canonical(current))
                result = self.invoke("lint", "--plugin", source, "--previous", previous, code=expected)
                self.assertEqual(result["compatibility"], "checked")
                self.assertTrue(result["findings"])
                self.assertTrue(any(f["path"] == "/version" for f in result["findings"]))
                self.assertEqual(any(f["severity"] == "error" for f in result["findings"]), expected == 1)
        for invalid in [dict(m, build={}), dict(m, type="verification"), dict(m, code="wrong"),
                        dict(m, requires=["unknown.name@1"])]:
            (source / "manifest.json").write_bytes(canonical(invalid))
            self.assertTrue(self.invoke("lint", "--plugin", source, code=1)["findings"])
        (source / "manifest.json").write_bytes(canonical(m))
        (source / "Cargo.toml").write_text((ROLE / "Cargo.toml").read_text().replace("query-payment", "query-refund"))
        self.assertTrue(self.invoke("lint", "--plugin", source, code=1)["findings"])

    def test_built_admission(self):
        target = shutil.copytree(self.root / "verify", self.dir / "pkg")
        self.invoke("lint", "--dir", target)
        with (target / "manifest.json").open("ab") as stream:
            stream.write(b" ")
        self.invoke("lint", "--dir", target, code=1)
        shutil.copyfile(self.root / "sim/manifest.json", target / "manifest.json")
        self.invoke("lint", "--dir", target, code=1)

    def test_approval_goldens(self):
        old = shutil.copytree(self.root / "sim", self.dir / "old")
        shutil.rmtree(old / "fixtures")
        m = json.loads((old / "manifest.json").read_bytes())
        steps = [{"digest":"md5","encoding":"hex"},{"digest":"sha256","encoding":"base64"}]
        m["secret_placements"] = [{"in":"query","name":"token","credential":"shared","transform":steps}]
        m["requires"].append("http.secret-query@1")
        (old / "manifest.json").write_bytes(canonical(m))
        current = shutil.copytree(old, self.dir / "current")
        m["endpoints"]["api"]["hosts"].insert(0, "added.example.com")
        m["callback"]["headers"].append("x-reference")
        steps.reverse()
        (current / "manifest.json").write_bytes(canonical(m))
        doc = self.invoke("inspect", "--dir", current)
        self.assertEqual([doc["schema"], doc["previous"], doc["changes"], doc["package"]["fixtures_sha256"]],
                         ["kaivo.plugin.inspect.v1", None, [], None])
        args = ("inspect", "--dir", current, "--previous", old)
        rows = self.invoke(*args)["changes"]
        self.assertEqual([(r["op"], r["path"], r["after"]) for r in rows
                          if r["path"].startswith("/manifest/")], [
            ("add", "/manifest/callback/headers/0", "x-reference"),
            ("add", "/manifest/endpoints/api/hosts/0", "added.example.com"),
            ("replace", "/manifest/secret_placements/0/transform/0/digest", "sha256"),
            ("replace", "/manifest/secret_placements/0/transform/0/encoding", "base64"),
            ("replace", "/manifest/secret_placements/0/transform/1/digest", "md5"),
            ("replace", "/manifest/secret_placements/0/transform/1/encoding", "hex")])
        human = self.invoke(*args, human=True)
        for heading in ["Package and provenance", "Endpoints and allowed hosts", "Credentials, placements and authority",
                        "Callback ingress and acknowledgements", "Attributes and buyer privacy", "Operations and capabilities",
                        "Resources and state", "Changes", "+ /manifest/callback/headers/0", "~ /manifest/secret_placements"]:
            self.assertIn(heading, human)

    def refund_package(self, shape):
        pkg = shutil.copytree(self.root / "sim", self.dir / "refunds")
        # The family may record its own refused second refund. Remove it so that each test
        # supplies exactly the refund-limit evidence it asserts about, whatever plugins/ holds.
        for path in (pkg / "fixtures").glob("*.json"):
            if json.loads(path.read_bytes())["expected"].get("code") == "refund_already_exists":
                path.unlink()
        (pkg / "conformance.json").write_bytes(canonical({"schema": SCHEMA, "refunds": shape}))
        return pkg

    def refund_scenarios(self, pkg):
        report = self.invoke("conformance", "--dir", pkg, code=1)
        self.assertEqual(report["checks"]["replay"], "passed", report["findings"])
        return {s["name"]: s for s in report["scenarios"]}

    def second_refund(self, pkg, *, refused):
        # Derive a distinct request for the same synthetic order. Only hash public
        # request bytes. The replay runner supplies every credential and signature.
        fixtures = pkg / "fixtures"
        f = json.loads((fixtures / "create_refund_success.json").read_bytes())
        f["name"] = "create_refund/second"
        f["time"] = "2026-12-01T08:05:00Z"
        original = f["input"]["refund_id"]
        second = original + "-second"
        f["input"]["refund_id"] = second
        exchange = f["exchanges"][0]
        body = base64.b64decode(exchange["request"]["body"]).replace(original.encode(), second.encode())
        exchange["request"]["body"] = base64.b64encode(body).decode()
        f["signatures"][0]["parts"][0]["sha256"] = hashlib.sha256(body.split(b"&sign=")[0]).hexdigest()
        if refused:
            negative = json.loads((fixtures / "create_refund_rejected.json").read_bytes())
            f["expected"] = dict(negative["expected"], code="refund_already_exists")
            exchange["response"] = negative["exchanges"][0]["response"]
            response = canonical({"result": "rejected", "code": "refund_already_exists"})
        else:
            f["expected"]["result"]["refund"]["refund_id"] = second
            response = base64.b64decode(exchange["response"]["body"]).replace(original.encode(), second.encode())
        exchange["response"]["body"] = base64.b64encode(response).decode()
        exchange["response"]["headers"]["content-length"] = [str(len(response))]
        (fixtures / "create_refund_second.json").write_bytes(canonical(f))

    def test_refund_shape_both_refusals(self):
        pkg = self.refund_package({"partial": False, "per_order": 1})
        self.second_refund(pkg, refused=True)
        rows = self.refund_scenarios(pkg)
        self.assertNotIn("partial_refunds", rows)
        for key, code in [("partial_refusal", "full_refund_required"),
                          ("second_refusal", "refund_already_exists")]:
            self.assertEqual(rows[key]["status"], "passed", rows[key])
            self.assertIn(code, rows[key]["reason"])

    def test_refund_shape_missing_second(self):
        pkg = self.refund_package({"partial": False})
        rows = self.refund_scenarios(pkg)
        self.assertEqual(rows["partial_refusal"]["status"], "passed")
        self.assertEqual(rows["second_refusal"]["status"], "uncovered")

    def test_refund_shape_missing_partial(self):
        pkg = self.refund_package({"partial": True, "per_order": 1})
        self.second_refund(pkg, refused=True)
        # The guest still returns full_refund_required, but the request now asks
        # for the full amount. The code alone cannot prove the partial control.
        path = pkg / "fixtures/create_refund_rejected.json"
        f = json.loads(path.read_bytes())
        f["input"]["order"]["money"] = f["input"]["money"]
        f["input"]["total"] = f["input"]["money"]
        path.write_bytes(canonical(f))
        rows = self.refund_scenarios(pkg)
        self.assertEqual(rows["partial_refusal"]["status"], "uncovered")
        self.assertEqual(rows["second_refusal"]["status"], "passed")

    def test_refund_shape_transport_and_unlinked_refusals(self):
        pkg = self.refund_package({"partial": False, "per_order": 1})
        fixtures = pkg / "fixtures"
        # Only the timeout asks for a partial refund. The second refusal has
        # a distinct ID and the correct code, but no first refund in its account.
        for name, order_amount, total in [("rejected", "50", "50"), ("timeout", "200", "100")]:
            path = fixtures / f"create_refund_{name}.json"
            f = json.loads(path.read_bytes())
            f["input"]["order"]["money"]["amount"] = order_amount
            f["input"]["total"]["amount"] = total
            path.write_bytes(canonical(f))
        self.second_refund(pkg, refused=True)
        # Move the successful create and its corroborating query out of the
        # second attempt's account by changing the synthetic credential profile.
        for op in ["create_refund", "query_refund"]:
            path = fixtures / f"{op}_success.json"
            f = json.loads(path.read_bytes())
            f["credentials"]["shared"]["bytes"] = 24
            path.write_bytes(canonical(f))
        rows = self.refund_scenarios(pkg)
        for key in ["partial_refusal", "second_refusal"]:
            self.assertEqual(rows[key]["status"], "uncovered")

    def test_refund_shape_guest_parse_error_is_not_a_refusal(self):
        pkg = self.refund_package({"partial": False})
        fpath = pkg / "fixtures/create_refund_rejected.json"
        f = json.loads(fpath.read_bytes())
        # Preserve the required rejected scenario with a full-amount input.
        full = json.loads(fpath.read_bytes())
        full["input"]["order"]["money"] = full["input"]["money"]
        full["input"]["total"] = full["input"]["money"]
        fpath.write_bytes(canonical(full))
        f["name"] = "create_refund/unreadable"
        response = f["exchanges"][0]["response"]
        response["body"] = base64.b64encode(b"{").decode()
        response["headers"]["content-length"] = ["1"]
        f["expected"] = {"category": "unknown", "code": "plugin_error",
                         "diagnostic": "response_json", "requests": 1, "responses": 1}
        (pkg / "fixtures/create_refund_unreadable.json").write_bytes(canonical(f))
        rows = self.refund_scenarios(pkg)
        self.assertEqual(rows["partial_refusal"]["status"], "uncovered")

    def test_refund_shape_successful_partial(self):
        pkg = self.refund_package({"partial": False})
        path = pkg / "fixtures/create_refund_success.json"
        f = json.loads(path.read_bytes())
        f["input"]["order"]["money"]["amount"] = "200"
        path.write_bytes(canonical(f))
        rows = self.refund_scenarios(pkg)
        self.assertEqual(rows["partial_refusal"]["status"], "failed")
        self.assertIn("create_refund/success", rows["partial_refusal"]["reason"])

    def test_refund_shape_successful_second(self):
        pkg = self.refund_package({"partial": True, "per_order": 1})
        self.second_refund(pkg, refused=False)
        rows = self.refund_scenarios(pkg)
        self.assertEqual(rows["second_refusal"]["status"], "failed")
        self.assertIn("create_refund/second", rows["second_refusal"]["reason"])

    def test_refund_shape_undeclared(self):
        rows = self.refund_scenarios(self.root / "sim")
        self.assertEqual(rows["partial_refunds"]["status"], "uncovered")
        self.assertNotIn("partial_refusal", rows)

    def test_refund_shape_allows_multiple_partial_refunds(self):
        pkg = self.refund_package({"partial": True, "per_order": 2})
        self.second_refund(pkg, refused=False)
        rows = self.refund_scenarios(pkg)
        self.assertEqual(rows["partial_refunds"]["status"], "uncovered")
        self.assertEqual(rows["refund_limit"]["status"], "passed")

    def test_refund_shape_without_create(self):
        pkg = self.dir / "query-only"
        subprocess.run([CTL, "build", "--plugin", ROLE.parent / "verify",
                        "--out", pkg, "--allow-uncommitted"], check=True)
        rows = self.refund_scenarios(pkg)
        self.assertEqual(rows["partial_refunds"]["status"], "not_applicable")

    def test_refund_shape_wrong_role(self):
        sidecar = self.dir / "conformance.json"
        sidecar.write_bytes(canonical({"schema": SCHEMA, "refunds": {"partial": False}}))
        for cmd in ["conformance", "inspect"]:
            with self.subTest(cmd=cmd):
                doc = self.invoke(cmd, "--dir", self.root / "verify", "--declarations", sidecar, code=1)
                self.assertTrue(any("create_refund" in f["message"] for f in doc["findings"]))

    def test_refund_shape_visibility(self):
        shape = {"partial": False, "per_order": 1}
        pkg = self.refund_package(shape)
        self.assertEqual(self.invoke("inspect", "--dir", pkg)["derived"]["refunds"], shape)
        human = self.invoke("inspect", "--dir", pkg, human=True)
        for token in ["Refunds", "refunds.partial  false", "refunds.per_order  1"]:
            self.assertIn(token, human)
        report = self.invoke("conformance", "--dir", pkg, code=1)
        self.assertEqual(report["refunds"], shape)
        report_text = self.invoke("conformance", "--dir", pkg, human=True, code=1)
        self.assertIn('  refunds  {"partial":false,"per_order":1}', report_text)

    def test_declared_authority_and_digest(self):
        pkg = self.root / "verify"
        previous = self.dir / "previous.json"
        current = self.dir / "conformance.json"
        def data(scope):
            return {"schema":SCHEMA, "credential_authority":[{"credential":"merchant_key",
                    "scope":scope, "evidence":"family review", "exception":"A136(3)"}]}
        previous.write_bytes(canonical(data("read_only")))
        current.write_bytes(canonical(data("money_moving")) + b"\n")
        args = ("inspect", "--dir", pkg, "--previous", pkg, "--declarations", current,
                "--previous-declarations", previous)
        doc = self.invoke(*args)
        self.assertEqual(doc["declarations_sha256"], hashlib.sha256(current.read_bytes()).hexdigest())
        self.assertEqual(doc["package"]["package_sha256"], doc["previous"]["package_sha256"])
        self.assertEqual(doc["derived"]["verification_access"]["status"], "exception")
        self.assertIn(("read_only","money_moving"), [(r["before"],r["after"]) for r in doc["changes"]
                                                      if r["path"].endswith("/scope")])
        self.assertIn("A136(3)", self.invoke(*args, human=True))
        for bad in [{"schema":"v0"}, {"schema":SCHEMA,"exempt":["amount"]},
                    {"schema":SCHEMA,"unsigned_messages":[{"operation":"query_payment","pass":True}]},
                    {"schema":SCHEMA,"credential_authority":[{"credential":"merchant_key","scope":"all","evidence":"x"}]}]:
            current.write_bytes(canonical(bad))
            self.invoke("inspect", "--dir", pkg, "--declarations", current, code=1)

    def test_malformed_and_absent_fixtures(self):
        pkg = shutil.copytree(self.root / "verify", self.dir / "pkg")
        report = self.invoke("conformance", "--dir", pkg, code=1)
        self.assertEqual(report["checks"]["replay"], "awaiting_fixtures")
        self.assertEqual([(s["name"], s["status"]) for s in report["scenarios"]],
                         [("partial_refunds", "not_applicable")])
        (pkg / "fixtures").write_text("wrong entry type")
        self.invoke("inspect", "--dir", pkg, code=1)
        (pkg / "fixtures").unlink()
        (pkg / "fixtures").mkdir()
        (pkg / "fixtures/bad.json").write_text("{}")
        malformed = self.invoke("inspect", "--dir", pkg, code=1)
        self.assertEqual(malformed["findings"], [{"severity":"error","path":"/fixtures",
                                                  "message":"invalid sample fixtures/bad.json"}])
        self.invoke("conformance", "--dir", pkg, code=1)
        self.assertNotEqual(self.invoke("conformance", "--dir", pkg, code=1)["checks"]["replay"], "awaiting_fixtures")

    def test_structure_enforces_fixture_read_budget(self):
        pkg = shutil.copytree(self.root / "verify", self.dir / "pkg")
        (pkg / "fixtures").mkdir()
        with (pkg / "fixtures/oversized.json").open("wb") as stream:
            stream.truncate((1 << 20) + 1)
        d = self.invoke("conformance", "--dir", pkg, code=1)
        self.assertEqual(d["checks"]["structure"], "failed")
        self.assertEqual(d["checks"]["replay"], "pending")
        self.assertIsNone(d["baseline"])

    def test_double_replay_and_pending(self):
        pkg = self.root / "sim"
        output = subprocess.check_output([CTL, "replay", "--dir", pkg, "--out", self.dir / "baseline"])
        digests = dict(line.split() for line in output.decode().splitlines())
        d = self.invoke("conformance", "--dir", pkg, code=1)
        self.assertEqual(d["schema"], "kaivo.plugin.conformance.v1")
        self.assertEqual(d["baseline"], digests)
        self.assertEqual({k for k,v in d["checks"].items() if v=="pending"}, set())
        self.assertEqual(d["checks"]["scenarios"], "uncovered")
        self.assertIsNotNone(d["resource_peaks"])
        self.assertTrue(d["mutations"])
        self.assertFalse([m for m in d["mutations"] if m["verdict"]["status"] == "failed"])
        self.assertTrue(d["scenarios"])
        # Change the expected result while retaining a complete, parseable set.
        target = shutil.copytree(pkg, self.dir / "mismatch")
        path = target / "fixtures/query_payment_success.json"
        f = json.loads(path.read_bytes())
        f["expected"]["result"]["payment"]["upstream_id"] = "another"
        path.write_bytes(canonical(f))
        self.invoke("inspect", "--dir", target)
        failed = self.invoke("conformance", "--dir", target, code=1)
        self.assertEqual(failed["checks"]["replay"], "failed")
        self.assertIsNone(failed["baseline"])

    def test_sidecar_and_recipe_binding(self):
        target = shutil.copytree(self.root / "verify", self.dir / "pkg")
        sidecar = target / "conformance.json"
        sidecar.write_text(json.dumps({"schema":SCHEMA, "routes":[{
            "endpoint":"api","method":"GET","path":"/lookup","action":None,
            "credential":"merchant_key","use":"placement","authority":"read_only"}]}))
        recipe = self.dir / "public.json"
        recipe.write_bytes((ROOT / "plugins/sim-form-md5/record/verify.json").read_bytes())
        report = self.invoke("conformance", "--dir", target, "--recipe", recipe, code=1)
        self.assertEqual(report["recipe_sha256"], hashlib.sha256(recipe.read_bytes()).hexdigest())
        self.assertEqual(report["declarations_sha256"], hashlib.sha256(sidecar.read_bytes()).hexdigest())
        self.assertEqual(report["checks"]["verification_only"], "pending")
        self.assertEqual(report["verification_access"]["calls"],[])
        self.assertEqual(report["verification_access"]["credential_authority"][0]["scope"],"unknown")
        declared = json.loads(sidecar.read_bytes())
        declared["unsigned_messages"] = [{"operation":"create_refund","message":{"exchange":0},"evidence":"review"}]
        sidecar.write_bytes(canonical(declared))
        self.invoke("inspect", "--dir", target, code=1)

    def test_placeholder_refusals(self):
        target = self.dir / "package"
        shutil.copytree(self.root / "sim", target)
        manifest = target / "manifest.json"
        value = json.loads(manifest.read_bytes())
        value["requires"].append("crypto.seal@1")
        manifest.write_bytes(canonical(value))
        expected = ("capability_not_implemented: crypto.seal@1 (promotion: crypto.seal@1 "
                    "about 1 person-day for RSA-OAEP field encryption (seal))")
        with self.subTest(command="lint"):
            finding, = self.invoke("lint", "--dir", target, code=1)["findings"]
            self.assertEqual(finding["message"], expected)
        with self.subTest(command="package"):
            result = subprocess.run([CTL, "package", "--dir", target, "--out", self.dir / "out"],
                                    capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(expected, result.stderr)

    def test_capability_rows(self):
        d = self.invoke("capabilities", "--unreviewed", "--tier", "implemented", "--risk", "R2")
        rows = d["rows"]
        frozen, = rows
        self.assertEqual(frozen["name"], "abi.v3@1")
        self.assertEqual([frozen[k] for k in ["host_supported","enabled_by_default","frozen_generation","review"]],
                         [True, True, True, None])
        registry = json.loads((ROOT / "crates/plugin-package/registry/capabilities.json").read_bytes())
        listing = self.invoke("capabilities")
        self.assertEqual(listing["schema"], "kaivo.plugin.capabilities.v1")
        self.assertEqual({r["name"]: r["promotion"] for r in listing["rows"]},
                         {r["name"]: r.get("promotion") for r in registry["capabilities"]})
        self.assertEqual({r["name"]: r["review"] for r in listing["rows"]},
                         {r["name"]: r.get("review") for r in registry["capabilities"]})
        reviewer = "A159 S11 review session"
        reviewed = self.invoke("capabilities", "--reviewer", reviewer)
        self.assertEqual([r["name"] for r in reviewed["rows"]],
                         [c["name"] for c in registry["capabilities"]
                          if c.get("review", {}).get("reviewer") == reviewer])
        for row in listing["rows"]:
            expected = row["name"] == "abi.v3@1" or (
                row["tier"] == "implemented" and row["review"] is not None and row["risk"] != "R2")
            self.assertEqual(row["enabled_by_default"], expected, row["name"])
        self.assertIn("about 4.5 person-days for continue with collect and display instructions",
                      self.invoke("capabilities", "--tier", "stub", human=True))
        mappings = json.loads((ROOT / "crates/plugin-conformance/registry/simulator-coverage.json").read_bytes())
        self.assertEqual(d["missing_coverage"], sorted(c["name"] for c in registry["capabilities"]
                                                      if c["tier"] == "implemented" and c["name"] not in mappings))
        self.assertEqual(self.invoke("capabilities", "--reviewer", "absent")["rows"], [])


class FamilyChecks(unittest.TestCase):
    setUp = Commands.setUp
    invoke = Commands.invoke

    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.trade = Path(temp.name) / "trade"
        cls.verify = Path(temp.name) / "verify"
        for pkg in [cls.trade, cls.verify]:
            subprocess.run([CTL, "build", "--plugin", ROOT / "plugins/epay-v2" / pkg.name,
                            "--out", pkg, "--allow-uncommitted"], check=True)

    def test_terminal_unknown_and_separate_query_witness(self):
        pkg = shutil.copytree(self.trade, self.dir / "witness")
        fixtures = pkg / "fixtures"
        create = json.loads((fixtures / "create_refund_driver_16_5.json").read_bytes())
        timeout = json.loads((fixtures / "create_refund_timeout.json").read_bytes())
        create["name"] = "create_refund/driver_1_0"
        create["expected"] = timeout["expected"]
        create["slots"] = []
        create["exchanges"][0].pop("response")
        create["exchanges"][0]["error"] = timeout["exchanges"][0]["error"]
        (fixtures / "create_refund_driver_1_0.json").write_bytes(canonical(create))
        recipe = self.dir / "recipe.json"
        recipe.write_bytes(canonical({"version": 1, "role": "trade", "scenarios": [
            {"name": "create_refund/timeout", "actions": [{"run": "create_refund"}]},
            {"name": "query_refund/success", "actions": [{"run": "create_refund"}, {"run": "query_refund"}]},
            {"name": "create_refund/signature_error", "actions": [{"run": "create_refund"}]},
        ]}))
        report = self.invoke("conformance", "--dir", pkg, "--recipe", recipe, code=1)
        self.assertEqual(report["checks"]["replay"], "passed", report["findings"])
        row = next(s for s in report["scenarios"] if s["name"] == "unknown_dispatch_queries")
        self.assertEqual(row["status"], "passed", row)

    def test_single_event_protocol_still_requires_duplicate_delivery(self):
        sidecar = self.dir / "events.json"
        sidecar.write_bytes(canonical({"schema": SCHEMA,
            "events": {"per_order": 1, "evidence": "Synthetic protocol section 2"}}))
        report = self.invoke("conformance", "--dir", self.trade, "--declarations", sidecar, code=1)
        self.assertEqual(report["checks"]["structure"], "passed", report["findings"])
        rows = {s["name"]: s for s in report["scenarios"]}
        self.assertEqual(rows["duplicate_events"]["status"], "passed")
        self.assertEqual(rows["reordered_events"]["status"], "not_applicable")
        self.assertIn("events.per_order", rows["reordered_events"]["reason"])

    def test_inspect_event_limit_and_evidence(self):
        sidecar = self.dir / "events.json"
        events = {"per_order": 1, "evidence": "Synthetic protocol section 2"}
        sidecar.write_bytes(canonical({"schema": SCHEMA, "events": events}))
        args = ("inspect", "--dir", self.trade, "--declarations", sidecar)
        with self.subTest(output="json"):
            self.assertEqual(self.invoke(*args)["derived"].get("events"), events)
        with self.subTest(output="human"):
            human = self.invoke(*args, human=True)
            self.assertIn("\nEvents per order\n", human)
            section = human.split("Events per order\n", 1)[1].split("\n\n", 1)[0]
            self.assertIn("events.per_order  1", section)
            self.assertIn('events.evidence  "Synthetic protocol section 2"', section)

    def test_single_event_declaration_disagrees_with_two_manifest_kinds(self):
        pkg = shutil.copytree(self.trade, self.dir / "events")
        (pkg / "conformance.json").write_bytes(canonical({"schema": SCHEMA,
            "events": {"per_order": 1, "evidence": "Synthetic protocol section 2"}}))
        path = pkg / "manifest.json"
        manifest = json.loads(path.read_bytes())
        manifest["callback"]["events"] = ["payment", "refund"]
        if "callback.event-refund@1" not in manifest["requires"]:
            manifest["requires"].append("callback.event-refund@1")
        path.write_bytes(canonical(manifest))
        report = self.invoke("conformance", "--dir", pkg, code=1)
        self.assertEqual(report["checks"]["structure"], "failed")
        self.assertTrue(any("events.per_order" in f["message"] and "kind" in f["message"]
                            for f in report["findings"]), report["findings"])

    def test_attribute_in_request_has_partial_measurement(self):
        report = self.invoke("conformance", "--dir", self.trade, code=1)
        self.assertEqual(report["checks"]["replay"], "passed", report["findings"])
        rows = {p["variant"]: p for p in report["resource_probes"]
                if p["fixture"].endswith("create_payment_success.json")}
        baseline_steps = len(rows["baseline"]["steps"])
        for variant in ["attribute/buyer.ip", "attributes_all"]:
            with self.subTest(variant=variant):
                probe = rows[variant]
                self.assertEqual(probe["outcome"], "transport_connect")
                self.assertEqual(probe["diverged_at_request"], 0)
                self.assertGreater(probe["steps"][0]["fuel"], 0)
                self.assertEqual(probe["unmeasured_steps"], baseline_steps - len(probe["steps"]))

        human = self.invoke("conformance", "--dir", self.trade, code=1, human=True)
        partials = [p for p in report["resource_probes"] if "diverged_at_request" in p]
        lines = [line[line.index("PARTIAL "):] for line in human.splitlines() if "PARTIAL " in line]
        expected = [f"PARTIAL {p['fixture']} {p['variant']} diverged_at_request={p['diverged_at_request']} "
                    f"unmeasured_steps={p['unmeasured_steps']}" for p in partials]
        self.assertCountEqual(lines, expected)

    def test_only_the_fixture_wire_id_matches_a_path_segment(self):
        pkg = shutil.copytree(self.verify, self.dir / "verify")
        path = pkg / "fixtures/query_payment_timeout.json"
        f = json.loads(path.read_bytes())
        f["input"]["order_id"] = "query"
        req = f["exchanges"][0]["request"]
        body = base64.b64decode(req["body"]).replace(b"test-epay-qp-timeout", b"query")
        req["body"] = base64.b64encode(body).decode()
        signed = b"&".join(pair for pair in body.split(b"&") if not pair.startswith((b"sign=", b"sign_type=")))
        f["signatures"][0]["parts"][0]["sha256"] = hashlib.sha256(signed).hexdigest()
        path.write_bytes(canonical(f))
        (pkg / "conformance.json").write_bytes(canonical({"schema": SCHEMA, "routes": [{
            "method": "POST", "endpoint": "api", "path": "/api/pay/{order_wire_id}",
            "credential": "query_private_key", "use": "signing", "authority": "read_only"}]}))
        report = self.invoke("conformance", "--dir", pkg, code=1)
        self.assertEqual(report["checks"]["replay"], "passed", report["findings"])
        calls = report["verification_access"]["calls"]
        self.assertEqual([c["fixture"] for c in calls if c["classified"]],
                         [next(c["fixture"] for c in calls if c["fixture"].endswith(path.name))])

if __name__ == "__main__":
    os.environ["CARGO_NET_OFFLINE"] = "true"
    unittest.main()
