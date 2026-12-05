"""Repository gate policy for fixture-backed roles and fixture-free builds."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

CRATE = Path(__file__).resolve().parents[1]
CHECKER = CRATE / "check_roles.py"
FAMILY_CHECKS = ("scenarios", "state", "resources", "verification_only", "mutations", "identity_binding")


class Gate(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.role = self.root / "plugins/sample/trade"
        self.role.mkdir(parents=True)
        self.fixtures = self.role / "fixtures"
        self.fixtures.mkdir()
        (self.fixtures / "case.json").write_text("{}")
        ctl = self.root / "target/debug/pluginctl"
        ctl.parent.mkdir(parents=True)
        ctl.write_text("""#!/bin/sh
case "$1" in
    capabilities) cat "$LISTING";;
    lint) exit "${LINT_EXIT:-0}";;
    conformance)
        echo "$@" >&2
        cat "$REPORT"
        exit "$REPORT_EXIT";;
esac
""")
        ctl.chmod(0o755)
        self.listing = {"schema": "kaivo.plugin.capabilities.v1", "coverage_references": "checked",
                        "missing_coverage": []}
        self.empty = json.loads((CRATE / "examples/conformance.json").read_bytes())
        self.empty["coverage_references"] = "checked"
        self.report = {**self.empty, "checks": {**self.empty["checks"], "replay": "passed",
                       "state": "not_applicable", "scenarios": "passed",
                       "verification_only": "not_applicable", "resources": "passed",
                       "mutations": "passed", "identity_binding": "passed"},
                       "baseline": dict.fromkeys(("package_sha256", "fixtures_sha256", "regression_sha256"), "0" * 64)}

    def test_reflection_failure_is_a_host_gap(self):
        report = dict(self.report, checks={**self.report["checks"], "mutations": "failed"})
        report["mutations"] = [{"fixture": "q.json", "operator": "reflected_credential",
                                "verdict": {"status": "failed", "field": "token",
                                            "label": "host_containment", "reason": "completed"}}]
        report["findings"] = [{"severity": "error", "path": "/checks/mutations/q.json/reflected_credential",
                               "message": "token: completed"}]
        result = self.gate(report, 1)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("reflected_credential", result.stderr)

    def test_unexpected_route_containment_remains_a_reported_exemption(self):
        row = {"fixture": "route.json", "operator": "reflected_credential",
               "verdict": {"status": "not_applicable", "field": "token",
                           "reason": "route loads no credentials (standard 4.16)"}}
        message = "token: route returned not_sent / secret_leak (credential in output: false)"
        report = dict(self.report, mutations=[row], findings=[{
            "severity": "review", "path": "/checks/mutations/route.json/reflected_credential",
            "message": message}])
        result = self.gate(report, 0, strict=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(message, result.stdout)

    def gate(self, report, code, *, strict=False, lint=0):
        path = self.root / "report.json"
        path.write_text(report if isinstance(report, str) else json.dumps(report))
        listing = self.root / "capabilities.json"
        listing.write_text(json.dumps(self.listing))
        env = dict(os.environ, REPORT=str(path), REPORT_EXIT=str(code), LINT_EXIT=str(lint), LISTING=str(listing))
        return subprocess.run([sys.executable, "-B", CHECKER, "--repo", self.root,
                               *(["--strict-families"] if strict else [])],
                              env=env, capture_output=True, text=True)

    def test_family_findings_in_both_modes(self):
        findings = [{"severity": "error", "path": f"/checks/{key}/case", "message": f"{key} evidence"}
                    for key in FAMILY_CHECKS]
        report = dict(self.report, findings=findings)
        report["checks"].update(scenarios="uncovered", state="uncovered", resources="failed", verification_only="failed",
                                mutations="failed", identity_binding="uncovered")
        for strict in (False, True):
            result = self.gate(report, 1, strict=strict)
            self.assertEqual(result.returncode, int(strict), result.stderr)
            self.assertIn("family findings", result.stdout)
            self.assertRegex(result.stdout, r"plugins/sample/trade\s+6 findings")
            for finding in findings:
                self.assertIn(f"{finding['path']} {finding['message']}", result.stdout)

    def test_partial_probe_counts_and_unmeasured_steps(self):
        probe = {"fixture": "create.json", "variant": "attribute/buyer.device", "outcome": "transport_connect",
                 "category": "not_sent", "diagnostic": None, "response_bytes": None,
                 "steps": [{"fuel": 10, "memory_bytes": 1024}]}
        rows = [dict(probe, diverged_at_request=0, unmeasured_steps=2),
                dict(probe, variant="attributes_all", diverged_at_request=0, unmeasured_steps=3), probe]
        for probes, count, steps in [(rows, 2, 5), ([], 0, 0)]:
            with self.subTest(count=count):
                result = self.gate(dict(self.report, resource_probes=probes), 0, strict=True)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertRegex(result.stdout, rf"plugins/sample/trade [^\n]*partial_probes={count} unmeasured_steps={steps}\b")
        for key in ["unmeasured_steps", "diverged_at_request"]:
            row = dict(rows[0])
            del row[key]
            self.assertNotEqual(self.gate(dict(self.report, resource_probes=[row]), 0).returncode, 0)

    def test_only_reviews_describing_a_partial_row_are_informational(self):
        row = {"fixture": "create.json", "variant": "attributes_all", "outcome": "transport_connect",
               "category": "not_sent", "diagnostic": None, "response_bytes": None,
               "steps": [{"fuel": 10, "memory_bytes": 1024}], "diverged_at_request": 0, "unmeasured_steps": 2}
        review = {"severity": "review", "path": "/resource_probes/0",
                  "message": "PARTIAL create.json attributes_all diverged_at_request=0 unmeasured_steps=2"}
        for note, code in [(review, 0), (dict(review, severity="error"), 1),
                           (dict(review, message="other evidence"), 1), (dict(review, path="/resource_probes/1"), 1)]:
            with self.subTest(note=note):
                result = self.gate(dict(self.report, resource_probes=[row], findings=[note]), 0, strict=True)
                self.assertEqual(result.returncode, code, result.stderr)

    def test_pending_mutation_checks_are_tooling_errors(self):
        for check in ("mutations", "identity_binding"):
            report = dict(self.report, checks={**self.report["checks"], check: "pending"})
            result = self.gate(report, 1)
            self.assertNotEqual(result.returncode, 0, result.stdout)
            self.assertIn(f"{check} pending", result.stderr)
            self.assertNotIn("--allow-pending", result.stderr)

    def test_harness_failures_fail_the_default_gate(self):
        # A diverging control or an unrunnable variant is reported under /tooling/, even when
        # family findings of the same check are present.
        for message in ("unchanged control diverged from strict replay",
                        "/f: variant could not run: out of memory in wasm engine"):
            findings = [{"severity": "error", "path": "/checks/mutations/case/field_removed", "message": "family"},
                        {"severity": "error", "path": "/tooling/mutations/case", "message": message}]
            report = dict(self.report, findings=findings, checks={**self.report["checks"], "mutations": "failed"})
            result = self.gate(report, 1)
            self.assertNotEqual(result.returncode, 0, result.stdout)
            self.assertIn(f"/tooling/mutations/case {message}", result.stderr)

    def test_clean_fixture_backed_role_passes_in_strict_mode(self):
        self.assertEqual(self.gate(self.report, 0, strict=True).returncode, 0)
        self.assertNotEqual(self.gate(self.report, 1).returncode, 0)

    def test_invalid_registry_listing_fails(self):
        valid = self.listing
        for key, value in [("schema", "v2"), ("coverage_references", "unchecked"), ("missing_coverage", {})]:
            with self.subTest(key=key):
                self.listing = {**valid, key: value}
                self.assertNotEqual(self.gate(self.report, 0).returncode, 0)

    def test_tooling_errors_fail_even_with_family_findings(self):
        self.report["checks"]["scenarios"] = "uncovered"
        self.report["findings"] = [{"severity": "error", "path": "/checks/scenarios/reorder", "message": "missing pair"}]
        checks = self.report["checks"]
        for label, report, code in [
            ("crash", self.report, 2), ("signal", self.report, 139), ("unexpected success", self.report, 0),
            ("missing report", "", 1), ("bad JSON", "[", 1), ("wrong schema", dict(self.report, schema="v2"), 1),
            ("duplicate status", json.dumps(self.report).replace('"structure": "passed"',
                                                                 '"structure": "failed", "structure": "passed"'), 1),
            ("wrong field type", dict(self.report, resource_probes=[1.5]), 1),
            ("missing member", {k:v for k,v in self.report.items() if k != "resource_peaks"}, 1),
            ("missing check", dict(self.report, checks={k:v for k,v in checks.items() if k != "state"}), 1),
            ("structure", dict(self.report, checks={**checks, "structure":"failed"}), 1),
            ("baseline mismatch", dict(self.report, checks={**checks, "replay":"failed"}), 1),
            ("missing baseline", dict(self.report, baseline=None), 1),
            ("coverage", dict(self.report, checks={**checks, "coverage":"failed"}), 1),
            ("unchecked registry", dict(self.report, coverage_references="unchecked"), 1),
            ("pending resource check", dict(self.report, checks={**checks, "resources":"pending"}), 1),
            ("unexplained failure", dict(self.report, checks={**checks, "resources":"failed"}), 1),
            ("unexpected finding", dict(self.report, findings=self.report["findings"] + [
                {"severity":"error", "path":"/fixtures", "message":"baseline mismatch"}]), 1),
        ]:
            with self.subTest(label=label):
                self.assertNotEqual(self.gate(report, code).returncode, 0)

    def test_fixture_free_role_and_lint(self):
        self.fixtures.joinpath("case.json").unlink()
        for strict in (False, True):
            self.assertEqual(self.gate(self.empty, 1, strict=strict).returncode, 0)
        self.assertNotEqual(self.gate(self.report, 1).returncode, 0)
        (self.role / "manifest.json").write_text('{"abi_version":"4"}')
        self.assertNotEqual(self.gate(self.empty, 1, lint=1).returncode, 0)


if __name__ == "__main__":
    unittest.main()
