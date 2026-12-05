"""Run the offline checks for every role, retaining all family findings."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time

from schema_validation import validate

FAMILY_CHECKS = {"scenarios", "state", "resources", "verification_only", "mutations", "identity_binding"}


def unique_members(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate report member {key}")
        obj[key] = value
    return obj


def partial_probes(report):
    reviews = {}
    unmeasured = 0
    for index, probe in enumerate(report["resource_probes"]):
        if ("diverged_at_request" in probe) != ("unmeasured_steps" in probe):
            raise ValueError(f"resource_probes/{index} has incomplete partial measurement fields")
        if "diverged_at_request" in probe:
            reviews[f"/resource_probes/{index}"] = (
                f"PARTIAL {probe['fixture']} {probe['variant']} diverged_at_request={probe['diverged_at_request']} "
                f"unmeasured_steps={probe['unmeasured_steps']}")
            unmeasured += probe["unmeasured_steps"]
    return reviews, unmeasured


def check_report(report, has_fixtures, exit_code, partial_reviews):
    checks = report["checks"]
    errors = []
    family = []
    explained = set()
    for finding in report["findings"]:
        path = finding["path"]
        if has_fixtures and finding["severity"] == "review" and partial_reviews.get(path) == finding["message"]:
            continue
        detail = f"{path} {finding['message']}"
        if path.startswith("/checks/mutations/") and path.endswith("/reflected_credential"):
            if has_fixtures and finding["severity"] == "review" and any(
                    m["operator"] == "reflected_credential" and m["verdict"]["status"] == "not_applicable"
                    and path == f"/checks/mutations/{m['fixture']}/reflected_credential"
                    for m in report["mutations"]):
                print(f"REVIEW {detail}", flush=True)
            else:
                errors.append(detail)
            continue
        parts = path.split("/", 3)
        if (has_fixtures and parts[:2] == ["", "checks"] and len(parts) >= 3
                and parts[2] in FAMILY_CHECKS and checks[parts[2]] in {"failed", "uncovered"}):
            family.append(detail)
            explained.add(parts[2])
        else:
            errors.append(detail)

    if report["coverage_references"] != "checked":
        errors.append("coverage registry references were not checked")
    if (report["baseline"] is not None) != has_fixtures:
        errors.append("baseline digests disagree with fixture presence")

    for name, status in checks.items():
        if name in {"structure", "coverage"}:
            accepted = status == "passed"
        elif name == "replay":
            accepted = status == ("passed" if has_fixtures else "awaiting_fixtures")
        elif not has_fixtures:
            accepted = status == "pending"
        else:
            accepted = (status == "passed" or (name != "resources" and status == "not_applicable")
                        or name in explained)
        if not accepted:
            errors.append(f"{name} {status}")

    # An accepted report can explain exit 1 only by missing fixtures or family findings.
    expected_exit = int(not has_fixtures or bool(family))
    if not errors and exit_code != expected_exit:
        errors.append(f"conformance exited {exit_code}, report implies {expected_exit}")
    return family, errors


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--repo", type=Path, required=True)
    parser.add_argument("--strict-families", action="store_true")
    options = parser.parse_args()
    root = options.repo.resolve()
    schema = json.loads((Path(__file__).parent / "schema/conformance.v1.json").read_bytes())
    ctl = root / "target/debug/pluginctl"
    listing = json.loads(subprocess.check_output([ctl, "capabilities", "--repo", root, "--format", "json"]),
                         object_pairs_hook=unique_members)
    if (not isinstance(listing, dict) or listing.get("schema") != "kaivo.plugin.capabilities.v1"
            or listing.get("coverage_references") != "checked" or not isinstance(listing.get("missing_coverage"), list)
            or not all(isinstance(name, str) for name in listing["missing_coverage"])):
        sys.exit("invalid capabilities report for the checkout")
    print("Implemented capabilities without simulator mappings:", *listing["missing_coverage"], flush=True)
    roles = sorted(p for p in (root / "plugins").glob("*/*") if p.name in {"trade", "verify"})
    family_findings = {}
    count = 0
    failed = False
    for role in roles:
        name = role.relative_to(root)
        try:
            has_fixtures = any((role / "fixtures").rglob("*.json"))
            count += int(has_fixtures)
            subprocess.run([ctl, "lint", "--plugin", role], check=True)
            with tempfile.TemporaryDirectory() as scratch:
                built = Path(scratch) / "build"
                subprocess.run([ctl, "build", "--plugin", role, "--out", built, "--allow-uncommitted"], check=True)
                subprocess.run([ctl, "lint", "--dir", built], check=True)
                args = [ctl, "conformance", "--dir", built, "--repo", root, "--format", "json"]
                for flag, path in [("--declarations", role / "conformance.json"),
                                   ("--recipe", role.parent / "record" / f"{role.name}.json")]:
                    if path.is_file():
                        args.extend([flag, path])
                start = time.monotonic()
                result = subprocess.run(args, stdout=subprocess.PIPE)
                if result.returncode not in (0, 1):
                    raise ValueError(f"conformance exited {result.returncode}")
                report = json.loads(result.stdout, object_pairs_hook=unique_members)
                validate(report, schema, schema)
                partial_reviews, unmeasured = partial_probes(report)
                print(f"{name} {time.monotonic()-start:.2f}s {report['checks']} "
                      f"probes={len(report['resource_probes'])} partial_probes={len(partial_reviews)} "
                      f"unmeasured_steps={unmeasured} peaks={report['resource_peaks']}", flush=True)
                reflection = [m["verdict"]["status"] for m in report["mutations"]
                              if m["operator"] == "reflected_credential"]
                print(f"{name} reflected_credential passed={reflection.count('passed')} "
                      f"not_applicable={reflection.count('not_applicable')}", flush=True)
                family, errors = check_report(report, has_fixtures, result.returncode, partial_reviews)
                if has_fixtures:
                    family_findings[name] = family
                if errors:
                    raise ValueError("\n".join(errors))
        except (ValueError, OSError, subprocess.CalledProcessError) as e:
            failed = True
            for line in str(e).splitlines():
                print(f"{name} {line}", file=sys.stderr, flush=True)
    print(f"{count}/{len(roles)} fixture-backed roles")
    if options.strict_families:
        print("family findings (strict repository gate)")
    else:
        print("family findings (not failing: families adopt strict conformance in their own check.sh)")
    for name, findings in family_findings.items():
        print(f"{name} {len(findings)} findings")
        for detail in findings:
            print(f"  {detail}")
    return int(failed or (options.strict_families and any(family_findings.values())))


if __name__ == "__main__":
    sys.exit(main())
