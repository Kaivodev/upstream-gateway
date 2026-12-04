"""Validate the published examples and representative reports."""
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from schema_validation import validate


class Schemas(unittest.TestCase):
    def test_failed_mutation_can_identify_host_containment(self):
        root = json.loads((ROOT / "schema/conformance.v1.json").read_bytes())
        validate({"status":"failed","field":"/payee","label":"host_containment",
                  "reason":"The guest completed an invalid result."}, root["$defs"]["verdict"], root)

    def test_refund_shape(self):
        for name in ["declarations", "conformance"]:
            schema = json.loads((ROOT / "schema" / f"{name}.v1.json").read_bytes())
            example = json.loads((ROOT / "examples" / f"{name}.json").read_bytes())
            for shape in [{"partial": False}, {"partial": True, "per_order": 3}]:
                with self.subTest(name=name, shape=shape):
                    validate(dict(example, refunds=shape), schema, schema)
            invalid = [{}, {"partial": 0}, {"partial": "false"}, {"per_order": 1},
                       {"partial": True, "per_order": None}, {"partial": True, "extra": 1}]
            invalid.extend({"partial": True, "per_order": n} for n in [False, -1, 0, 0.5, "1"])
            if name == "declarations":
                invalid.append(None)
            for shape in invalid:
                with self.subTest(name=name, shape=shape), self.assertRaises(ValueError):
                    validate(dict(example, refunds=shape), schema, schema)

    def test_event_declaration(self):
        schema = json.loads((ROOT / "schema/declarations.v1.json").read_bytes())
        def check(events):
            validate({"schema": schema["title"], "events": events}, schema, schema)
        check({"per_order": 1, "evidence": "Synthetic protocol section 2"})
        for shape in [{}, {"per_order": 1}, {"evidence": "ref"}, {"per_order": 0, "evidence": "ref"},
                      {"per_order": 1, "evidence": "   "}, {"per_order": True, "evidence": "ref"}]:
            with self.subTest(shape=shape), self.assertRaises(ValueError):
                check(shape)

    def test_named_path_segments(self):
        schema = json.loads((ROOT / "schema/declarations.v1.json").read_bytes())
        path = schema["properties"]["routes"]["items"]["properties"]["path"]
        validate("/orders/{order_wire_id}/refunds/{refund_wire_id}", path, schema)
        for invalid in ["/orders/id-{order_wire_id}", "/orders/{id}"]:
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                validate(invalid, path, schema)

    def test_partial_resource_probe(self):
        schema = json.loads((ROOT / "schema/conformance.v1.json").read_bytes())
        item = schema["properties"]["resource_probes"]["items"]
        probe = {"fixture": "create_payment/success", "variant": "attribute/buyer.ip",
                 "outcome": "transport_connect", "category": "not_sent", "diagnostic": None,
                 "response_bytes": None, "steps": [{"fuel": 10, "memory_bytes": 1024}]}
        validate(probe, item, schema)
        partial = dict(probe, diverged_at_request=0, unmeasured_steps=2)
        validate(partial, item, schema)
        for invalid in [-1, False, None]:
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                validate(dict(partial, diverged_at_request=invalid), item, schema)
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                validate(dict(partial, unmeasured_steps=invalid), item, schema)

    def test_public_examples_and_closed_objects(self):
        for name in ["declarations", "conformance"]:
            with self.subTest(name=name):
                root = json.loads((ROOT / "schema" / f"{name}.v1.json").read_bytes())
                example = json.loads((ROOT / "examples" / f"{name}.json").read_bytes())
                validate(example, root, root)
                with self.assertRaises(ValueError):
                    validate(dict(example, exempt=True), root, root)


if __name__ == "__main__":
    unittest.main()
