"""Drift checks for the public plugin standard. Run from any working directory."""

import copy
import importlib.util
from pathlib import Path
import re
import unittest

from spec_schema import SchemaError, ValidationError, Validator, read_json

ROOT = Path(__file__).resolve().parents[1]
SPEC = ROOT / "spec"
PACKAGE = ROOT / "crates/plugin-package"
REPLAY = ROOT / "crates/plugin-host/src/abi/v4/replay"
CONFORMANCE = ROOT / "crates/plugin-conformance/schema"
PLUGINS = ROOT / "plugins"


def rust_fields(path, name):
    # Both wire structs use named fields and never nest a struct definition.
    source = re.sub(r"//[^\n]*|#\[[^\]]*\]", " ", path.read_text(encoding="utf-8"))
    match = re.search(r"\bstruct\s+" + name + r"\s*\{([^{}]+)\}", source)
    if not match:
        raise AssertionError(f"Cannot locate named struct {name} in {path}")
    fields = re.findall(r"\b(?:r#)?(\w+)\s*:(?!:)", match[1])
    if not fields or len(fields) != len(set(fields)):
        raise AssertionError(f"Cannot extract distinct fields of {name} from {path}")
    return set(fields)


class PublicSpec(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.manifest = Validator(read_json(SPEC / "manifest.schema.json"))
        cls.fixture = Validator(read_json(SPEC / "fixture.schema.json"))
        cls.declarations = Validator(read_json(CONFORMANCE / "declarations.v1.json"))

    def validate_files(self, pattern, validator):
        paths = sorted(PLUGINS.glob(pattern))
        self.assertTrue(paths, f"No plugin files matched {pattern}")
        for path in paths:
            with self.subTest(path=path.relative_to(ROOT)):
                validator.validate(read_json(path))
        print(f"Validated {len(paths)} files matching plugins/{pattern}.")

    def test_source_manifests(self):
        self.validate_files("*/*/manifest.json", self.manifest)

    def test_fixtures(self):
        self.validate_files("*/*/fixtures/*.json", self.fixture)

    def test_declarations(self):
        self.validate_files("*/*/conformance.json", self.declarations)

    def test_packaged_manifest(self):
        m = read_json(PLUGINS / "epay-v1/trade/manifest.json")
        pins = read_json(ROOT / "build-config.json")
        m["build"] = dict(builder="pluginctl/4", sdk="0.1.0", rust=pins["rust_version"],
                          wasm_tools=pins["wasm_tools_version"], target=pins["target"],
                          source_commit="abcd" * 10, source_tree_sha256="1234" * 16)
        self.manifest.validate(m)
        m["build"]["source_commit"] = "abc"
        with self.assertRaises(ValidationError):
            self.manifest.validate(m)

    def test_top_level_members(self):
        for name, path, validator in [
            ("Manifest", PACKAGE / "src/manifest/types.rs", self.manifest),
            ("Sample", REPLAY / "sample.rs", self.fixture),
        ]:
            self.assertEqual(rust_fields(path, name), set(validator.schema["properties"]), name)

    def test_wit(self):
        standard = (SPEC / "plugin-standard.md").read_text(encoding="utf-8")
        self.assertEqual(re.findall(r"^## 4\.(\d+) ", standard, re.M),
                         [str(n) for n in range(22)])
        blocks = re.findall(r"^```wit\n(.*?)^```$", standard, re.S | re.M)
        self.assertCountEqual(blocks, [p.read_bytes().decode() for p in (ROOT / "wit/v4").rglob("*.wit")])

    def test_registered_manifest_enums(self):
        values = read_json(PACKAGE / "registry/values.json")
        root = self.manifest.schema["properties"]
        definitions = self.manifest.schema["$defs"]
        callback = definitions["callback"]["properties"]
        identifier = definitions["identifier"]["properties"]
        fields = {
            "resource_class": root["resource_class"],
            "credential": root["credentials"]["additionalProperties"],
            "instruction": root["instructions"]["items"],
            "callback_method": callback["methods"]["items"],
            "callback_routing": callback["routing"],
            "event": callback["events"]["items"],
            "identifier_mapping": identifier["mapping"],
            "identifier_charset": identifier["charset"],
            "digest": definitions["transform"]["items"]["properties"]["digest"],
        }
        for key, schema in fields.items():
            with self.subTest(registry=key):
                self.assertEqual(values[key], schema["enum"])

    def test_registry_docs(self):
        module = importlib.util.spec_from_file_location(
            "spec_registry", ROOT / "scripts/generate-spec-registry.py")
        registry = importlib.util.module_from_spec(module)
        module.loader.exec_module(registry)
        self.assertTrue(registry.check())
        with self.assertRaisesRegex(ValueError, "unexpected fields"):
            registry.capabilities({"capabilities": [dict(tier="stub", name="test", risk="R0",
                                                         summary="test", new_field="future")]})

    def test_attribute_names(self):
        text = (SPEC / "registry/attributes.md").read_text(encoding="utf-8")
        known = set(re.findall(r"^\| `([a-z][a-z0-9_.]*)` \|", text, re.M))
        used = {key for path in PLUGINS.glob("*/*/manifest.json")
                for key in read_json(path)["attributes"]}
        for key in sorted(used - known):
            print(f"Warning: plugin attribute {key} is missing from spec/registry/attributes.md")

    def test_manifest_rejections(self):
        m = read_json(PLUGINS / "epay-v1/trade/manifest.json")
        for changes in [
            {"extra": True}, {"resource_class": "huge"}, {"requires": ["crypto.digest@01"]},
            {"requires": ["op.query_payment@1"]}, {"code": "x"}, {"max_response_bytes": 262145},
            {"endpoints": {"api": {"fixed": "https://"}}},
            {"config": {"merchant": {"type": "boolean", "required": True, "extra": 1}}},
            {"secret_placements": [{"in": "json", "name": "key", "credential": "merchant"}]},
            {"attributes": {"buyer.ip": {"type": "ip", "required": False, "privacy": "public"}}},
            {"abi_rc": True},
        ]:
            with self.subTest(changes=changes), self.assertRaises(ValidationError):
                self.manifest.validate({**m, **changes})
        del m["critical"]
        with self.assertRaises(ValidationError):
            self.manifest.validate(m)

    def test_fixture_rejections(self):
        f = read_json(PLUGINS / "epay-v1/trade/fixtures/query_payment_success.json")
        exchange = copy.deepcopy(f["exchanges"][0])
        exchange["error"] = "connect"
        slot = {"op": "digest", "algorithm": "sha256", "encoding": "hex",
                "parts": [{"secret": "shared", "decode": "base64"}]}
        self.fixture.validate({**f, "slots": [slot]})
        for changes in [
            {"extra": 1}, {"slots": None}, {"input": {**f["input"], "wire_id": "A"}},
            {"expected": {**f["expected"], "diagnostic": None}}, {"operation": "create_payment"},
            {"exchanges": [exchange]}, {"unplaced_signatures": [0]},
            {"slots": [{**slot, "parts": [{"secret": "shared", "decode": "raw"}]}]},
            {"config": {"key": None}}, {"signatures": [{"prefix": None}]},
        ]:
            with self.subTest(changes=changes), self.assertRaises(ValidationError):
                self.fixture.validate({**f, **changes})
        del f["signatures"]
        with self.assertRaises(ValidationError):
            self.fixture.validate(f)

    def test_signature_prefix(self):
        f = read_json(PLUGINS / "epay-v1/trade/fixtures/query_payment_success.json")
        prefix = {"op": "decode", "algorithm": "", "encoding": "hex", "parts": [{"secret": "key"}]}
        signature = {"op": "hmac", "algorithm": "sha256", "encoding": "hex",
                     "parts": [{"sha256": "a" * 64}], "key": {"node": 0}, "prefix": [prefix]}
        self.fixture.validate({**f, "signatures": [signature]})
        for invalid in [[{**prefix, "prefix": [prefix]}], [prefix] * 16, []]:
            with self.subTest(prefix=invalid), self.assertRaises(ValidationError):
                self.fixture.validate({**f, "signatures": [{**signature, "prefix": invalid}]})

    def test_validator(self):
        for bad in [{"typo": True}, {"properties": {"unused": {"format": "uri"}}},
                    {"anyOf": [{}, {"unexpected": 1}]}, {"$defs": {"unused": {"wrong": 0}}}]:
            with self.subTest(bad=bad), self.assertRaises(SchemaError):
                Validator(bad)
        with self.assertRaises(ValidationError):
            Validator({"type": "integer"}).validate(False)
        with self.assertRaises(ValidationError):
            Validator({"const": 1}).validate(True)
        Validator({"uniqueItems": True}).validate([True, 1])
        Validator({"type": "integer"}).validate(1.0)
        Validator({"type": "string", "maxLength": 1}).validate("\U0001f600")
        validator = Validator({"$ref": "#/$defs/a~1b", "minimum": 2, "$defs": {"a/b": {"type": "integer"}}})
        with self.assertRaises(ValidationError):
            validator.validate(1)
        with self.assertRaises(ValidationError):
            Validator({"oneOf": [{}, {}]}).validate("ambiguous")


if __name__ == "__main__":
    unittest.main()
