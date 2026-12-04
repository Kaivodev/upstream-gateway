"""Validate public plugin schemas using the subset of Draft 2020-12 used here."""

import json
import re
from pathlib import Path


class SchemaError(ValueError):
    """The schema uses an unsupported keyword or reference."""


class ValidationError(ValueError):
    """A JSON instance does not satisfy the schema."""


def read_json(path):
    def unique_object(pairs):
        obj = dict(pairs)
        if len(obj) != len(pairs):
            raise ValueError(f"{path}: duplicate JSON property")
        return obj

    def invalid_number(value):
        raise ValueError(f"{path}: invalid JSON number {value}")

    return json.loads(Path(path).read_bytes(), object_pairs_hook=unique_object,
                      parse_constant=invalid_number)


def identity(value):
    """JSON equality distinguishes booleans from numbers and ignores object key order."""
    if isinstance(value, dict):
        return ("object", frozenset((k, identity(v)) for k, v in value.items()))
    if isinstance(value, list):
        return ("array", tuple(map(identity, value)))
    if isinstance(value, bool):
        return ("boolean", value)
    return value


TYPES = {
    "object": lambda x: isinstance(x, dict),
    "array": lambda x: isinstance(x, list),
    "string": lambda x: isinstance(x, str),
    "boolean": lambda x: isinstance(x, bool),
    "null": lambda x: x is None,
    "integer": lambda x: type(x) is int or (type(x) is float and x.is_integer()),
}
KEYWORDS = {
    "$schema", "title", "description", "$defs", "$ref", "type", "const", "enum",
    "properties", "propertyNames", "additionalProperties", "required", "minProperties",
    "maxProperties", "items", "minItems", "maxItems", "uniqueItems", "minLength",
    "maxLength", "pattern", "minimum", "maximum", "oneOf", "anyOf",
}


class Validator:
    def __init__(self, schema):
        self.schema = schema
        self.references = {}
        self.patterns = {}
        self._inspect(schema)

    def _resolve(self, ref):
        if not ref.startswith("#/"):
            raise SchemaError(f"expected a local JSON pointer, got {ref!r}")
        target = self.schema
        try:
            for token in ref[2:].split("/"):
                key = token.replace("~1", "/").replace("~0", "~")
                target = target[int(key) if isinstance(target, list) else key]
        except (IndexError, KeyError, ValueError, TypeError) as exc:
            raise SchemaError(f"unresolved reference {ref}") from exc
        return target

    def _inspect(self, schema):
        if isinstance(schema, bool):
            return
        unknown = schema.keys() - KEYWORDS
        if unknown:
            raise SchemaError(f"unsupported schema keyword(s): {', '.join(sorted(unknown))}")
        if "type" in schema and schema["type"] not in TYPES:
            raise SchemaError(f"unsupported type {schema['type']!r}")
        if "$schema" in schema and schema["$schema"] != "https://json-schema.org/draft/2020-12/schema":
            raise SchemaError(f"unsupported schema dialect {schema['$schema']!r}")
        if "$ref" in schema:
            ref = schema["$ref"]
            if ref not in self.references:
                self.references[ref] = self._resolve(ref)
                self._inspect(self.references[ref])
        if "pattern" in schema:
            pattern = schema["pattern"]
            # ECMA-262 $ without the multiline flag matches only the end of input.
            expression = re.sub(r"\\.|\[(?:\\.|[^\]\\])*\]|\$",
                                lambda token: r"\Z" if token[0] == "$" else token[0], pattern)
            self.patterns[pattern] = re.compile(expression)
        for key in ("$defs", "properties"):
            for child in schema.get(key, {}).values():
                self._inspect(child)
        for key in ("additionalProperties", "propertyNames", "items"):
            if key in schema:
                self._inspect(schema[key])
        for key in ("oneOf", "anyOf"):
            for child in schema.get(key, []):
                self._inspect(child)

    def validate(self, instance):
        self._validate(self.schema, instance, "$")

    def _validate(self, schema, value, path):
        def require(test, message):
            if not test:
                raise ValidationError(f"{path}: {message}")

        if isinstance(schema, bool):
            require(schema, "value is forbidden here")
            return
        if "$ref" in schema:
            self._validate(self.references[schema["$ref"]], value, path)
        if "type" in schema:
            require(TYPES[schema["type"]](value), f"expected {schema['type']}")
        if "const" in schema:
            require(identity(value) == identity(schema["const"]), f"expected {schema['const']!r}")
        if "enum" in schema:
            require(identity(value) in map(identity, schema["enum"]), "unrecognized enum value")

        if isinstance(value, dict):
            missing = set(schema.get("required", ())) - value.keys()
            require(not missing, f"missing {sorted(missing)}")
            properties = schema.get("properties", {})
            for key, item in value.items():
                if "propertyNames" in schema:
                    self._validate(schema["propertyNames"], key, f"{path} key {key!r}")
                child = properties.get(key, schema.get("additionalProperties", True))
                self._validate(child, item, f"{path}.{key}")
            size, suffix = len(value), "Properties"
        elif isinstance(value, list):
            if schema.get("uniqueItems"):
                require(len(set(map(identity, value))) == len(value), "duplicate array item")
            if "items" in schema:
                for index, item in enumerate(value):
                    self._validate(schema["items"], item, f"{path}[{index}]")
            size, suffix = len(value), "Items"
        elif isinstance(value, str):
            if "pattern" in schema:
                require(self.patterns[schema["pattern"]].search(value), "pattern mismatch")
            size, suffix = len(value), "Length"
        else:
            size, suffix = None, None
        if suffix:
            require(schema.get("min" + suffix, 0) <= size <= schema.get("max" + suffix, size),
                    f"{suffix.lower()} count {size} out of bounds")
        if type(value) in (int, float):
            require(schema.get("minimum", value) <= value <= schema.get("maximum", value),
                    "number out of bounds")

        for key in ("oneOf", "anyOf"):
            if key not in schema:
                continue
            matches = 0
            errors = []
            for branch in schema[key]:
                try:
                    self._validate(branch, value, path)
                except ValidationError as error:
                    errors.append(str(error))
                else:
                    matches += 1
                    if key == "anyOf":
                        break
            if not matches:
                raise ValidationError(f"{path}: no {key} alternative matched ({' | '.join(errors)})")
            require(key != "oneOf" or matches == 1, f"{matches} oneOf alternatives matched")


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("schema", type=Path)
    parser.add_argument("instances", nargs="+", type=Path)
    args = parser.parse_args()
    validator = Validator(read_json(args.schema))
    for instance in args.instances:
        try:
            validator.validate(read_json(instance))
        except ValidationError as error:
            parser.exit(1, f"{instance}: {error}\n")
