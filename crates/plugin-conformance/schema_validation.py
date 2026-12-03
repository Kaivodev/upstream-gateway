"""Validate the JSON Schema keywords used by the offline conformance schemas."""
import re


TYPES = {dict: "object", list: "array", str: "string", type(None): "null", bool: "boolean", int: "integer"}


def validate(document, schema, root, path="$"):
    if "$ref" in schema:
        item = root
        for key in schema["$ref"].removeprefix("#/").split("/"):
            item = item[key]
        return validate(document, item, root, path)
    if "oneOf" in schema:
        matches = 0
        for option in schema["oneOf"]:
            try:
                validate(document, option, root, path)
                matches += 1
            except ValueError:
                pass
        if matches != 1:
            raise ValueError(f"{path} must match one schema alternative")
    if "type" in schema:
        allowed = schema["type"] if isinstance(schema["type"], list) else [schema["type"]]
        if TYPES.get(type(document)) not in allowed:
            raise ValueError(f"{path} expected {' or '.join(allowed)}")
    if ("const" in schema and document != schema["const"]
            or "enum" in schema and document not in schema["enum"]):
        raise ValueError(f"{path} has an invalid literal")
    if isinstance(document, dict):
        missing = set(schema.get("required", [])) - document.keys()
        if missing:
            raise ValueError(f"{path} missing {', '.join(sorted(missing))}")
        for k, v in document.items():
            if k in schema.get("properties", {}):
                validate(v, schema["properties"][k], root, f"{path}/{k}")
            elif schema.get("additionalProperties") is False:
                raise ValueError(f"{path}/{k} is an unknown member")
    if isinstance(document, list):
        for index, item in enumerate(document):
            validate(item, schema.get("items", {}), root, f"{path}/{index}")
    if isinstance(document, str) and (len(document) < schema.get("minLength", 0)
            or "pattern" in schema and re.search(schema["pattern"], document) is None):
        raise ValueError(f"{path} has an invalid string")
    if type(document) is int and not schema.get("minimum", document) <= document <= schema.get("maximum", document):
        raise ValueError(f"{path} is outside the integer bounds")
