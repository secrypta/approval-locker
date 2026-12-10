#!/usr/bin/env python3
# Validate one or more approval.locker JSON reports against the vendored report schema, offline.
#
#   python3 gate/vendor/report-schema/validate.py <schema.json> <report.json> [<report2.json> ...]
#
# Exit codes (the self-test relies on these):
#   0  every document is valid against the schema
#   1  at least one document is INVALID (details on stderr)
#   2  usage / schema error (bad args, schema itself is malformed)
#   3  the `jsonschema` library is not installed -> validation SKIPPED (not a pass, not a fail)
#
# No network: the report schema's $ref's are all local (#/$defs/...). Modern jsonschema (>=4.18)
# does not fetch remote $refs by default, so a tampered schema can never make this reach out.
import sys, json


def main(argv):
    if len(argv) < 3:
        sys.stderr.write("usage: validate.py <schema.json> <report.json> [more...]\n")
        return 2
    try:
        import jsonschema
        from jsonschema import validators
    except Exception:
        sys.stderr.write("SKIP: python 'jsonschema' is not installed "
                         "(pip install jsonschema) - report schema validation skipped\n")
        return 3

    schema_path, docs = argv[1], argv[2:]
    try:
        with open(schema_path, encoding="utf-8") as fh:
            schema = json.load(fh)
    except Exception as exc:  # noqa: BLE001
        sys.stderr.write(f"schema error: cannot load {schema_path}: {exc}\n")
        return 2

    cls = validators.validator_for(schema)
    try:
        cls.check_schema(schema)
    except Exception as exc:  # noqa: BLE001
        sys.stderr.write(f"schema error: {schema_path} is not a valid JSON Schema: {exc}\n")
        return 2

    validator = cls(schema)
    bad = 0
    for doc_path in docs:
        try:
            with open(doc_path, encoding="utf-8") as fh:
                doc = json.load(fh)
        except Exception as exc:  # noqa: BLE001
            sys.stderr.write(f"INVALID {doc_path}: not readable JSON: {exc}\n")
            bad += 1
            continue
        errors = sorted(validator.iter_errors(doc), key=lambda e: list(e.path))
        if not errors:
            print(f"VALID   {doc_path}")
        else:
            bad += 1
            sys.stderr.write(f"INVALID {doc_path} ({len(errors)} schema error(s)):\n")
            for err in errors[:20]:
                loc = "/".join(str(p) for p in err.path) or "(root)"
                sys.stderr.write(f"    at {loc}: {err.message[:200]}\n")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
