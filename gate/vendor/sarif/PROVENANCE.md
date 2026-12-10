# PROVENANCE - vendored SARIF 2.1.0 JSON Schema

- **Artifact:** `sarif-schema-2.1.0.json` - the JSON Schema (draft-07) for SARIF 2.1.0.
- **Source (fetched verbatim):** SchemaStore - `https://json.schemastore.org/sarif-2.1.0.json`
  (upstream repo `https://github.com/SchemaStore/schemastore`).
- **License:** Apache-2.0 (SchemaStore; full text in `LICENSE` in this directory).
- **sha256:** `c96eb2d311c37b0a38cbd18c52d79a68f778bbd2d831abed7412d9850740f785`
- **Schema `$id`:** `https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json`
- **Schema dialect:** `http://json-schema.org/draft-07/schema#` (self-contained; all `$ref`s are
  local `#/definitions/...`, so validation needs **no network**).

## Why vendored

`gate/sarif.sh` emits a SARIF 2.1.0 log for GitHub code scanning. To check that the output actually
conforms to SARIF, rather than only matching the shape our own jq assertions look for,
`gate/sarif-selftest.sh` validates every generated log against this official schema with a
JSON-Schema validator (`gate/sarif-validate.py`, library `jsonschema`). Pinning the schema in-repo
keeps the selftest
**offline and reproducible**: no fetch at run time, and the exact schema bytes are recorded by the
sha256 above.

## Licensing note (read before bumping)

The SARIF 2.1.0 schema **content** is authored by the OASIS SARIF Technical Committee, whose
GitHub repo (`oasis-tcs/sarif-spec`) is published under the **OASIS IPR Policy (RF on RAND Terms
Mode)** - not a standard permissive OSS license. We therefore vendor the **SchemaStore
redistribution** of the schema, which SchemaStore ships under a clear **Apache-2.0** license (a
permissive license allowed by this repo's policy: MIT / BSD / Apache only, no copyleft). This is
also the exact URL our `$schema` field points at, so the vendored copy and the emitted reference
stay in step.

The SchemaStore copy and the OASIS canonical copy are byte-different but **semantically identical**
(verified by `jq -S` diff) and both validate our output. If this file is ever refreshed, keep the
SchemaStore (Apache-2.0) source, re-record the sha256 above, and re-run `gate/sarif-selftest.sh`.
