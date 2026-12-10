# report schema

`report.schema.json` is the JSON Schema (draft 2020-12) for the report that `gate/report.sh`
produces. It is the machine-readable form of the contract documented in `docs/REPORT.md`, and the
report declares it via the top-level `$schema` field.

This schema is **first-party**: it is authored here by report layer alongside `report.sh`, not vendored
from a third party, so there is no external license or attribution to carry (unlike the SARIF schema
under `gate/vendor/sarif/`, which is vendored). It lives under `vendor/` only to keep all schema
assets in one place. Its `$id` and the report's default `$schema` URI are kept in step; bump both
together when the schema changes (the field contract only grows - additions, not removals).

## Validate a report (offline)

```bash
python3 gate/vendor/report-schema/validate.py \
        gate/vendor/report-schema/report.schema.json report.json
```

Exit codes: `0` valid, `1` invalid (details on stderr), `2` usage/schema error, `3` the `jsonschema`
library is not installed, so validation is **skipped** (a loud SKIP, not a pass - same convention as
SARIF layer's SARIF validator). No dev dependency is hardcoded: if `jsonschema` is absent the step skips
rather than failing the gate, and `gate/report-selftest.sh` runs a positive and a negative-control
check whenever the library is present.
