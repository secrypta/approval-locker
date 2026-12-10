# Worked example: scan stream to report to SARIF

A committed, offline, byte-reproducible run of the whole approval.locker report chain. It is both a
readable example and a regression fixture: `gate/report-selftest.sh` regenerates it and diffs the
result against the files here, so any accidental drift fails the gate.

```
input.probix  ──(gate/report.sh)──▶  report.json  ──(gate/sarif.sh)──▶  results.sarif
```

| file | what it is |
|------|------------|
| `input.probix`  | A fixed captured scan stream in the actual `forge test -vv` shape: the battery emits every `PROBIX_*` line through `console.log`, so forge prints them **indented** under a `Logs:` block, surrounded by compiler/suite noise. `report.sh` absorbs the indentation and ignores the noise. |
| `report.json`   | The golden structured report (schema: `docs/REPORT.md`). |
| `report.md`     | The golden markdown rendering (`--format md`), ready to post as a PR comment. |
| `report.csv`    | The golden CSV export (`--format csv`), one row per finding, for a spreadsheet or audit log. |
| `results.sarif` | The golden SARIF 2.1.0 log for GitHub code scanning, produced by `gate/sarif.sh`. |

## The five findings

The input deliberately exercises the whole verdict/triage spectrum one report can carry:

| # | kind | triage | verdict | SARIF level |
|---|------|--------|---------|-------------|
| 1 | erc20   | known-malicious  | VULNERABLE | `error` (documented drainer, with a USD-at-risk figure) |
| 2 | nft     | legitimate       | SAFE       | `none` (allowlisted operator, nothing moved) |
| 3 | permit2 | unknown-exposure | VULNERABLE | `note` (a genuine exposure, spender unclassified) |
| 4 | erc20   | mutable-risk     | ERROR      | `note` as `scan-error` (probe could not assess) |
| 5 | nft     | unknown-exposure | UNKNOWN    | `note` as `held-id-undetermined` (live approval, held tokenId unresolved) |

Addresses and the incident reference are the same grounded facts the self-test uses (BadgerDAO
front-end approval phishing, Dec 2021). The audited owner is a synthetic placeholder
(`0x1111...1111`), never a real victim address.

## Regenerate

With the fixed flags below, the output is byte-identical to the committed files. A fixed
`--generated` date and the synthetic owner keep it deterministic; nothing reads the clock or the
network.

```bash
# from the repo root
bash gate/report.sh \
  --address 0x1111111111111111111111111111111111111111 \
  --chain mainnet --generated 2026-01-01T00:00:00Z --version v2 \
  --json examples/worked-example/report.json \
  examples/worked-example/input.probix

bash gate/report.sh \
  --address 0x1111111111111111111111111111111111111111 \
  --chain mainnet --generated 2026-01-01T00:00:00Z --version v2 --format md \
  examples/worked-example/input.probix > examples/worked-example/report.md

bash gate/report.sh \
  --address 0x1111111111111111111111111111111111111111 \
  --chain mainnet --generated 2026-01-01T00:00:00Z --version v2 --format csv \
  examples/worked-example/input.probix > examples/worked-example/report.csv

bash gate/sarif.sh \
  --in examples/worked-example/report.json \
  --out examples/worked-example/results.sarif \
  --version v2 --src approval-locker/scan-targets.tsv
```

The SARIF step calls `gate/sarif.sh` (owned by the CI/SARIF layer) read-only. If that converter's
output format changes, regenerate `results.sarif` with the command above so the golden stays in
step.

## In a live run

Here `input.probix` is a captured file. In practice the same stream comes straight from the
battery, and the two steps pipe together:

```bash
PROBIX_SCAN_*=<target> bash gate/scan.sh --solc <solc-0.8.33> \
  | bash gate/report.sh --address 0x<owner> --json report.json
bash gate/sarif.sh --in report.json --out results.sarif
```
