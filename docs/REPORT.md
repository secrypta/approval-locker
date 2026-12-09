# approval.locker report format (lane B)

`gate/report.sh` turns the frozen `PROBIX_*` output of `gate/scan.sh` (one target, or many scans
concatenated) into a structured JSON report plus a human-readable summary. This file is the
**authoritative schema**: lane B owns it, and lane C's SARIF converter consumes it. Nothing here
compiles, forks, or touches the network - the builder is a pure transformer over the scan stream.

```
gate/scan.sh --solc <solc-0.8.33> | bash gate/report.sh --address 0x<owner> --json report.json
# or offline, over captured logs:
bash gate/report.sh scan-A.log scan-B.log --format both
```

## Input contract (frozen - emitted by `gate/scan.sh` / `AddressModeScan.t.sol`)

The builder reads exactly the grep-stable lines scan already prints; it does **not** require any
change to `scan.sh` (which this lane must not edit):

| line | shape | used for |
|------|-------|----------|
| `PROBIX_TRIAGE`  | `PROBIX_TRIAGE address-mode <spender> <class> impl=<slot>` | `spender`, `triage` |
| `PROBIX_CONTEXT` | `PROBIX_CONTEXT address-mode spender=<spender>: <incident>` | `incident.ref` |
| `PROBIX_AT_RISK` | `PROBIX_AT_RISK address-mode kind=<kind> token=<token> amount=<baseUnits> [usd1e8=<n>]` | `kind`, `token`, `at_risk` |
| `PROBIX_ENV`     | `PROBIX_ENV <id> <chain-id> <block-number>` | `chain`, `block` |
| `PROBIX_VERDICT` | `PROBIX_VERDICT <id> VULNERABLE\|SAFE\|ERROR [<probe>]` | `verdict`, finding boundary |

`triage` class is one of `legitimate`, `known-malicious`, `mutable-risk`, `unknown-exposure`
(from `SpenderTriage`). The `kind=erc20:` educational `PROBIX_CONTEXT` line is informational only;
only the `spender=`-specific line (a documented drainer) becomes `incident.ref`. `PROBIX_SKIP`
lines (no fork configured) produce no finding.

### Finding boundary
A finding is delimited by its `PROBIX_VERDICT` line. Every `PROBIX_*` line since the previous
verdict belongs to the finding that verdict closes - this matches scan's emission order
(triage / context / at-risk, then the battery's env / probe / verdict). Concatenating N scans
therefore yields N findings with no extra delimiter.

## JSON schema (authoritative; what C can rely on)

```json
{
  "tool": "approval.locker",
  "version": "0.1.0-dev",
  "address": "0x..",            // audited owner; null if not supplied (not in the scan stream)
  "chain": "mainnet",           // from --chain, else derived from PROBIX_ENV chain-id, else null
  "block": 18476512,            // integer or null
  "generated": "2026-12-09T00:00:00Z",   // ISO-8601 UTC
  "findings": [
    {
      "id": "address-mode-erc20",        // scan fixture id (additive; stable per-kind key for SARIF)
      "kind": "erc20",                   // erc20 | nft | permit2 | null
      "token": "0x..",                   // token / collection / permit2 asset; null if absent
      "spender": "0x..",                 // the approved spender/operator; null if absent
      "tokenid": null,                   // reserved; always null (per-token id not in frozen stream)
      "verdict": "VULNERABLE",           // VULNERABLE | SAFE | ERROR (verbatim from the loss oracle)
      "triage": "known-malicious",       // legitimate | known-malicious | mutable-risk | unknown-exposure | null
      "at_risk": {
        "base_units": "90000000000",     // STRING (uint256-safe); null if no PROBIX_AT_RISK line
        "decimals": null,                // integer if --decimals / PROBIX_TOKEN_DECIMALS given, else null
        "usd1e8": "5400000000000000"     // STRING, USD*1e8; null unless scan emitted it (price was supplied)
      },
      "incident": {
        "class": "erc20-allowance",      // erc20-allowance | nft-operator | permit2-signature
        "ref": "BadgerDAO Exploiter ..." // verbatim documented incident, or null
      }
    }
  ],
  "summary": { "total": 1, "vulnerable": 1, "known_malicious": 0, "mutable_risk": 0 }
}
```

### Guarantees C's SARIF converter can depend on
- The document always parses as JSON (the builder asserts `jq empty` before emitting).
- `findings` is always an array (possibly empty); `summary.total == (findings | length)`.
- `verdict` and `triage` use the exact enum strings above; `verdict` is never invented by the
  report - it is the loss oracle's, copied through.
- Large integers (`base_units`, `usd1e8`) are **strings**, never JSON numbers, so no uint256 is
  silently rounded. `block` and `decimals` are small and are JSON numbers (or null).
- `incident.ref` is either `null` or a verbatim, provenance-backed incident string from the kit -
  no `$`/figure is ever synthesised by the report.
- Every field that can be unknown is `null` (never omitted), so a schema consumer can read a fixed
  shape. `id` is additive; a consumer may ignore it.

## $-at-risk and the price boundary

`base_units` is always present: `min(allowance, balance)` for fungibles, token count for NFTs - a
real, on-chain quantity. A USD figure is **only** surfaced when the scan already computed it, i.e.
when the operator supplied a price via `PROBIX_PRICE_USD_1E8` + `PROBIX_TOKEN_DECIMALS`. The report
NEVER calls a price API and NEVER guesses a rate; that is what keeps it byte-reproducible and the
gate deterministic.

The optional live-price layer is **`gate/price-hook.sh`**, an end-user helper that runs *before*
scan and prints the two env assignments scan reads:

```bash
# deterministic: you supply the price (exact decimal -> *1e8, no float drift)
eval "$(bash gate/price-hook.sh --price-usd 2345.67 --decimals 18)"
PROBIX_SCAN_* ... bash gate/scan.sh --solc <solc>     # scan now emits usd1e8, report surfaces it

# opt-in live mode (NON-deterministic, network; never used by the gate):
bash gate/price-hook.sh --live --api-url 'https://your.endpoint/p?contract={TOKEN}' \
     --jq '.price_usd' --token 0x<addr> --decimals 18
```

Live mode hardcodes no vendor (you pass the endpoint and the jq extractor), sends a generic client
name, and carries no wallet/owner/user data in the request.

## CLI

```
bash gate/report.sh [FILES...] [options]        # reads stdin if no FILES
  --address 0x..     audited owner for the top-level field (else PROBIX_SCAN_OWNER / null)
  --chain NAME       override chain name (else derived from PROBIX_ENV)
  --block N          override block
  --decimals N       token decimals -> findings[].at_risk.decimals (metadata only)
  --json FILE        write JSON here (default: stdout)
  --format both|json|human   both (default): JSON to stdout/FILE, human summary to stderr/stdout
  --version STR      tool version string in the report
  --generated ISO    override the timestamp (determinism in tests)
```

With `--format both` and JSON on stdout, the human block goes to **stderr**, so a pipe captures
clean JSON; when `--json FILE` is set, the human block is the stdout deliverable.

## Tests

`bash gate/report-selftest.sh` - deterministic, no Docker/forge/network. Feeds a fixed sample of
the frozen scan stream (erc20 known-malicious VULNERABLE with usd, nft legitimate SAFE, permit2
unknown VULNERABLE, an ERROR verdict, a SKIP) and asserts the schema, finding fields, summary
counts, the decimals default/override, empty-input handling, and the price-hook's exact decimal
to `*1e8` conversion.

## Not covered (honest boundaries)
- `tokenid` is reserved and always null: the frozen scan stream does not carry a per-token id.
- `at_risk.decimals` is metadata only; it is null unless the operator supplies it, because the
  frozen `PROBIX_AT_RISK` line does not include decimals.
- Multi-owner runs: `address` reflects the single `--address` supplied. Each finding is otherwise
  self-describing (its own token/spender), so a discovery run over many owners still reports every
  exposure; the top-level `address` is audit context, not a per-finding key.
- `UNKNOWN` verdict: beyond the frozen `VULNERABLE|SAFE|ERROR` stream, `report.sh` also carries an
  orchestrator-injected `UNKNOWN` verdict through to the finding and counts it under
  `summary.undetermined` (a live approval whose held tokenId could not be resolved - never a clean
  SAFE). Today only `scan-address.sh`'s human-readable TSV emits `UNKNOWN`; the multi-target
  discovery pipeline does not yet feed those rows into this JSON report (known follow-up, see
  `docs/CI.md`). A single-target scan never produces `UNKNOWN`.
