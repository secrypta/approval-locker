# approval.locker report format (report layer)

`gate/report.sh` turns the frozen `PROBIX_*` output of `gate/scan.sh` (one target, or many scans
concatenated) into a structured JSON report plus a human-readable summary. This file is the
**authoritative schema**: report layer owns it, and SARIF layer's SARIF converter consumes it. Nothing here
compiles, forks, or touches the network - the builder is a pure transformer over the scan stream.

```
gate/scan.sh --solc <solc-0.8.33> | bash gate/report.sh --address 0x<owner> --json report.json
# or offline, over captured logs:
bash gate/report.sh scan-A.log scan-B.log --format both
```

## Input contract (frozen - emitted by `gate/scan.sh` / `AddressModeScan.t.sol`)

The builder reads exactly the grep-stable lines scan already prints; it does **not** require any
change to `scan.sh` (which this layer must not edit):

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
  "$schema": "https://raw.githubusercontent.com/secrypta/approval-locker/main/gate/vendor/report-schema/report.schema.json",
  "tool": "approval.locker",
  "version": "0.1.0-dev",
  "address": "0x..",            // audited owner; null if not supplied (not in the scan stream)
  "chain": "mainnet",           // from --chain, else derived from PROBIX_ENV chain-id, else null
  "block": 18476512,            // integer or null
  "generated": "2026-12-09T00:00:00Z",   // ISO-8601 UTC
  "findings": [
    {
      "id": "address-mode-erc20",        // scan fixture id (additive; stable per-kind key for SARIF)
      "rank": 1,                         // additive: 1-based severity rank (1 = most severe); see Ordering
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
        "ref": "BadgerDAO Exploiter (Dec 2021)" // verbatim documented incident, or null
      }
    }
  ],
  "summary": {
    "total": 1, "vulnerable": 1, "known_malicious": 0, "mutable_risk": 0,
    "undetermined": 0,                        // count of UNKNOWN verdicts (held-id-undetermined)
    "at_risk_usd1e8_total": "5400000000000000", // STRING, exact sum of findings' usd1e8; null if none priced
    "at_risk_usd1e8_priced": 1,               // findings carrying a usd1e8 figure
    "at_risk_usd1e8_unpriced": 0              // findings with no price supplied
  }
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

## Ordering (severity rank)

`findings` is emitted **severity-ranked**, most severe first, so the first row a reader or a PR
comment shows is the one that matters most. The order is total and deterministic:

1. by verdict tier: `VULNERABLE` > `UNKNOWN` > `ERROR` > `SAFE` (a drainable exposure first; an
   undetermined held-id or a scan error ranks above a clean `SAFE` but below a confirmed drain);
2. then by at-risk value descending - USD (`usd1e8`) when a price was supplied, otherwise token
   base units;
3. then by `id` ascending as the tie-break, so equal findings always land in the same order.

Each finding carries an additive integer `rank` (1 = most severe). `rank` and the order are the
only things ranking changes; no field value is altered, and `summary` counts are order-independent.
A consumer that wants source order can re-sort by `id`. (Cross-token base-units are not an economic
order; supply prices via `gate/price-hook.sh` for a true value ranking - see the price boundary.)

## Robustness (a malformed stream never breaks the report)

The builder is a pure transformer, but its input is text from an external runner, so it is written
to stay valid on a hostile or garbled stream rather than to trust it:

- **Indentation is absorbed.** The live battery emits every `PROBIX_*` line through `forge -vv`,
  which prints them indented under a `Logs:` block, among the compiler/suite noise. The parser
  keys on the tag after any leading whitespace (it does **not** anchor on column 0), so indented
  lines are read and non-`PROBIX_` lines are ignored. An offline stub that printed unindented lines
  would hide this; the golden worked example therefore uses that indented shape.
- **CRLF is normalized.** A captured log or a Windows editor can leave a trailing `\r`; the stream
  is `tr`-stripped of `\r` first, so a verdict word never ships as `SAFE\r` (which would silently
  drop it from the counts).
- **Numeric fields are sanitized at parse time.** `block`, `chain-id`, `amount` and `usd1e8` are
  kept only when they are all-digits, so a garbage value can never reach a downstream `tonumber`
  and abort the run; `block`/`usd1e8` are also guarded with `tonumber?` as a second line of defence.
  A non-numeric `amount`/`usd1e8` becomes `null`, not a bogus number-as-string.
- **Malformed verdicts are dropped, not emitted.** A `PROBIX_VERDICT` line missing its id/verdict
  words is ignored rather than turned into an empty finding.
- **The output is asserted.** `jq empty` runs on the assembled JSON before anything is emitted, so
  a broken pipe can never ship invalid JSON; on any internal error the builder exits non-zero
  without printing partial JSON.

Garbage in therefore yields a valid, empty-or-partial report (and a non-zero exit only on a true
internal failure), never a panic or a half-written document. `gate/report-selftest.sh` exercises
each of these cases (CRLF, indented+noise, non-numeric block/amount/usd, pure garbage, duplicate
id, bare verdict, malformed verdict, missing at-risk, a full mixed-verdict stream).

## Grouping by spender (`by_spender`)

A single drainer is often approved by the same owner across several tokens. `by_spender` is an
additive roll-up that answers "how much can this one spender pull in total", without duplicating any
finding (it is a summary keyed by spender, alongside `findings`, not a second copy of them):

```json
"by_spender": [
  { "spender": "0x..",
    "findings": 2,                      // how many findings name this spender
    "vulnerable": 2,                    // how many are VULNERABLE
    "tokens": 2,                        // distinct tokens approved to it
    "worst_rank": 1,                    // most-severe rank it holds (1 = most severe)
    "at_risk_usd1e8": "7000000000000000", // exact big-int sum across its tokens; null if none priced
    "priced": 2, "unpriced": 0 }        // price-coverage of that subtotal
]
```

Findings with no spender are excluded (there is no drainer to roll up to). The array is ordered
most-severe drainer first (`worst_rank`, then spender as the tie-break), and the per-spender USD
subtotal is summed as a big integer like the grand total, so it is exact and `null` (not `0`) when
that spender holds no priced token.

## $-at-risk and the price boundary

`base_units` is always present: `min(allowance, balance)` for fungibles, token count for NFTs - a
real, on-chain quantity. A USD figure is **only** surfaced when the scan already computed it, i.e.
when the operator supplied a price via `PROBIX_PRICE_USD_1E8` + `PROBIX_TOKEN_DECIMALS`. The report
NEVER calls a price API and NEVER guesses a rate; that is what keeps it byte-reproducible and the
gate deterministic.

The report also aggregates a run-wide total. `summary.at_risk_usd1e8_total` is the **exact** sum of
every finding's `usd1e8`, summed as a big integer (digit-by-digit, not as a float), so a
multi-hundred-million-dollar total is never silently rounded the way jq number arithmetic would
round it past `2^53`. It is a **string**, and it is `null` - never `0` - when no finding carries a
price. `summary.at_risk_usd1e8_priced` / `at_risk_usd1e8_unpriced` make the coverage honest: a total
over a partially priced run is the sum of the priced findings only, and the unpriced count says how
many exposures are not in that figure.

The optional live-price layer is **`gate/price-hook.sh`**, an end-user helper that runs *before*
scan and prints the two env assignments scan reads:

```bash
# deterministic: you supply the price (exact decimal -> *1e8, no float drift)
eval "$(bash gate/price-hook.sh --price-usd 2345.67 --decimals 18)"
PROBIX_SCAN_*=<target> bash gate/scan.sh --solc <solc>   # scan now emits usd1e8, report surfaces it

# opt-in live mode (NON-deterministic, network; never used by the gate):
bash gate/price-hook.sh --live --api-url 'https://your.endpoint/p?contract={TOKEN}' \
     --jq '.price_usd' --token 0x<addr> --decimals 18
```

Price sources resolve first-match-wins, and the first two are deterministic: `--price-usd` (an
explicit price), then `--prices-file <tsv> --token 0x..` (look the token up in a committed
`token<TAB>price_usd` fixture, case-insensitive, `#` comments allowed - the reproducible way to
price many tokens offline), then `--live`. The conversion to `*1e8` is exact (pad/truncate the
fractional part to 8 digits, integer math, no float); a negative price, a non-numeric price, or an
implausibly large one (>1e12 per token, which would overflow 64-bit math) is a usage error rather
than a silent wrong number, and there is no division anywhere, so no divide-by-zero is possible.

When no price resolves (a `--prices-file` miss, or a live extractor that returns nothing),
`--null-if-missing` prints nothing and exits 0, so the report's `usd1e8` stays **null** - the honest
"not priced" state - instead of the run failing. Live mode hardcodes no vendor (you pass the
endpoint and the jq extractor), sends a generic client name, carries no wallet/owner/user data in
the request, and can refuse a stale quote (`--max-staleness` + `--ts-jq`).

## CLI

```
bash gate/report.sh [FILES...] [options]        # reads stdin if no FILES
  --address 0x..     audited owner for the top-level field (else PROBIX_SCAN_OWNER / null)
  --chain NAME       override chain name (else derived from PROBIX_ENV)
  --block N          override block
  --decimals N       token decimals -> findings[].at_risk.decimals (metadata only)
  --json FILE        write JSON here (default: stdout)
  --format both|json|human|md|csv   both (default): JSON to stdout/FILE, human summary to stderr;
                                md: a markdown table for a PR comment; csv: one row per finding
  --fail-on vulnerable|unknown|any   CI exit-code policy (see below); default: always exit 0
  --diff OLD NEW     diff two report.json files (see below); ignores the stream input
  --version STR      tool version string in the report
  --generated ISO    override the timestamp (determinism in tests)
```

### Diff mode (`--diff OLD NEW`)
Re-scanning the same owner over time, `--diff` reports what moved between two `report.json` files.
It is a pure offline transform over the two reports (no stream, clock or network). Findings are keyed
by the approval they describe (`kind|token|spender|tokenid`), and the delta is deterministic (key
lists sorted):

```json
{ "mode": "diff",
  "old": { "generated": "2026-01-01T00:00:00Z", "block": 100, "total": 2 },
  "new": { "generated": "2026-01-02T00:00:00Z", "block": 200, "total": 2 },
  "delta": {
    "new":     [ /* approvals present only in NEW */ ],
    "closed":  [ /* approvals present only in OLD (revoked / consumed) */ ],
    "changed": [ { "key": "erc20|0xToken|0xSpender|null", "spender": "0x..", "from": {"verdict","triage","base","usd"},
                                                    "to":   {"verdict","triage","base","usd"} } ],
    "unchanged": 1,
    "summary": { "new": 1, "closed": 1, "changed": 1, "unchanged": 1 }
  } }
```

`--json FILE` writes the diff there; `--format human` (or `both` with `--json`) adds a one-line
summary. A finding `changed` when its verdict, triage, or at-risk value differs for the same key.

### CI exit-code policy (`--fail-on`)
By default `report.sh` always exits 0: it is a reporter, not a gate. `--fail-on` lets a CI step gate
on the result. The report is **always written first**, so the pipeline still gets the artifact; the
exit code is then set to **3** when the threshold is met (and stays 0 otherwise). An invalid value
is a usage error (exit 2), distinct from the gate trip.

| `--fail-on` | exits 3 when |
|-------------|--------------|
| `vulnerable`| any finding is `VULNERABLE` |
| `unknown`   | any finding is `UNKNOWN` (held-id undetermined; not a clean pass) |
| `any`       | any finding is not `SAFE` (`VULNERABLE` / `UNKNOWN` / `ERROR`) |

SARIF layer's SARIF action has its own fail policy; `--fail-on` is the equivalent for a pipeline that
gates on the JSON report directly, without SARIF.

With `--format both` and JSON on stdout, the human block goes to **stderr**, so a pipe captures
clean JSON; when `--json FILE` is set, the human block is the stdout deliverable.

`--format md` writes a markdown summary (a severity-ranked table plus a one-line roll-up) to
stdout, ready to post as a pull-request comment. Table cells escape `|` and newlines, so a
free-text incident string can never break the layout; a `--json FILE` given alongside still gets
the JSON. `examples/worked-example/report.md` is the golden rendering.

`--format csv` writes one row per finding with a fixed column order
(`rank,verdict,triage,kind,token,spender,tokenid,base_units,usd1e8,incident_class,incident_ref`)
for a spreadsheet or an audit log. Fields are RFC-4180 quoted (a comma, quote or newline in an
incident string is quoted and inner quotes doubled); `base_units`/`usd1e8` stay quoted so a uint256
is not re-parsed as a float; null fields are empty. `examples/worked-example/report.csv` is golden.

## Worked example (offline golden chain)

`examples/worked-example/` is a committed, reproducible run of the full chain
`input.probix -> report.json -> results.sarif`:

| file | what it is |
|------|------------|
| `input.probix`   | a fixed captured scan stream in the real `forge -vv` shape (indented logs + runner noise), five findings covering the whole verdict/triage spectrum (VULNERABLE/SAFE/ERROR/UNKNOWN) |
| `report.json`    | the golden report this builder produces from that input |
| `report.md`      | the golden markdown rendering (`--format md`) of the same run |
| `results.sarif`  | the golden SARIF `gate/sarif.sh` (SARIF layer) produces from `report.json` |

Regenerate and verify with fixed flags (the self-test does exactly this and diffs byte-for-byte):

```bash
bash gate/report.sh --address 0x1111111111111111111111111111111111111111 \
     --chain mainnet --generated 2026-01-01T00:00:00Z --version v2 \
     --json examples/worked-example/report.json examples/worked-example/input.probix
bash gate/sarif.sh --in examples/worked-example/report.json \
     --out examples/worked-example/results.sarif --version v2 \
     --src approval-locker/scan-targets.tsv
```

A fixed `--generated` date and a synthetic owner keep the artifacts byte-stable; nothing in the
chain reads the clock or the network. The SARIF leg calls `gate/sarif.sh` read-only (that file is
SARIF layer's); if its output format changes, the golden `results.sarif` is regenerated in step.

## Tests

`bash gate/report-selftest.sh` - deterministic, no Docker/forge/network. It feeds a fixed sample of
the frozen scan stream (erc20 known-malicious VULNERABLE with usd, nft legitimate SAFE, permit2
unknown VULNERABLE, an ERROR verdict, a SKIP) and asserts the schema, finding fields, summary
counts, the decimals default/override, empty-input handling, and the price-hook's exact decimal to
`*1e8` conversion. It then runs the **robustness/property** cases from the section above (every one
must stay valid JSON and never panic), a **property suite** (determinism/byte-identical repeat,
order-independence of the ranked output, a large-N run, and unicode/escape round-trip in incident
strings), the **schema** conformance check (with a negative control), and regenerates the
**worked-example** chain, diffing `report.json`, `report.md`, `report.csv` and `results.sarif`
against the committed golden so any drift fails the gate.

## JSON schema and validation

The report declares its schema with a top-level `$schema`, and that schema is committed at
`gate/vendor/report-schema/report.schema.json` (JSON Schema draft 2020-12) - the machine-readable
form of the contract above. It is first-party (authored here, not a vendored third-party schema),
and its `$id` tracks the default `$schema` URI; `--schema-uri` overrides the emitted value.

Validate a report offline:

```bash
python3 gate/vendor/report-schema/validate.py \
        gate/vendor/report-schema/report.schema.json report.json
```

Exit codes: `0` valid, `1` invalid, `2` usage/schema error, `3` the `jsonschema` library is not
installed, so validation is **skipped** (a loud SKIP, not a pass - the same convention as SARIF layer's
SARIF validator, and no dev dependency is hardcoded). The self-test validates the golden report and
runs a negative control (a structurally broken report must be rejected) whenever the library is
present, and skips loudly when it is not.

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
  SAFE). The multi-target discovery pipeline feeds these rows into this JSON report via
  `scan-address.sh --emit probix` (the report-ingestible `PROBIX_*` stream; see `docs/CI.md`), which
  closes an undetermined row with a grammar-correct `PROBIX_VERDICT <id|marker> UNKNOWN` (STATUS in
  slot 3). A single-target scan never produces `UNKNOWN`.
