# approval.locker in CI: address-mode scan -> GitHub code scanning (SARIF)

A one-line adoption hook for developers: point approval.locker at your real on-chain approvals from
a GitHub Actions workflow and get the findings in the repository **Security -> Code scanning** tab as
SARIF 2.1.0. This is the address-mode audit (live `(token, owner, spender)` exposure), wired to code
scanning. For the offline BYO-fixture self-test (`mode: gate`), see
[`examples/ci/README.md`](../examples/ci/README.md).

> **Built on probix.** The scan runs the *same* untuned loss-oracle battery as the offline/fork gate,
> against real chain state on a pinned fork block. Nothing is sent anywhere: the fork runs locally in
> the digest-pinned Foundry image; the only outbound call is to your own archive RPC endpoint.

## 1. Add the workflow

Copy [`examples/ci/approval-locker-sarif.yml`](../examples/ci/approval-locker-sarif.yml) to
`.github/workflows/approval-locker-sarif.yml` and list your targets in
`approval-locker/scan-targets.tsv` (one row per approval to audit - see
[`examples/ci/scan-targets.example.tsv`](../examples/ci/scan-targets.example.tsv)):

```
# kind   block      token        owner         spender
erc20    21000000   0xYourToken  0xYourVault   0xSomeSpender
nft      21000000   0xYourColl   0xYourVault   0xSomeOperator
```

The action step is one block:

```yaml
- name: approval.locker address-mode scan
  id: scan
  uses: secrypta/approval-locker@v1       # pin by commit SHA in production
  with:
    mode: scan
    scan-chain: mainnet
    fail-policy: default
    fork-url: ${{ secrets.MAINNET_FORK_URL }}   # your archive RPC, from a secret

- name: Upload SARIF to code scanning
  if: ${{ always() && steps.scan.outputs.sarif-file != '' }}
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: ${{ steps.scan.outputs.sarif-file }}
    category: approval-locker
```

The job needs `permissions: security-events: write` to upload SARIF, and an archive RPC endpoint
stored as a repo/environment **secret** (`MAINNET_FORK_URL`), never committed.

## 2. Action inputs (scan mode)

| input | default | meaning |
|---|---|---|
| `mode` | `gate` | set to `scan` for address-mode + SARIF |
| `scan-manifest` | `approval-locker/scan-targets.tsv` | TSV of targets (`kind block token owner spender [tokenid]`) |
| `scan-chain` | `mainnet` | `mainnet` \| `arbitrum` \| `bsc`; `fork-url` must be this chain's RPC |
| `fork-url` | - (required) | archive RPC endpoint, from a secret |
| `fail-policy` | `default` | what fails the job (below) |
| `sarif-file` | runner temp | where to write the SARIF log |

Outputs: `sarif-file` (path of the SARIF log), `report-file` (the JSON report), `vulnerable` (count).

## 3. fail-policy - what fails the build

| policy | the job fails when ... |
|---|---|
| `malicious-only` | a target is VULNERABLE **and** its spender is triaged `known-malicious` |
| `default` | the above, **or** a VULNERABLE target whose spender is `mutable-risk` (upgradeable proxy) |
| `any-vulnerable` | **any** drainable exposure (any VULNERABLE verdict), e.g. a treasury you expect to hold none |
| `none` | never - report only (findings still land in code scanning) |

A scan `ERROR` (the battery could not reach a verdict for a target) does not fail the build under any
policy - it is surfaced as a code-scanning note, not silently treated as safe.

## 4. How a finding maps to a SARIF level

Each target becomes one SARIF result. The level is derived from the measured verdict and the spender
triage class - **honestly**, so a SAFE target is never alarmed and an allowlisted canonical spender
is suppressed rather than screamed:

| verdict | triage | SARIF level | code scanning |
|---|---|---|---|
| VULNERABLE | `known-malicious` | `error` | alert (security-severity 9.5) |
| VULNERABLE | `mutable-risk` | `warning` | alert (6.0) |
| VULNERABLE | `unknown-exposure` | `note` | note (4.0) |
| VULNERABLE | `legitimate` | `none` + **suppression** | suppressed (allowlisted, expected UX) |
| SAFE | - | `none` | informational (nothing moved) |
| ERROR | - | `note` (rule `scan-error`) | note - could not assess; not a clean SAFE |

Results carry stable `partialFingerprints` (chain + kind + token + spender), so code scanning tracks
the same exposure across runs instead of re-opening it.

## 5. Honest bounds (what the SARIF does *not* claim)

- A `VULNERABLE` verdict means a **drainable standing approval exists now** - a *capability* the named
  spender holds, **not** an assertion that the spender is malicious. Allowlisted canonical infra
  (Permit2, Seaport, Uniswap routers) is suppressed; an unknown spender is reported `unknown-exposure`
  (a real exposure the kit does not vouch for), never falsely called malicious.
- The triage allowlist/blocklist are small explicit seeds, not a complete registry; see
  [`docs/ADDRESS-MODE.md`](ADDRESS-MODE.md) for the full semantics and the triage boundary.
- Value figures (`at-risk base_units`, `usd1e8`) are mirrored verbatim from the measured report. A USD
  figure appears **only** when a price was explicitly supplied - the kit never fetches or invents a
  rate (the report stays byte-reproducible).
- **ERC-2612 `permit` is out of scope for address-mode**: an un-submitted permit is an off-chain
  signature with no on-chain state to read. That class is covered by the offline signature fixtures,
  not by a live address scan. This is a class boundary, not a gap.
- **Multi-target SARIF does not yet carry the `UNKNOWN` verdict.** When a live operator approval
  exists but no held tokenId can be resolved (a non-enumerable ERC-721 without an archive RPC, or an
  ERC-1155), `scan-address.sh` surfaces an explicit `UNKNOWN held-id-undetermined` in its
  human-readable TSV summary - it is never silently reported as a clean SAFE. The SARIF converter
  already maps an `UNKNOWN` verdict to the `held-id-undetermined` note rule (not suppressed, not
  `none`), but the multi-target discovery pipeline does not yet feed those rows into the JSON/SARIF
  report. **For an undetermined row in a discovery run, read the TSV summary, or re-scan that single
  target with an explicit tokenId.** Wiring `scan-address` into the JSON report is a known follow-up.

## 6. Pinned toolchain

Scan mode uses the same discipline as the gate: the official solc 0.8.33 release is fetched and
verified (real ELF + sha256) before anything compiles, and forge runs inside the content-digest
pinned Foundry image with a mandatory `--cpus` cap, a memory cap and a pids cap. The fork RPC reaches
the container as an environment variable, never in argv or logs (it is also masked in the Actions
log). Change the image digest and the solc file + sha only together, from their official sources.
