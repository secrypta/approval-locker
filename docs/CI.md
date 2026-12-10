# approval.locker in CI: address-mode scan -> GitHub code scanning (SARIF)

A one-line adoption hook for developers: point approval.locker at your on-chain approvals from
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
  uses: secrypta/approval-locker@v2       # pin by commit SHA in production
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

Each target becomes one SARIF result. Its level comes from the measured verdict and the spender
triage class - **honestly**, so a SAFE target is never alarmed and an allowlisted canonical spender
is suppressed rather than screamed:

| verdict | triage | SARIF level | security-severity | code scanning |
|---|---|---|---|---|
| VULNERABLE | `known-malicious` | `error` | 9.5 | alert, critical |
| VULNERABLE | `mutable-risk` | `warning` | 6.0 | alert, medium |
| VULNERABLE | `unknown-exposure` | `note` | 3.9 | note, low |
| VULNERABLE | `legitimate` | `none` + **suppression** | 0.0 | suppressed (allowlisted, expected UX) |
| SAFE | - | `none` | 0.0 | informational (nothing moved) |
| ERROR | - | `note` (rule `scan-error`) | 0.0 | note - could not assess; not a clean SAFE |
| UNKNOWN | - | `note` (rule `held-id-undetermined`) | 3.9 | note, low - held tokenId unresolved; not a clean SAFE |

### Severity scale

`security-severity` is a numeric rule property that drives how GitHub code scanning sorts and
buckets an alert. The buckets are fixed by GitHub: `>= 9.0` critical, `7.0-8.9` high, `4.0-6.9`
medium, `0.1-3.9` low, `0.0` none. The scores are calibrated to the honest level mapping above:

| score | bucket | rules | why |
|---|---|---|---|
| 9.5 | critical | `known-malicious` | drainable now, to an address on the blocklist (each entry from a public post-mortem) |
| 6.0 | medium | `mutable-risk` | drainable now, but the spender is an upgradeable proxy whose code can change - a capability, not proof of intent |
| 3.9 | low | `unknown-exposure`, `held-id-undetermined` | an exposure the kit does not classify or could not fully resolve - review, not alarm |
| 0.0 | none | `legitimate`, `safe`, `scan-error` | nothing drainable now (allowlisted / nothing moved), or the target could not be assessed |

The number never exceeds what was measured: an unclassified spender is `low`, not `high`, and a
`scan-error` scores `0.0` because it is an operational gap, not a vulnerability.

Each rule also ships a markdown `help` block (rendered on the alert) with a plain description and,
for every rule that flags a live exposure, the steps to revoke the approval: ERC-20
`approve(spender, 0)`, NFT `setApprovalForAll(operator, false)`, or Permit2 `approve` / `lockdown`.

Results carry stable `partialFingerprints` (chain + kind + token + spender + tokenId), so code
scanning tracks the same exposure across runs instead of re-opening it. The token and the spender
are also emitted as SARIF **logical locations**; the physical location points only at the targets
manifest (the file that declares the approval), never at an unrelated contract source line.

## 5. Honest bounds (what the SARIF does *not* claim)

- A `VULNERABLE` verdict means a **drainable standing approval exists now** - a *capability* the named
  spender holds, **not** an assertion that the spender is malicious. Allowlisted canonical infra
  (Permit2, Seaport, Uniswap routers) is suppressed; an unknown spender is reported `unknown-exposure`
  (an exposure the kit does not vouch for), never falsely called malicious.
- The triage allowlist/blocklist are small explicit seeds, not a complete registry; see
  [`docs/ADDRESS-MODE.md`](ADDRESS-MODE.md) for the full semantics and the triage boundary.
- Value figures (`at-risk base_units`, `usd1e8`) are mirrored verbatim from the measured report. A USD
  figure appears **only** when a price was explicitly supplied - the kit never fetches or invents a
  rate (the report stays byte-reproducible).
- **ERC-2612 `permit` is out of scope for address-mode**: an un-submitted permit is an off-chain
  signature with no on-chain state to read. That class is covered by the offline signature fixtures,
  not by a live address scan. This is a class boundary, not a gap.
- **Multi-target discovery carries the `UNKNOWN` verdict all the way to JSON + SARIF.** When a live
  operator approval exists but no held tokenId can be resolved (a non-enumerable ERC-721 without an
  archive RPC, or an ERC-1155), the row is reported as `UNKNOWN held-id-undetermined` - never a
  clean SAFE. Run the discovery pipeline in report-stream mode and pipe it straight through the
  converters:

  ```sh
  bash gate/scan-address.sh --emit probix --solc "$SOLC" \
    | bash gate/report.sh --address 0x<owner> --chain mainnet --json report.json \
    | bash gate/sarif.sh --out results.sarif
  ```

  `--emit probix` makes `scan-address.sh` emit the report-ingestible `PROBIX_*` stream on stdout
  (the human TSV summary still prints, on stderr). Each target closes with a grammar-correct
  `PROBIX_VERDICT <id|marker> <STATUS>` (STATUS in slot 3); an undetermined row forces
  `STATUS=UNKNOWN`. `report.sh` then counts it in `summary.undetermined`, and `sarif.sh` renders it
  as the `held-id-undetermined` note rule (security-severity 4.0, **not** suppressed, **not** `none`).
  The default `--emit human` TSV summary is unchanged.

## 6. Dry run and local verification (before you wire up upload)

You can prove the SARIF is well-formed and that the secret stays out of the log **without** a live
GitHub upload or even a chain fork. Two offline selftests run with no network and no Docker:

```sh
# 1. the converter: sample + edge reports -> SARIF, validated against the official 2.1.0 schema
bash gate/sarif-selftest.sh

# 2. the action's secret handling: the fork RPC is masked and never reaches argv or the log
bash action/secrets-selftest.sh
```

**Schema conformance.** `gate/sarif-selftest.sh` asserts the shape with `jq` and then goes further:
it validates every generated log against the official **SARIF 2.1.0 JSON Schema**, vendored offline at
`gate/vendor/sarif/sarif-schema-2.1.0.json` (source: SchemaStore, Apache-2.0; provenance and sha256
in `gate/vendor/sarif/PROVENANCE.md`). Validation uses the `jsonschema` library through
`gate/sarif-validate.py`. It is a dev-only dependency (not needed to run the gate or the action),
pinned in [`requirements-dev.txt`](../requirements-dev.txt). If it is not installed the selftest
prints a loud `SKIP` (never a silent pass) and still runs the structural checks. Install it before
validation, both locally and as a CI step:

```sh
pip install -r requirements-dev.txt    # brings in jsonschema
bash gate/sarif-selftest.sh            # now runs the schema conformance + negative control for real
```

To eyeball a SARIF log for a report of your own before committing to upload:

```sh
bash gate/sarif.sh --in your-report.json --out results.sarif
python3 gate/sarif-validate.py gate/vendor/sarif/sarif-schema-2.1.0.json results.sarif
jq '.runs[0].results[] | {ruleId, level, msg: .message.text}' results.sarif   # read the levels
```

The step `github/codeql-action/upload-sarif` consumes exactly this file. A SARIF that validates
against the vendored schema is the same shape code scanning ingests, so a green selftest means the
upload step has nothing to choke on. The live upload itself needs `security-events: write` and a
hosted repository, so it is exercised in your own CI, not in this offline selftest.

## 7. Secret handling (how the RPC stays out of logs)

The only secret in scan mode is your archive RPC endpoint (`fork-url`). It is handled so it never
appears in the Actions log, in a process argument list, or in any committed output:

- `action.yml` passes it to the runner **only** as the `MAINNET_FORK_URL` environment variable
  (step `env:`), never spliced into a `run:` shell line.
- `action/run.sh` calls `::add-mask::` on it **before** anything else can echo it, so GitHub redacts
  it everywhere in the log, then exposes it to the fork only as the chain's environment variable
  (`MAINNET_FORK_URL` / `ARBITRUM_FORK_URL` / `BSC_FORK_URL`). It is never passed on a command line,
  so it cannot show up in `ps` or a `set -x` trace.
- The example workflow sources it from a repository secret (`secrets.MAINNET_FORK_URL`) and never
  echoes it.

`action/secrets-selftest.sh` enforces each of these statically, so a future edit that leaks the URL
into argv or a `run:` line fails the selftest instead of shipping.

## 8. Pinned toolchain

Scan mode uses the same discipline as the gate: the official solc 0.8.33 release is fetched and
verified (real ELF + sha256) before anything compiles, and forge runs inside the content-digest
pinned Foundry image with a mandatory `--cpus` cap, a memory cap and a pids cap. The fork RPC reaches
the container as an environment variable, never in argv or logs (it is also masked in the Actions
log). Change the image digest and the solc file + sha only together, from their official sources.

## 9. Several chains in one job (matrix)

To audit approvals on more than one chain, run the scan as a matrix. Each chain runs independently,
uploads its own SARIF under its own code-scanning category, and reuses a cached solc binary. See
[`examples/ci/approval-locker-matrix.yml`](../examples/ci/approval-locker-matrix.yml):

```yaml
strategy:
  fail-fast: false            # one chain failing must not cancel the others
  matrix:
    include:
      - { chain: mainnet,  secret: MAINNET_FORK_URL }
      - { chain: arbitrum, secret: ARBITRUM_FORK_URL }
      - { chain: bsc,      secret: BSC_FORK_URL }
# ...
with:
  mode: scan
  scan-chain: ${{ matrix.chain }}
  fork-url: ${{ secrets[matrix.secret] }}   # a per-chain archive RPC, each from its own secret
```

**Caching solc.** The action fetches the pinned solc release on each run. To skip the download,
cache the binary and point the action at it with `APPROVAL_LOCKER_SOLC_LOCAL` (the action still
re-checks ELF + sha256, so a corrupt cache can never run):

```yaml
env:
  APPROVAL_LOCKER_SOLC_LOCAL: ${{ github.workspace }}/.solc-cache/solc
steps:
  - uses: actions/cache@v4
    with: { path: .solc-cache, key: solc-v0.8.33 }
  # on a cache miss, download the official release into .solc-cache/solc
```

The Foundry image is pinned by content digest inside the action, so the matrix is reproducible
without a floating tag.

**Which chains (an honest boundary).** Two different things scale differently, so keep them apart:

- **Discovery (enumerating approvals) and the SARIF converter are chain-agnostic** and handle
  `mainnet`, `arbitrum`, `bsc`, `optimism`, `base` and `polygon`. These only list and aggregate
  on-chain approval state; they do not run the battery.
- **A live-scan verdict (VULNERABLE / SAFE) runs through the frozen battery `gate/scan.sh`**, which
  currently supports `mainnet`, `arbitrum` and `bsc`. The action's `mode: scan` therefore validates
  `scan-chain` to exactly those three. This is deliberate: reporting a verdict on a chain the battery
  does not exercise would be an overclaim.
- **Extending live scan to more chains is a change to the frozen `gate/scan.sh` battery**, not a CI
  edit, and is owner-gated. Until then, run multi-chain discovery on all six, but take a scan verdict
  only on the three the battery covers.

**One SARIF with several runs.** The matrix uploads one SARIF per chain under its own category. If
you instead scan several chains in a single step and want one SARIF with a run per chain, hand
`gate/sarif.sh` several reports: repeat `--in report.json` once per chain, or pipe a JSON array of
reports. It emits one SARIF `run` per report, each keyed by chain name in `automationDetails.id`, so
code scanning keeps the chains apart. A single report still yields exactly one run.

## 10. Posting findings as a PR comment

Alongside the SARIF upload, the action writes the findings summary as markdown and exposes its path
as the `comment-file` output. The body carries only the measured verdicts and triage - never the
fork RPC or any secret - so it is safe to post on a pull request. Post it with `gh pr comment
--body-file`, which reads the body off disk instead of interpolating it into the shell. See
[`examples/ci/approval-locker-pr-comment.yml`](../examples/ci/approval-locker-pr-comment.yml):

```yaml
- name: Comment the findings on the PR
  if: ${{ always() && steps.scan.outputs.comment-file != '' }}
  env:
    GH_TOKEN: ${{ github.token }}
  run: gh pr comment "${{ github.event.pull_request.number }}" --body-file "${{ steps.scan.outputs.comment-file }}"
```

The job needs `pull-requests: write`.

## 11. Other CI systems, and self-hosted runners

The composite action is GitHub-specific, but the gate and scan are plain scripts in a pinned Foundry
image, so any CI that runs Docker can drive them. The one rule that carries everywhere: the archive
RPC is a secret - pass it as an environment variable, never on a command line, and never echo it.

**GitLab CI:**

```yaml
approval-locker-scan:
  image: docker:27
  services: [docker:27-dind]
  variables:
    # MAINNET_FORK_URL is a masked, protected CI/CD variable (Settings -> CI/CD -> Variables).
    MAINNET_FORK_URL: $MAINNET_FORK_URL
  script:
    - bash gate/scan-address.sh --emit probix --solc "$SOLC"
        | bash gate/report.sh --chain mainnet --json report.json
        | bash gate/sarif.sh --out gl-sarif.json
  artifacts:
    reports:
      sast: gl-sarif.json        # GitLab ingests SARIF as a SAST report
```

**CircleCI:**

```yaml
jobs:
  approval-locker-scan:
    machine: true
    steps:
      - checkout
      # MAINNET_FORK_URL is a project environment variable (Project Settings -> Environment Variables).
      - run: |
          bash gate/scan-address.sh --emit probix --solc "$SOLC" \
            | bash gate/report.sh --chain mainnet --json report.json \
            | bash gate/sarif.sh --out results.sarif
      - store_artifacts: { path: results.sarif }
```

**Self-hosted runners.** A self-hosted runner persists between jobs and often runs with a shared
shell history and looser logging, so the secret-handling discipline matters more, not less:

- Keep the RPC in a secret / environment variable; never bake it into a committed manifest or a
  command line. The scan reads it from the chain's env var (`MAINNET_FORK_URL` etc.), so it never
  appears in `ps` or an argv dump.
- Do not enable `set -x` / command tracing in the job, which would echo every expanded argument.
- Do not print the environment (`env`, `printenv`) in a step; a self-hosted log may be retained.
- The action masks the URL with `::add-mask::` on GitHub; on other CI, rely on that CI's masked /
  protected variable feature and the fact that the URL is never on a command line.

## 12. Versioning and releases

The action is released as a Git tag. Consumers pin either a **major alias** (`@v2`, which moves to
the latest `2.x` as fixes land) or, for a frozen toolchain, an exact **commit SHA** - the examples
show `@v2` with a note to pin by SHA in production. A release is cut by:

1. landing the change with its selftests green (`gate/sarif-selftest.sh`, `action/secrets-selftest.sh`,
   `action/workflows-dryrun-selftest.sh`);
2. adding a CHANGELOG entry (what changed in the SARIF output, the action inputs/outputs, or the
   toolchain pins) so a consumer can see what a version bump means;
3. tagging `vMAJOR.MINOR.PATCH` and moving the `vMAJOR` alias to it.

`action/workflows-dryrun-selftest.sh` is the **offline release dry-run**: it parses every example
workflow, checks the toolchain is digest / sha pinned, checks no example can leak a secret, and
checks the action declares what the examples use - all without the network, GitHub, or a publish.
Run it (and the other selftests) before tagging; the live tag move and publish are a separate,
owner-gated step this repository does not perform automatically.
