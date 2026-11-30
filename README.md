# approval.locker

[![gate](https://github.com/secrypta/approval-locker/actions/workflows/gate.yml/badge.svg)](https://github.com/secrypta/approval-locker/actions/workflows/gate.yml)
[![GitHub Marketplace](https://img.shields.io/badge/Marketplace-approval--locker-2ea44f?logo=github)](https://github.com/marketplace/actions/approval-locker)
[![release](https://img.shields.io/github/v/release/secrypta/approval-locker)](https://github.com/secrypta/approval-locker/releases/latest)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

**A dynamic approval-abuse test-kit for wallets and dApp flows — bring your own target.** Built on
the **probix** execution engine.

> **Status: early head-start.** The three approval-abuse batteries (ERC-20 allowance,
> permit / Permit2 signatures, NFT `setApprovalForAll`) run with a named, source-verified safe
> corpus and clean-room reproductions of real incidents; fork-real tracks run against on-chain
> state under a live RPC. **Address-mode** ([`docs/ADDRESS-MODE.md`](docs/ADDRESS-MODE.md)) points the
> same battery at a real on-chain `(token, owner, spender)` in one command, and a **triage layer**
> classifies the exposure (legitimate / mutable-risk / known-malicious / unknown-exposure) so a
> drainable approval to OpenSea is not reported like one to a drainer. See [`docs/DESIGN.md`](docs/DESIGN.md)
> for the honest coverage taxonomy and done-vs-roadmap. Nothing is reported as "caught" until a real
> fixture fires through the gate.

Static analysis reasons about the *declared* policy surface of a wallet's code.
**approval.locker** does the complementary thing: it **executes** the flow. You point it at
your own token / wallet / spender integration; it grants an approval the way a victim would
(`approve`, ERC-2612 `permit`, Permit2, `setApprovalForAll`), then drives a battery of
adversarial `transferFrom`-style attempts against it, and reports **which probe actually moved
value** — decided by executed balance deltas, not by a rule matching the source.

## Quickstart — scan a real address (developers)

Point the battery at a real on-chain target and get a verdict in one command. No backend, no
account, no telemetry: it forks the chain locally and reports what it measured.

```bash
forge install secrypta/approval-locker             # or clone; needs Docker + an archive RPC URL
export MAINNET_FORK_URL=https://...               # your own node / provider endpoint
export PROBIX_SOLC=/path/to/solc-0.8.33           # official release, sha256-checked by the runner

PROBIX_SCAN_KIND=erc20 \
PROBIX_SCAN_BLOCK=21000000 \
PROBIX_SCAN_TOKEN=0x<token> \
PROBIX_SCAN_OWNER=0x<account that granted the approval> \
PROBIX_SCAN_SPENDER=0x<spender the approval names> \
make scan
```

Output (grep `PROBIX_`): a `PROBIX_VERDICT` (VULNERABLE if the spender can really move the owner's
assets through a standing approval now, else SAFE), a `PROBIX_TRIAGE` class, a `PROBIX_CONTEXT`
educational line, and a `PROBIX_AT_RISK` amount. Kinds: `erc20`, `nft` (collection + operator),
`permit2`. Full reference, semantics and the honest boundary: [`docs/ADDRESS-MODE.md`](docs/ADDRESS-MODE.md).

Two ways developers use this:
1. **Scan** a real address (above) — audit a wallet / integration's live approval exposure.
2. **CI self-test** — wire the battery against *your own* token / spender / collection so a build
   fails if your flow leaves a drainable standing allowance behind. See [`examples/ci/`](examples/ci/).

## Use as a GitHub Action

Add the battery to any Foundry repo's CI in one line — it fails the build if your flow leaves a
drainable standing allowance:

```yaml
# .github/workflows/approval-locker.yml
name: approval-locker
on: [push, pull_request]        # never pull_request_target
permissions:
  contents: read
jobs:
  approval-locker:
    runs-on: ubuntu-latest       # Linux x64 with Docker
    steps:
      - uses: actions/checkout@v4
        with: { submodules: recursive }   # lib/approval-locker and lib/forge-std
      - uses: secrypta/approval-locker@v1
        with:
          manifest: approval-locker/manifest.tsv   # your subjects, kind=safe
          # root: .            # Foundry project root (default)
          # cpus: "2"          # Docker CPU cap (default)
```

Install the library at the **same release** as the action: `forge install secrypta/approval-locker@v1`.
The action pins the Foundry image by digest and the official solc 0.8.33 by sha256, runs the offline
gate with `--network none`, and checks that the installed library matches the action's release — so
`@v1` pins the runner and the verdict protocol together. Exit `0` = every listed subject SAFE, `1` =
not SAFE (a subject VULNERABLE / ERROR / no verdict), `2` = environment error. Outputs: `vulnerable`,
`not-safe`, `report-file`. An optional `fork-url` (from a secret) additionally replays fork subjects.
See [`action.yml`](action.yml) and [`examples/ci/`](examples/ci/).

## The class this kit covers

**Approval abuse:** a third party moves assets a victim still holds, using an authorization
the victim already granted — an over-broad `approve`, a phished `permit` / Permit2 signature,
or a blanket `setApprovalForAll`. The verdict is the same standard as the rest of the line:
**fire on a vulnerable subject, stay silent on a safe one, zero false positives**, on executed
transactions.

## What this kit is *not*

- Not the self-draining-account classes (where a contract drains the very account that installed
  it) — those are separate kits in the line; this kit does not reuse their content.
- Not a takeover / init-hijack kit (a separate future kit).
- Not a static analyzer — that is `drain-scan`, which reasons about code without executing it.

A shared, reusable harness engine (the probix core: probe / battery interfaces, a loss oracle
that decides a drain by measured balances, and a machine-readable gate) is vendored across the
line; each kit stands on its own drain class.

## How it works

- Probes implement `IProbe.attempt(subject)` and run through `ProbixBase.runBattery*`; a
  verdict can only come from the battery, never hand-set by a test.
- The gate (`gate/run-gate.sh`) runs the fixtures, joins each `PROBIX_VERDICT` against
  `fixtures/<layer>/manifest.tsv`, and prints precision / recall with zero tolerance for an
  unexplained false positive or a crashed probe.
- The toolchain is pinned (official `solc 0.8.33`, verified by hash; `forge` never downloads a
  compiler). See `gate/README.md`.

```
make forge-std   # fetch the pinned forge-std
make build       # compile (pinned solc)
make test        # run the fixtures
make gate        # two-sided gate -> precision / recall
```

## Layout

```
src/core/        vendored line standard (IProbe/IBattery/IAttackerSide/ProbixBase); see docs/VENDOR.md
src/approvals/   ERC-20 allowance probes (A1) + address-mode LiveAllowanceProbe
src/signatures/  permit / Permit2 probes (A2) + address-mode LivePermit2AllowanceProbe
src/nft/         NFT setApprovalForAll probes (A3) + address-mode LiveOperatorProbe
src/triage/      SpenderTriage (allowlist/blocklist/proxy classifier) + IncidentContext
src/fork/        ForkReplayBase (fork-at-block harness for fork-real + address-mode)
test/address/    address-mode entry (env-driven scan); test/triage/ triage unit tests
test/erc20/      test/permit/   test/nft/     fixture tests per track
fixtures/erc20/  fixtures/permit/ fixtures/nft/  subjects + manifest.tsv (expected verdicts)
fixtures/triage/ allowlist / blocklist seed provenance
gate/            two-sided gate runner + self-test; gate/scan.sh = the `make scan` runner
```

## What it covers — and the honest boundary

- **Covers:** a drainable standing authorization — ERC-20 `allowance`, Permit2 standing allowance,
  NFT `setApprovalForAll` / per-token approval — decided by executed balance deltas on real or
  forked state. The triage layer cuts false alarms on **covered** canonical spenders (a seed
  allowlist: Permit2, Seaport, Uniswap routers); an uncovered legitimate spender is reported
  `unknown-exposure` — a real exposure, never silently downgraded and never falsely called malicious.
  So the kit beats a plain approval lister on covered spenders and matches it on uncovered ones.
- **Boundary:** an ERC-2612 `permit` is an *off-chain* signature — until submitted there is no
  on-chain state to read, so address-mode cannot assess an un-submitted permit from chain state
  (covered instead by the signature fixtures). This kit does **not** find new contract bugs, does
  not phone home, and the allowlist/blocklist are small seeds, not a comprehensive registry. Full
  statement: [`docs/ADDRESS-MODE.md`](docs/ADDRESS-MODE.md) and [`docs/DESIGN.md`](docs/DESIGN.md).

## License

MIT © 2026 secrypta
