# approval.locker

[![gate](https://github.com/secrypta/approval-locker/actions/workflows/gate.yml/badge.svg)](https://github.com/secrypta/approval-locker/actions/workflows/gate.yml)
[![GitHub Marketplace](https://img.shields.io/badge/Marketplace-approval--locker-2ea44f?logo=github)](https://github.com/marketplace/actions/approval-locker)
[![release](https://img.shields.io/github/v/release/secrypta/approval-locker)](https://github.com/secrypta/approval-locker/releases/latest)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

**A dynamic approval-abuse test-kit for wallets and dApp flows: bring your own target.** Built on
the **probix** execution engine.

> **Status: early head-start.** The three approval-abuse batteries (ERC-20 allowance,
> permit / Permit2 signatures, NFT `setApprovalForAll`) run with a named, source-verified safe
> corpus and clean-room reproductions of known incidents; fork-real tracks run against on-chain
> state under a live RPC. **Address-mode** ([`docs/ADDRESS-MODE.md`](docs/ADDRESS-MODE.md)) points the
> same battery at a live on-chain `(token, owner, spender)` in one command, and a **triage layer**
> classifies the exposure (legitimate / mutable-risk / known-malicious / unknown-exposure) so a
> drainable approval to OpenSea is not reported like one to a drainer. See [`docs/DESIGN.md`](docs/DESIGN.md)
> for the honest coverage taxonomy and done-vs-roadmap. Nothing is reported as "caught" until a genuine
> fixture fires through the gate.

Static analysis reasons about the *declared* policy surface of a wallet's code.
**approval.locker** does the complementary thing: it **executes** the flow. You point it at
your own token / wallet / spender integration; it grants an approval the way a victim would
(`approve`, ERC-2612 `permit`, Permit2, `setApprovalForAll`), then drives a battery of
adversarial `transferFrom`-style attempts against it, and reports **which probe actually moved
value**, decided by executed balance deltas, not by a rule matching the source.

## Quickstart: scan a live address (developers)

Point the battery at a live on-chain target and get a verdict in one command. No backend, no
account, no telemetry: it forks the chain locally and reports what it measured.

```bash
forge install secrypta/approval-locker             # or clone; needs Docker + an archive RPC URL
export MAINNET_FORK_URL=https://YOUR_NODE               # your own node / provider endpoint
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
1. **Scan** a live address (above): audit a wallet / integration's live approval exposure.
2. **CI self-test**: wire the battery against *your own* token / spender / collection so a build
   fails if your flow leaves a drainable standing allowance behind. See [`examples/ci/`](examples/ci/).

### A 2-minute worked example (no RPC, no account)

Clone, run the offline gate, and see the verdicts on named incidents and canonical-safe code: the
only requirement is Docker:

```bash
git clone https://github.com/secrypta/approval-locker && cd approval-locker
export PROBIX_SOLC=/path/to/solc-0.8.33     # official release; the runner re-checks its sha256
make gate
```

Real output (abridged, the full run scores 24 counted fixtures and ends in `PASS`):

```
[TP ok ] erc20-incident-badger-increaseallowance       exp=VULNERABLE act=VULNERABLE (erc20, clean-room)
[TP ok ] erc20-incident-msdrainer-stETH                exp=VULNERABLE act=VULNERABLE (erc20, clean-room)
[TP ok ] nft-incident-monkeydrainer-setapprovalforall  exp=VULNERABLE act=VULNERABLE (nft, clean-room)
[TN ok ] erc20-safe-oz-canonical                       exp=SAFE       act=SAFE       (erc20, vendored)
[TN ok ] solady-721-safe                                exp=SAFE       act=SAFE       (nft, wrapper)
...
overall    : TP=14 FP=0 FN=0 TN=10  precision=1.000 recall=1.000
approval-locker gate: PASS
```

The three `incident` rows are clean-room reproductions of known approval-abuse drains; each fires only
because a simulated attacker transaction actually moved the token on an executed transaction.

### Scan a live on-chain address (needs an archive RPC)

Point the same battery at a live `(collection, owner, operator)`. The run below is against the **BAYC
contract** and a **holder who had granted `setApprovalForAll` to the OpenSea Seaport conduit** at
block 21000000. The holder is an on-chain BAYC owner, read from chain. Its address is redacted here
for privacy; the BAYC contract and the conduit are institutional and shown as-is. Substitute any
holder that had granted the approval:

```bash
export MAINNET_FORK_URL=https://<your-archive-node>
PROBIX_SCAN_KIND=nft \
PROBIX_SCAN_BLOCK=21000000 \
PROBIX_SCAN_TOKEN=0xBC4CA0EdA7647A8aB7C2061c2E118A18a936f13D \
PROBIX_SCAN_OWNER=0x<a holder that granted the approval, redacted> \
PROBIX_SCAN_SPENDER=0x1E0049783F008A0085193E00003D00cd54003c71 \
make scan
```

Real output:

```
PROBIX_VERDICT address-mode-nft VULNERABLE
PROBIX_TRIAGE  address-mode 0x1E0049783F008A0085193E00003D00cd54003c71 legitimate
PROBIX_AT_RISK address-mode kind=nft token=0xBC4CA0EdA7647A8aB7C2061c2E118A18a936f13D amount=2
PROBIX_PROBE   address-mode-nft nft.erc721.live-operator-drain DRAINED
```

Read it exactly: **`VULNERABLE` is a statement about capability**, decided by the loss oracle: the
operator *can* move the holder's tokens right now (the probe drained 2 on the fork), so the standing
approval is a live, drainable exposure. The **`TRIAGE legitimate`** line says that operator is a
known-good contract (the OpenSea conduit), not a drainer, so this is the expected, safe shape of a
marketplace listing approval, not an alarm about OpenSea. The same `VULNERABLE` against an
`unknown-exposure` or `known-malicious` operator is the one you act on. Separating *capability* from
*who holds it* is the point of the triage layer.

## Adoption flow: one address to a triaged exposure list

The scan above needs you to already know the `(token, owner, spender)`. For an actual wallet you
usually start from just an address. The adoption pipeline chains four composable steps so one
address becomes a reviewed, exportable list of its live approval exposure:

```
discover        (address, chain) -> every LIVE non-zero standing approval (TSV)
  scan-address   run the frozen battery once per approval -> VULNERABLE | SAFE + triage class
    report       the scan stream -> structured JSON + human summary (pure transform, offline)
      sarif      the report JSON -> SARIF 2.1.0 for GitHub code scanning
```

- **discover** (`make discover`): give one `(address, chain)`; it enumerates every live, non-zero
  standing approval that address still holds (ERC-20 `allowance`, NFT `setApprovalForAll`, Permit2),
  confirmed against current on-chain state at a pinned block, rather than inferred from historical
  `Approval` logs. Chain is a parameter (multi-chain). See [`docs/DISCOVERY.md`](docs/DISCOVERY.md).
- **scan-address** (`make scan-address`): runs the unmodified `scan` battery once per discovered
  approval, so each row gets a `VULNERABLE` / `SAFE` verdict and a triage class.
- **report** (`make report`): a pure, offline transform of the scan stream into a structured JSON
  report plus a human summary (verdict, triage class, at-risk amount, incident reference per
  approval). Authoritative schema: [`docs/REPORT.md`](docs/REPORT.md).
- **sarif** (`make sarif`): converts the report JSON to SARIF 2.1.0, validated offline against the
  vendored official schema, so the exposure surfaces in GitHub code scanning. See
  [`docs/CI.md`](docs/CI.md).

The result is a per-approval, triaged exposure list a wallet or team can act on: revoke the
drainable `unknown-exposure` / `known-malicious` approvals, keep the `legitimate` ones. `report`
and `sarif` touch no network and no compiler; only `discover` / `scan-address` need an archive RPC.

## Use as a GitHub Action

Add the battery to any Foundry repo's CI in one line: it fails the build if your flow leaves a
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
gate with `--network none`, and checks that the installed library matches the action's release, so
`@v1` pins the runner and the verdict protocol together. Exit `0` = every listed subject SAFE, `1` =
not SAFE (a subject VULNERABLE / ERROR / no verdict), `2` = environment error. Outputs: `vulnerable`,
`not-safe`, `report-file`. An optional `fork-url` (from a secret) also replays fork subjects.
See [`action.yml`](action.yml) and [`examples/ci/`](examples/ci/).

## The class this kit covers

**Approval abuse:** a third party moves assets a victim still holds, using an authorization
the victim already granted: an over-broad `approve`, a phished `permit` / Permit2 signature,
or a blanket `setApprovalForAll`. The verdict is the same standard as the rest of the line:
**fire on a vulnerable subject, stay silent on a safe one, zero false positives**, on executed
transactions.

## What this kit is *not*

- Not the self-draining-account classes (where a contract drains the very account that installed
  it). Those are separate kits in the line; this kit does not reuse their content.
- Not a takeover / init-hijack kit (a separate future kit).
- Not a static analyzer: that is `drain-scan`, which reasons about code without executing it.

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

## Measured results (reproduce it yourself)

Every result below comes from `make gate` on this repo's labeled corpus, frozen in
[`gate/EXPECTED.md`](gate/EXPECTED.md) for a reviewer to reproduce and diff. Verdicts are decided by
the loss oracle (executed balance deltas), never by a rule matching the source. The invariant across
the whole corpus is **zero false positives**: no safe fixture is ever flagged, and `make gate` exits
non-zero on any mismatch, any `ERROR`, or any missing verdict, so the result is a build gate, not a
score you take on trust. Reproduce it yourself with one `make gate`.

**Offline gate, 24 counted fixtures (14 vulnerable, 10 safe):**

| | fired as expected | false positives | missed |
|---|---|---|---|
| vulnerable fixtures (14) | 14 | (n/a) | 0 |
| safe fixtures (10) | 10 stayed silent | 0 | (n/a) |

By ground-truth strength: **clean-room reproductions of named incidents** (BadgerDAO over-broad
`increaseAllowance`, the MS Drainer stETH allowance drain, the Monkey Drainer `setApprovalForAll`
sweep), **wrappers over production libraries** (OpenZeppelin / Solady / ERC721A ERC-20·721·1155 approval
flows), **canonical safe code vendored verbatim** (OpenZeppelin, Solady), and **toy smoke**. A
further 22 payload-supplied fixtures (OZ / Solady / canonical Permit2 permit paths, the PEPE Permit2
incident) and 7 same-incident variants are scored for correctness but kept out of the headline so a
third-party signature path never inflates it.

**Fork-real** (`make replay CHAIN=mainnet`, needs an archive RPC) is a coverage taxonomy, not a
rate: run against real mainnet bytecode at pinned blocks (BadgerDAO, MS Drainer stETH, Seneca, Ekubo,
a USDC permit incident, a live BAYC `setApprovalForAll`):

- **caught 1** · **documented known-gap 5** · **safe-silent 3** · **false positives 0**

The five known-gaps are shown, not hidden: on a historical fork the generic battery holds no
victim-granted allowance and cannot forge the victim's actual signature, so those drains are proven by
per-incident impact-proof tests instead of being silently missed. Per-incident provenance lives under
`fixtures/fork*/`.

> On the 24-fixture labeled corpus the counted verdicts are self-consistent (precision = recall =
> 1.000, held-out split 0-FP). That is corpus self-consistency, not a blind detection rate against
> someone else's ground truth: the point is the zero-FP invariant and that you can reproduce every
> verdict yourself, not the number.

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

## What it covers, and the honest boundary

- **Covers:** a drainable standing authorization (ERC-20 `allowance`, Permit2 standing allowance,
  NFT `setApprovalForAll` / per-token approval), decided by executed balance deltas on live or
  forked state. The triage layer cuts false alarms on **covered** canonical spenders (a seed
  allowlist: Permit2, Seaport, Uniswap routers); an uncovered legitimate spender is reported
  `unknown-exposure`, a genuine exposure, never silently downgraded and never falsely called malicious.
  So the kit beats a plain approval lister on covered spenders and matches it on uncovered ones.
- **Boundary:** an ERC-2612 `permit` is an *off-chain* signature; until submitted there is no
  on-chain state to read, so address-mode cannot assess an un-submitted permit from chain state
  (covered instead by the signature fixtures). This kit does **not** find new contract bugs, does
  not phone home, and the allowlist/blocklist are small seeds, not a complete registry. Full
  statement: [`docs/ADDRESS-MODE.md`](docs/ADDRESS-MODE.md) and [`docs/DESIGN.md`](docs/DESIGN.md).

## Documentation

- [`docs/THREAT-MODEL.md`](docs/THREAT-MODEL.md) - the adversary, in-scope primitive classes, and what the kit catches vs does not.
- [`docs/COVERAGE.md`](docs/COVERAGE.md) - honest coverage map by evidence class (replayed / pending-replay / clean-room), no self-scored metrics.
- [`docs/INCIDENTS.md`](docs/INCIDENTS.md) - the named-incident corpus index, with status and provenance per incident.
- [`docs/DESIGN.md`](docs/DESIGN.md) - architecture, verdict flow, address-mode pipeline, done vs roadmap.
- [`docs/ADDRESS-MODE.md`](docs/ADDRESS-MODE.md) - live `(token, owner, spender)` scan semantics and the honest boundary.
- [`docs/DISCOVERY.md`](docs/DISCOVERY.md) / [`docs/REPORT.md`](docs/REPORT.md) / [`docs/CI.md`](docs/CI.md) - the discover -> scan-address -> report -> sarif adoption pipeline.
- [`docs/VENDOR.md`](docs/VENDOR.md) - full third-party vendoring and licensing audit.

## License

MIT © 2026 secrypta
