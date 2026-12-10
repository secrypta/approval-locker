# Coverage

What approval.locker actually exercises, by evidence class, stated honestly. The headline is
**depth on real subjects plus mechanism controls**, not corpus width, and there is **no
self-scored precision/recall figure here**: the labeled corpus is deliberately small, so a single
score would overstate it. The gate's own metrics live in `gate/EXPECTED.md`; this document is the
plain-language map of ground-truth strength.

## Evidence classes (strongest to weakest ground truth)

| class | meaning | counts as a catch? |
|-------|---------|--------------------|
| **fork-real (replayed)** | the mechanism asserted on the REAL deployed bytecode of a named incident, forked at the pre-drain block; impact-proof runs and passes under `make replay` | yes, impact-proof |
| **fork-real (committed, pending replay)** | same, but the endpoint is not configured, so it is NOT RUN and not yet an in-repo catch | not until replayed |
| **clean-room incident** | a minimized, independent reproduction of a named public incident; impact proven by the test body offline | yes (clean-room) |
| **vendored / wrapper** | source-verified canonical code (OZ, Solady, ERC721A, Permit2, USDC) used as-is or via a thin wrapper; mostly safe references | controls (0-FP) |
| **toy** | our own minimal fixtures that pin probe behavior | never a catch |

## Real on-chain incidents (fork-real)

### Replayed (impact-proof runs on real bytecode)

| incident | layer | token / subject | status |
|----------|-------|-----------------|--------|
| BadgerDAO front-end attack, 2021-12-02 | fork | byvWBTC | impact-proof, generic battery `KNOWNFN` |
| "MS Drainer" ice-phishing, 2023-09-06 | fork | stETH | impact-proof, generic battery `KNOWNFN` |
| Seneca Protocol, 2024-02-28 | fork | PT-rsETH (Chamber) | impact-proof, generic battery `KNOWNFN` |
| Ekubo router | fork | WBTC (router callback) | impact-proof, generic battery `KNOWNFN` |
| USDC ERC-2612 permit-phishing, 2026-03-16 | fork-permit | USDC | impact-proof, generic battery `KNOWNFN` (signature-class boundary) |

Plus a real-bytecode **class demonstration** (not a historical-tx replay): BAYC `setApprovalForAll`
on the real collection (a correct ERC-721 used only as real deployed bytecode, with a safe control),
and two **fork-safe** canonical references (Uniswap Permit2, Circle USDC) that must stay SILENT on
real bytecode (real-bytecode 0-FP).

Each replayed incident is an **impact-proof**, not a blind catch: the generic fixture-agnostic
battery holds no victim-granted allowance (the allowance is victim -> spender, our probes are
neither), so it is SILENT, a documented `KNOWNFN`. Standing-allowance abuse is caught at the moment
of the malicious approval (the clean-room fixtures model that), not by scanning a victim for a
third party's standing allowance after the fact.

### Committed, pending replay (NOT a proven catch yet)

| incident | layer | token / subject | status |
|----------|-------|-----------------|--------|
| LI.FI GasZip-facet drain, 2024-07-16 | fork-bridge | USDT (LiFiDiamond) | committed; RPC-gated; **NOT RUN** |
| Socket Gateway route-406 drain, 2024-01-16 | fork-bridge | USDC (SocketGateway) | committed; RPC-gated; **NOT RUN** |
| Transit Swap drain, 2022-10-02 (BSC) | fork-bridge | BUSD-T (transfer-helper) | committed; RPC-gated; **NOT RUN** |

These three bridge/aggregator over-approval fixtures (LI.FI and Socket on mainnet, Transit Swap on
BSC) carry provenance and impact-proof tests, but the `*_FORK_URL` endpoints are not configured, so
they revert `PROBIX_NOTRUN`, the offline gate excludes them, and they are **not headlined as proven
real-cases**. A real `make replay` on a configured endpoint is the owner's call. Facts are
cross-checked from public post-mortems (and, for LI.FI/Socket only, the Apache-2.0 DeFiHackLabs
PoCs); no PoC source is vendored, and the GPL-3.0 Transit Swap PoC is not used.

## Clean-room reproductions of named incidents

Independent, minimized reproductions whose impact is proven by the test body offline (the generic
battery fires at the dangerous-approval moment):

- BadgerDAO `increaseAllowance` phishing (ERC-20).
- "MS Drainer" over-broad `increaseAllowance` (ERC-20, stETH).
- Monkey Drainer `setApprovalForAll` (NFT).
- PEPE Permit2 allowance phishing (Permit2 AllowanceTransfer).

## Named safe corpus (zero false positives)

Real, source-verified safe implementations the battery must leave SILENT, across independent canons
so 0-FP does not rest on one source (all MIT, see `docs/VENDOR.md`):

- ERC-20 allowance: OpenZeppelin, Solady - each with a revoked-allowance anti-overfit control (a
  live standing allowance later set to zero must stay SILENT, so 0-FP does not rest on the historical
  Approval event).
- ERC-2612 permit: OpenZeppelin, Solady, and on-chain Circle USDC (fork-safe).
- Permit2 (Allowance + Signature): canonical Uniswap Permit2, including on-chain bytecode
  (fork-safe).
- NFT operator (`setApprovalForAll`): OpenZeppelin (721 + 1155), Solady, ERC721A.
- EIP-1271 contract-signer: a minimal canonical verifier (OZ ECDSA).

## Honest gaps (declared, not papered over)

- **Permit2 SignatureTransfer incident:** no authoritative post-mortem with verifiable
  signature/calldata found yet; no fixture claimed.
- **Multichain (L2) per-victim fork-real row:** scaffolded but not shipped until verifiable
  per-victim provenance is available. On-chain, the Radiant incident is an authority/reserve drain,
  not a user-approval sweep, so it is not counted as an approval incident (see `fixtures/fork/RECON.md`).
- **DAI-style `permit`:** vulnerable toy only; the canonical safe reference is copyleft, so it is
  fork-only, not vendored.

## What the headline claim is (and is not)

- **Is:** the approval-abuse mechanism is reproduced on **real deployed bytecode** for several named
  incidents (impact-proof), reproduced **clean-room** for several more, and the battery stays
  **silent on a named safe corpus across independent canons** (zero false positives). That is a
  depth-and-honesty claim.
- **Is not:** a "we caught $X live" claim, a blind generic catch of standing-allowance abuse after
  the fact (a documented `KNOWNFN`), or a headline count that folds the pending-replay fixtures in
  as proven. No self-scored precision/recall is published as a blind detection rate: the only figure quoted anywhere (the README, on the labeled corpus) is corpus self-consistency, explicitly not a rate against someone else's ground truth.
