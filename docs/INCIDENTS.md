# Incident corpus index

Every named, public approval-abuse incident this kit reproduces, with its class, evidence strength,
run status and provenance. This is the navigation and the honest shop-window of coverage; it is
**count-by-incident** (one incident counts once even if it has both a clean-room and a fork-real
representation), and it publishes **no self-scored precision/recall** (see `docs/COVERAGE.md` for the
evidence-class map and `docs/DESIGN.md` for the method).

Status legend: **replayed** = the fork impact-proof runs and passes under `make replay` with an
endpoint; **pending-replay** = fixture committed but the fork endpoint is not configured, so it is
`PROBIX_NOTRUN` / excluded from the offline gate and **not** headlined as a proven catch;
**offline** = clean-room, impact proven by the test body in the offline gate.

## Named incidents

| Incident | Date (UTC) | Primitive class | Representation | Status | Provenance |
|----------|-----------|-----------------|----------------|--------|------------|
| BadgerDAO front-end attack | 2021-12-02 | ERC-20 allowance (`increaseAllowance`) | clean-room + fork-real | replayed | [clean-room](../fixtures/erc20/BADGER-PROVENANCE.md), [fork](../fixtures/fork/BADGER-FORK-PROVENANCE.md) |
| "MS Drainer" ice-phishing (stETH) | 2023-09-06 | ERC-20 allowance | clean-room + fork-real | replayed | [clean-room](../test/erc20/MsDrainerIcephishing.t.sol), [fork](../fixtures/fork/MSDRAINER-STETH-FORK-PROVENANCE.md) |
| Seneca Protocol (Chamber) | 2024-02-28 | ERC-20 allowance via arbitrary-call wrapper | fork-real | replayed | [fork](../fixtures/fork/SENECA-CHAMBER-FORK-PROVENANCE.md) |
| Ekubo router | 2026-05-05 | ERC-20 allowance via callback | fork-real | replayed | [fork](../fixtures/fork/EKUBO-ROUTER-FORK-PROVENANCE.md) |
| USDC ERC-2612 permit-phishing | 2026-03-16 | ERC-2612 permit (signature) | fork-real | replayed | [fork](../fixtures/fork-permit/PROVENANCE.md) |
| Monkey Drainer | 2022-10 (campaign 2022-2023) | NFT `setApprovalForAll` | clean-room | offline | [clean-room](../test/nft/MonkeyDrainerIncident.t.sol) |
| PEPE Permit2 phishing | 2024-10-13 | Permit2 AllowanceTransfer | clean-room | offline | [clean-room](../fixtures/permit/PEPE-PERMIT2-PROVENANCE.md) |
| BAYC `setApprovalForAll` (demonstration subject) | 2022-04 campaign | NFT `setApprovalForAll` | fork-real (real bytecode, scenario) | replayed | [fork](../fixtures/fork-nft/PROVENANCE.md) |
| LI.FI GasZip-facet drain | 2024-07-16 | bridge/aggregator over-approval | fork-real | pending-replay | [fork](../fixtures/fork-bridge/LIFI-GASZIP-FORK-PROVENANCE.md) |
| Socket Gateway route-406 drain | 2024-01-16 | bridge/aggregator over-approval | fork-real | pending-replay | [fork](../fixtures/fork-bridge/SOCKET-GATEWAY-FORK-PROVENANCE.md) |
| Transit Swap drain (BSC) | 2022-10-02 | bridge/aggregator over-approval | fork-real | pending-replay | [fork](../fixtures/fork-bridge/TRANSITSWAP-BSC-FORK-PROVENANCE.md) |

Notes:
- **BAYC** is a demonstration subject, not a vulnerable target: `setApprovalForAll` is correct
  ERC-721 behaviour. The fixture uses its real deployed bytecode to show the approve-moment class
  applies on real code; the abuse modelled is a holder deceived into granting an operator approval,
  never a BAYC defect. See its provenance.
- **Seneca, Ekubo, LI.FI, Socket, Transit Swap** are the arbitrary-call / callback / bridge-router
  family: a standing allowance to a wrapper or router is abused via an injected `transferFrom`
  executed as that approved spender. For all of them the generic battery is a documented `KNOWNFN`
  (it holds no victim-granted allowance), proven instead by the per-incident impact-proof.

## Not counted as an approval incident (documented, honest)

| Item | Why it is not an approval incident here | Record |
|------|------------------------------------------|--------|
| Radiant Capital (2024-10, BSC/ARB) | On-chain the located leg is an authority / pool-reserve drain, not a user-approval sweep; no clean per-victim approval provenance was verifiable offline | documented scaffold, not shipped: [RECON](../fixtures/fork/RECON.md) |
| Permit2 SignatureTransfer incident | No authoritative post-mortem with a verifiable signature / calldata was found | honest skip (see `docs/DESIGN.md`) |

## How to read a fork-real "pending-replay" row

A pending-replay fixture is **committed with provenance and an impact-proof test**, but its
`*_FORK_URL` endpoint is not configured in this repo, so the test reverts `PROBIX_NOTRUN`, the
offline gate excludes it, and it is **not** counted as a proven catch. A real replay on a configured
archive endpoint is the owner's call. Facts in each provenance file are cross-checked against public
post-mortems and block explorers; no reproducer PoC source is vendored (and where a cited PoC is
copyleft, as for Transit Swap, it is not used at all).
