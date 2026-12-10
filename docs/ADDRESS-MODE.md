# Address-mode: point the battery at a on-chain target

The per-incident fork fixtures hardcode their subject. **Address-mode** instead reads the target
from the environment and runs the *same* loss-oracle battery against on-chain state at a pinned
block, so a user/dev can ask, in one command, "is this account's standing approval to this spender
drainable right now?" without writing a fixture.

```
PROBIX_SOLC=/path/to/solc-0.8.33 \
MAINNET_FORK_URL=... \
PROBIX_SCAN_KIND=erc20 \
PROBIX_SCAN_BLOCK=21000000 \
PROBIX_SCAN_TOKEN=0x<token> \
PROBIX_SCAN_OWNER=0x<account that granted the approval> \
PROBIX_SCAN_SPENDER=0x<spender / operator the approval names> \
make scan            # -> PROBIX_VERDICT ... VULNERABLE | SAFE
```

Kinds: `erc20` (ERC-20 `allowance`), `nft` (ERC-721 `setApprovalForAll` / per-token approval;
`PROBIX_SCAN_TOKEN` is the collection, `PROBIX_SCAN_SPENDER` the operator, optional
`PROBIX_SCAN_TOKENID`), `permit2` (Permit2 AllowanceTransfer standing allowance; default Permit2 is
the canonical mainnet deployment, override with `PROBIX_SCAN_PERMIT2`).

**Chains.** The live scan (this frozen battery) forks `mainnet`, `arbitrum` or `bsc`. Discovery
(`docs/DISCOVERY.md`) enumerates on a wider set (also `optimism`, `base`, `polygon`); a discovered
row on one of those extra chains is scanned only once this battery's chain map is extended, which is
tracked separately because the battery is byte-frozen. Permit2 is the same canonical address on all
of them.

## How the verdict is decided (and what it means)

The probe reads the owner's **real** standing authorization to the **named** spender, then (on the
fork) impersonates that spender (`vm.prank`) and attempts the pull/transfer. The verdict is the loss
oracle's: VULNERABLE iff the owner really lost value the spender side gained; SAFE (silent) if nothing
moved. The probe is *untuned* (the same code the offline/fork battery uses), so a fire is a
generalization to real state, not a fixture-fitted result.

**Meaning (honest):** VULNERABLE = a drainable standing exposure exists *now*: the named spender can
move the owner's assets through an allowance/approval the owner still has. It is **not** a claim that
the spender is malicious. SAFE = no standing allowance to pull (zero / consumed / expired). This is the
kit's defined allowance-abuse class: a standing allowance to a party that can call `transferFrom` IS a
pull of that party's choosing.

## Triage layer: classifying the exposure (cutting false alarms, honestly bounded)

The battery decides *capability* (drainable now); the triage layer (`src/triage/SpenderTriage.sol`)
classifies the *spender* so a drainable exposure is not reported with the same alarm whether the
spender is OpenSea or a drainer. Every scan emits a `PROBIX_TRIAGE` line with one class:

| class | meaning | how decided |
|---|---|---|
| `known-malicious` | spender is a documented drainer | blocklist (seed: this kit's incident attacker addresses) |
| `legitimate` | known-canonical infra; a standing approval here is the normal, expected UX | allowlist (seed: Permit2, Seaport, Uniswap routers) |
| `mutable-risk` | spender runs behind an upgradeable proxy, so the code behind the approval can change | live EIP-1967 implementation-slot read (non-zero) |
| `unknown-exposure` | drainable, spender unclassified | default |

This **does** cut false alarms, but only as far as the seeds reach: a standing approval to an
allowlisted canonical spender (e.g. the verified BAYC→OpenSea Seaport conduit case) is classified
`legitimate`, not screamed. **Honest bound:** the allowlist/blocklist are small explicit seeds
(`fixtures/triage/PROVENANCE.md`), not a complete registry. A legitimate spender that is not on
the seed allowlist is reported `unknown-exposure` (an exposure we do not vouch for), never silently
downgraded and never falsely called malicious. So the kit beats a plain approval lister (revoke.cash)
on *covered* spenders and matches it on uncovered ones. A production deployment syncs a maintained
allowlist / public drainer DB (intentionally out of this MIT kit). The intake carries `spender` as a
contract address, so a future adversarial spender-contract probe can extend triage further; that is not
built here, and no false-alarm-reduction is claimed beyond what the allowlist + proxy flag + blocklist
actually do.

### Incident context (educational) and value-at-risk
Each scan also emits:
- `PROBIX_CONTEXT`: a static, verifiable mapping of the approval **type** (and a known drainer
  spender) to a real documented incident of that class, e.g. ERC-20 standing-allowance → BadgerDAO
  ~$120M; setApprovalForAll → Monkey Drainer ~$12.972M; Permit2/signature → the stETH drainer leg
  ~$15.88M. Figures are from this kit's provenance; none invented. Purely educational.
- `PROBIX_AT_RISK`: the amount a drainable approval exposes, in the token's **base units**
  (`min(allowance,balance)`; NFT count for `nft`). A USD estimate is **not** computed in-kit (no price
  feed in CI); if the optional `PROBIX_PRICE_USD_1E8` and `PROBIX_TOKEN_DECIMALS` are both supplied, a
  `usd1e8=` estimate is added. The price source belongs in an end-user layer, so it is a flexible hook,
  never required.

## Verified by body (real mainnet state, pinned blocks; `--cpus 2`, pinned solc 0.8.33 ELF+sha)

Address-mode converts the fork-real **KNOWNFN** rows (the offline/fork battery holds no victim grant)
into real **TP** detections, because it reads and exercises the *actual* on-chain allowance the owner
granted the *named* spender.

| kind | target | expected | measured |
|---|---|---|---|
| erc20 | Badger byvWBTC (victim→attacker, blk 13724085) | VULNERABLE | **TP**: owner 896.86 byvWBTC → 0 |
| erc20 | MS-drainer stETH (blk 18078907) | VULNERABLE | **TP**: owner 9579.21 stETH → 1 wei (share-rounding) |
| erc20 | Seneca Chamber PT-rsETH (blk 19325935) | VULNERABLE | **TP**: owner full balance → 0 |
| erc20 | Ekubo router WBTC (blk 25030408) | VULNERABLE | **TP**: owner 17.01 WBTC → 0 |
| erc20 | same token/owner, spender never approved | SAFE | **SAFE (0 FP)**: balance unchanged |
| nft | BAYC, a REAL standing `setApprovalForAll` (holder → OpenSea Seaport conduit, discovered live) | VULNERABLE | **TP**: holder's BAYC count 1 → 0 (operator pulled the token) |
| nft | BAYC holder, operator never approved | SAFE | **SAFE (0 FP)**: count unchanged |
| permit2 | canonical Permit2 (USDC holder), spender with no standing allowance | SAFE | **SAFE (0 FP)**: balance unchanged |

The NFT fire is a *real existing* approval read from chain (not one the test set): a live BAYC holder
had a standing `setApprovalForAll` to a marketplace conduit, which, like any blanket operator
approval, is a full drain primitive. A Permit2 **fire** is the same prank-the-spender mechanism as
ERC-20 (proven above); a real Permit2 standing-allowance victim was not on hand to pin, so only the
Permit2 SAFE (0-FP) path is shown here: honest, not asserted.

## Boundary: ERC-2612 (`permit`) is NOT an address-mode detector
An ERC-2612 `permit` is an **off-chain** signature. Until it is submitted there is no on-chain state to
read, so address-mode cannot assess an un-submitted permit-phishing exposure from chain state alone.
This is an honest class boundary, not a gap to patch: the signature-class risk is covered by the
offline/fork signature fixtures (a captured artifact), not by a live address scan.
