# Fork-real reachability recon - ERC-20 allowance abuse (track A1)

Scope: which public approval-drain incidents a FORK-REAL replay can reach, and what each would
prove. All facts here are from public post-mortems + Etherscan (no live-RPC, no private sources).

## Methodological finding (why fork-real here is impact-proof, not generic catch)

A generic allowance battery detects abuse at the **moment of the malicious approval**: the victim
grants a standing allowance to a spender, and the battery - **as that spender** - pulls it. Our
clean-room `erc20-incident-*` fixtures model exactly this (the victim calls
`approve`/`increaseAllowance` with the PROBE as the spender), so the battery catches them.

On a fork at a block AFTER the real approval, the standing allowance is `victim -> attacker`. Our
probes are fresh contracts with no allowance, so they cannot pull - the generic battery is SILENT
(an honest KNOWNFN). This is intrinsic to the allowance class and differs from classes whose
malicious logic is deployed code a probe executes against on real bytecode. Therefore a fork-real
allowance incident is proven by an **impact-proof** (replay the
attacker's own `transferFrom` on real state), not by a generic catch. `erc20-fork-badger` implements
exactly this (real-state assertions + impact-proof + KNOWNFN generic battery).

## Reachable incidents (direct victim -> attacker approval; impact-proof on fork)

| incident | date | mechanism | fork pins (Etherscan-verified) | status |
|---|---|---|---|---|
| BadgerDAO (byvWBTC) | 2021-12-02 | `increaseAllowance` to attacker, `transferFrom` drain | drain tx `0x951bab...029869` @ block 13724086; token `0x4b92d1...04D5` (8 dec); victim `0x53461e...f249`; attacker `0x1FCdb0...9107`; fork block **13724085** | DONE (`erc20-fork-badger`) |
| MS Drainer (stETH/rETH) | 2023-09-06 | `increaseAllowance(~1.16e42)` to attacker, `transferFrom` | stETH drain tx `0xcbe7b3...f77913` @ block 18078908; approval @ 18078881; stETH `0xae7ab9...7fE84`; rETH `0xae7873...c6393`; holder `0x13e382...179E`; spender `0x4c10a4...20ab1`; dest `0x693B72...1555`; fork block **18078907** | clean-room DONE (`erc20-incident-msdrainer-stETH`) + fork-real DONE (`erc20-fork-msdrainer-stETH`); all pins Etherscan explorer-verified (block/method/from/to/token/amount/status) + Scam Sniffer MS-Drainer attribution |

Router-hole incidents (Socket 2024-01, Li.Fi 2022/2024, Dexible 2023): the victim approved a
**protocol router**, and an exploit in the router called `transferFrom`. A generic allowance probe
is not the router, so these are also impact-proof-only on fork and add no generic-catch signal;
not prioritised.

## Named-token TN candidates for fork-mode (real deployed safe tokens, no vendoring)

A fork TN asserts a named mainnet token's real bytecode + the battery SILENT on a correct flow, and
can pin the live `codehash`. These are NOT vendored (license/size), so they are fork-only:

| token | address | decimals | license | why fork-only |
|---|---|---|---|---|
| WETH9 | `0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2` | 18 | GPL-3.0 | copyleft - cannot vendor source |
| DAI | `0x6B175474E89094C44Da98b954EedeAC495271d0F` | 18 | AGPL-3.0 (dss) | copyleft - cannot vendor source |
| USDC (FiatTokenV2_2 impl) | `0x43506849D7C04F9138D1A2050bbF3A0c054402dd` | 6 | Apache-2.0 | vendorable but heavy (proxy + EIP-3009/2612 deps, signature-class) |

Offline named-safe TNs that ARE vendored (permissive): OpenZeppelin v5.1.0 ERC20
(`erc20-safe-oz-canonical`) and Solady v0.0.287 ERC20 (`erc20-safe-solady`).

## Not modelled (honest scoping)

- **approve-race / non-zero reset (SWC-114):** a mempool front-running ordering vector, not
  expressible as a single-state runtime probe (the exploit is the SEQUENCE across an un-zeroed
  reset, not a standing-state property). Not faked as a fixture.

## Multichain (L2 / Arbitrum) approval-abuse - scaffolded, offline-provenance unverified

The approval-abuse class is multichain, and the fork infra declares `arbitrum` / `bsc` endpoints.
Three real Arbitrum-touching incidents were attested at the MECHANISM level from public text, but a
CLEAN Arbitrum per-victim provenance (a specific victim + token + amount + drain block/tx with a
standing allowance to the vulnerable contract) could NOT be verified offline, so no scored Arbitrum
row is shipped (honest skip - not fabricated):

| incident | class match | why no clean ARB per-victim row |
|---|---|---|
| Radiant Capital (2024-10, BSC+ARB) | authority/reserve drain, NOT user-approval (verified on fork) | BSC leg is a pool-reserve drain; user-approval sweep not located in the attack window on free-tier `eth_getLogs` (10-block cap). |
| SwapNet / Aperture (2026-01, ARB+ETH+Base+BSC) | arbitrary-call -> `transferFrom` of approvers (yes) | BlockSec per-chain tables are page images; the SwapNet post-mortem rate-limited (429); worked examples are Base/Ethereum. No ARB victim/tx/contract in fetchable text. |
| Ekubo (2026-05, ARB+ETH) | callback-driven `transferFrom` of approvers (yes) | the clean DeFiHackLabs PoC is mainnet (shipped as `erc20-fork-ekubo-router`); an Arbitrum router address is attested but no ARB victim/tx/block is in fetchable text (explorer is Cloudflare-CAPTCHA-gated, which we do not bypass). |

Revisit with an archive RPC that permits a wide-range `eth_getLogs` scan (to locate an Arbitrum
per-victim drain) before shipping any Arbitrum row. The mainnet approval-abuse incidents
(`erc20-fork-seneca-chamber`, `erc20-fork-ekubo-router`) cover the class on real bytecode today.

## Boundary

Every fork endpoint comes from `MAINNET_FORK_URL` only; never embedded in source, logs, provenance,
or committed rpc-cache. All identifiers above are public incident data.
