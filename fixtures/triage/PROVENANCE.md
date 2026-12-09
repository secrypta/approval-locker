# Triage seed lists - provenance

The address-mode triage layer (`src/triage/SpenderTriage.sol`) classifies the spender a standing
approval names. The allowlist and blocklist below are small, explicit **seeds**, not a comprehensive
registry. Every address is public and verifiable on Etherscan. Triage reduces false alarms only to the
extent these cover a spender; an uncovered spender is reported `unknown-exposure` (a real exposure, not
vouched for), never silently downgraded. A production deployment would sync a maintained public
allowlist / drainer database; that sync is intentionally out of this MIT kit and not built here.

## Allowlist - known-canonical infrastructure (mainnet). A standing approval here is `legitimate`.
| address | what | source |
|---|---|---|
| 0x000000000022D473030F116dDEE9F6B43aC78BA3 | Uniswap **Permit2** | Uniswap docs; canonical cross-app approval contract |
| 0x1E0049783F008A0085193E00003D00cd54003c71 | OpenSea **Seaport 1.x conduit** | OpenSea Seaport conduit (Etherscan verified) |
| 0x00000000000000ADc04C56Bf30aC9d3c0aAF14dC | **Seaport 1.5** | OpenSea Seaport 1.5 (Etherscan verified) |
| 0x0000000000000068F116a894984e2DB1123eB395 | **Seaport 1.6** | OpenSea official repo README + launch post (2024-03-25); same address on every chain where deployed |
| 0x7a250d5630B4cF539739dF2C5dAcb4c659F2488D | **Uniswap V2 Router 2** | Uniswap docs (Etherscan verified) |
| 0xE592427A0AEce92De3Edee1F18E0157C05861564 | **Uniswap V3 SwapRouter** (original, v1.0.0 periphery) | Uniswap v3 deployments (docs.uniswap.org) |
| 0x68b3465833fb72A70ecDF485E0e4C7bD8665Fc45 | **Uniswap V3 SwapRouter02** | Uniswap docs (Etherscan verified) |
| 0x3fC91A3afd70395Cd496C647d5a6CC9D4B2b7FAD | **Uniswap Universal Router** (v1.2) | Uniswap docs (Etherscan verified) |
| 0xC92E8bdf79f0507f65a392b0ab4667716BFE0110 | **CoW Protocol GPv2VaultRelayer** | CoW docs (contract reference, non-upgradeable); Etherscan "CoW Protocol: GPv2VaultRelayer" verified. Traders approve the relayer to make an order tradeable. |

## Blocklist - documented drainer spenders. A standing approval here is `known-malicious`.
Seeded from THIS kit's own documented incidents (the attacker-controlled addresses pinned in
`fixtures/fork/*PROVENANCE.md`). Attacker-attributed addresses only - the Seneca **Chamber** and the
Ekubo **router** were abused *legitimate/vulnerable contracts* (the approved spender in those
incidents), NOT drainer addresses, so they are NOT blocklisted (they classify by the proxy flag or as
`unknown-exposure`, honestly). One attacker address per corpus incident (Ekubo documents both an
attacker and an executor).
| address | what | source |
|---|---|---|
| 0x1FCdb04d0C5364FBd92C73cA8AF9BAA72c269107 | **BadgerDAO Exploiter** (approved spender) | fixtures/fork/BADGER-FORK-PROVENANCE.md; Etherscan tag "BadgerDAO Exploiter" |
| 0x4c10a462CD1e639Da8A062aE8a33a23401120ab1 | **MS/Monkey-drainer stETH exploiter** (approved spender) | fixtures/fork/MSDRAINER-STETH-FORK-PROVENANCE.md; Etherscan tag "Fake_Phishing186944" |
| 0x94641c01a4937f2C8eF930580cF396142a2942DC | **Seneca exploit attacker** (fund recipient) | fixtures/fork/SENECA-CHAMBER-FORK-PROVENANCE.md; DeFiHackLabs `2024-02/Seneca_exp.sol`, attack tx `0x23fcf9d4...` |
| 0xA911Ff351B143634Dbc5aF3E204EA074583A83e3 | **Ekubo exploit attacker** | fixtures/fork/EKUBO-ROUTER-FORK-PROVENANCE.md; DeFiHackLabs `2026-05/Ekubo_exp.sol`, attack tx `0x770bc9a1...` |
| 0x61b0dAD9628D3e644eB560a5c9B0F960430E3A75 | **Ekubo exploit executor** | fixtures/fork/EKUBO-ROUTER-FORK-PROVENANCE.md; same incident |

### Not added (honest skip)
- **1inch Aggregation Router V6** (`0x1111111254...21cA6dc452...`): a mainnet deployment could not be
  confirmed from an authoritative source during seeding (only non-mainnet references were found), so
  per the provenance rule it is NOT seeded. A spender holding a 1inch approval therefore classifies as
  `unknown-exposure` (not falsely `legitimate`) until a verified address is added.

## Off-chain boundary - ERC-2612 / signed permits (documented, not claimed)
Triage classifies the spender an **on-chain** approval names. An **ERC-2612 `permit`** (and any signed
off-chain grant) is NOT on-chain allowance state until someone relays it, so an unrelayed permit
signature is out of this layer's scope: we do not classify it and do not claim to cover it. The
signature-relay class is handled separately by the permit probes (`src/signatures/*`); the honest
statement here is scope, not a gap we paper over.

## `mutable-risk` (no list - computed)
Any spender whose EIP-1967 implementation slot
(`0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc`) is non-zero is flagged
`mutable-risk`: the code behind the approval can be upgraded, so a prior trust assessment can go stale.
Read live on the fork; no list to maintain.
