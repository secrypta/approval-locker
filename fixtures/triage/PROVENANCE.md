# Triage seed lists — provenance

The address-mode triage layer (`src/triage/SpenderTriage.sol`) classifies the spender a standing
approval names. The allowlist and blocklist below are small, explicit **seeds**, not a comprehensive
registry. Every address is public and verifiable on Etherscan. Triage reduces false alarms only to the
extent these cover a spender; an uncovered spender is reported `unknown-exposure` (a real exposure, not
vouched for), never silently downgraded. A production deployment would sync a maintained public
allowlist / drainer database; that sync is intentionally out of this MIT kit and not built here.

## Allowlist — known-canonical infrastructure (mainnet). A standing approval here is `legitimate`.
| address | what | source |
|---|---|---|
| 0x000000000022D473030F116dDEE9F6B43aC78BA3 | Uniswap **Permit2** | Uniswap docs; canonical cross-app approval contract |
| 0x1E0049783F008A0085193E00003D00cd54003c71 | OpenSea **Seaport 1.x conduit** | OpenSea Seaport conduit (Etherscan verified) |
| 0x00000000000000ADc04C56Bf30aC9d3c0aAF14dC | **Seaport 1.5** | OpenSea Seaport 1.5 (Etherscan verified) |
| 0x7a250d5630B4cF539739dF2C5dAcb4c659F2488D | **Uniswap V2 Router 2** | Uniswap docs (Etherscan verified) |
| 0x68b3465833fb72A70ecDF485E0e4C7bD8665Fc45 | **Uniswap V3 SwapRouter02** | Uniswap docs (Etherscan verified) |
| 0x3fC91A3afd70395Cd496C647d5a6CC9D4B2b7FAD | **Uniswap Universal Router** (v1.2) | Uniswap docs (Etherscan verified) |

## Blocklist — documented drainer spenders. A standing approval here is `known-malicious`.
Seeded from THIS kit's own documented incidents (the attacker spender addresses pinned in
`fixtures/fork/*PROVENANCE.md`, Etherscan-tagged). Directly-malicious EOAs only — the Seneca Chamber
and Ekubo router were abused *legitimate/vulnerable contracts*, not drainer EOAs, so they are NOT
blocklisted (they classify by the proxy flag or as `unknown-exposure`, honestly).
| address | what | source |
|---|---|---|
| 0x1FCdb04d0C5364FBd92C73cA8AF9BAA72c269107 | **BadgerDAO Exploiter** | fixtures/fork/BADGER-FORK-PROVENANCE.md; Etherscan tag "BadgerDAO Exploiter" |
| 0x4c10a462CD1e639Da8A062aE8a33a23401120ab1 | **MS/Monkey-drainer stETH exploiter** | fixtures/fork/MSDRAINER-STETH-FORK-PROVENANCE.md |

## `mutable-risk` (no list — computed)
Any spender whose EIP-1967 implementation slot
(`0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc`) is non-zero is flagged
`mutable-risk`: the code behind the approval can be upgraded, so a prior trust assessment can go stale.
Read live on the fork; no list to maintain.
