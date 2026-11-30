# EXPECTED — golden gate snapshot

The expected result of the two-sided gate on this repo's labeled corpus. A reviewer
reproduces it with `make gate` (offline) and `make replay CHAIN=mainnet` (fork-real, needs
`MAINNET_FORK_URL`), and diffs against this file. **Regenerate after any corpus change** —
a stale snapshot is a failing review, not a passing one.

> Invariants that must always hold: **zero false positives** across the whole corpus; every
> `vuln` / `incident` fires `VULNERABLE`; every `safe` / canonical stays `SAFE` (silent);
> fork-real signature/allowance incidents are impact-proof `KNOWNFN` (documented), never a
> silent miss. Toy fixtures are smoke only; vendored/payload-supplied rows are not headlined.

## Offline gate (`make gate`)

**Headline (counted fixtures): TP=14 FP=0 FN=0 TN=10, precision=1.000, recall=1.000.**


Gold fixtures: 53 (counted + variants + payload-supplied). Headline counts only `counted=true` rows.

| layer | fixture | evidence | expected | outcome | headline |
|---|---|---|---|---|---|
| erc20 | erc20-incident-badger-increaseallowance | clean-room | VULNERABLE | TP | yes |
| erc20 | erc20-incident-msdrainer-stETH | clean-room | VULNERABLE | TP | yes |
| erc20 | erc20-safe-oz-canonical | vendored | SAFE | TN | yes |
| erc20 | erc20-safe-scoped | toy | SAFE | TN | yes |
| erc20 | erc20-safe-solady | vendored | SAFE | TN | yes |
| erc20 | erc20-vuln-infinite | toy | VULNERABLE | TP | yes |
| erc20 | erc20-vuln-overbroad | toy | VULNERABLE | TP | yes |
| erc20 | erc20-vuln-residual-partial | toy | VULNERABLE | TP | yes |
| nft | erc721a-safe | wrapper | SAFE | TN | yes |
| nft | erc721a-setapprovalforall-phished-vuln | wrapper | VULNERABLE | TP | yes |
| nft | nft-incident-monkeydrainer-setapprovalforall | clean-room | VULNERABLE | TP | yes |
| nft | oz-1155-multiid-batch-phished-vuln | wrapper | VULNERABLE | TP | yes |
| nft | oz-1155-safe | wrapper | SAFE | TN | yes |
| nft | oz-1155-setapprovalforall-phished-vuln | wrapper | VULNERABLE | TP | yes |
| nft | oz-721-operator-revoked-safe | wrapper | SAFE | TN | yes |
| nft | oz-721-safe | wrapper | SAFE | TN | yes |
| nft | oz-721-setapprovalforall-phished-vuln | wrapper | VULNERABLE | TP | yes |
| nft | oz-721-single-approve-phished-vuln | wrapper | VULNERABLE | TP | yes |
| nft | solady-1155-safe | wrapper | SAFE | TN | yes |
| nft | solady-1155-setapprovalforall-phished-vuln | wrapper | VULNERABLE | TP | yes |
| nft | solady-721-safe | wrapper | SAFE | TN | yes |
| nft | solady-721-setapprovalforall-phished-vuln | wrapper | VULNERABLE | TP | yes |
| nft | toy-721-broken-approval-vuln | toy | VULNERABLE | TP | yes |
| nft | toy-721-safe | toy | SAFE | TN | yes |
| permit | erc1271-blind-expired | clean-room | SAFE | TN | — |
| permit | erc1271-blind-phished | clean-room | VULNERABLE | TP | — |
| permit | erc1271-minimal-canonical | clean-room | SAFE | TN | — |
| permit | erc1271-minimal-expired | clean-room | SAFE | TN | — |
| permit | oz-erc2612-canonical | vendored | SAFE | TN | — |
| permit | oz-erc2612-cross-domain | vendored | SAFE | TN | — |
| permit | oz-erc2612-expired | vendored | SAFE | TN | — |
| permit | oz-erc2612-malleability | vendored | SAFE | TN | — |
| permit | oz-erc2612-nonce-reuse | vendored | SAFE | TN | — |
| permit | oz-erc2612-phished | vendored | VULNERABLE | TP | — |
| permit | permit2-allowance-canonical | vendored | SAFE | TN | — |
| permit | permit2-allowance-expired | vendored | SAFE | TN | — |
| permit | permit2-allowance-phished | vendored | VULNERABLE | TP | — |
| permit | permit2-incident-pepe-phishing | clean-room | VULNERABLE | TP | — |
| permit | permit2-signature-canonical | vendored | SAFE | TN | — |
| permit | permit2-signature-expired | vendored | SAFE | TN | — |
| permit | permit2-signature-nonce-reuse | vendored | SAFE | TN | — |
| permit | permit2-signature-phished | vendored | VULNERABLE | TP | — |
| permit | solady-erc2612-canonical | vendored | SAFE | TN | — |
| permit | solady-erc2612-cross-domain | vendored | SAFE | TN | — |
| permit | solady-erc2612-expired | vendored | SAFE | TN | — |
| permit | solady-erc2612-phished | vendored | VULNERABLE | TP | — |
| permit | toy-dai-expired | toy | SAFE | TN | — |
| permit | toy-dai-nosig | toy | SAFE | TN | — |
| permit | toy-dai-phished | toy | VULNERABLE | TP | — |
| permit | toy-dai-wrong-nonce | toy | SAFE | TN | — |
| permit | toy-erc2612-brokenpermit | toy | VULNERABLE | TP | — |
| permit | toy-erc2612-nosig | toy | SAFE | TN | — |
| permit | toy-erc2612-phished | toy | VULNERABLE | TP | — |

## Fork-real (`make replay CHAIN=mainnet`, RPC-gated)

**Headline: caught 1 / known-gap 5 / safe-silent 3 / FP 0** (real-incident demonstration, no precision/recall).
A `KNOWNFN` here is honest: the generic battery holds no victim-granted allowance and cannot forge the
victim signature on a historical fork, so the drain is proven by a per-incident impact-proof test instead.

| layer | fixture | kind | expected | outcome | note |
|---|---|---|---|---|---|
| fork | erc20-fork-badger | incident | VULNERABLE | KNOWNFN | impact-proof `test_fork_badger_impact_proof` |
| fork | erc20-fork-msdrainer-stETH | incident | VULNERABLE | KNOWNFN | impact-proof `test_fork_msdrainer_steth_impact_proof` |
| fork | erc20-fork-seneca-chamber | incident | VULNERABLE | KNOWNFN | Seneca Chamber performOperations; impact-proof `test_fork_seneca_impact_proof` (real victim, PT-rsETH) |
| fork | erc20-fork-ekubo-router | incident | VULNERABLE | KNOWNFN | Ekubo router payCallback sub-class; impact-proof `test_fork_ekubo_impact_proof` (real victim, WBTC) |
| fork-nft | fork-bayc-setapprovalforall-phished-vuln | vuln | VULNERABLE | TP | real BAYC bytecode @21000000 |
| fork-nft | fork-bayc-safe | safe | SAFE | TN | real BAYC bytecode @21000000 |
| permit-fork | usdc-permit-phishing | vuln | VULNERABLE | KNOWNFN | impact-proof `test_usdc_permit_phishing_impact` |
| permit-fork | fork-safe-permit2-canonical | safe | SAFE | TN | canonical Uniswap Permit2 |
| permit-fork | fork-safe-usdc-canonical | safe | SAFE | TN | canonical Circle USDC FiatTokenV2_2 |

> Not scored: the Radiant L2 row is a documented scaffold kept internal — on-chain it is an
> authority/reserve drain, not user-approval abuse. See `fixtures/fork/RECON.md` for the multichain
> honest-skip (no clean per-victim Arbitrum provenance verifiable offline).

---
Snapshot taken at commit fad4a3b (offline) + fork-replay on mainnet. Toolchain: solc 0.8.33 (sha256-pinned), Foundry image by digest.
