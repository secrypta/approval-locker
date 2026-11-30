# A3 (NFT setApprovalForAll) fixtures - provenance

The A3 layer tests the NFT blanket-approval abuse class: a victim who granted
`setApprovalForAll(operator, true)` (or a single-token `approve`) to a malicious operator
has every covered token drained by that operator via `transferFrom` / `safeTransferFrom`.

## Safe references (real, canonical) - TWO independent implementations

The safe corpus rests on three independent, real, widely-deployed NFT implementations, so a
0-FP result is not an artifact of one codebase:

- `CanonicalErc721Collection` / `CanonicalErc1155Collection` - thin mint wrappers over the
  **canonical, unmodified OpenZeppelin** ERC-721 / ERC-1155 (v5.0.2, commit
  `dbb6104ce834628e473d2173bbc9d47f81a9eec3`, MIT). See
  `fixtures/nft/vendor/openzeppelin/PROVENANCE.md`.
- `SoladyErc721Collection` / `SoladyErc1155Collection` - thin mint wrappers over the
  **canonical, unmodified Solady** ERC-721 / ERC-1155 (v0.1.22, commit
  `65e87c72a5ee4a6708946b25611ec5f980ceba70`, MIT). See
  `fixtures/nft/vendor/solady/PROVENANCE.md`.
- `Erc721aCollection` - thin mint wrapper over the **canonical, unmodified ERC721A** (Azuki's,
  v4.3.0, commit `6f8a82a7b2833ad8b2fc7b54349281143a731fdd`, MIT), a third implementation with
  distinct (lazy/sequential) ownership internals. See `fixtures/nft/vendor/erc721a/PROVENANCE.md`.

The entire approval surface is the vendor's in both. They are not "slightly tweaked toys":
the harness must stay SILENT whenever the attacker holds no approval - even when the victim
has granted a *legitimate* operator (the `*-safe` fixtures do exactly that), and even when a
phished approval was later REVOKED (`oz-721-operator-revoked-safe`: revocation works, so the
operator can no longer drain).

Each vendored fixture is naming + source-identity pinned by its upstream **commit** (the
offline analog of a codehash pin); the on-chain codehash-pinned, deployed-collection fixtures
live on the RPC-gated fork track (`fixtures/fork*/`, see below).

## Vulnerable fixtures - the vulnerability is the APPROVAL, not the contract

The ERC-721 / ERC-1155 real vuln fixtures use the SAME canonical OZ contracts as the safe
ones. The only difference is the subject's approval state: a phished
`setApprovalForAll(attacker, true)` (or `approve(attacker, tokenId)`). This isolates the real
precondition and answers the "you wrote the vulnerable contract, of course it is caught"
objection - there is no vulnerable contract here, only a vulnerable approval granted in setup
(the off-chain phishing step), exercised by a fixture-agnostic operator probe.

`toy/BrokenApprovalErc721` is the one exception: a toy that models a CONTRACT-level approval
bug (`isApprovedForAll` always true), so the toy smoke shows the battery firing from measured
balances with no approval handed to the attacker at all.

## Incident class (public, documented)

The modelled mechanism is the **`setApprovalForAll` NFT-phishing drain** that powered the
drainer-as-a-service economy of 2022-2023. Authoritative public sources:

- **DRAINCLoG: Detecting Rogue Accounts with Illegally-obtained NFTs** (arXiv:2301.13577,
  NDSS 2024). Documents the class: a victim lured to a phishing site calls `setApprovalForAll`,
  granting the drainer permission to transfer all of the victim's tokens of a collection.
- **Monkey Drainer campaign** (Oct 2022 - early 2023): a phishing-as-a-service kit that drained
  NFTs (CryptoPunks, Otherdeeds, BAYC-ecosystem tokens) via `setApprovalForAll` from thousands
  of victims; widely reported (SlowMist, PeckShield, ZachXBT) with public loss figures.

## Honesty / prove-before-claim

These are **offline minimized reproductions** of the documented mechanism, on canonical
contracts, run in the local VM (chain 31337). They are a faithful repro of the approval-drain
mechanism, NOT a claim that a specific on-chain incident transaction was replayed.

**Known gap (not yet closed):** a mainnet fork-replay of a specific incident transaction at a
pinned block (the gold-tier impact proof) is future work -
it needs a verified incident tx hash and a `MAINNET_FORK_URL`. No fixture here claims a
fork-replay catch. We do not fabricate a transaction hash; when a verified one is pinned, a
`test/fork*/` + `fixtures/fork*/` replay row will be added under `make replay`.
