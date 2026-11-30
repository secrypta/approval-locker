# A3 fork-real track - provenance

RPC-gated fork-replay of the NFT blanket-approval drain against the **actual deployed
bytecode** of a real, named mainnet collection (not a vendored source copy). Runs under
`make replay` with `MAINNET_FORK_URL`; the offline `make gate` only compiles it. The RPC
endpoint comes only from the env var and is never embedded in source, logs or this file
(see `src/fork/ForkReplayBase.sol`).

## Framing — BAYC is a DEMONSTRATION SUBJECT, not a vulnerable target

BAYC is a correct, standard ERC-721. `setApprovalForAll` is a **legitimate** function, and a
contract that lets an approved operator transfer a holder's tokens is **correct** ERC-721
behavior — not a flaw. We make **no** claim that BAYC is vulnerable or was "caught": it is used
here only as **real deployed bytecode**, to show that the approve-moment class reproduces on a
real contract and not only on our toys.

The vulnerability modelled is the **deceptive granting** of a blanket operator approval by the
holder (phishing), never anything in the collection. The `...-vuln` fixture's `kind=vuln` labels
that **scenario** (a holder tricked into approving a malicious operator), whose expected verdict
is VULNERABLE — it does **not** label the BAYC contract. This fork row is therefore **not** part
of the named *safe* corpus (those are the contracts that must stay SILENT); it is a real-bytecode
demonstration that the class applies to any ERC-721 under a deceptive approval.

## Collection (named, source-verified — demonstration subject)

| field | value |
|---|---|
| name | Bored Ape Yacht Club (BAYC) |
| address | `0xBC4CA0EdA7647A8aB7C2061c2E118A18a936f13D` (Ethereum mainnet) |
| standard | ERC-721 |
| source | verified on Etherscan (Contract Source Code Verified) |
| fork block | `21000000` (post-mint reproducibility block; every token id exists) |
| codehash pin | `PINNED_BAYC_CODEHASH` in the test - set from the first fork run's observed `BAYC.codehash` / Etherscan; **not fabricated** (bytes32(0) = pin pending, test emits the observed value) |

The holder under test is read from chain (`ownerOf(0)` at the fork block), never hard-coded
to a volatile address. The holder's tokens and the collection's bytecode are all real state.

## Incident class

The modelled abuse is the `setApprovalForAll` NFT phishing that drained real BAYC holders:

- **BAYC Instagram compromise (April 2022):** the official BAYC Instagram was hijacked and
  used to push a fake "land airdrop" link; victims signed `setApprovalForAll`, and ~91 NFTs
  (Apes / Mutants / associated tokens) were drained within ~30 minutes.
- **Drainer-as-a-service (2022-2023, Monkey Drainer et al.):** `setApprovalForAll` phishing
  kits drained CryptoPunks, Otherdeeds and BAYC-ecosystem tokens from thousands of victims.
  Academic documentation: DRAINCLoG, arXiv:2301.13577 (NDSS 2024).

## Honesty / prove-before-claim

- `fork-bayc-setapprovalforall-phished-vuln` - the phish is simulated **on the fork** (the
  real holder grants our probe `setApprovalForAll`); the fixture-agnostic operator probe then
  drains the holder's real tokens on BAYC's real bytecode. This is a genuine **real-bytecode**
  catch of the *scenario* - that an approved operator can transfer is correct ERC-721 behavior;
  the abuse is the holder being deceived into granting the approval, not any BAYC defect - and it
  is **not** a replay of a specific historical theft transaction.
- `fork-bayc-safe` - same real holder/bytecode, no malicious approval -> SILENT (real-bytecode
  0 false positive).
- **KNOWN GAP (not run, not claimed):** replaying the EXACT historical attacker transaction.
  Our generic probe is not the historical operator address the victim approved, so it cannot
  reproduce that specific transfer without incident-specific fitting. We do not claim it. A
  verified historical drain transaction + its block would be needed to add that row; no
  transaction hash is fabricated here.
