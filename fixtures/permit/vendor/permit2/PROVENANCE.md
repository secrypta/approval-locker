# Vendored Uniswap Permit2 (A2 permit layer — AllowanceTransfer + SignatureTransfer canon)

Canonical Uniswap Permit2, vendored so the A2 signature corpus exercises both Permit2 grant paths
(AllowanceTransfer `permit` + `transferFrom`, and SignatureTransfer `permitTransferFrom`) on real,
widely-deployed code — distinct from OpenZeppelin and Solady. The on-chain deployment is immutable
at `0x000000000022D473030F116dDEE9F6B43aC78BA3` (its extcodehash is pinned on the fork-replay layer,
`test/fork/CanonicalSafeFork.t.sol`).

| field | value |
|---|---|
| source | https://github.com/Uniswap/permit2 |
| commit | `cc56ad0f3439c502c246fc5cfcc3db92bb8b7219` |
| license | MIT (see `LICENSE`, © 2022 Uniswap Labs) |
| modified? | **two documented, logic-preserving adaptations only** (below) |

## Files

The local-import closure of `src/Permit2.sol` (AllowanceTransfer, SignatureTransfer, EIP712,
PermitHash, SignatureVerification, Allowance, PermitErrors, the interfaces) plus the MIT shim.
Compiles offline under the kit's pinned `solc 0.8.33`.

`sha256` of the vendored files (as they sit in this repo, i.e. after the two adaptations below):

```
e87bb702aa0cd9f8f4d5efcb65d049cf3385c3ecc2beccc719fb10cc839c4577  src/AllowanceTransfer.sol
02fe0867509fec1c0c18b0262e9937decc4c48182f5d8b71567832d146859b59  src/EIP712.sol
a31c712c5cc8d171818a4225c09011f9ba86b2d5edf6045ac812bab93b6bbb87  src/interfaces/IAllowanceTransfer.sol
e386407da496dbe874c10a81801c55744fb2922a51389a51c79001422e81e0cd  src/interfaces/IEIP712.sol
ec69c9c80939d613cda408fd05424e0dfa7b1fd76168a1fb6593f4b26b3b3d7b  src/interfaces/IERC1271.sol
8e7f355d7751cf96e81069c17fb97a3ec973c9391fbbb58ad3fb6e75be5cb19b  src/interfaces/ISignatureTransfer.sol
6c7d1edc74a9dca9940fa835db09302ed1a35019d69f4188351466e9a3fff458  src/libraries/Allowance.sol
23f89633dbd02d8b52a33de3a915af5af73ff25e31f88b6cf994358f802efa60  src/libraries/PermitHash.sol
1804b3d7b1183225419ec8ee45daf89174ff3668315d71d28111d5fcc179f8e4  src/libraries/SignatureVerification.sol
d2bf6f406bf4c41b0d6a79e5f7fd62024ab5213b2cdb5cef109f52726a6d5a0f  src/Permit2.sol
f9410b7879e7676e25cd15046b005947639fdc8e9e0e3c1e2a0aeef4d9dae388  src/PermitErrors.sol
e00b14e9920067ea9b90e5d1832c24aacb6874a1a0dbdd96dfbd7287d55f93a6  src/SignatureTransfer.sol
dddf0566935bbb21f195b27515948379e0a25d8cf36e9a084ca89246ee466f45  mit-shim/ERC20.sol
c508c7b601fc9bdd1f7af9e5a25d296cb102f4c4173a78b81d97fe67bbe8f4df  mit-shim/SafeTransferLib.sol
```

## Two documented adaptations (nothing in signature / nonce / deadline / domain / allowance logic changed)

1. **pragma** — the exact `pragma solidity 0.8.17;` was relaxed to `pragma solidity ^0.8.17;` so the
   source compiles under the kit's pinned `solc 0.8.33`.
2. **MIT shim for solmate** — Uniswap's Permit2 imports two symbols (`ERC20`, `SafeTransferLib`) from
   **solmate**, which is **AGPL-3.0** and therefore cannot be vendored into a permissive (MIT) kit.
   `mit-shim/ERC20.sol` + `mit-shim/SafeTransferLib.sol` (authored in this repo, MIT) provide the
   *exact* surface the canonical Permit2 contract references (`ERC20(token).safeTransferFrom(...)`)
   with solmate-matching semantics, so the security-relevant Permit2 logic under test is compiled
   unchanged. The shim files are clearly marked as not part of canonical Permit2.

## Enforcement properties relied on by the A2 safe rows

- **signer check** — `SignatureVerification.verify` recovers the signer and reverts unless it equals
  the stated `owner`; a relayed signature not naming the relayer's spender is rejected.
- **unordered nonce** — `_useUnorderedNonce` flips the nonce bit; a replayed SignatureTransfer
  signature reverts `InvalidNonce`.
- **deadline** — AllowanceTransfer `sigDeadline` / SignatureTransfer `deadline` revert `SignatureExpired`
  when `block.timestamp` is past them.
- **EIP-712 domain** — the domain separator binds `chainid` + `verifyingContract`.

Uniswap Permit2 is MIT (permissive), so vendoring is allowed under the repo's licensing policy
(MIT/BSD/Apache only; no copyleft vendoring — hence the AGPL solmate dependency was shimmed out, not
vendored).
