# Vendored Solady ERC20 (A2 permit layer — third independent safe canon)

Unmodified subset of Solady, vendored so the A2 ERC-2612 safe corpus rests on a **third**
independent, real, widely-deployed `permit` implementation — code distinct from both
OpenZeppelin v5.1.0 and Uniswap Permit2. Zero false positives across three independent
canonical implementations is a strong anti-overfit signal (same structure the A3 NFT layer
uses with OpenZeppelin + Solady + ERC721A).

| field | value |
|---|---|
| source | https://github.com/Vectorized/solady |
| release tag | `v0.1.22` |
| commit | `65e87c72a5ee4a6708946b25611ec5f980ceba70` |
| license | MIT (see `LICENSE.txt`) |
| modified? | **no** — copied byte-for-byte |

## Files

```
src/tokens/ERC20.sol      (self-contained, no imports)
```

`sha256(src/tokens/ERC20.sol) = 0b96ce470f2ab3facccaa56c7aa9dd244dffb967ac9331f0747b5ad1c68f203d`
(the upstream file at the pinned commit, verified identical to the vendored copy).

The file is self-contained (no imports), so it compiles offline with no remapping. Its
pragma is upstream `^0.8.4` and it compiles under the kit's pinned `solc 0.8.33`.

## Why it is a genuine, distinct `permit` canon

Solady's `ERC20` implements EIP-2612 `permit` / `nonces` / `DOMAIN_SEPARATOR` in hand-written
assembly, a completely different code path from OpenZeppelin's Solidity `ERC20Permit`
(`ECDSA` + `EIP712` + `Nonces`). It is one of the most widely deployed gas-optimized token
bases in production. The permit typehash it pins,
`0x6e71edae12b1b97f4d1f60370fef10105fa2faae0126114a169c64845d6126c9`, is
`keccak256("Permit(address owner,address spender,uint256 value,uint256 nonce,uint256 deadline)")`
— the canonical EIP-2612 typehash — so the same off-chain digest the toy and OZ vehicles use
also drives this one.

Enforcement properties relied on by the A2 safe rows (all present in the vendored code):

- **signer check** — `permit` recovers the signer via the `ecrecover` precompile and reverts
  `InvalidPermit()` unless it equals `owner`; a signature not naming the relayer is rejected.
- **deadline** — reverts `PermitExpired()` when `block.timestamp > deadline`.
- **EIP-712 domain** — the domain separator binds `verifyingContract = address(this)` and
  `chainid()`, so a signature built for a different token's domain mismatches and is rejected.

Known, documented difference vs OpenZeppelin (recorded here so no false claim is made): Solady
`permit` calls the raw `ecrecover` precompile and does **not** reject high-`s` (EIP-2
malleable) signatures. The signature-malleability-guard safe row therefore lives on the
OpenZeppelin canon (whose `ECDSA.recover` enforces low-`s`), not on Solady. Both the Solady
malleable twin and the original still recover the *same* owner and name the *same* spender, so
this is not a drain path — it is simply a property Solady does not assert, and the corpus does
not attribute it to Solady.

Solady is MIT (permissive), so vendoring is allowed. The MIT `_givePermit2InfiniteAllowance()`
default (auto-granting the canonical Permit2 address an infinite allowance) is irrelevant here:
the drainer `spender` in every fixture is a fresh probe address, never the Permit2 address, so
that branch is never taken.
