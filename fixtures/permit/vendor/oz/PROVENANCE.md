# Vendored OpenZeppelin Contracts (A2 permit layer - ERC-2612 canon)

Unmodified subset of OpenZeppelin Contracts, vendored so the A2 ERC-2612 safe corpus rests on a
real, widely-deployed `permit` implementation (`ERC20Permit` = `ECDSA` + `EIP712` + `Nonces`),
distinct from both Uniswap Permit2 and Solady. It is also the canon that carries the
signature-malleability-guard safe row (OZ `ECDSA.recover` enforces low-`s`).

| field | value |
|---|---|
| source | https://github.com/OpenZeppelin/openzeppelin-contracts |
| release tag | `v5.1.0` |
| commit | `69c8def5f222ff96f2b5beff05dfba996368aa79` |
| license | MIT (see `LICENSE`) |
| modified? | **no** - copied byte-for-byte (upstream pragma `^0.8.20`) |

## Files

The full local-import closure of `token/ERC20/extensions/ERC20Permit.sol` + `token/ERC20/ERC20.sol`
(19 files). Compiles offline under the kit's pinned `solc 0.8.33`. Used by `OzPermitToken` in
`test/permit/Erc2612Permit.t.sol` (name + `mint` only; all permit logic is OZ).

`sha256` of the vendored files (verified identical to upstream at the pinned commit):

```
56380323009ef4a119d44550b910fde1bff9cedde8f7f4c690152c7629bc3338  contracts/interfaces/draft-IERC6093.sol
efd1ebd1e04b6ef9c3b8781a097588f83da954323f438d54a71dc06508e6c7b8  contracts/interfaces/IERC5267.sol
be0df7e4b899a61a4beb3c8675088de494866438600ce2d529523807b558cf64  contracts/token/ERC20/ERC20.sol
75f9f66db047b1413aa45538a53211e7b20479d74c3dd2657335bf4dc50b8811  contracts/token/ERC20/extensions/ERC20Permit.sol
9e7c70ec72d2f7d592e23ea84f3852b04f91f6f644ce57e0263493046b36afb9  contracts/token/ERC20/extensions/IERC20Metadata.sol
026aca1c8ee4574eb9719dca7dfc33e3e57a618715ae702a675e8a8c9ea1e82d  contracts/token/ERC20/extensions/IERC20Permit.sol
30edf7394bab78d48b7db3a059248e1ea7c2c77d2ec0e37a13bb91415aafbe5a  contracts/token/ERC20/IERC20.sol
847fda5460fee70f56f4200f59b82ae622bb03c79c77e67af010e31b7e2cc5b6  contracts/utils/Context.sol
0964ddd02f4a7a8cf9ba130e3aeead588ca3d425d5bc13cc4221358c69108ed0  contracts/utils/cryptography/ECDSA.sol
e7f41ef62494c6c26ddaaac0f2790fa365b635e7c5aaacbeafba3067574e38d7  contracts/utils/cryptography/EIP712.sol
93e4c09f9c65d37a14d796601b67a67fc918e16957a6328261f8635e136adf76  contracts/utils/cryptography/MessageHashUtils.sol
68cf79a637995d5ed243c4a5856b42a5e134ee8786a05034e24d75927fc40ebc  contracts/utils/math/Math.sol
9769274bf53f26a7c7896c526ea1980dc9bea5bf5c2a5fd04870008c4afc1de9  contracts/utils/math/SafeCast.sol
1ed50b1056af886752f0fb48a0165d381e69bb4a4b18b893b066dc144a7e08d7  contracts/utils/math/SignedMath.sol
9b4cbb85d1f5053c744e83302538eb643a713ffd14bc37665b224f1c66529339  contracts/utils/Nonces.sol
270fc8401c1a13fae6a7a4a2dd6e381b95d658896701e51f0d3e2688acab3dec  contracts/utils/Panic.sol
c5970e9c77c9a797941fcb9ab8c9a5d0b1227c610a919ee8a04ba061e6881873  contracts/utils/ShortStrings.sol
75704538dcb223239280c6726d9a31cf769a7816718517c997fc7d63bdb70778  contracts/utils/StorageSlot.sol
27ab8a578913671cdda422a97e96c2239157be7a7c2cfb6d042ddd6963f200f9  contracts/utils/Strings.sol
```

## Enforcement properties relied on by the A2 safe rows

- **signer check** - `ERC20Permit.permit` recovers the signer with `ECDSA.recover` and reverts
  `ERC2612InvalidSigner` unless it equals `owner`; a signature not naming the relayer is rejected.
- **deadline** - reverts `ERC2612ExpiredSignature` when `block.timestamp > deadline`.
- **nonce** - `Nonces._useNonce` bumps per-owner, so a stale (already-consumed) signature is rejected.
- **EIP-712 domain** - `EIP712` binds `verifyingContract = address(this)` and `chainid`, so a
  signature built for another token's domain mismatches and is rejected.
- **low-`s` malleability guard** - `ECDSA.recover` rejects the high-`s` half (`ECDSAInvalidSignatureS`);
  the `oz-erc2612-malleability` safe row lives on this canon (Solady's raw `ecrecover` does not assert it).

OpenZeppelin Contracts are MIT (permissive), so vendoring the source is allowed under the repo's
licensing policy (MIT/BSD/Apache only; no copyleft vendoring).
