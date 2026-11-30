# Vendored ERC721A (NFT approval layer, A3 - third safe canon)

Unmodified ERC721A, vendored as a THIRD independent, real, extremely widely-deployed ERC-721
implementation (Azuki's gas-optimized token; distinct ownership internals from OpenZeppelin
and Solady - lazy/sequential ownership). 0 FP across three independent canons is a strong
anti-overfit signal and exercises the probe's generic `ownerOf` discovery on different storage.

| field | value |
|---|---|
| source | https://github.com/chiru-labs/ERC721A |
| release tag | `v4.3.0` |
| commit | `6f8a82a7b2833ad8b2fc7b54349281143a731fdd` |
| license | MIT (see `LICENSE.txt`) |
| modified? | **no** - copied byte-for-byte |

## Files

```
contracts/ERC721A.sol    (imports only ./IERC721A.sol)
contracts/IERC721A.sol
```

Self-contained (ERC721A imports only its own interface), compiles offline with no remapping.
The `erc721a-721-...` fixtures use it unchanged (thin mint wrapper) as a real safe reference.
MIT (permissive), so vendoring is allowed.
