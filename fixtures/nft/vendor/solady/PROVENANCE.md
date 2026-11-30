# Vendored Solady token contracts (NFT approval layer, A3 - second safe canon)

Unmodified subset of Solady, vendored so the A3 safe corpus rests on a SECOND independent,
real, widely-deployed NFT implementation (different code from OpenZeppelin). 0 false
positives across two independent canonical implementations is a strong anti-overfit signal.

| field | value |
|---|---|
| source | https://github.com/Vectorized/solady |
| release tag | `v0.1.22` |
| commit | `65e87c72a5ee4a6708946b25611ec5f980ceba70` |
| license | MIT (see `LICENSE.txt`) |
| modified? | **no** - copied byte-for-byte |

## Files

```
src/tokens/ERC721.sol      (self-contained, no imports)
src/tokens/ERC1155.sol     (self-contained, no imports)
```

Both are self-contained (no imports), so they compile offline with no remapping. They are
the canonical Solady `setApprovalForAll` / `isApprovedForAll` operator implementations; the
A3 `solady-721-...` / `solady-1155-...` fixtures use them unchanged (via a thin mint wrapper)
as real safe references. Solady is MIT (permissive), so vendoring is allowed.
