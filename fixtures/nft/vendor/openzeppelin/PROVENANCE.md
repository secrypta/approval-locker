# Vendored OpenZeppelin Contracts (NFT approval layer, A3)

These files are an **unmodified** subset of OpenZeppelin Contracts, vendored so the
A3 "real safe reference" fixtures are built on the canonical `ERC721` / `ERC1155`
implementations (not a hand-tweaked toy).

| field | value |
|---|---|
| source | https://github.com/OpenZeppelin/openzeppelin-contracts |
| release tag | `v5.0.2` |
| commit | `dbb6104ce834628e473d2173bbc9d47f81a9eec3` |
| license | MIT (see `LICENSE`) |
| modified? | **no** — copied byte-for-byte; only the files below, at their original paths |

## Why these files

`contracts/token/ERC721/ERC721.sol` and `contracts/token/ERC1155/ERC1155.sol` are the
canonical implementations whose `setApprovalForAll` / `isApprovedForAll` operator flow
the A3 layer tests against. The rest of the tree is their transitive import closure
(computed from the `import` graph), copied so the sources compile offline without any
remapping (all OZ-internal imports are relative).

## Files (transitive closure of ERC721.sol + ERC1155.sol)

```
contracts/token/ERC721/ERC721.sol
contracts/token/ERC721/IERC721.sol
contracts/token/ERC721/IERC721Receiver.sol
contracts/token/ERC721/extensions/IERC721Metadata.sol
contracts/token/ERC1155/ERC1155.sol
contracts/token/ERC1155/IERC1155.sol
contracts/token/ERC1155/IERC1155Receiver.sol
contracts/token/ERC1155/extensions/IERC1155MetadataURI.sol
contracts/interfaces/draft-IERC6093.sol
contracts/utils/Context.sol
contracts/utils/Strings.sol
contracts/utils/Arrays.sol
contracts/utils/StorageSlot.sol
contracts/utils/introspection/ERC165.sol
contracts/utils/introspection/IERC165.sol
contracts/utils/math/Math.sol
contracts/utils/math/SignedMath.sol
```

License is permissive (MIT) and is reproduced verbatim in `LICENSE`, so vendoring is
allowed by the repo's vendoring rule (MIT/BSD/Apache only; no copyleft).
