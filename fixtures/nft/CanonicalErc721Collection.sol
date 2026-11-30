// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {ERC721} from "./vendor/openzeppelin/contracts/token/ERC721/ERC721.sol";

/// @title CanonicalErc721Collection - the A3 "real safe reference": the canonical OpenZeppelin
///        ERC-721 (v5.0.2, vendored unmodified, see fixtures/nft/vendor/openzeppelin/PROVENANCE.md).
/// @notice This contract adds ONLY a public `mint` and a name/symbol - the entire approval surface
///         (`setApprovalForAll`, `isApprovedForAll`, `approve`, `getApproved`, `transferFrom`,
///         `safeTransferFrom`) is OpenZeppelin's, untouched. It is used for BOTH the safe and the
///         vulnerable ERC-721 real fixtures: the contract is the same canonical code; the only
///         difference is the subject's APPROVAL STATE (a phished `setApprovalForAll` to the
///         attacker, or none). That isolates the real-world precondition and defeats the
///         "you wrote the vulnerable contract too" objection - there is no vulnerable contract,
///         only a vulnerable approval.
contract CanonicalErc721Collection is ERC721 {
    constructor() ERC721("Probix Canonical 721", "PCA721") {}

    function mint(address to, uint256 tokenId) external {
        _mint(to, tokenId);
    }
}
