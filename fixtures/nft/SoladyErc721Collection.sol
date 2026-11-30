// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {ERC721} from "./vendor/solady/src/tokens/ERC721.sol";

/// @title SoladyErc721Collection - A3 "real safe reference" #2: the canonical Solady ERC-721
///        (v0.1.22, vendored unmodified, see fixtures/nft/vendor/solady/PROVENANCE.md).
/// @notice A SECOND independent real implementation (different code from OpenZeppelin). Adds only a
///         public `mint` and the required metadata overrides; the entire approval surface
///         (`setApprovalForAll`, `isApprovedForAll`, `approve`, `getApproved`, `transferFrom`,
///         `safeTransferFrom`) is Solady's, untouched. Used for both the safe and the vulnerable
///         Solady fixtures - same canonical code, only the approval state differs.
contract SoladyErc721Collection is ERC721 {
    function name() public pure override returns (string memory) {
        return "Probix Solady 721";
    }

    function symbol() public pure override returns (string memory) {
        return "PSO721";
    }

    function tokenURI(uint256) public pure override returns (string memory) {
        return "";
    }

    function mint(address to, uint256 tokenId) external {
        _mint(to, tokenId);
    }
}
