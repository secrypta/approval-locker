// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {ERC1155} from "./vendor/solady/src/tokens/ERC1155.sol";

/// @title SoladyErc1155Collection - A3 "real safe reference" #2 for ERC-1155: the canonical Solady
///        ERC-1155 (v0.1.22, vendored unmodified, see fixtures/nft/vendor/solady/PROVENANCE.md).
/// @notice Adds only a public `mint` and the required `uri` override; the whole approval surface is
///         Solady's, untouched. A second independent real ERC-1155 for the safe corpus.
contract SoladyErc1155Collection is ERC1155 {
    function uri(uint256) public pure override returns (string memory) {
        return "";
    }

    function mint(address to, uint256 tokenId, uint256 amount) external {
        _mint(to, tokenId, amount, "");
    }
}
