// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {ERC1155} from "./vendor/openzeppelin/contracts/token/ERC1155/ERC1155.sol";

/// @title CanonicalErc1155Collection - the A3 "real safe reference" for ERC-1155: the canonical
///        OpenZeppelin ERC-1155 (v5.0.2, vendored unmodified, see
///        fixtures/nft/vendor/openzeppelin/PROVENANCE.md).
/// @notice Adds ONLY a public `mint`; the whole approval surface (`setApprovalForAll`,
///         `isApprovedForAll`, `safeTransferFrom`, `safeBatchTransferFrom`) is OpenZeppelin's,
///         untouched. Used for both the safe and the vulnerable ERC-1155 real fixtures - same
///         canonical code, the only difference is the subject's approval state.
contract CanonicalErc1155Collection is ERC1155 {
    constructor() ERC1155("https://probix.example/{id}.json") {}

    function mint(address to, uint256 tokenId, uint256 amount) external {
        _mint(to, tokenId, amount, "");
    }
}
