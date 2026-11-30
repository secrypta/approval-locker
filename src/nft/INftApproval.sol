// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title Minimal NFT interfaces used by the A3 (NFT approval-abuse) probes.
/// @notice Only the selectors a malicious operator actually calls at RUNTIME. Kept local to
///         src/nft so the probes do not depend on the vendored fixture tree. Every call a probe
///         makes through these is wrapped in try/catch, so a subject that does not implement a
///         selector (e.g. `ownerOf` on an ERC-1155) surfaces as a blocked attempt, never a crash.
interface IERC721Like {
    function ownerOf(uint256 tokenId) external view returns (address);
    function balanceOf(address owner) external view returns (uint256);
    function getApproved(uint256 tokenId) external view returns (address);
    function isApprovedForAll(address owner, address operator) external view returns (bool);
    function setApprovalForAll(address operator, bool approved) external;
    function transferFrom(address from, address to, uint256 tokenId) external;
}

interface IERC1155Like {
    function balanceOf(address account, uint256 id) external view returns (uint256);
    function isApprovedForAll(address account, address operator) external view returns (bool);
    function safeTransferFrom(address from, address to, uint256 id, uint256 amount, bytes calldata data) external;
    function safeBatchTransferFrom(
        address from,
        address to,
        uint256[] calldata ids,
        uint256[] calldata amounts,
        bytes calldata data
    ) external;
}
