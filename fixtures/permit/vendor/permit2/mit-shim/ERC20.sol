// SPDX-License-Identifier: MIT
pragma solidity ^0.8.17;

// MIT shim (authored in this repo), NOT part of canonical Permit2. Uniswap's Permit2 imports
// two symbols from solmate, which is licensed AGPL-3.0 and therefore cannot be vendored into an
// MIT/permissive open-source kit. This file and ./SafeTransferLib.sol provide the EXACT surface
// the vendored Permit2 contract (AllowanceTransfer + SignatureTransfer) references, so the
// canonical Permit2 logic under test is compiled unchanged. The security-relevant code
// (signature verification, nonce/deadline/domain enforcement, allowance accounting) is 100%
// canonical Permit2; only the ERC-20 token type and its safe-transfer helper are reimplemented
// here, with semantics matching solmate's (revert unless the call succeeds and returns empty or
// true). See fixtures/permit/PROVENANCE.md.

/// @notice Minimal abstract ERC-20, matching the solmate ERC20 surface Permit2 refers to.
abstract contract ERC20 {
    function totalSupply() external view virtual returns (uint256);
    function balanceOf(address owner) external view virtual returns (uint256);
    function allowance(address owner, address spender) external view virtual returns (uint256);
    function approve(address spender, uint256 amount) external virtual returns (bool);
    function transfer(address to, uint256 amount) external virtual returns (bool);
    function transferFrom(address from, address to, uint256 amount) external virtual returns (bool);

    // EIP-2612 surface (referenced only by Permit2Lib, which is outside the vendored contract
    // closure; declared here for parity with the solmate type).
    function DOMAIN_SEPARATOR() external view virtual returns (bytes32);
    function nonces(address owner) external view virtual returns (uint256);
    function permit(
        address owner,
        address spender,
        uint256 value,
        uint256 deadline,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external virtual;
}
