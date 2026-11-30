// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title IERC20Min - the minimal ERC-20 surface the allowance-abuse probes touch.
/// @notice A probe only ever READS `balanceOf`/`allowance` and PULLS via `transferFrom`
///         (as a spender). `approve` is here so tests can set up a subject's standing
///         allowance; `increaseAllowance` is declared separately (not all tokens have it)
///         in {IERC20IncreaseAllowance}. Nothing here is probix-specific: it is plain
///         ERC-20, so a probe runs unchanged against any token a subject holds.
interface IERC20Min {
    function balanceOf(address account) external view returns (uint256);
    function allowance(address owner, address spender) external view returns (uint256);
    function approve(address spender, uint256 amount) external returns (bool);
    function transfer(address to, uint256 amount) external returns (bool);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
}

/// @title IERC20IncreaseAllowance - the pre-v5 OpenZeppelin convenience method that the
///        BadgerDAO front-end attack abused to grant an unbounded allowance (see
///        test/erc20/BadgerIncreaseAllowance.t.sol). Declared apart from {IERC20Min}
///        because OZ v5 and many tokens do not expose it.
interface IERC20IncreaseAllowance {
    function increaseAllowance(address spender, uint256 addedValue) external returns (bool);
}
