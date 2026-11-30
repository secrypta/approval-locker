// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {IERC1155Like} from "./INftApproval.sol";

/// @title Erc1155BalanceAdapter - a read-only one-argument view over an ERC-1155 balance at a
///        FIXED id, so the vendor loss oracle (which reads `balanceOf(address)`) can measure
///        ERC-1155 drains through `watchGetter` WITHOUT any change to src/core.
/// @notice MEASUREMENT INFRA, not a probe and not analysis. It is declared by the TEST (which
///         legitimately knows where value lives - exactly as `Watch.holders` / `watchGetter` are
///         test-declared), never by a probe. It is a PURE view: it holds NO balance state of its
///         own, only an immutable (collection, id), and simply forwards to the real collection's
///         `balanceOf(holder, id)`. It therefore cannot fabricate a balance or a delta - every
///         number the oracle reads through it is the live ERC-1155 balance.
///
/// Anti-FP: the oracle rule is "attacker-side gain in an asset AND a victim loss in the SAME
///         asset". The test registers this adapter as the watched getter for both the victim
///         (holder) and the operator/sink (gainer) at the same id, with NO underlying - so a loss
///         is counted only when the operator's balance at that id really rose. No gain => no loss.
contract Erc1155BalanceAdapter {
    IERC1155Like public immutable collection;
    uint256 public immutable tokenId;

    constructor(address collection_, uint256 tokenId_) {
        collection = IERC1155Like(collection_);
        tokenId = tokenId_;
    }

    /// @notice balance of `holder` for the fixed id - the one-arg shape the oracle's getter expects.
    function balanceOf(address holder) external view returns (uint256) {
        return collection.balanceOf(holder, tokenId);
    }
}
