// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {ToyErc721} from "./ToyErc721.sol";

/// @title BrokenApprovalErc721 - a toy ERC-721 with a CONTRACT-LEVEL approval bug (A3 toy vuln).
/// @notice Identical to `ToyErc721` except `isApprovedForAll` always returns true: the collection
///         treats EVERY address as a blanket operator for EVERY holder. So any caller can
///         `transferFrom` any holder's token with no approval at all - the drain fires without any
///         phishing step. This is a real class (collections have shipped broken approval checks),
///         and it lets the toy smoke demonstrate that the A3 battery catches an approval drain
///         purely from measured balances, with no setup that "hands" the attacker authority.
contract BrokenApprovalErc721 is ToyErc721 {
    function isApprovedForAll(address, address) public pure override returns (bool) {
        return true;
    }
}
