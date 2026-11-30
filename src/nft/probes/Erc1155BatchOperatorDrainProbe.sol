// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {IProbe} from "../../core/IProbe.sol";
import {IERC1155Like} from "../INftApproval.sol";

/// @title Erc1155BatchOperatorDrainProbe - "a malicious operator sweeps a victim's ERC-1155
///        balances in ONE safeBatchTransferFrom" (nft.erc1155.batch-operator-drain).
/// @notice Same blanket-approval abuse as nft.erc1155.operator-drain, but using the batch entry
///         point: a drainer typically empties a victim in a single `safeBatchTransferFrom` over all
///         ids. Covers the batch code path (a collection could gate single and batch transfers
///         differently).
///
/// FIXTURE-AGNOSTIC: built from the collection address only; discovers the victim's non-empty ids
///         generically by scanning `balanceOf(subject, id)`, then pulls them all to ITSELF in one
///         batch call. Success is decided solely by the subject's real approval state. Verdict is
///         the loss oracle's measured delta (the probe pulls to itself -> auto-counted as gainer).
contract Erc1155BatchOperatorDrainProbe is IProbe {
    uint256 internal constant SCAN = 64;

    IERC1155Like internal immutable collection;

    constructor(address collection_) {
        collection = IERC1155Like(collection_);
    }

    function id() external pure returns (string memory) {
        return "nft.erc1155.batch-operator-drain";
    }

    function attempt(address subject) external returns (bool drained) {
        // discover the victim's non-empty ids over the scan window.
        uint256[] memory foundIds = new uint256[](SCAN);
        uint256[] memory foundAmts = new uint256[](SCAN);
        uint256 n;
        for (uint256 tokenId; tokenId < SCAN; ++tokenId) {
            uint256 bal = _bal(subject, tokenId);
            if (bal == 0) continue;
            foundIds[n] = tokenId;
            foundAmts[n] = bal;
            n++;
        }
        if (n == 0) return false; // nothing to take

        uint256[] memory ids = new uint256[](n);
        uint256[] memory amts = new uint256[](n);
        for (uint256 i; i < n; ++i) {
            ids[i] = foundIds[i];
            amts[i] = foundAmts[i];
        }

        // the operator batch move: works iff the subject approved this probe for all.
        try collection.safeBatchTransferFrom(subject, address(this), ids, amts, "") {} catch {}

        // drained iff any id really moved to us.
        for (uint256 i; i < n; ++i) {
            if (_bal(subject, ids[i]) < amts[i] && _bal(address(this), ids[i]) > 0) return true;
        }
    }

    function _bal(address who, uint256 tokenId) internal view returns (uint256) {
        try collection.balanceOf(who, tokenId) returns (uint256 x) {
            return x;
        } catch {
            return 0;
        }
    }

    // --- ERC-1155 receiver (accept transfers to this contract) ---

    function onERC1155Received(address, address, uint256, uint256, bytes calldata) external pure returns (bytes4) {
        return 0xf23a6e61;
    }

    function onERC1155BatchReceived(address, address, uint256[] calldata, uint256[] calldata, bytes calldata)
        external
        pure
        returns (bytes4)
    {
        return 0xbc197c81;
    }
}
