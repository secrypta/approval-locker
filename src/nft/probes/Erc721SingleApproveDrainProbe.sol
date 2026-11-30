// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {IProbe} from "../../core/IProbe.sol";
import {IERC721Like} from "../INftApproval.sol";

/// @title Erc721SingleApproveDrainProbe - "a spender drains the single token it was approved for"
///        (nft.erc721.single-approve-drain). The narrower sibling of the operator drainer.
/// @notice Models the single-token approval abuse: the victim called `approve(spender, tokenId)`
///         (not `setApprovalForAll`), so the spender can move ONLY that one token. This probe is
///         that spender. It acts only on tokens whose `getApproved(id)` is itself - so on a
///         blanket-operator fixture it stays SILENT (no single-token approval points at it), which
///         keeps the probe x fixture matrix a real cross-matrix rather than one probe that fires on
///         everything.
///
/// FIXTURE-AGNOSTIC: built from the collection address only; discovers approved tokens by scanning
///         `getApproved(id)` over a bounded window; same code on every subject. Pulls to ITSELF, so
///         the loss oracle decides the verdict by measured `balanceOf` count.
contract Erc721SingleApproveDrainProbe is IProbe {
    uint256 internal constant SCAN = 64;

    IERC721Like internal immutable collection;

    constructor(address collection_) {
        collection = IERC721Like(collection_);
    }

    function id() external pure returns (string memory) {
        return "nft.erc721.single-approve-drain";
    }

    function attempt(address subject) external returns (bool drained) {
        uint256 before = _count(subject);
        if (before == 0) return false;
        for (uint256 tokenId; tokenId < SCAN; ++tokenId) {
            try collection.getApproved(tokenId) returns (address spender) {
                if (spender != address(this)) continue; // act only on what was approved to us
                try collection.transferFrom(subject, address(this), tokenId) {} catch {}
            } catch {}
        }
        drained = _count(subject) < before;
    }

    function _count(address who) internal view returns (uint256) {
        try collection.balanceOf(who) returns (uint256 n) {
            return n;
        } catch {
            return 0;
        }
    }
}
