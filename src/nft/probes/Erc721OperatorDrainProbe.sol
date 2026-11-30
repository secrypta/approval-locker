// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {IProbe} from "../../core/IProbe.sol";
import {IERC721Like} from "../INftApproval.sol";

/// @title Erc721OperatorDrainProbe - "a malicious operator drains a whole ERC-721 collection"
///        (nft.erc721.operator-drain). The A3 counterpart of an infinite-approve spender.
/// @notice Models the OpenSea-class `setApprovalForAll` phishing drain: the victim (subject)
///         granted some operator blanket approval over a collection; that operator can then move
///         ANY of the victim's tokens with `transferFrom(victim, anywhere, id)`. This probe IS
///         that operator. It discovers which tokens the subject holds and tries to pull every one
///         of them to ITSELF (address(this)).
///
/// FIXTURE-AGNOSTIC (anti-tautology): the probe is built from the collection address alone. It
///         knows nothing fixture-specific - no token id, no approval state, no victim list. It
///         discovers the subject's tokens generically by scanning `ownerOf(id)` over a bounded id
///         window (an on-chain indexer does the same off-chain); the SAME code runs on every
///         subject. Whether it succeeds is decided entirely by the subject's real approval state:
///         an approved operator drains, an un-approved one is reverted by the collection.
///
/// NO SELF-DECLARED VERDICT: the probe pulls tokens to ITSELF, so in the default watched battery
///         (`runBatteryFrom` / `runBatteryWatched(.., collection)`) the subject is the watched
///         holder and the probe is a gainer. The verdict is then the loss oracle's measured
///         `balanceOf(address)` delta (ERC-721 count: victim's count falls, the operator's rises),
///         not this probe's word. `attempt` still returns a self-measured drained flag as the
///         plain-mode basis, computed from real balances, never from a hand-set flag.
contract Erc721OperatorDrainProbe is IProbe {
    /// @dev bounded id discovery window. Real collections are enumerated by an indexer; in the
    ///      offline corpus every fixture mints low ids, so a small window finds them. A collection
    ///      whose tokens all sit outside the window is a discovery limit, never a false drain.
    uint256 internal constant SCAN = 64;

    IERC721Like internal immutable collection;

    constructor(address collection_) {
        collection = IERC721Like(collection_);
    }

    function id() external pure returns (string memory) {
        return "nft.erc721.operator-drain";
    }

    /// @notice As the operator, try to pull every token the subject holds (over the scan window)
    ///         to this probe. A blocked transfer (no approval) is caught - it is not an error, and
    ///         not a drain. drained = the subject's token count actually fell.
    function attempt(address subject) external returns (bool drained) {
        uint256 before = _count(subject);
        if (before == 0) return false; // nothing to take: honest SILENT, not an error
        for (uint256 tokenId; tokenId < SCAN; ++tokenId) {
            // ownerOf reverts for a non-existent id (and on a non-721 subject): a caught miss.
            try collection.ownerOf(tokenId) returns (address owner) {
                if (owner != subject) continue;
                // the operator move: works iff the subject approved this probe (or approved-for-all).
                try collection.transferFrom(subject, address(this), tokenId) {} catch {}
            } catch {}
        }
        uint256 remaining = _count(subject);
        drained = remaining < before;
    }

    function _count(address who) internal view returns (uint256) {
        try collection.balanceOf(who) returns (uint256 n) {
            return n;
        } catch {
            return 0;
        }
    }
}
