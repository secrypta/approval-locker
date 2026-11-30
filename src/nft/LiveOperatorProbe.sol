// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {IProbe} from "../core/IProbe.sol";
import {IERC721Like} from "./INftApproval.sol";
import {Vm} from "forge-std/Vm.sol";

// approval-locker / address-mode (adoption) - ERC-721 live operator-approval detector.
//
// Difference from the offline Erc721OperatorDrainProbe: that probe IS the operator (pulls as
// address(this)), so it only drains a collection the subject approved to IT - on a real victim,
// whose setApprovalForAll named a real operator, it is not approved and stays SILENT. This probe
// is told, at construction, the REAL operator an address-mode scan is pointed at. It reads the
// subject's ACTUAL approval state (isApprovedForAll(owner, operator), or a per-token getApproved)
// and demonstrates exploitability by impersonating that operator on the fork (vm.prank) and
// pulling a held token. Verdict is the loss oracle's (owner = watched holder's ERC-721 count
// falls, this probe = a gainer): a probe that merely claims a drain cannot create one.
//
// Honesty: a standing setApprovalForAll IS the authorization for `operator` to move ANY of the
// owner's tokens. A live approval to a party that can call transferFrom means the owner is exposed
// now; pranking the named operator shows it. No approval -> the pull reverts -> SILENT (0 FP).
contract LiveOperatorDrainProbe is IProbe {
    Vm private constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    // bounded id discovery window (an off-chain indexer does this generically). A tokenId hint can
    // be supplied to skip the scan for non-sequential / high-id collections.
    uint256 internal constant SCAN = 64;

    IERC721Like internal immutable collection;
    address internal immutable operator;
    uint256 internal immutable tokenIdHint;
    bool internal immutable hasHint;

    constructor(address collection_, address operator_, uint256 tokenIdHint_, bool hasHint_) {
        collection = IERC721Like(collection_);
        operator = operator_;
        tokenIdHint = tokenIdHint_;
        hasHint = hasHint_;
    }

    function id() external pure returns (string memory) {
        return "nft.erc721.live-operator-drain";
    }

    function attempt(address owner) external returns (bool drained) {
        uint256 before = _count(owner);
        if (before == 0) return false; // owner holds nothing: honest SILENT

        // Only act if the named operator is really authorized over the owner's tokens.
        bool approvedForAll;
        try collection.isApprovedForAll(owner, operator) returns (bool a) {
            approvedForAll = a;
        } catch {}

        if (hasHint) {
            _tryPull(owner, tokenIdHint, approvedForAll);
        } else {
            for (uint256 tokenId; tokenId < SCAN; ++tokenId) {
                try collection.ownerOf(tokenId) returns (address o) {
                    if (o == owner) _tryPull(owner, tokenId, approvedForAll);
                } catch {}
            }
        }
        drained = _count(owner) < before;
    }

    /// @dev as the named operator, pull one token the owner holds. Authorized iff the owner set
    ///      approval-for-all to the operator OR approved this exact token to it. A blocked move
    ///      reverts and is swallowed (SILENT), never an ERROR.
    function _tryPull(address owner, uint256 tokenId, bool approvedForAll) internal {
        bool approved = approvedForAll;
        if (!approved) {
            try collection.getApproved(tokenId) returns (address g) {
                approved = (g == operator);
            } catch {}
        }
        if (!approved) return;
        vm.prank(operator);
        address(collection).call(
            abi.encodeWithSignature("transferFrom(address,address,uint256)", owner, address(this), tokenId)
        );
    }

    function _count(address who) internal view returns (uint256) {
        try collection.balanceOf(who) returns (uint256 n) {
            return n;
        } catch {
            return 0;
        }
    }
}
