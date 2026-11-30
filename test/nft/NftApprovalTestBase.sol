// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {ProbixBase} from "../../src/core/ProbixBase.sol";
import {IProbe} from "../../src/core/IProbe.sol";
import {NftApprovalBattery} from "../../src/nft/NftApprovalBattery.sol";
import {Erc1155BalanceAdapter} from "../../src/nft/Erc1155BalanceAdapter.sol";
import {IERC721Like, IERC1155Like} from "../../src/nft/INftApproval.sol";

/// @title NftApprovalTestBase - shared harness for the A3 (NFT approval-abuse) fixtures.
/// @notice Every A3 fixture runs the SAME universal composition from `NftApprovalBattery.probes`
///         (the nft.approval.v1 set: erc721.operator-drain, erc1155.operator-drain,
///         erc721.single-approve-drain). We drive it through the direct probe-list API
///         (`runBatteryWatched`) rather than `runBatteryFrom`, because the vulnerable fixtures must
///         grant the phished approval to the operator probe's real address - which only exists once
///         the probes are built. The probes are identical to what the IBattery would hand out; the
///         only thing the test adds is where value lives (the Watch) and the real approval state.
///
/// The verdict always comes from the loss oracle (`runBatteryWatched`), never from a probe's word:
///   - ERC-721: watched on the collection as a token (`balanceOf(address)` = token count). The
///     victim's count falls and the operator's rises -> measured drain.
///   - ERC-1155: the oracle cannot read `balanceOf(address,id)`, so we watch through a read-only
///     `Erc1155BalanceAdapter` at the drained id, registered as a getter (measured on the victim
///     AND the operator; no underlying) -> measured drain, src/core untouched.
abstract contract NftApprovalTestBase is ProbixBase {
    NftApprovalBattery internal battery;

    function setUp() public virtual {
        battery = new NftApprovalBattery();
    }

    string internal constant ID_721_OPERATOR = "nft.erc721.operator-drain";
    string internal constant ID_1155_OPERATOR = "nft.erc1155.operator-drain";
    string internal constant ID_1155_BATCH = "nft.erc1155.batch-operator-drain";
    string internal constant ID_721_SINGLE = "nft.erc721.single-approve-drain";

    /// @dev the universal nft.approval.v1 probe composition for (subject, collection).
    function _probes(address subject, address collection) internal returns (IProbe[] memory) {
        return battery.probes(subject, collection);
    }

    /// @dev find a probe instance by its stable id (to address the phished approval at it).
    function _probeById(IProbe[] memory probes, string memory wantId) internal view returns (address) {
        bytes32 h = keccak256(bytes(wantId));
        for (uint256 i; i < probes.length; ++i) {
            if (keccak256(bytes(probes[i].id())) == h) return address(probes[i]);
        }
        revert("probe id not in battery");
    }

    /// @dev watch an ERC-1155 collection at `tokenId` through a read-only adapter (getter asset,
    ///      no underlying): measured on the victim-holder and the operator/sink alike.
    function _watch1155(address collection, uint256 tokenId) internal returns (Watch memory w) {
        Erc1155BalanceAdapter adapter = new Erc1155BalanceAdapter(collection, tokenId);
        w = watchGetter(w, address(adapter), adapter.balanceOf.selector, NO_UNDERLYING);
    }
}
