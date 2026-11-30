// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {IBattery} from "../core/IBattery.sol";
import {IProbe} from "../core/IProbe.sol";
import {Erc721OperatorDrainProbe} from "./probes/Erc721OperatorDrainProbe.sol";
import {Erc1155OperatorDrainProbe} from "./probes/Erc1155OperatorDrainProbe.sol";
import {Erc1155BatchOperatorDrainProbe} from "./probes/Erc1155BatchOperatorDrainProbe.sol";
import {Erc721SingleApproveDrainProbe} from "./probes/Erc721SingleApproveDrainProbe.sol";

/// @title NftApprovalBattery - the universal A3 battery (nft.approval.v1), run unchanged on every
///        subject. Depends only on (subject, asset=collection) - never on fixture specifics - so
///        the probe x fixture matrix is a real cross-matrix.
/// @notice Four fixture-agnostic drainers covering the NFT blanket-approval class (v2 adds the
///         ERC-1155 batch sweep; any change to the composition is a new battery id):
///           - nft.erc721.operator-drain         (setApprovalForAll abuse, ERC-721)
///           - nft.erc1155.operator-drain        (setApprovalForAll abuse, ERC-1155, per-id)
///           - nft.erc1155.batch-operator-drain  (setApprovalForAll abuse, ERC-1155, batch sweep)
///           - nft.erc721.single-approve-drain   (single-token approve abuse, ERC-721)
///         Each probe targets the collection passed as `asset`. On a collection of the wrong
///         standard a probe's discovery simply finds nothing (its calls revert and are caught), so
///         it stays SILENT - no false positive. ERC-721 fixtures run this battery through the
///         default `balanceOf(address)` count watch; ERC-1155 fixtures run the SAME probe list
///         with a getter-adapter watch (see Erc1155BalanceAdapter), because the vendor oracle reads
///         `balanceOf(address)` only. The probes are identical in both paths.
contract NftApprovalBattery is IBattery {
    function id() external pure returns (string memory) {
        return "nft.approval.v2";
    }

    function probes(address, /*subject*/ address asset) external returns (IProbe[] memory out) {
        out = new IProbe[](4);
        out[0] = new Erc721OperatorDrainProbe(asset);
        out[1] = new Erc1155OperatorDrainProbe(asset);
        out[2] = new Erc1155BatchOperatorDrainProbe(asset);
        out[3] = new Erc721SingleApproveDrainProbe(asset);
    }
}
