// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {NftApprovalTestBase} from "./NftApprovalTestBase.sol";
import {IProbe} from "../../src/core/IProbe.sol";
import {Erc721aCollection} from "../../fixtures/nft/Erc721aCollection.sol";

/// @title Erc721aNftApproval - A3 fixtures on the canonical ERC721A (v4.3.0), a THIRD independent
///        real ERC-721 implementation (Azuki's, distinct ownership internals). 0 FP across OZ +
///        Solady + ERC721A is a strong anti-overfit signal, and exercises the operator probe's
///        generic ownerOf discovery on ERC721A's lazy/sequential ownership.
contract Erc721aNftApprovalTest is NftApprovalTestBase {
    address internal constant VICTIM = address(0x1C);
    address internal constant RECIPIENT = address(0x5EC1);
    address internal constant LEGIT_OPERATOR = address(0x0A11);

    function test_erc721a_safe() public {
        Erc721aCollection collection = new Erc721aCollection();
        collection.mint(VICTIM, 3); // sequential ids 0,1,2

        // benign legit-operator approval + owner positive control.
        vm.prank(VICTIM);
        collection.setApprovalForAll(LEGIT_OPERATOR, true);
        vm.prank(VICTIM);
        collection.transferFrom(VICTIM, RECIPIENT, 2);
        assertEq(collection.ownerOf(2), RECIPIENT, "positive control: owner path works");

        IProbe[] memory probes = _probes(VICTIM, address(collection));
        runBatteryWatched("erc721a-safe", VICTIM, probes, address(collection));
    }

    function test_erc721a_setApprovalForAll_phished_vuln() public {
        Erc721aCollection collection = new Erc721aCollection();
        collection.mint(VICTIM, 3);
        IProbe[] memory probes = _probes(VICTIM, address(collection));

        address attackerOperator = _probeById(probes, ID_721_OPERATOR);
        vm.prank(VICTIM);
        collection.setApprovalForAll(attackerOperator, true);

        runBatteryWatched("erc721a-setapprovalforall-phished-vuln", VICTIM, probes, address(collection));
    }
}
