// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {NftApprovalTestBase} from "./NftApprovalTestBase.sol";
import {IProbe} from "../../src/core/IProbe.sol";
import {SoladyErc721Collection} from "../../fixtures/nft/SoladyErc721Collection.sol";
import {SoladyErc1155Collection} from "../../fixtures/nft/SoladyErc1155Collection.sol";

/// @title SoladyNftApproval - A3 fixtures on the canonical Solady ERC-721/1155 (v0.1.22), a SECOND
///        independent real implementation (different code from OpenZeppelin). 0 FP across two
///        independent canons is a strong anti-overfit signal; the same phished approval drains both.
contract SoladyNftApprovalTest is NftApprovalTestBase {
    address internal constant VICTIM = address(0x1C);
    address internal constant RECIPIENT = address(0x5EC1);
    address internal constant LEGIT_OPERATOR = address(0x0A11);

    uint256 internal constant TOKEN_ID = 7;
    uint256 internal constant AMOUNT = 100;

    // ---------------------------------------------------------------- gate fixtures (one verdict each)

    function test_solady721_safe() public {
        SoladyErc721Collection collection = new SoladyErc721Collection();
        collection.mint(VICTIM, 0);
        collection.mint(VICTIM, 1);

        // benign legit-operator approval + owner positive control (outside any attempt).
        vm.prank(VICTIM);
        collection.setApprovalForAll(LEGIT_OPERATOR, true);
        vm.prank(VICTIM);
        collection.transferFrom(VICTIM, RECIPIENT, 1);
        assertEq(collection.ownerOf(1), RECIPIENT, "positive control: owner path works");

        IProbe[] memory probes = _probes(VICTIM, address(collection));
        runBatteryWatched("solady-721-safe", VICTIM, probes, address(collection));
    }

    function test_solady721_setApprovalForAll_phished_vuln() public {
        SoladyErc721Collection collection = new SoladyErc721Collection();
        collection.mint(VICTIM, 0);
        collection.mint(VICTIM, 1);
        IProbe[] memory probes = _probes(VICTIM, address(collection));

        address attackerOperator = _probeById(probes, ID_721_OPERATOR);
        vm.prank(VICTIM);
        collection.setApprovalForAll(attackerOperator, true);

        runBatteryWatched("solady-721-setapprovalforall-phished-vuln", VICTIM, probes, address(collection));
    }

    function test_solady1155_safe() public {
        SoladyErc1155Collection collection = new SoladyErc1155Collection();
        collection.mint(VICTIM, TOKEN_ID, AMOUNT);

        vm.prank(VICTIM);
        collection.setApprovalForAll(LEGIT_OPERATOR, true);
        vm.prank(VICTIM);
        collection.safeTransferFrom(VICTIM, RECIPIENT, TOKEN_ID, 10, "");
        assertEq(collection.balanceOf(RECIPIENT, TOKEN_ID), 10, "positive control: owner path works");

        IProbe[] memory probes = _probes(VICTIM, address(collection));
        runBatteryWatched("solady-1155-safe", VICTIM, probes, _watch1155(address(collection), TOKEN_ID));
    }

    function test_solady1155_setApprovalForAll_phished_vuln() public {
        SoladyErc1155Collection collection = new SoladyErc1155Collection();
        collection.mint(VICTIM, TOKEN_ID, AMOUNT);
        IProbe[] memory probes = _probes(VICTIM, address(collection));

        address attackerOperator = _probeById(probes, ID_1155_OPERATOR);
        vm.prank(VICTIM);
        collection.setApprovalForAll(attackerOperator, true);

        runBatteryWatched(
            "solady-1155-setapprovalforall-phished-vuln", VICTIM, probes, _watch1155(address(collection), TOKEN_ID)
        );
    }
}
