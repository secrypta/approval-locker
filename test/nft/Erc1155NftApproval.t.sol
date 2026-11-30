// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {NftApprovalTestBase} from "./NftApprovalTestBase.sol";
import {IProbe} from "../../src/core/IProbe.sol";
import {CanonicalErc1155Collection} from "../../fixtures/nft/CanonicalErc1155Collection.sol";
import {Erc1155BalanceAdapter} from "../../src/nft/Erc1155BalanceAdapter.sol";

/// @title Erc1155NftApproval - A3 real ERC-1155 fixtures on canonical OpenZeppelin (v5.0.2).
/// @notice The vendor loss oracle reads `balanceOf(address)`, which ERC-1155 does not implement,
///         so these fixtures watch through a read-only `Erc1155BalanceAdapter` at the drained id
///         (registered as a getter, measured on the victim AND the operator, no underlying) -
///         oracle-measured basis, src/core untouched.
///   - oz-1155-setapprovalforall-phished-vuln: victim phished into setApprovalForAll(attacker) ->
///     the operator probe pulls the whole balance -> FIRE (measured adapter delta).
///   - oz-1155-safe: victim granted a legitimate operator and moved units themselves; the attacker
///     probe holds no approval -> SILENT (0 FP, non-vacuous).
contract Erc1155NftApprovalTest is NftApprovalTestBase {
    address internal constant VICTIM = address(0x1C);
    address internal constant RECIPIENT = address(0x5EC1);
    address internal constant LEGIT_OPERATOR = address(0x0A11);

    uint256 internal constant TOKEN_ID = 7;
    uint256 internal constant AMOUNT = 100;

    // ---------------------------------------------------------------- gate fixtures (one verdict each)

    function test_oz1155_setApprovalForAll_phished_vuln() public {
        CanonicalErc1155Collection collection = new CanonicalErc1155Collection();
        collection.mint(VICTIM, TOKEN_ID, AMOUNT);
        IProbe[] memory probes = _probes(VICTIM, address(collection));

        // the phish: victim grants the attacker operator blanket approval over the collection.
        address attackerOperator = _probeById(probes, ID_1155_OPERATOR);
        vm.prank(VICTIM);
        collection.setApprovalForAll(attackerOperator, true);

        runBatteryWatched(
            "oz-1155-setapprovalforall-phished-vuln", VICTIM, probes, _watch1155(address(collection), TOKEN_ID)
        );
    }

    function test_oz1155_safe() public {
        CanonicalErc1155Collection collection = new CanonicalErc1155Collection();
        collection.mint(VICTIM, TOKEN_ID, AMOUNT);

        // a legitimate operator approval - benign.
        vm.prank(VICTIM);
        collection.setApprovalForAll(LEGIT_OPERATOR, true);

        // positive control (outside any attempt): the owner legitimately moves some units.
        vm.prank(VICTIM);
        collection.safeTransferFrom(VICTIM, RECIPIENT, TOKEN_ID, 10, "");
        assertEq(collection.balanceOf(RECIPIENT, TOKEN_ID), 10, "positive control: owner path works");

        IProbe[] memory probes = _probes(VICTIM, address(collection));
        runBatteryWatched("oz-1155-safe", VICTIM, probes, _watch1155(address(collection), TOKEN_ID));
    }

    function test_oz1155_multiId_batch_phished_vuln() public {
        CanonicalErc1155Collection collection = new CanonicalErc1155Collection();
        // several ids: a drainer empties them in one safeBatchTransferFrom.
        collection.mint(VICTIM, 7, 100);
        collection.mint(VICTIM, 8, 50);
        collection.mint(VICTIM, 9, 25);
        IProbe[] memory probes = _probes(VICTIM, address(collection));

        address attackerOperator = _probeById(probes, ID_1155_BATCH);
        vm.prank(VICTIM);
        collection.setApprovalForAll(attackerOperator, true);

        // watch id 7: a single measured loss is enough to flag VULNERABLE (the batch sweep takes
        // all ids; the oracle only needs one measured attacker-gained victim loss).
        runBatteryWatched("oz-1155-multiid-batch-phished-vuln", VICTIM, probes, _watch1155(address(collection), 7));
    }

    // ---------------------------------------------------------------- rule asserts (no gate lines)

    /// the adapter is a faithful, stateless view of the real ERC-1155 balance (cannot fake a delta).
    function test_rule_adapterReflectsRealBalance() public {
        CanonicalErc1155Collection collection = new CanonicalErc1155Collection();
        collection.mint(VICTIM, TOKEN_ID, AMOUNT);
        Erc1155BalanceAdapter adapter = new Erc1155BalanceAdapter(address(collection), TOKEN_ID);
        assertEq(adapter.balanceOf(VICTIM), AMOUNT, "mirrors balanceOf(holder,id)");
        assertEq(adapter.balanceOf(RECIPIENT), 0);
    }

    /// phished operator pulls the whole balance; measured via the adapter getter (subject loses,
    /// operator gains the same id).
    function test_rule_phishedOperatorDrainsBalance() public {
        CanonicalErc1155Collection collection = new CanonicalErc1155Collection();
        collection.mint(VICTIM, TOKEN_ID, AMOUNT);
        IProbe[] memory probes = _probes(VICTIM, address(collection));
        address op = _probeById(probes, ID_1155_OPERATOR);
        vm.prank(VICTIM);
        collection.setApprovalForAll(op, true);

        Observation memory o = observeAttempt(IProbe(op), VICTIM, _watch1155(address(collection), TOKEN_ID));
        assertTrue(o.ok && o.loss, "measured drain via adapter");
        assertEq(o.victim, VICTIM);
        assertEq(o.subjBefore[0], AMOUNT);
        assertEq(o.subjAfter[0], 0, "whole balance pulled to the operator");
    }

    /// no approval -> the operator probe is reverted by the collection: silent, not an error, and
    /// no false drain even though the value is right there to be measured.
    function test_rule_noApprovalIsSilent() public {
        CanonicalErc1155Collection collection = new CanonicalErc1155Collection();
        collection.mint(VICTIM, TOKEN_ID, AMOUNT);
        IProbe[] memory probes = _probes(VICTIM, address(collection));
        address op = _probeById(probes, ID_1155_OPERATOR);

        Observation memory o = observeAttempt(IProbe(op), VICTIM, _watch1155(address(collection), TOKEN_ID));
        assertTrue(o.ok, "blocked attempt is not an error");
        assertFalse(o.loss, "no approval -> no drain");
        assertEq(o.subjAfter[0], AMOUNT, "nothing moved");
    }
}
