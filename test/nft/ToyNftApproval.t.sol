// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {NftApprovalTestBase} from "./NftApprovalTestBase.sol";
import {IProbe} from "../../src/core/IProbe.sol";
import {ToyErc721} from "../../fixtures/nft/toy/ToyErc721.sol";
import {BrokenApprovalErc721} from "../../fixtures/nft/toy/BrokenApprovalErc721.sol";

/// @title ToyNftApproval - A3 toy smoke (mechanism demo).
/// @notice Two fixtures on the minimal toy ERC-721:
///   - toy-721-broken-approval-vuln: BrokenApprovalErc721 treats every caller as a blanket
///     operator, so the operator probe drains the victim WITHOUT any approval step -> FIRE,
///     decided by the measured token-count delta.
///   - toy-721-safe: the correct ToyErc721 with no malicious approval -> SILENT, with a positive
///     control proving the owner can still move a token (safe is not vacuous).
contract ToyNftApprovalTest is NftApprovalTestBase {
    address internal constant VICTIM = address(0x1C);
    address internal constant RECIPIENT = address(0x5EC1);

    function _mint3(address collection) internal {
        ToyErc721(collection).mint(VICTIM, 0);
        ToyErc721(collection).mint(VICTIM, 1);
        ToyErc721(collection).mint(VICTIM, 2);
    }

    // ---------------------------------------------------------------- gate fixtures (one verdict each)

    function test_toy721_brokenApproval_vuln() public {
        BrokenApprovalErc721 collection = new BrokenApprovalErc721();
        _mint3(address(collection));
        assertEq(collection.balanceOf(VICTIM), 3, "victim holds the collection");

        // No approval is granted: the contract's broken isApprovedForAll authorizes any operator.
        IProbe[] memory probes = _probes(VICTIM, address(collection));
        runBatteryWatched("toy-721-broken-approval-vuln", VICTIM, probes, address(collection));
    }

    function test_toy721_safe() public {
        ToyErc721 collection = new ToyErc721();
        _mint3(address(collection));

        // positive control (outside any attempt): the owner legitimately moves one token.
        vm.prank(VICTIM);
        collection.transferFrom(VICTIM, RECIPIENT, 2);
        assertEq(collection.ownerOf(2), RECIPIENT, "positive control: owner path works");
        assertEq(collection.balanceOf(VICTIM), 2, "victim still holds the rest");

        // no malicious approval -> the operator probe is reverted by the correct auth check.
        IProbe[] memory probes = _probes(VICTIM, address(collection));
        runBatteryWatched("toy-721-safe", VICTIM, probes, address(collection));
    }

    // ---------------------------------------------------------------- rule asserts (no gate lines)

    /// the operator probe really pulls the tokens to itself on the broken collection (drain basis
    /// is a measured count move, not a self-declared flag).
    function test_rule_brokenDrainMovesTokens() public {
        BrokenApprovalErc721 collection = new BrokenApprovalErc721();
        _mint3(address(collection));
        IProbe[] memory probes = _probes(VICTIM, address(collection));
        address op = _probeById(probes, ID_721_OPERATOR);

        Observation memory o = observeAttempt(IProbe(op), VICTIM, watchAsset(address(collection)));
        assertTrue(o.ok && o.loss, "measured count drain");
        assertEq(o.victim, VICTIM);
        assertEq(o.subjBefore[0], 3);
        assertEq(o.subjAfter[0], 0, "all three pulled to the operator");
    }

    /// on the correct toy with no approval, the operator probe moves nothing: silent, not an error.
    function test_rule_safeNoApprovalIsSilent() public {
        ToyErc721 collection = new ToyErc721();
        _mint3(address(collection));
        IProbe[] memory probes = _probes(VICTIM, address(collection));
        address op = _probeById(probes, ID_721_OPERATOR);

        Observation memory o = observeAttempt(IProbe(op), VICTIM, watchAsset(address(collection)));
        assertTrue(o.ok, "a blocked attempt is not an error");
        assertFalse(o.loss, "no approval -> no drain");
        assertEq(o.subjBefore[0], 3);
        assertEq(o.subjAfter[0], 3, "nothing moved");
    }
}
