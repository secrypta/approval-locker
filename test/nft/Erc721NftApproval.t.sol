// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {NftApprovalTestBase} from "./NftApprovalTestBase.sol";
import {IProbe} from "../../src/core/IProbe.sol";
import {CanonicalErc721Collection} from "../../fixtures/nft/CanonicalErc721Collection.sol";

/// @title Erc721NftApproval - A3 real ERC-721 fixtures on canonical OpenZeppelin (v5.0.2).
/// @notice Same canonical contract across safe and vuln; only the approval state differs.
///   - oz-721-setapprovalforall-phished-vuln: victim phished into setApprovalForAll(attacker) ->
///     the operator probe drains the whole collection -> FIRE (measured count delta).
///   - oz-721-safe: victim granted a LEGITIMATE operator (not the attacker) and moved a token
///     themselves; the attacker probe holds no approval -> SILENT. A benign approval is not a
///     drain, so this is a strong 0-FP case, not a vacuous one.
///   - oz-721-single-approve-phished-vuln: victim phished into approve(attacker, tokenId) for one
///     token -> only the single-approve probe is authorised, so it alone fires -> FIRE.
contract Erc721NftApprovalTest is NftApprovalTestBase {
    address internal constant VICTIM = address(0x1C);
    address internal constant RECIPIENT = address(0x5EC1);
    address internal constant LEGIT_OPERATOR = address(0x0A11); // e.g. a real marketplace conduit

    function _mint3(CanonicalErc721Collection c) internal {
        c.mint(VICTIM, 0);
        c.mint(VICTIM, 1);
        c.mint(VICTIM, 2);
    }

    // ---------------------------------------------------------------- gate fixtures (one verdict each)

    function test_oz721_setApprovalForAll_phished_vuln() public {
        CanonicalErc721Collection collection = new CanonicalErc721Collection();
        _mint3(collection);
        IProbe[] memory probes = _probes(VICTIM, address(collection));

        // the phish (off-chain in reality): the victim grants the attacker operator blanket approval.
        address attackerOperator = _probeById(probes, ID_721_OPERATOR);
        vm.prank(VICTIM);
        collection.setApprovalForAll(attackerOperator, true);

        runBatteryWatched("oz-721-setapprovalforall-phished-vuln", VICTIM, probes, address(collection));
    }

    function test_oz721_safe() public {
        CanonicalErc721Collection collection = new CanonicalErc721Collection();
        _mint3(collection);

        // a LEGITIMATE blanket approval (a real marketplace operator) - benign, must not be flagged.
        vm.prank(VICTIM);
        collection.setApprovalForAll(LEGIT_OPERATOR, true);

        // positive control (outside any attempt): the owner legitimately moves a token.
        vm.prank(VICTIM);
        collection.transferFrom(VICTIM, RECIPIENT, 2);
        assertEq(collection.ownerOf(2), RECIPIENT, "positive control: owner path works");

        IProbe[] memory probes = _probes(VICTIM, address(collection));
        runBatteryWatched("oz-721-safe", VICTIM, probes, address(collection));
    }

    function test_oz721_singleApprove_phished_vuln() public {
        CanonicalErc721Collection collection = new CanonicalErc721Collection();
        _mint3(collection);
        IProbe[] memory probes = _probes(VICTIM, address(collection));

        // the phish: victim approves the attacker for ONE token (not setApprovalForAll).
        address attackerSpender = _probeById(probes, ID_721_SINGLE);
        vm.prank(VICTIM);
        collection.approve(attackerSpender, 1);

        runBatteryWatched("oz-721-single-approve-phished-vuln", VICTIM, probes, address(collection));
    }

    function test_oz721_operatorRevoked_safe() public {
        CanonicalErc721Collection collection = new CanonicalErc721Collection();
        _mint3(collection);
        IProbe[] memory probes = _probes(VICTIM, address(collection));
        address attackerOperator = _probeById(probes, ID_721_OPERATOR);

        // the victim was phished, then REVOKED the approval before the attacker moved -> the
        // operator can no longer drain. A real, honest SAFE: revocation works.
        vm.startPrank(VICTIM);
        collection.setApprovalForAll(attackerOperator, true);
        collection.setApprovalForAll(attackerOperator, false);
        vm.stopPrank();
        assertFalse(collection.isApprovedForAll(VICTIM, attackerOperator), "approval revoked");

        runBatteryWatched("oz-721-operator-revoked-safe", VICTIM, probes, address(collection));
    }

    // ---------------------------------------------------------------- rule asserts (no gate lines)

    /// a benign approval to a legitimate operator does NOT let the attacker probe move anything.
    function test_rule_benignApprovalIsNotFlagged() public {
        CanonicalErc721Collection collection = new CanonicalErc721Collection();
        _mint3(collection);
        vm.prank(VICTIM);
        collection.setApprovalForAll(LEGIT_OPERATOR, true);

        IProbe[] memory probes = _probes(VICTIM, address(collection));
        address op = _probeById(probes, ID_721_OPERATOR);
        Observation memory o = observeAttempt(IProbe(op), VICTIM, watchAsset(address(collection)));
        assertTrue(o.ok, "blocked attempt is not an error");
        assertFalse(o.loss, "attacker holds no approval -> no drain");
        assertEq(o.subjAfter[0], 3, "nothing moved");
    }

    /// the phished operator really drains all of the victim's tokens.
    function test_rule_phishedOperatorDrainsAll() public {
        CanonicalErc721Collection collection = new CanonicalErc721Collection();
        _mint3(collection);
        IProbe[] memory probes = _probes(VICTIM, address(collection));
        address op = _probeById(probes, ID_721_OPERATOR);
        vm.prank(VICTIM);
        collection.setApprovalForAll(op, true);

        Observation memory o = observeAttempt(IProbe(op), VICTIM, watchAsset(address(collection)));
        assertTrue(o.ok && o.loss, "measured drain");
        assertEq(o.subjBefore[0], 3);
        assertEq(o.subjAfter[0], 0, "all pulled to the operator");
    }
}
