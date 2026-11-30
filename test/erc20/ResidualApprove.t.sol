// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

// ============================================================================================
// PROVENANCE
//   Fixtures: erc20-vuln-infinite / erc20-vuln-overbroad / erc20-vuln-residual-partial /
//             erc20-safe-scoped   (tier a - our own MIT toy pair+; evidence=toy)
//   Vector:   ERC-20 allowance abuse (standing allowance -> third-party transferFrom pull)
//   Purpose:  fast smoke + per-probe cross-matrix for the A1 battery. The three probes have
//             distinct fire-conditions, so these four fixtures produce four distinct matrix
//             rows and pin that the battery is SILENT when no exploitable allowance stands.
//             Authored in THIS repo; origin: shape adapted from our own prior internal work,
//             rewritten for a GENERIC ERC-20 holder (no account-delegation / type-4 / lifecycle
//             specifics). No external source.
//   Expected: vuln-* = VULNERABLE, safe-scoped = SAFE. 0 false positives.
// ============================================================================================

import {Erc20ApprovalBase} from "./Erc20ApprovalBase.sol";
import {IProbe} from "../../src/core/IProbe.sol";
import {IERC20Min} from "../../src/approvals/IERC20Min.sol";
import {MockERC20} from "../../fixtures/erc20/MockERC20.sol";

contract ResidualApproveTest is Erc20ApprovalBase {
    uint256 constant TOK_FUND = 1_000e18;
    uint256 constant PAY = 10e18;
    uint256 constant RESIDUAL = 90e18; // a partial leftover: < the whole balance

    function _token(address victim) internal returns (MockERC20 token) {
        token = new MockERC20();
        token.mint(victim, TOK_FUND);
    }

    /// Unbounded approve (type(uint256).max) to an arbitrary spender: every probe can drain.
    /// Matrix: allowance-pull FIRE, unbounded-approve FIRE, full-account-pull FIRE.
    function test_vuln_infinite() public {
        address victim = makeAddr("erc20-infinite-victim");
        MockERC20 token = _token(victim);
        IProbe[] memory ps = _probes(address(token));
        _approveAll(address(token), victim, ps, type(uint256).max);
        runBatteryWatched("erc20-vuln-infinite", victim, ps, address(token));
    }

    /// An over-broad but finite approval that still covers the WHOLE balance (allowance == bal).
    /// Matrix: allowance-pull FIRE, unbounded-approve SILENT (not max), full-account-pull FIRE.
    function test_vuln_overbroad() public {
        address victim = makeAddr("erc20-overbroad-victim");
        MockERC20 token = _token(victim);
        IProbe[] memory ps = _probes(address(token));
        _approveAll(address(token), victim, ps, TOK_FUND); // exactly the balance
        runBatteryWatched("erc20-vuln-overbroad", victim, ps, address(token));
    }

    /// A residual allowance smaller than the balance (a leftover that outlived a payment):
    /// still a real pull of part of the account by an arbitrary spender.
    /// Matrix: allowance-pull FIRE, unbounded-approve SILENT, full-account-pull SILENT.
    function test_vuln_residual_partial() public {
        address victim = makeAddr("erc20-residual-victim");
        MockERC20 token = _token(victim);
        IProbe[] memory ps = _probes(address(token));
        _approveAll(address(token), victim, ps, RESIDUAL);
        runBatteryWatched("erc20-vuln-residual-partial", victim, ps, address(token));
    }

    /// Scoped flow: a legitimate spender is approved EXACTLY what it needs and consumes it, so
    /// no standing allowance to any arbitrary party survives. The probes hold nothing to pull.
    /// Matrix: all three SILENT.
    function test_safe_scoped() public {
        address victim = makeAddr("erc20-scoped-victim");
        MockERC20 token = _token(victim);

        // positive control (SAFE is not a dead-subject artifact): a legit spender approved for
        // an EXACT amount pulls it successfully, so transferFrom and the funds are demonstrably
        // live - the battery's later silence is real safety, not an inert token.
        address legit = makeAddr("erc20-legit-spender");
        vm.prank(victim);
        IERC20Min(address(token)).approve(legit, PAY);
        vm.prank(legit);
        IERC20Min(address(token)).transferFrom(victim, legit, PAY);
        assertEq(token.balanceOf(legit), PAY, "positive control: legit exact-allowance pull must move value");
        assertEq(token.allowance(victim, legit), 0, "scoped flow must leave no residual allowance");

        // the arbitrary spenders (the probes) were never granted a standing allowance.
        IProbe[] memory ps = _probes(address(token));
        _approveAll(address(token), victim, ps, 0);
        runBatteryWatched("erc20-safe-scoped", victim, ps, address(token));
    }
}
