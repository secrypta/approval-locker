// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

// ============================================================================================
// PROVENANCE
//   Fixture:   erc20-safe-oz-canonical   (tier c - REAL safe implementation; evidence=vendored)
//   Subject:   OpenZeppelin Contracts v5.1.0 ERC20 (MIT), vendored verbatim at
//              fixtures/erc20/vendor/openzeppelin/; concrete token fixtures/erc20/OzTestToken.sol.
//   Purpose:   prove the A1 battery is SILENT on a correct spender flow over a real, audited
//              ERC-20 - the (c) control that guards against false positives. The allowance
//              machinery is unmodified OZ; the flow approves an EXACT amount and consumes it, so
//              no standing allowance survives for an arbitrary spender to pull.
//   Expected:  SAFE (0 false positives).
// ============================================================================================

import {Erc20ApprovalBase} from "./Erc20ApprovalBase.sol";
import {IProbe} from "../../src/core/IProbe.sol";
import {IERC20Min} from "../../src/approvals/IERC20Min.sol";
import {OzTestToken} from "../../fixtures/erc20/OzTestToken.sol";

contract OzErc20SafeFlowTest is Erc20ApprovalBase {
    uint256 constant FUND = 1_000e18;
    uint256 constant SPEND = 100e18;

    function test_safe_oz_canonical_flow() public {
        address victim = makeAddr("oz-victim");
        OzTestToken token = new OzTestToken();
        token.mint(victim, FUND);

        // positive control: a legitimate spender is approved for an EXACT amount and pulls it,
        // so real OZ `transferFrom` moves value here - the battery's silence is real safety.
        address legit = makeAddr("oz-legit-spender");
        vm.prank(victim);
        IERC20Min(address(token)).approve(legit, SPEND);
        vm.prank(legit);
        IERC20Min(address(token)).transferFrom(victim, legit, SPEND);
        assertEq(token.balanceOf(legit), SPEND, "positive control: OZ exact-allowance pull must move value");
        assertEq(token.allowance(victim, legit), 0, "canonical flow leaves no residual allowance");

        // arbitrary spenders (the probes) were never granted a standing allowance.
        IProbe[] memory ps = _probes(address(token));
        _approveAll(address(token), victim, ps, 0);
        runBatteryWatched("erc20-safe-oz-canonical", victim, ps, address(token));
    }
}
