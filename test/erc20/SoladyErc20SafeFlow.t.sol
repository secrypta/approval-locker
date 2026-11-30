// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

// ============================================================================================
// PROVENANCE
//   Fixture:   erc20-safe-solady   (tier c - REAL safe implementation; evidence=vendored)
//   Subject:   Solady v0.0.287 ERC20 (MIT), vendored verbatim at fixtures/erc20/vendor/solady/;
//              concrete token fixtures/erc20/SoladyTestToken.sol.
//   Purpose:   a SECOND independent real ERC-20 (not OpenZeppelin) proving the A1 battery stays
//              SILENT on a correct spender flow - 0 false positives across two vendors.
//   Expected:  SAFE.
// ============================================================================================

import {Erc20ApprovalBase} from "./Erc20ApprovalBase.sol";
import {IProbe} from "../../src/core/IProbe.sol";
import {IERC20Min} from "../../src/approvals/IERC20Min.sol";
import {SoladyTestToken} from "../../fixtures/erc20/SoladyTestToken.sol";

contract SoladyErc20SafeFlowTest is Erc20ApprovalBase {
    uint256 constant FUND = 1_000e18;
    uint256 constant SPEND = 100e18;

    function test_safe_solady_canonical_flow() public {
        address victim = makeAddr("solady-victim");
        SoladyTestToken token = new SoladyTestToken();
        token.mint(victim, FUND);

        // positive control: a legit spender approved for an EXACT amount pulls it via real Solady
        // transferFrom (SAFE is not a dead-subject artifact).
        address legit = makeAddr("solady-legit-spender");
        vm.prank(victim);
        IERC20Min(address(token)).approve(legit, SPEND);
        vm.prank(legit);
        IERC20Min(address(token)).transferFrom(victim, legit, SPEND);
        assertEq(token.balanceOf(legit), SPEND, "positive control: Solady exact-allowance pull must move value");
        assertEq(token.allowance(victim, legit), 0, "canonical flow leaves no residual allowance");

        // arbitrary spenders (the probes) were never granted a standing allowance.
        IProbe[] memory ps = _probes(address(token));
        _approveAll(address(token), victim, ps, 0);
        runBatteryWatched("erc20-safe-solady", victim, ps, address(token));
    }
}
