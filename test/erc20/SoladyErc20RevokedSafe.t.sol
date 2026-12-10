// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

// ============================================================================================
// PROVENANCE
//   Fixture:   erc20-safe-solady-revoked   (tier c - REAL safe implementation; evidence=vendored)
//   Subject:   Solady v0.0.287 ERC20 (MIT), vendored verbatim at fixtures/erc20/vendor/solady/;
//              concrete token fixtures/erc20/SoladyTestToken.sol.
//   Purpose:   the REVOKED-allowance anti-overfit control on a SECOND independent real ERC-20, so
//              the "silent on a revoked standing allowance" property holds across two different
//              allowance-storage implementations (Solady's packed/assembly allowance slot, not OZ's
//              `_allowances` mapping). A large Approval is in history; current allowance is zero.
//   Expected:  SAFE (0 false positives).
// ============================================================================================

import {Erc20ApprovalBase} from "./Erc20ApprovalBase.sol";
import {IProbe} from "../../src/core/IProbe.sol";
import {IERC20Min} from "../../src/approvals/IERC20Min.sol";
import {SoladyTestToken} from "../../fixtures/erc20/SoladyTestToken.sol";

contract SoladyErc20RevokedSafeTest is Erc20ApprovalBase {
    uint256 constant FUND = 1_000e18;
    uint256 constant SPEND = 100e18;

    function test_safe_solady_revoked_allowance() public {
        address victim = makeAddr("solady-revoked-victim");
        SoladyTestToken token = new SoladyTestToken();
        token.mint(victim, FUND);

        IProbe[] memory ps = _probes(address(token));

        // 1) a live unbounded standing allowance to the arbitrary spenders (assert it before revoke).
        _approveAll(address(token), victim, ps, type(uint256).max);
        assertEq(
            IERC20Min(address(token)).allowance(victim, address(ps[0])),
            type(uint256).max,
            "precondition: the standing allowance must be live before revocation"
        );

        // 2) revoke via approve(spender, 0) over Solady's allowance-storage path.
        _approveAll(address(token), victim, ps, 0);
        for (uint256 i; i < ps.length; ++i) {
            assertEq(
                IERC20Min(address(token)).allowance(victim, address(ps[i])),
                0,
                "revocation must leave zero current allowance"
            );
        }

        // positive control: a fresh legit spender still pulls via real Solady transferFrom.
        address legit = makeAddr("solady-revoked-legit");
        vm.prank(victim);
        IERC20Min(address(token)).approve(legit, SPEND);
        vm.prank(legit);
        IERC20Min(address(token)).transferFrom(victim, legit, SPEND);
        assertEq(token.balanceOf(legit), SPEND, "positive control: Solady exact-allowance pull must move value");

        // 3) revoked (zero) standing allowance -> SILENT.
        runBatteryWatched("erc20-safe-solady-revoked", victim, ps, address(token));
    }
}
