// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

// ============================================================================================
// PROVENANCE
//   Fixture:   erc20-safe-oz-revoked   (tier c - REAL safe implementation; evidence=vendored)
//   Subject:   OpenZeppelin Contracts v5.1.0 ERC20 (MIT), vendored verbatim at
//              fixtures/erc20/vendor/openzeppelin/; concrete token fixtures/erc20/OzTestToken.sol.
//   Purpose:   anti-overfit control for a REVOKED standing allowance. The victim DID grant an
//              unbounded standing allowance to the arbitrary spenders (a large Approval event is in
//              history), then revoked it with `approve(spender, 0)`. A naive detector keying on the
//              historical Approval would false-positive; the battery reads CURRENT allowance (zero)
//              and must stay SILENT. This is the ERC-20 parity of the NFT `oz-721-operator-revoked-
//              safe` row, over the real OZ `_approve` allowance-storage path.
//   Expected:  SAFE (0 false positives).
// ============================================================================================

import {Erc20ApprovalBase} from "./Erc20ApprovalBase.sol";
import {IProbe} from "../../src/core/IProbe.sol";
import {IERC20Min} from "../../src/approvals/IERC20Min.sol";
import {OzTestToken} from "../../fixtures/erc20/OzTestToken.sol";

contract OzErc20RevokedSafeTest is Erc20ApprovalBase {
    uint256 constant FUND = 1_000e18;
    uint256 constant SPEND = 100e18;

    function test_safe_oz_revoked_allowance() public {
        address victim = makeAddr("oz-revoked-victim");
        OzTestToken token = new OzTestToken();
        token.mint(victim, FUND);

        IProbe[] memory ps = _probes(address(token));

        // 1) the victim granted an unbounded standing allowance to the arbitrary spenders - exactly
        //    the state the vulnerable rows drain. Assert it is really live first.
        _approveAll(address(token), victim, ps, type(uint256).max);
        assertEq(
            IERC20Min(address(token)).allowance(victim, address(ps[0])),
            type(uint256).max,
            "precondition: the standing allowance must be live before revocation"
        );

        // 2) the victim revokes it the canonical way: approve(spender, 0). Current allowance is now
        //    zero even though a large Approval event remains in history.
        _approveAll(address(token), victim, ps, 0);
        for (uint256 i; i < ps.length; ++i) {
            assertEq(
                IERC20Min(address(token)).allowance(victim, address(ps[i])),
                0,
                "revocation must leave zero current allowance"
            );
        }

        // positive control: a fresh legit spender with a live exact allowance still pulls via real
        // OZ transferFrom, so the battery's silence is genuine safety, not a dead-subject artifact.
        address legit = makeAddr("oz-revoked-legit");
        vm.prank(victim);
        IERC20Min(address(token)).approve(legit, SPEND);
        vm.prank(legit);
        IERC20Min(address(token)).transferFrom(victim, legit, SPEND);
        assertEq(token.balanceOf(legit), SPEND, "positive control: OZ exact-allowance pull must move value");

        // 3) the battery sees a revoked (zero) standing allowance -> SILENT.
        runBatteryWatched("erc20-safe-oz-revoked", victim, ps, address(token));
    }
}
