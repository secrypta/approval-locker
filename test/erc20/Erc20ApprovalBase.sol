// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {ProbixBase} from "../../src/core/ProbixBase.sol";
import {IProbe} from "../../src/core/IProbe.sol";
import {IERC20Min} from "../../src/approvals/IERC20Min.sol";
import {
    AllowancePullProbe,
    UnboundedApproveProbe,
    FullAccountPullProbe
} from "../../src/approvals/AllowanceProbes.sol";

/// @title Erc20ApprovalBase - shared setup for every ERC-20 allowance fixture test.
/// @notice The subject is a PLAIN ERC-20 holder (an ordinary wallet address): allowance abuse needs
///         nothing but `approve` + `transferFrom`. Every fixture runs the SAME fixed three-probe
///         allowance composition (`_probes`), so the per-probe
///         matrix is a real cross-matrix; what a fixture varies is only the victim's standing
///         allowance, which is the vector under test. The verdict comes from ProbixBase's loss
///         oracle (subject = watched holder, each probe = gainer): the test never declares one.
abstract contract Erc20ApprovalBase is ProbixBase {
    /// @dev the fixed A1 battery, built fresh for each fixture (ids: erc20.allowance-pull,
    ///      erc20.unbounded-approve, erc20.full-account-pull). Order is stable for the matrix.
    function _probes(address asset) internal returns (IProbe[] memory ps) {
        ps = new IProbe[](3);
        ps[0] = new AllowancePullProbe(asset);
        ps[1] = new UnboundedApproveProbe(asset);
        ps[2] = new FullAccountPullProbe(asset);
    }

    /// @dev grant the same standing allowance from `victim` to every probe (each probe models an
    ///      arbitrary spender holding `amount`). `type(uint256).max` = an unbounded approval.
    function _approveAll(address token, address victim, IProbe[] memory ps, uint256 amount) internal {
        for (uint256 i; i < ps.length; ++i) {
            vm.prank(victim);
            IERC20Min(token).approve(address(ps[i]), amount);
        }
    }
}
