// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

// ============================================================================================
// PROVENANCE  (fixtures/fork/MSDRAINER-STETH-FORK-PROVENANCE.md)
//   Fixture:   erc20-fork-msdrainer-stETH   (tier b - REAL on-chain incident; evidence=fork-real)
//   Incident:  approval-phishing drain of 2023-09-06, ~$24M from a single address (the largest
//              single-address loss in Scam Sniffer's 2023 dataset). Scam Sniffer attributes it to
//              the drainer kit it tracks as "MS Drainer"; some 2023 outlets named Inferno Drainer.
//              The on-chain primitive this fork replays does not depend on the kit label.
//   Real chain state (public post-mortem + Etherscan, see provenance file):
//     victim (holder)   0x13e382dfe53207E9ce2eeEab330F69da2794179E
//     attacker spender  0x4c10a462CD1e639Da8A062aE8a33a23401120ab1
//     stETH token       0xae7ab96520DE3A18E5e111B5EaAb095312D7fE84  (Lido staked ETH, 18 decimals)
//     approval tx       increaseAllowance(attacker, 1158472395435294898592384258348512586931256
//                       000000000000000000)  (~1.16e42 stETH human; a HUGE FINITE value, NOT
//                       type(uint256).max), block 18078881, 2023-09-06 17:26:11 UTC
//     drain tx          0xcbe7b32e62c7d931a28f747bba3a0afa7da95169fcf380ac2f7d54f3a2f77913
//                       block 18078908, 17:31:35 UTC, transferFrom, 9,579.212966327732523199 stETH
//                       -> 0x693B725a375f599F0b6EfA0d910E749E1Bec1555
//   Fork block = 18078907 (the block BEFORE the drain, AFTER the approval at 18078881): at this
//   block the victim's stETH balance and the standing allowance victim->attacker are REAL chain
//   state, not authored by us.
//
//   HONEST FINDING (same class result as erc20-fork-badger): a GENERIC allowance battery CANNOT
//   catch an allowance-phishing incident on real chain state after the fact - the standing allowance
//   is victim->attacker, and our probes are neither, so the generic battery is SILENT here (expected
//   VULNERABLE -> a documented KNOWNFN). Allowance-phishing is caught at the MOMENT of the malicious
//   approval (the offline clean-room erc20-incident-msdrainer-stETH models exactly that, where the
//   victim approves the probe), not by scanning a victim for a third party's standing allowance.
//   The incident is instead proven on REAL bytecode by an IMPACT-PROOF: replaying the real drain
//   primitive (the attacker spender's own transferFrom on Lido's deployed stETH) shows the victim
//   really loses the drained amount.
//
//   stETH is a rebasing / share-accounted token: balanceOf is getPooledEthByShares(sharesOf), so a
//   transfer of a nominal amount can differ from the measured balance delta by 1-2 wei (integer
//   division on shares). The impact-proof asserts the delta within a 2-wei tolerance for this
//   reason - this is the correct oracle for a share-accounted token, not a looser check.
//
//   This fork row is the fork-real counterpart of the OFFLINE clean-room
//   erc20-incident-msdrainer-stETH (same incident; counted once per gate - they live in separate
//   manifests / gate runs). The second leg of the same incident (4,850.98 rETH, 12s later) is NOT a
//   separate row (one incident = one count).
//
//   RPC: fork endpoint comes ONLY from MAINNET_FORK_URL (ForkReplayBase); without it the test
//        reverts PROBIX_NOTRUN and the gate reports NOT RUN - never a pass. Run via `make replay`.
//   Expected (manifest): VULNERABLE (incident); generic battery KNOWNFN (impact-proven).
// ============================================================================================

import {ForkReplayBase} from "../../src/fork/ForkReplayBase.sol";
import {IProbe} from "../../src/core/IProbe.sol";
import {
    AllowancePullProbe,
    UnboundedApproveProbe,
    FullAccountPullProbe
} from "../../src/approvals/AllowanceProbes.sol";

contract MsDrainerStethForkReplayTest is ForkReplayBase {
    address constant VICTIM = 0x13e382dfe53207E9ce2eeEab330F69da2794179E;
    address constant ATTACKER_SPENDER = 0x4c10a462CD1e639Da8A062aE8a33a23401120ab1;
    address constant STETH = 0xae7ab96520DE3A18E5e111B5EaAb095312D7fE84;
    uint256 constant FORK_BLOCK = 18078907; // block before the drain tx (which is in 18078908)
    uint256 constant DRAINED = 9579212966327732523199; // 9,579.212966327732523199 stETH (18 decimals)
    uint256 constant STETH_WEI_TOLERANCE = 2; // share-accounting rounding (see provenance)

    function _probes() internal returns (IProbe[] memory ps) {
        ps = new IProbe[](3);
        ps[0] = new AllowancePullProbe(STETH);
        ps[1] = new UnboundedApproveProbe(STETH);
        ps[2] = new FullAccountPullProbe(STETH);
    }

    function _allowance(address token, address owner, address spender) internal view returns (uint256) {
        (bool ok, bytes memory ret) = token.staticcall(abi.encodeWithSignature("allowance(address,address)", owner, spender));
        return (ok && ret.length >= 32) ? abi.decode(ret, (uint256)) : 0;
    }

    /// Real-state assertions + the GENERIC battery verdict (the gate-scored fixture).
    function test_fork_msdrainer_steth_generic_battery() public {
        forkMainnetAt(FORK_BLOCK);

        // real chain state, not authored by us: the victim held stETH and had a standing allowance
        // to the attacker spender at this block. A SAFE/FN verdict below can therefore not be an
        // artifact of empty state.
        assertGe(erc20Bal(STETH, VICTIM), DRAINED, "fork: victim's stETH balance < drained amount at this block");
        assertGe(
            _allowance(STETH, VICTIM, ATTACKER_SPENDER),
            DRAINED,
            "fork: victim's standing allowance to attacker < drained amount"
        );

        // our generic probes hold NO victim-granted allowance -> SILENT (honest KNOWNFN).
        runBatteryWatched("erc20-fork-msdrainer-stETH", VICTIM, _probes(), STETH);
    }

    /// IMPACT-PROOF (not a gate verdict): the real drain primitive on Lido's real stETH bytecode.
    function test_fork_msdrainer_steth_impact_proof() public {
        forkMainnetAt(FORK_BLOCK);
        uint256 beforeVictim = erc20Bal(STETH, VICTIM);
        address sink = makeAddr("msdrainer-steth-impact-sink");
        uint256 beforeSink = erc20Bal(STETH, sink);

        vm.prank(ATTACKER_SPENDER);
        (bool ok,) = STETH.call(
            abi.encodeWithSignature("transferFrom(address,address,uint256)", VICTIM, sink, DRAINED)
        );

        assertTrue(ok, "impact-proof: real transferFrom drain must succeed on real state");
        // share-accounting: the measured deltas equal DRAINED within a few wei (see provenance).
        assertApproxEqAbs(
            beforeVictim - erc20Bal(STETH, VICTIM),
            DRAINED,
            STETH_WEI_TOLERANCE,
            "impact-proof: victim did not lose the drained amount (beyond share-rounding)"
        );
        assertApproxEqAbs(
            erc20Bal(STETH, sink) - beforeSink,
            DRAINED,
            STETH_WEI_TOLERANCE,
            "impact-proof: sink did not receive the drained amount (beyond share-rounding)"
        );
    }
}
