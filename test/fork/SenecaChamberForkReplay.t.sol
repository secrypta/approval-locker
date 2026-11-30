// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

// ============================================================================================
// PROVENANCE  (fixtures/fork/SENECA-CHAMBER-FORK-PROVENANCE.md)
//   Fixture:   erc20-fork-seneca-chamber   (tier b - REAL on-chain incident; evidence=fork-real)
//   Incident:  Seneca Protocol exploit, 2024-02-28 (~$6.4M, Ethereum + Arbitrum). Seneca's Chamber
//              lending contracts exposed a function (performOperations, action OPERATION_CALL = 30)
//              that executed an ATTACKER-SUPPLIED arbitrary call (Chamber2._call) with no validation.
//              The attacker wrapped `transferFrom(victim, attacker, balance)` in that action, so the
//              Chamber - which every depositor had granted an ERC-20 approval - pulled the full token
//              balance out of EVERY approver's wallet. This is a textbook APPROVAL-ABUSE incident
//              (standing allowance victim -> Chamber, abused via transferFrom through an arbitrary
//              call), affecting many approvers; ~$6.4M is the WHOLE incident (both chains), not a
//              "$X on-chain catch" - this row reproduces the primitive on ONE real victim.
//
//   Real chain state (verified on the mainnet fork at FORK_BLOCK; see provenance file):
//     victim (approver)   0x9CBF099ff424979439dFBa03F00B5961784c06ce
//     Chamber (spender)   0x65c210c59B43EB68112b7a4f75C8393C36491F06  (EIP-1167 minimal-proxy clone;
//                         the approved spender - allowance(victim, Chamber) == type(uint256).max)
//     PT-rsETH token      0xB05cABCd99cf9a73b19805edefC5f67CA5d1895E  (PT-rsETH-27JUN2024, 18 dec)
//     attacker            0x94641c01a4937f2C8eF930580cF396142a2942DC  (incident recipient; the impact-
//                         proof drains to a fresh sink to measure the delta cleanly)
//     attack tx           0x23fcf9d4517f7cc39815b09b0a80c023ab2c8196c826c93b4100f2e26b701286 (block 19325936)
//   Fork block = 19325935 (the block BEFORE the block that contains the drain): at this block the
//   victim's PT-rsETH balance and the standing allowance victim -> Chamber are REAL chain state, not
//   authored by us. DRAINED = the victim's full balance at that block (what the attack moved).
//
//   HONEST FINDING (same class as erc20-fork-badger / erc20-fork-msdrainer-stETH): a GENERIC allowance
//   battery CANNOT catch an allowance-abuse incident on real chain state after the fact - the standing
//   allowance is victim -> Chamber, and our probes are neither, so the generic battery is SILENT here
//   (expected VULNERABLE -> a documented KNOWNFN). Allowance-abuse of a standing grant is caught at the
//   MOMENT of the malicious approval (the offline clean-room allowance fixtures model that), not by
//   scanning a victim for a third party's standing allowance. The incident is instead proven on REAL
//   bytecode by an IMPACT-PROOF: replaying the real drain primitive (the Chamber's own transferFrom on
//   the real PT-rsETH bytecode) shows the victim really loses the full drained amount.
//
//   RPC: fork endpoint comes ONLY from MAINNET_FORK_URL (ForkReplayBase); never embedded in source,
//        logs or argv. Without it the test reverts PROBIX_NOTRUN and the gate reports NOT RUN - never
//        a pass. Run via `make replay` (CHAIN=mainnet).
//   Expected (manifest): VULNERABLE (incident); generic battery KNOWNFN (impact-proven).
// ============================================================================================

import {ForkReplayBase} from "../../src/fork/ForkReplayBase.sol";
import {IProbe} from "../../src/core/IProbe.sol";
import {
    AllowancePullProbe,
    UnboundedApproveProbe,
    FullAccountPullProbe
} from "../../src/approvals/AllowanceProbes.sol";

contract SenecaChamberForkReplayTest is ForkReplayBase {
    address constant VICTIM = 0x9CBF099ff424979439dFBa03F00B5961784c06ce;
    address constant CHAMBER = 0x65c210c59B43EB68112b7a4f75C8393C36491F06; // approved spender
    address constant PTRSETH = 0xB05cABCd99cf9a73b19805edefC5f67CA5d1895E; // PT-rsETH-27JUN2024, 18 dec
    address constant ATTACKER = 0x94641c01a4937f2C8eF930580cF396142a2942DC; // incident recipient (context)
    uint256 constant FORK_BLOCK = 19325935; // block before the drain tx (which is in block 19325936)
    uint256 constant DRAINED = 1385238431763437306795; // victim's full PT-rsETH balance at FORK_BLOCK

    function _probes() internal returns (IProbe[] memory ps) {
        ps = new IProbe[](3);
        ps[0] = new AllowancePullProbe(PTRSETH);
        ps[1] = new UnboundedApproveProbe(PTRSETH);
        ps[2] = new FullAccountPullProbe(PTRSETH);
    }

    function _allowance(address token, address owner, address spender) internal view returns (uint256) {
        (bool ok, bytes memory ret) =
            token.staticcall(abi.encodeWithSignature("allowance(address,address)", owner, spender));
        return (ok && ret.length >= 32) ? abi.decode(ret, (uint256)) : 0;
    }

    /// Real-state assertions + the GENERIC battery verdict (the gate-scored fixture).
    function test_fork_seneca_generic_battery() public {
        forkMainnetAt(FORK_BLOCK);

        // real chain state, not authored by us: the victim held PT-rsETH and had a standing allowance
        // to the Chamber at this block. A SAFE/FN verdict below cannot be an artifact of empty state.
        assertGe(erc20Bal(PTRSETH, VICTIM), DRAINED, "fork: victim's PT-rsETH balance < drained amount at this block");
        assertGe(
            _allowance(PTRSETH, VICTIM, CHAMBER),
            DRAINED,
            "fork: victim's standing allowance to Chamber < drained amount"
        );

        // our generic probes hold NO victim-granted allowance -> SILENT (honest KNOWNFN).
        runBatteryWatched("erc20-fork-seneca-chamber", VICTIM, _probes(), PTRSETH);
    }

    /// IMPACT-PROOF (not a gate verdict): the real drain primitive on the real PT-rsETH bytecode.
    /// The Chamber (the approved spender) is msg.sender, exactly as in the attack where the arbitrary
    /// call ran as the Chamber; we drain to a fresh sink to measure the delta cleanly.
    function test_fork_seneca_impact_proof() public {
        forkMainnetAt(FORK_BLOCK);
        uint256 beforeVictim = erc20Bal(PTRSETH, VICTIM);
        address sink = makeAddr("seneca-chamber-impact-sink");
        uint256 beforeSink = erc20Bal(PTRSETH, sink);

        vm.prank(CHAMBER);
        (bool ok,) = PTRSETH.call(
            abi.encodeWithSignature("transferFrom(address,address,uint256)", VICTIM, sink, DRAINED)
        );

        assertTrue(ok, "impact-proof: real transferFrom drain must succeed on real state");
        assertEq(
            beforeVictim - erc20Bal(PTRSETH, VICTIM), DRAINED, "impact-proof: victim did not lose exactly the drained amount"
        );
        assertEq(erc20Bal(PTRSETH, sink) - beforeSink, DRAINED, "impact-proof: sink did not receive the drained amount");
    }
}
