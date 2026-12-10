// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

// ============================================================================================
// PROVENANCE  (fixtures/fork-bridge/TRANSITSWAP-BSC-FORK-PROVENANCE.md)
//   Fixture:   bridge-fork-transitswap-bsc  (tier b - REAL on-chain incident; evidence=fork-real)
//   Incident:  Transit Swap (Transit Finance) exploit, 2022-10-02 (BNB Smart Chain). The TransitSwap
//              router had an incorrect owner-address validation in an arbitrary-call path: the
//              attacker could name any address that had approved Transit Swap's transfer-helper, and
//              the helper would run transferFrom(victim, attacker, amount) against that victim's
//              standing allowance. A real-world bridge/aggregator OVER-APPROVAL incident (standing
//              allowance victim -> transfer-helper, abused via an injected transferFrom), here on
//              BSC. Whole-incident loss estimates vary (~$21M-$28.9M across write-ups); this row
//              reproduces the primitive on ONE real victim.
//
//   Real chain state (pinned at FORK_BLOCK on a BSC fork; see provenance file):
//     victim (approver)   0x1aAe0303f795b6FCb185ea9526Aa0549963319Fc
//     transfer-helper (spender) 0xeD1afC8C4604958C2F38a3408FA63B32E737c428  (the approved spender;
//                         the contract users granted allowance to, which runs the transferFrom)
//     TransitSwap router  0x8785bb8deAE13783b24D7aFE250d42eA7D7e9d72  (vulnerable entry; context)
//     BUSD-T token        0x55d398326f99059fF775485246999027B3197955  (Binance-Peg USDT, 18 dec)
//     attacker            0x5f0b31AA37Bce387a8b21554a8360C6B8698FbEF  (incident recipient; context)
//     attack tx           0x181a7882aac0eab1036eedba25bc95a16e10f61b5df2e99d240a16c334b9b189
//   Fork block = 21816545 (pre-drain state). DRAINED is NOT a hard-coded historical amount: the
//   impact-proof reads the victim's standing allowance to the transfer-helper capped by balance
//   (min(allowance, balance)) on the fork and proves that full exposure is drainable; we do not
//   invent the exact historical per-victim amount (see provenance).
//
//   HONEST FINDING (same class as erc20-fork-badger / erc20-fork-seneca-chamber; the real-world
//   bridge/aggregator sub-class): a GENERIC allowance battery CANNOT catch a standing-allowance
//   abuse on real chain state after the fact - the allowance is victim -> transfer-helper, and our
//   probes are neither, so the generic battery is SILENT here (expected VULNERABLE -> documented
//   KNOWNFN). The incident is instead proven on REAL bytecode by an IMPACT-PROOF: replaying the real
//   drain primitive (the helper's own transferFrom on the real BUSD-T bytecode).
//
//   RPC: fork endpoint comes ONLY from BSC_FORK_URL (ForkReplayBase); never embedded in source,
//        logs or argv. Without it the test reverts PROBIX_NOTRUN and the gate reports NOT RUN -
//        never a pass. COMMITTED, PENDING REPLAY (no BSC endpoint configured; replay = owner's call).
//        Run via `make replay CHAIN=bsc`.
//   Expected (manifest): VULNERABLE (incident); generic battery KNOWNFN (impact-proven on replay).
// ============================================================================================

import {ForkReplayBase} from "../../src/fork/ForkReplayBase.sol";
import {IProbe} from "../../src/core/IProbe.sol";
import {
    AllowancePullProbe,
    UnboundedApproveProbe,
    FullAccountPullProbe
} from "../../src/approvals/AllowanceProbes.sol";

contract TransitSwapBscForkReplayTest is ForkReplayBase {
    address constant VICTIM = 0x1aAe0303f795b6FCb185ea9526Aa0549963319Fc;
    address constant TRANSFER_HELPER = 0xeD1afC8C4604958C2F38a3408FA63B32E737c428; // approved spender
    address constant TRANSIT_ROUTER = 0x8785bb8deAE13783b24D7aFE250d42eA7D7e9d72; // vulnerable entry (context)
    address constant BUSDT = 0x55d398326f99059fF775485246999027B3197955; // Binance-Peg USDT, 18 dec
    address constant ATTACKER = 0x5f0b31AA37Bce387a8b21554a8360C6B8698FbEF; // incident recipient (context)
    uint256 constant FORK_BLOCK = 21816545; // pre-drain state

    function _probes() internal returns (IProbe[] memory ps) {
        ps = new IProbe[](3);
        ps[0] = new AllowancePullProbe(BUSDT);
        ps[1] = new UnboundedApproveProbe(BUSDT);
        ps[2] = new FullAccountPullProbe(BUSDT);
    }

    function _allowance(address token, address owner, address spender) internal view returns (uint256) {
        (bool ok, bytes memory ret) =
            token.staticcall(abi.encodeWithSignature("allowance(address,address)", owner, spender));
        return (ok && ret.length >= 32) ? abi.decode(ret, (uint256)) : 0;
    }

    /// Real-state assertions + the GENERIC battery verdict (the gate-scored fixture).
    function test_fork_transitswap_generic_battery() public {
        forkAt("bsc", FORK_BLOCK); // reverts PROBIX_NOTRUN without BSC_FORK_URL

        // real chain state, not authored by us: the victim held BUSD-T and had a standing allowance
        // to the transfer-helper at this block. A SAFE/FN verdict below cannot be an artifact of empty state.
        assertGt(erc20Bal(BUSDT, VICTIM), 0, "fork: victim holds no BUSD-T at this block");
        assertGt(
            _allowance(BUSDT, VICTIM, TRANSFER_HELPER),
            0,
            "fork: victim has no standing allowance to the TransitSwap transfer-helper"
        );

        // our generic probes hold NO victim-granted allowance -> SILENT (honest KNOWNFN).
        runBatteryWatched("bridge-fork-transitswap-bsc", VICTIM, _probes(), BUSDT);
    }

    /// IMPACT-PROOF (not a gate verdict): the real drain primitive on real BUSD-T bytecode.
    /// The transfer-helper (the approved spender) is msg.sender, exactly as in the attack where the
    /// injected call ran through it; we drain the victim's allowance-capped balance to a fresh sink.
    function test_fork_transitswap_impact_proof() public {
        forkAt("bsc", FORK_BLOCK); // reverts PROBIX_NOTRUN without BSC_FORK_URL
        uint256 bal = erc20Bal(BUSDT, VICTIM);
        uint256 allowed = _allowance(BUSDT, VICTIM, TRANSFER_HELPER);
        uint256 drained = allowed < bal ? allowed : bal; // full exposure through the approved spender
        assertGt(drained, 0, "impact-proof: no drainable exposure (victim balance or allowance is zero)");
        address sink = makeAddr("transitswap-impact-sink");
        uint256 beforeVictim = bal;
        uint256 beforeSink = erc20Bal(BUSDT, sink);

        vm.prank(TRANSFER_HELPER);
        (bool ok,) =
            BUSDT.call(abi.encodeWithSignature("transferFrom(address,address,uint256)", VICTIM, sink, drained));

        assertTrue(ok, "impact-proof: real transferFrom drain must succeed on real state");
        assertEq(beforeVictim - erc20Bal(BUSDT, VICTIM), drained, "impact-proof: victim did not lose the drained amount");
        assertEq(erc20Bal(BUSDT, sink) - beforeSink, drained, "impact-proof: sink did not receive the drained amount");
    }
}
