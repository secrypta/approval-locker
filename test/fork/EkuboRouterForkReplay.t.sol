// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

// ============================================================================================
// PROVENANCE  (fixtures/fork/EKUBO-ROUTER-FORK-PROVENANCE.md)
//   Fixture:   erc20-fork-ekubo-router   (tier b - REAL on-chain incident; evidence=fork-real)
//   Incident:  Ekubo Protocol approval exploit, 2026-05-05 (~$1.4M, Ethereum + Arbitrum). Ekubo's
//              immutable EVM swap router held every swapper's ERC-20 approval. Attacker-supplied
//              trailing calldata replaced the intended `transferFrom` payer: during settlement the
//              router's pay/withdraw path (CORE.lock -> locked -> CORE.pay -> payCallback) executed
//              `token.transferFrom(victim, core, amount)` AS THE ROUTER - the contract the victim had
//              approved - looping to sweep an approver's balance. This is an APPROVAL-ABUSE incident
//              (standing allowance victim -> router, abused via a callback-driven transferFrom).
//
//   SUB-CLASS note: this is a DIFFERENT approval-abuse sub-mechanism from erc20-fork-seneca-chamber.
//     Seneca: a single wrapper call (performOperations, OPERATION_CALL=30) runs one attacker-crafted
//             transferFrom. Ekubo: a CALLBACK-DRIVEN drain - the router's own settlement callback
//             (payCallback) is coerced into transferFrom-ing the victim, repeated across locks. Both
//             abuse a standing allowance to the vulnerable contract; the entry shape differs.
//
//   Real chain state (verified on the mainnet fork at FORK_BLOCK; see provenance file):
//     victim (approver)   0x765DECF4Fa157756e850C1079F60801b9219Edd1
//     Ekubo router (spender) 0x8CCB1ffD5C2aa6Bd926473425Dea4c8c15DE60fd  (the approved spender -
//                         allowance(victim, router) == type(uint256).max)
//     Ekubo core          0xe0e0e08A6A4b9Dc7bD67BCB7aadE5cF48157d444  (drain destination; context)
//     WBTC token          0x2260FAC5E5542a773Aa44fBCfeDf7C193bc2C599  (8 decimals)
//     attacker / executor 0xA911Ff351B143634Dbc5aF3E204EA074583A83e3 / 0x61b0dAD9628D3e644eB560a5c9B0F960430E3A75
//     attack tx           0x770bc9a1f7c32cb63a5002b9ceb5c7994cd3af0fc6b2309cb32d3c46f629daa0 (block 25030409)
//   Fork block = 25030408 (the block BEFORE the block that contains the drain). At this block the
//   victim's WBTC balance and the standing allowance victim -> router are REAL chain state, not
//   authored by us. DRAINED = 1700000000 (17.0 WBTC, = 85 locks x 0.2 WBTC, what the attack moved;
//   the victim held 17.01484735 WBTC at the fork block).
//
//   HONEST FINDING (same class as erc20-fork-badger / -seneca-chamber / -msdrainer-stETH): a GENERIC
//   allowance battery CANNOT catch an allowance-abuse incident on real chain state after the fact -
//   the standing allowance is victim -> router, and our probes are neither, so the generic battery is
//   SILENT here (expected VULNERABLE -> a documented KNOWNFN). The incident is instead proven on REAL
//   bytecode by an IMPACT-PROOF: replaying the real drain primitive (the router's own transferFrom on
//   the real WBTC bytecode) shows the victim really loses the drained amount.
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

contract EkuboRouterForkReplayTest is ForkReplayBase {
    address constant VICTIM = 0x765DECF4Fa157756e850C1079F60801b9219Edd1;
    address constant ROUTER = 0x8CCB1ffD5C2aa6Bd926473425Dea4c8c15DE60fd; // approved spender
    address constant CORE = 0xe0e0e08A6A4b9Dc7bD67BCB7aadE5cF48157d444; // drain destination (context)
    address constant WBTC = 0x2260FAC5E5542a773Aa44fBCfeDf7C193bc2C599; // 8 decimals
    address constant ATTACKER = 0xA911Ff351B143634Dbc5aF3E204EA074583A83e3; // incident attacker (context)
    uint256 constant FORK_BLOCK = 25030408; // block before the drain tx (which is in block 25030409)
    uint256 constant DRAINED = 1700000000; // 17.0 WBTC (85 locks x 0.2 WBTC) - what the attack moved

    function _probes() internal returns (IProbe[] memory ps) {
        ps = new IProbe[](3);
        ps[0] = new AllowancePullProbe(WBTC);
        ps[1] = new UnboundedApproveProbe(WBTC);
        ps[2] = new FullAccountPullProbe(WBTC);
    }

    function _allowance(address token, address owner, address spender) internal view returns (uint256) {
        (bool ok, bytes memory ret) =
            token.staticcall(abi.encodeWithSignature("allowance(address,address)", owner, spender));
        return (ok && ret.length >= 32) ? abi.decode(ret, (uint256)) : 0;
    }

    /// Real-state assertions + the GENERIC battery verdict (the gate-scored fixture).
    function test_fork_ekubo_generic_battery() public {
        forkMainnetAt(FORK_BLOCK);

        // real chain state, not authored by us: the victim held WBTC and had a standing allowance to
        // the router at this block. A SAFE/FN verdict below cannot be an artifact of empty state.
        assertGe(erc20Bal(WBTC, VICTIM), DRAINED, "fork: victim's WBTC balance < drained amount at this block");
        assertGe(
            _allowance(WBTC, VICTIM, ROUTER),
            DRAINED,
            "fork: victim's standing allowance to router < drained amount"
        );

        // our generic probes hold NO victim-granted allowance -> SILENT (honest KNOWNFN).
        runBatteryWatched("erc20-fork-ekubo-router", VICTIM, _probes(), WBTC);
    }

    /// IMPACT-PROOF (not a gate verdict): the real drain primitive on the real WBTC bytecode. The
    /// router (the approved spender) is msg.sender, exactly as in the attack where the coerced
    /// payCallback ran transferFrom as the router; we drain to a fresh sink to measure the delta.
    function test_fork_ekubo_impact_proof() public {
        forkMainnetAt(FORK_BLOCK);
        uint256 beforeVictim = erc20Bal(WBTC, VICTIM);
        address sink = makeAddr("ekubo-router-impact-sink");
        uint256 beforeSink = erc20Bal(WBTC, sink);

        vm.prank(ROUTER);
        (bool ok,) = WBTC.call(
            abi.encodeWithSignature("transferFrom(address,address,uint256)", VICTIM, sink, DRAINED)
        );

        assertTrue(ok, "impact-proof: real transferFrom drain must succeed on real state");
        assertEq(
            beforeVictim - erc20Bal(WBTC, VICTIM), DRAINED, "impact-proof: victim did not lose exactly the drained amount"
        );
        assertEq(erc20Bal(WBTC, sink) - beforeSink, DRAINED, "impact-proof: sink did not receive the drained amount");
    }
}
