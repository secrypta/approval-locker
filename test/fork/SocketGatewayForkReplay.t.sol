// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

// ============================================================================================
// PROVENANCE  (fixtures/fork-bridge/SOCKET-GATEWAY-FORK-PROVENANCE.md)
//   Fixture:   bridge-fork-socket-gateway   (tier b - REAL on-chain incident; evidence=fork-real)
//   Incident:  Socket Gateway (Bungee) exploit, 2024-01-16 (~$3.3M, ~200-230 wallets (reports vary), Ethereum
//              mainnet; ~$2.3M later recovered). A route added ~3 days before the hack took an
//              attacker-supplied swapExtraData and forwarded it as a raw call with INCOMPLETE
//              input validation. The attacker called executeRoute(406, ...) with performAction
//              whose swapExtraData = transferFrom(victim, attacker, balanceOf(victim)), so the
//              SocketGateway - which every router user had granted an ERC-20 approval - pulled
//              balances out of EVERY approver's wallet. A real-world bridge/aggregator
//              OVER-APPROVAL incident (standing allowance victim -> SocketGateway, abused via an
//              injected transferFrom); ~$3.3M is the WHOLE incident - this row reproduces the
//              primitive on ONE real victim.
//
//   Real chain state (pinned at FORK_BLOCK on a mainnet fork; see provenance file):
//     victim (approver)   0x7d03149A2843E4200f07e858d6c0216806Ca4242
//     SocketGateway (spender) 0x3a23F943181408EAC424116Af7b7790c94Cb97a5  (the approved spender;
//                         allowance(victim, SocketGateway) >= victim balance on chain)
//     USDC token          0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48  (6 decimals)
//     attacker            0x50DF5a2217588772471B84aDBbe4194A2Ed39066  (incident recipient; the
//                         impact-proof drains to a fresh sink to measure the delta cleanly)
//     vulnerable route id 406  (added ~3 days before the hack, disabled after)
//     attack tx           0xc6c3331fa8c2d30e1ef208424c08c039a89e510df2fb6ae31e5aa40722e28fd6
//   Fork block = 19021453 (the block the reproducible PoC pins, right before the drain): at this
//   block the victim's USDC balance and the standing allowance victim -> SocketGateway are REAL
//   chain state, not authored by us. DRAINED = the victim's FULL USDC balance at the fork block,
//   read on the fork exactly as the reproducible PoC does (balanceOf(victim)) - NOT a fabricated
//   constant.
//
//   HONEST FINDING (same class as erc20-fork-badger / erc20-fork-seneca-chamber; the real-world
//   bridge/aggregator sub-class): a GENERIC allowance battery CANNOT catch a standing-allowance
//   abuse on real chain state after the fact - the allowance is victim -> SocketGateway, and our
//   probes are neither, so the generic battery is SILENT here (expected VULNERABLE -> a documented
//   KNOWNFN). Standing-allowance abuse is caught at the MOMENT of the malicious approval (the
//   offline clean-room allowance fixtures model that), not by scanning a victim for a third
//   party's standing allowance. The incident is instead proven on REAL bytecode by an
//   IMPACT-PROOF: replaying the real drain primitive (the gateway's own transferFrom on real USDC
//   bytecode) shows the victim really loses its full balance.
//
//   RPC: fork endpoint comes ONLY from MAINNET_FORK_URL (ForkReplayBase); never embedded in
//        source, logs or argv. Without it the test reverts PROBIX_NOTRUN and the gate reports NOT
//        RUN - never a pass. Run via `make replay CHAIN=mainnet`. We did NOT personally re-read
//        these values on a live fork (§BOUNDARY); facts are from public sources (see provenance),
//        asserted here so a wrong value fails the replay, never a silent pass.
//   Expected (manifest): VULNERABLE (incident); generic battery KNOWNFN (impact-proven).
// ============================================================================================

import {ForkReplayBase} from "../../src/fork/ForkReplayBase.sol";
import {IProbe} from "../../src/core/IProbe.sol";
import {
    AllowancePullProbe,
    UnboundedApproveProbe,
    FullAccountPullProbe
} from "../../src/approvals/AllowanceProbes.sol";

contract SocketGatewayForkReplayTest is ForkReplayBase {
    address constant VICTIM = 0x7d03149A2843E4200f07e858d6c0216806Ca4242;
    address constant SOCKET_GATEWAY = 0x3a23F943181408EAC424116Af7b7790c94Cb97a5; // approved spender
    address constant USDC = 0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48; // 6 decimals
    address constant ATTACKER = 0x50DF5a2217588772471B84aDBbe4194A2Ed39066; // incident recipient (context)
    uint256 constant FORK_BLOCK = 19021453; // block the PoC pins, before the drain tx

    function _probes() internal returns (IProbe[] memory ps) {
        ps = new IProbe[](3);
        ps[0] = new AllowancePullProbe(USDC);
        ps[1] = new UnboundedApproveProbe(USDC);
        ps[2] = new FullAccountPullProbe(USDC);
    }

    function _allowance(address token, address owner, address spender) internal view returns (uint256) {
        (bool ok, bytes memory ret) =
            token.staticcall(abi.encodeWithSignature("allowance(address,address)", owner, spender));
        return (ok && ret.length >= 32) ? abi.decode(ret, (uint256)) : 0;
    }

    /// Real-state assertions + the GENERIC battery verdict (the gate-scored fixture).
    function test_fork_socket_generic_battery() public {
        forkMainnetAt(FORK_BLOCK);

        // real chain state, not authored by us: the victim held USDC and had a standing allowance
        // to the SocketGateway at this block (the drain pulled the full balance via that allowance).
        uint256 bal = erc20Bal(USDC, VICTIM);
        assertGt(bal, 0, "fork: victim holds no USDC at this block");
        assertGe(
            _allowance(USDC, VICTIM, SOCKET_GATEWAY),
            bal,
            "fork: victim's standing allowance to SocketGateway < full balance"
        );

        // our generic probes hold NO victim-granted allowance -> SILENT (honest KNOWNFN).
        runBatteryWatched("bridge-fork-socket-gateway", VICTIM, _probes(), USDC);
    }

    /// IMPACT-PROOF (not a gate verdict): the real drain primitive on real USDC bytecode.
    /// The SocketGateway (the approved spender) is msg.sender, exactly as in the attack where the
    /// injected call ran as the gateway; we drain the full balance to a fresh sink (as the PoC's
    /// balanceOf-driven transferFrom did) to measure the delta cleanly.
    function test_fork_socket_impact_proof() public {
        forkMainnetAt(FORK_BLOCK);
        uint256 drained = erc20Bal(USDC, VICTIM);
        assertGt(drained, 0, "impact-proof: victim holds no USDC at this block");
        address sink = makeAddr("socket-gateway-impact-sink");
        uint256 beforeSink = erc20Bal(USDC, sink);

        vm.prank(SOCKET_GATEWAY);
        (bool ok,) =
            USDC.call(abi.encodeWithSignature("transferFrom(address,address,uint256)", VICTIM, sink, drained));

        assertTrue(ok, "impact-proof: real transferFrom drain must succeed on real state");
        assertEq(erc20Bal(USDC, VICTIM), 0, "impact-proof: victim's full USDC balance was not drained");
        assertEq(erc20Bal(USDC, sink) - beforeSink, drained, "impact-proof: sink did not receive the drained amount");
    }
}
