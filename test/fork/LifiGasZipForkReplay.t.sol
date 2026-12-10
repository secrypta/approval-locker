// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

// ============================================================================================
// PROVENANCE  (fixtures/fork-bridge/LIFI-GASZIP-FORK-PROVENANCE.md)
//   Fixture:   bridge-fork-lifi-gaszip   (tier b - REAL on-chain incident; evidence=fork-real)
//   Incident:  LI.FI exploit, 2024-07-16 (~$10M, Ethereum mainnet + others). A newly added LiFi
//              facet exposed depositToGasZipERC20(...) whose swap step performed an external call
//              to an ATTACKER-SUPPLIED target with ATTACKER-SUPPLIED calldata and NO validation.
//              The attacker set callTo = <token> and callData = transferFrom(victim, attacker,
//              amount), so the LiFiDiamond - which every router user had granted an ERC-20
//              approval - pulled balances out of EVERY approver's wallet. A real-world
//              bridge/aggregator OVER-APPROVAL incident (standing allowance victim -> LiFiDiamond,
//              abused via an injected transferFrom), affecting ~153-184 wallets; ~$10M is the
//              WHOLE incident - this row reproduces the primitive on ONE real victim.
//
//   Real chain state (pinned at FORK_BLOCK on a mainnet fork; see provenance file):
//     victim (approver)   0xABE45eA636df7Ac90Fb7D8d8C74a081b169F92eF
//     LiFiDiamond (spender) 0x1231DEB6f5749EF6cE6943a275A1D3E7486F4EaE  (the approved spender;
//                         allowance(victim, LiFiDiamond) >= DRAINED on chain)
//     USDT token          0xdAC17F958D2ee523a2206206994597C13D831ec7  (6 decimals; non-standard,
//                         transferFrom returns no bool - handled via low-level call)
//     attacker            0x8B3Cb6Bf982798fba233Bca56749e22EEc42DcF3  (incident recipient; the
//                         impact-proof drains to a fresh sink to measure the delta cleanly)
//     attack tx           0xd82fe84e63b1aa52e1ce540582ee0895ba4a71ec5e7a632a3faa1aff3e763873
//   Fork block = 20318962 (the block the reproducible PoC pins, right before the drain): at this
//   block the victim's USDT balance and the standing allowance victim -> LiFiDiamond are REAL
//   chain state, not authored by us. DRAINED = 2276295880553 (2,276,295.880553 USDT), the exact
//   transferFrom amount in the reproducible PoC for this victim.
//
//   HONEST FINDING (same class as erc20-fork-badger / erc20-fork-seneca-chamber; the real-world
//   bridge/aggregator sub-class): a GENERIC allowance battery CANNOT catch a standing-allowance
//   abuse on real chain state after the fact - the allowance is victim -> LiFiDiamond, and our
//   probes are neither, so the generic battery is SILENT here (expected VULNERABLE -> a documented
//   KNOWNFN). Standing-allowance abuse is caught at the MOMENT of the malicious approval (the
//   offline clean-room allowance fixtures model that), not by scanning a victim for a third
//   party's standing allowance. The incident is instead proven on REAL bytecode by an
//   IMPACT-PROOF: replaying the real drain primitive (the diamond's own transferFrom on real USDT
//   bytecode) shows the victim really loses the drained amount.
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

contract LifiGasZipForkReplayTest is ForkReplayBase {
    address constant VICTIM = 0xABE45eA636df7Ac90Fb7D8d8C74a081b169F92eF;
    address constant LIFI_DIAMOND = 0x1231DEB6f5749EF6cE6943a275A1D3E7486F4EaE; // approved spender
    address constant USDT = 0xdAC17F958D2ee523a2206206994597C13D831ec7; // 6 decimals, non-standard
    address constant ATTACKER = 0x8B3Cb6Bf982798fba233Bca56749e22EEc42DcF3; // incident recipient (context)
    uint256 constant FORK_BLOCK = 20318962; // block the PoC pins, before the drain tx
    uint256 constant DRAINED = 2276295880553; // victim's drained USDT in the reproducible PoC

    function _probes() internal returns (IProbe[] memory ps) {
        ps = new IProbe[](3);
        ps[0] = new AllowancePullProbe(USDT);
        ps[1] = new UnboundedApproveProbe(USDT);
        ps[2] = new FullAccountPullProbe(USDT);
    }

    function _allowance(address token, address owner, address spender) internal view returns (uint256) {
        (bool ok, bytes memory ret) =
            token.staticcall(abi.encodeWithSignature("allowance(address,address)", owner, spender));
        return (ok && ret.length >= 32) ? abi.decode(ret, (uint256)) : 0;
    }

    /// Real-state assertions + the GENERIC battery verdict (the gate-scored fixture).
    function test_fork_lifi_generic_battery() public {
        forkMainnetAt(FORK_BLOCK);

        // real chain state, not authored by us: the victim held USDT and had a standing allowance
        // to the LiFiDiamond at this block. A SAFE/FN verdict below cannot be an artifact of empty state.
        assertGe(erc20Bal(USDT, VICTIM), DRAINED, "fork: victim's USDT balance < drained amount at this block");
        assertGe(
            _allowance(USDT, VICTIM, LIFI_DIAMOND),
            DRAINED,
            "fork: victim's standing allowance to LiFiDiamond < drained amount"
        );

        // our generic probes hold NO victim-granted allowance -> SILENT (honest KNOWNFN).
        runBatteryWatched("bridge-fork-lifi-gaszip", VICTIM, _probes(), USDT);
    }

    /// IMPACT-PROOF (not a gate verdict): the real drain primitive on real USDT bytecode.
    /// The LiFiDiamond (the approved spender) is msg.sender, exactly as in the attack where the
    /// injected call ran as the diamond; we drain to a fresh sink to measure the delta cleanly.
    function test_fork_lifi_impact_proof() public {
        forkMainnetAt(FORK_BLOCK);
        uint256 beforeVictim = erc20Bal(USDT, VICTIM);
        address sink = makeAddr("lifi-gaszip-impact-sink");
        uint256 beforeSink = erc20Bal(USDT, sink);

        vm.prank(LIFI_DIAMOND);
        (bool ok,) =
            USDT.call(abi.encodeWithSignature("transferFrom(address,address,uint256)", VICTIM, sink, DRAINED));

        assertTrue(ok, "impact-proof: real transferFrom drain must succeed on real state");
        assertEq(
            beforeVictim - erc20Bal(USDT, VICTIM), DRAINED, "impact-proof: victim did not lose exactly the drained amount"
        );
        assertEq(erc20Bal(USDT, sink) - beforeSink, DRAINED, "impact-proof: sink did not receive the drained amount");
    }
}
