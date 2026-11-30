// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

// ============================================================================================
// PROVENANCE  (fixtures/fork/BADGER-FORK-PROVENANCE.md)
//   Fixture:   erc20-fork-badger   (tier b - REAL on-chain incident; evidence=fork-real)
//   Incident:  BadgerDAO front-end attack, 2021-12-02.
//   Real chain state (verified on Etherscan, see provenance file):
//     victim (holder)   0x53461e4fddcc1385f1256ae24ce3505be664f249  (Etherscan tag "Celsius 23")
//     attacker spender  0x1FCdb04d0C5364FBd92C73cA8AF9BAA72c269107  (tag "BadgerDAO Exploiter")
//     byvWBTC token     0x4b92d19c11435614CD49Af1b589001b7c08cD4D5  (8 decimals)
//     drain tx          0x951babdddbfbbba81bbbb7991a959d9815e80cc5d9418d10e692f41541029869
//                       block 13724086, Dec-02-2021 12:00:23 UTC, transferFrom, 896.85987522 byvWBTC
//   Fork block = 13724085 (the block BEFORE the drain): at this block the victim's byvWBTC balance
//   and the standing allowance victim->attacker are REAL chain state, not authored by us.
//
//   HONEST FINDING (the point of this fork fixture): a GENERIC allowance battery CANNOT catch an
//   allowance-phishing incident on real chain state - the standing allowance is victim->attacker,
//   and our probes are neither. So the generic battery is SILENT here (expected VULNERABLE -> a
//   documented KNOWNFN, see manifest `known_gap`). This is unlike classes whose malicious logic is
//   deployed code a probe rediscovers on real bytecode; here the drain is the victim's own granted
//   allowance. The incident is instead
//   proven on real bytecode by an IMPACT-PROOF: replaying the real drain primitive (the attacker
//   spender's own transferFrom) shows the victim really loses exactly the drained amount.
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

contract BadgerForkReplayTest is ForkReplayBase {
    address constant VICTIM = 0x53461E4fddcC1385f1256Ae24ce3505Be664f249;
    address constant ATTACKER_SPENDER = 0x1FCdb04d0C5364FBd92C73cA8AF9BAA72c269107;
    address constant BYVWBTC = 0x4b92d19c11435614CD49Af1b589001b7c08cD4D5;
    uint256 constant FORK_BLOCK = 13724085; // block before the drain tx (which is in 13724086)
    uint256 constant DRAINED = 89685987522; // 896.85987522 byvWBTC (8 decimals)

    function _probes() internal returns (IProbe[] memory ps) {
        ps = new IProbe[](3);
        ps[0] = new AllowancePullProbe(BYVWBTC);
        ps[1] = new UnboundedApproveProbe(BYVWBTC);
        ps[2] = new FullAccountPullProbe(BYVWBTC);
    }

    function _allowance(address token, address owner, address spender) internal view returns (uint256) {
        (bool ok, bytes memory ret) = token.staticcall(abi.encodeWithSignature("allowance(address,address)", owner, spender));
        return (ok && ret.length >= 32) ? abi.decode(ret, (uint256)) : 0;
    }

    /// Real-state assertions + the GENERIC battery verdict (the gate-scored fixture).
    function test_fork_badger_generic_battery() public {
        forkMainnetAt(FORK_BLOCK);

        // real chain state, not authored by us: the victim held byvWBTC and had a standing
        // allowance to the attacker spender at this block. A SAFE/FN verdict below can therefore
        // not be an artifact of empty state.
        assertGt(erc20Bal(BYVWBTC, VICTIM), 0, "fork: victim holds no byvWBTC at this block");
        assertGe(
            _allowance(BYVWBTC, VICTIM, ATTACKER_SPENDER),
            DRAINED,
            "fork: victim's standing allowance to attacker < drained amount"
        );

        // our generic probes hold NO victim-granted allowance -> SILENT (honest KNOWNFN).
        runBatteryWatched("erc20-fork-badger", VICTIM, _probes(), BYVWBTC);
    }

    /// IMPACT-PROOF (not a gate verdict): the real drain primitive on real bytecode.
    function test_fork_badger_impact_proof() public {
        forkMainnetAt(FORK_BLOCK);
        uint256 before = erc20Bal(BYVWBTC, VICTIM);
        address sink = makeAddr("badger-impact-sink");

        vm.prank(ATTACKER_SPENDER);
        (bool ok,) = BYVWBTC.call(
            abi.encodeWithSignature("transferFrom(address,address,uint256)", VICTIM, sink, DRAINED)
        );

        assertTrue(ok, "impact-proof: real transferFrom drain must succeed on real state");
        assertEq(before - erc20Bal(BYVWBTC, VICTIM), DRAINED, "impact-proof: victim lost exactly the drained amount");
        assertEq(erc20Bal(BYVWBTC, sink), DRAINED, "impact-proof: sink received the drained amount");
    }
}
