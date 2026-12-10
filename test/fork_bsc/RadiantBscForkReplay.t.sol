// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

// ============================================================================================
// PROVENANCE  (fixtures/fork-bsc/RADIANT-BSC-FORK-PROVENANCE.md)
//   Fixture:   erc20-fork-radiant-bsc   (tier b - REAL on-chain incident; evidence=fork-real)
//   Incident:  Radiant Capital compromise, 2024-10-16 (~17:09 UTC). A 3-of-11 multisig was
//              compromised (malware on signer devices); the attacker took ownership of the Pool
//              Provider and upgraded the lending pool to a malicious implementation. Beyond the
//              protocol's own reserves, the upgraded contract RETAINED the approved-spender access
//              its legitimate predecessor had, and used it to drain the WALLETS of users who had
//              left standing ERC-20 approvals to the Radiant contract. This is the APPROVAL-ABUSE
//              leg of the incident (standing allowance victim -> Radiant contract, abused via
//              transferFrom), distinct from the pool-reserve drain. Industry loss estimates for the
//              WHOLE incident (both chains, both legs) are ~$50M-$58M; this fixture reproduces ONLY
//              the approval-abuse leg on BSC, not a "$X on-chain catch" (cf. Badger/MS-Drainer).
//
//   ATTESTED MECHANISM (public text post-mortems, cross-checked; see provenance file):
//     - Halborn: the malicious pool versions "had the same access as the old legitimate versions,"
//       including access "to the funds in the wallets of users who had created approvals for the
//       contract" (direct fragment).
//     - Ancilia (first responder): several `transferFrom` calls AGAINST USER ACCOUNTS through the
//       BSC contract 0xd50Cf00b6e600Dd036Ba8eF475677d816d6c4281; advised users to revoke approvals.
//     - De.Fi: the exploit ran on BSC and Arbitrum "through the transferFrom function."
//
//   ATTESTED PINS (independent of the fork; text-sourced):
//     drainer / approved-spender (BSC)  0xd50Cf00b6e600Dd036Ba8eF475677d816d6c4281
//       (the Radiant BSC contract users were told to revoke; the contract through which the
//        transferFrom-against-users calls ran - i.e. the spender in the abused standing allowance)
//     malicious implementation (BSC)    0x57ba8957ed2ff2e7AE38F4935451E81Ce1eEFbf5  (ARB+BSC)
//     BSC pool/upgrade drain tx         0xd97b93f633aee356d992b49193e60a571b8c466bf46aaf072368f975dc11841c
//       (pool-level; NOT an individual user-approval transferFrom - kept only as an incident anchor)
//
//   FORK-DISCOVERY RESULT (performed on a BSC archive fork, owner-approved override) - NOT SHIPPED:
//     The concrete user-wallet standing-approval transferFrom victim was NOT located on-chain. The
//     locatable BSC drain (attack tx 0xd97b93f6..., block 43172925) is the AUTHORITY-based pool/reserve
//     drain: 7 Transfers to the exploiter, each from a Radiant rToken reserve (rWBNB 0x58b0bb56..., ...),
//     with allowance(reserve, spender)==0 - the rToken moved its own underlying under pool authority,
//     not a transferFrom of anyone's standing allowance. Scanning Transfer events over blocks
//     43172915-43173125 for recipient = exploiter / 0xd50Cf00b / secondary attacker / either malicious
//     impl found NO user-EOA drain. 0xd50Cf00b is a Radiant core EIP-1967 proxy (impl maliciously
//     swapped 0x210097f2... -> 0xf0c0a1a1...), not a bespoke drainer. Per the no-fabrication rule no
//     victim is invented; VICTIM/TOKEN/DRAINED/FORK_BLOCK stay 0 behind a pending-guard so this is a
//     DOCUMENTED SCAFFOLD, not a scored fixture. Caveat: the free-tier eth_getLogs 10-block cap limited
//     the scan to the attack window (not the full multi-hour chronology). See the provenance file.
//
//   HONEST FINDING (same class as erc20-fork-badger / erc20-fork-msdrainer-stETH): a GENERIC
//   allowance battery CANNOT catch an allowance-abuse incident on real chain state after the fact -
//   the standing allowance is victim -> drainer, and our probes are neither, so the generic battery
//   is SILENT here (expected VULNERABLE -> a documented KNOWNFN). The incident is instead proven on
//   REAL bytecode by an IMPACT-PROOF: replaying the real drain primitive (the drainer's own
//   transferFrom on the real token) shows the victim really loses the drained amount.
//
//   RPC: fork endpoint comes ONLY from BSC_FORK_URL (ForkReplayBase); never embedded in source,
//        logs or argv. Without it the test reverts PROBIX_NOTRUN and the gate reports NOT RUN -
//        never a pass. Run via the replay gate (`--replay --chain bsc`).
//   Expected (manifest, added at fork-discovery): VULNERABLE (incident); generic battery KNOWNFN.
// ============================================================================================

import {ForkReplayBase} from "../../src/fork/ForkReplayBase.sol";
import {IProbe} from "../../src/core/IProbe.sol";
import {
    AllowancePullProbe,
    UnboundedApproveProbe,
    FullAccountPullProbe
} from "../../src/approvals/AllowanceProbes.sol";

contract RadiantBscForkReplayTest is ForkReplayBase {
    // --- ATTESTED pins (text-sourced; EIP-55 checksummed) ---
    /// @dev Radiant BSC contract users approved; the spender in the abused standing allowance.
    address constant DRAINER = 0xd50Cf00b6e600Dd036Ba8eF475677d816d6c4281;
    /// @dev Malicious implementation deployed on ARB+BSC (incident context; not asserted directly).
    address constant MALICIOUS_IMPL = 0x57ba8957ed2ff2e7AE38F4935451E81Ce1eEFbf5;

    // --- PENDING fork-discovery (owner-approved override) ---
    // Filled from the real BSC fork: a concrete victim with allowance(victim, DRAINER) >= DRAINED,
    // and the token/amount decoded from the drainer's real transferFrom Transfer log.
    address constant VICTIM = address(0); // TODO(fork-discovery): real drained BSC user EOA
    address constant TOKEN = address(0); // TODO(fork-discovery): real token the victim approved
    uint256 constant DRAINED = 0; // TODO(fork-discovery): raw amount from the real Transfer log
    uint256 constant FORK_BLOCK = 0; // TODO(fork-discovery): block BEFORE the victim's drain tx

    string constant PENDING = "fork-discovery pending: fill VICTIM/TOKEN/DRAINED/FORK_BLOCK from drainer 0xd50Cf00b transferFrom on BSC fork";

    function _probes() internal returns (IProbe[] memory ps) {
        ps = new IProbe[](3);
        ps[0] = new AllowancePullProbe(TOKEN);
        ps[1] = new UnboundedApproveProbe(TOKEN);
        ps[2] = new FullAccountPullProbe(TOKEN);
    }

    function _allowance(address token, address owner, address spender) internal view returns (uint256) {
        (bool ok, bytes memory ret) =
            token.staticcall(abi.encodeWithSignature("allowance(address,address)", owner, spender));
        return (ok && ret.length >= 32) ? abi.decode(ret, (uint256)) : 0;
    }

    /// Real-state assertions + the GENERIC battery verdict (the gate-scored fixture).
    function test_fork_radiant_bsc_generic_battery() public {
        // NOT-SHIPPED scaffold (no scored manifest row): fork-discovery found no user standing
        // allowance for this incident (see RADIANT-BSC-FORK-PROVENANCE.md). Skipped rather than a
        // hard pending-revert so a configured BSC endpoint does not fail the gate on a dead lead.
        vm.skip(true);
        forkAt("bsc", FORK_BLOCK); // reverts PROBIX_NOTRUN without BSC_FORK_URL
        require(TOKEN != address(0) && VICTIM != address(0) && DRAINED != 0, PENDING);

        // real chain state, not authored by us: the victim held TOKEN and had a standing allowance
        // to the drainer at this block. A SAFE/FN verdict below cannot be an artifact of empty state.
        assertGe(erc20Bal(TOKEN, VICTIM), DRAINED, "fork: victim's token balance < drained amount at this block");
        assertGe(
            _allowance(TOKEN, VICTIM, DRAINER),
            DRAINED,
            "fork: victim's standing allowance to drainer < drained amount"
        );

        // our generic probes hold NO victim-granted allowance -> SILENT (honest KNOWNFN).
        runBatteryWatched("erc20-fork-radiant-bsc", VICTIM, _probes(), TOKEN);
    }

    /// IMPACT-PROOF (not a gate verdict): the real drain primitive on the real token bytecode.
    function test_fork_radiant_bsc_impact_proof() public {
        // NOT-SHIPPED scaffold (see test_fork_radiant_bsc_generic_battery): skipped, not a hard
        // pending-revert, so a configured BSC endpoint does not fail the gate on a dead lead.
        vm.skip(true);
        forkAt("bsc", FORK_BLOCK); // reverts PROBIX_NOTRUN without BSC_FORK_URL
        require(TOKEN != address(0) && VICTIM != address(0) && DRAINED != 0, PENDING);

        uint256 beforeVictim = erc20Bal(TOKEN, VICTIM);
        address sink = makeAddr("radiant-bsc-impact-sink");
        uint256 beforeSink = erc20Bal(TOKEN, sink);

        vm.prank(DRAINER);
        (bool ok,) = TOKEN.call(
            abi.encodeWithSignature("transferFrom(address,address,uint256)", VICTIM, sink, DRAINED)
        );

        assertTrue(ok, "impact-proof: real transferFrom drain must succeed on real state");
        assertEq(
            beforeVictim - erc20Bal(TOKEN, VICTIM), DRAINED, "impact-proof: victim lost exactly the drained amount"
        );
        assertEq(erc20Bal(TOKEN, sink) - beforeSink, DRAINED, "impact-proof: sink received the drained amount");
    }
}
