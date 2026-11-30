// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {ProbixBase} from "../core/ProbixBase.sol";
import {IProbe} from "../core/IProbe.sol";

/// @title ForkReplayBase - fork-at-block replay harness for REAL on-chain approval-abuse incidents.
/// @notice Phase-2 rigor layer. Where the clean-room fixtures model a drain MECHANISM we authored,
///         this base runs the SAME fixture-agnostic probe battery (and an independent drain-tx
///         replay oracle) against the ACTUAL deployed bytecode of a mainnet incident, forked at the
///         block right before the drain. Nothing in the account's execution path is authored by us:
///         the delegate, the victim, the drained third party and their balances are all real chain
///         state. Our code in the loop is only the adversarial probe and the verdict.
///
///         This base is INCIDENT-AGNOSTIC by design (reused for safe-control and other forks):
///         it owns the fork lifecycle and the real-state assertions, never an incident's
///         selectors or addresses. A concrete test supplies the block, the subject and the probes.
///
/// RPC: the fork endpoint comes ONLY from the chain's environment variable (`MAINNET_FORK_URL`,
///      `ARBITRUM_FORK_URL`) and is NEVER embedded in source, logs, provenance or the committed
///      rpc-cache (see fixtures/fork). A test that cannot read it reverts with a NOT RUN reason that
///      the gate reports per chain - never a silent pass or skip.
///
/// Offline: `make gate` stays fully offline (D's `--network none`); this replay target runs
///          separately (`make replay`) and, in CI, from the committed per-block foundry rpc-cache
///          (public chain data only - no URL, no key).
abstract contract ForkReplayBase is ProbixBase {
    /// @dev EIP-7702 delegation designator prefix: account code == 0xef0100 || 20-byte impl.
    bytes3 internal constant DELEGATION_PREFIX = 0xef0100;

    /// @notice Select a fork of `chain` ("mainnet" | "arbitrum" | "bsc") pinned to `blockNumber`.
    ///         The endpoint comes ONLY from the chain's env var (MAINNET_FORK_URL / ARBITRUM_FORK_URL)
    ///         and is never logged. Without it the test REVERTS with the reason
    ///         `PROBIX_NOTRUN <chain>: <VAR> unset` - never a pass, never a vm.skip. The gate
    ///         reports the rows of that chain as NOT RUN only if it confirms the endpoint really is
    ///         absent in its own environment; the same reason with the endpoint configured fails it.
    ///         After forking, the endpoint's chain id must equal the chain's (1 / 42161 / 56): a wrong
    ///         URL in the variable can never replay one chain's block on another.
    /// @return forkId the created fork id (selected as active).
    function forkAt(string memory chain, uint256 blockNumber) internal returns (uint256 forkId) {
        (string memory envVar, uint256 chainId) = forkChain(chain);
        string memory url = vm.envOr(envVar, string(""));
        if (bytes(url).length == 0) revert(string.concat("PROBIX_NOTRUN ", chain, ": ", envVar, " unset"));
        forkId = vm.createSelectFork(url, blockNumber);
        require(block.chainid == chainId, string.concat("fork: endpoint in ", envVar, " is not chain ", chain));
        pinnedForkBlock = blockNumber; // reported in PROBIX_ENV (block.number is L1 on Arbitrum)
    }

    /// @notice Supported fork chains: name -> (endpoint env var, chain id). Generic: no protocol here.
    function forkChain(string memory chain) internal pure returns (string memory envVar, uint256 chainId) {
        bytes32 h = keccak256(bytes(chain));
        if (h == keccak256("mainnet")) return ("MAINNET_FORK_URL", 1);
        if (h == keccak256("arbitrum")) return ("ARBITRUM_FORK_URL", 42161);
        if (h == keccak256("bsc")) return ("BSC_FORK_URL", 56);
        revert(string.concat("fork: unknown chain '", chain, "' (mainnet | arbitrum | bsc)"));
    }

    /// @notice Mainnet fork pinned to `blockNumber` (MAINNET_FORK_URL). See `forkAt`.
    function forkMainnetAt(uint256 blockNumber) internal returns (uint256 forkId) {
        forkId = forkAt("mainnet", blockNumber);
    }

    /// @notice Arbitrum One fork pinned to L2 block `blockNumber` (ARBITRUM_FORK_URL). See `forkAt`.
    ///         Pitfalls (checked on a real Arbitrum fork): (1) `block.number` / `vm.getBlockNumber()`
    ///         return the L1 block (as the NUMBER opcode does on Arbitrum), NOT the L2 block the fork
    ///         is pinned to - never `assertEq(block.number, L2_BLOCK)`; the pinned L2 block is kept in
    ///         `pinnedForkBlock` and reported in PROBIX_ENV; (2) Arbitrum precompiles (ArbSys at
    ///         0x64, ArbGasInfo at 0x6c, ...) carry only placeholder code locally and are not executed:
    ///         a call to them fails, so a code path that needs them reverts and surfaces as a probe
    ///         ERROR, never as SAFE.
    function forkArbitrumAt(uint256 blockNumber) internal returns (uint256 forkId) {
        forkId = forkAt("arbitrum", blockNumber);
    }

    /// @notice True iff `account` is a LIVE 7702-delegated EOA at the current fork state:
    ///         exactly 23 bytes of code beginning with the 0xef0100 delegation designator.
    function isDelegated7702(address account) internal view returns (bool) {
        bytes memory code = account.code;
        if (code.length != 23) return false;
        return code[0] == DELEGATION_PREFIX[0] && code[1] == DELEGATION_PREFIX[1] && code[2] == DELEGATION_PREFIX[2];
    }

    /// @notice The 20-byte implementation an account's 7702 designator points at (0 if not delegated).
    function delegateImpl(address account) internal view returns (address impl) {
        bytes memory code = account.code;
        if (code.length != 23) return address(0);
        uint160 acc;
        for (uint256 i = 3; i < 23; ++i) {
            acc = (acc << 8) | uint160(uint8(code[i]));
        }
        impl = address(acc);
    }

    /// @notice Assert, before running any probe, that the subject really is a delegated EOA on the
    ///         fork - so a SAFE/FN verdict can never be an artifact of a fork that failed to pin the
    ///         delegation, and the result is honestly about real bytecode.
    function assertRealDelegation(address account) internal view {
        require(isDelegated7702(account), "fork: subject is not a live 7702-delegated EOA at this block");
    }

    /// @notice Real ERC-20 balance via staticcall (no interface assumptions about the token).
    function erc20Bal(address token, address who) internal view returns (uint256) {
        (bool ok, bytes memory ret) = token.staticcall(abi.encodeWithSignature("balanceOf(address)", who));
        return (ok && ret.length >= 32) ? abi.decode(ret, (uint256)) : 0;
    }

    /// @notice Run the EXISTING fixture-agnostic battery against the real subject and record the
    ///         verdict through ProbixBase.runBattery - identical protocol to the offline fixtures,
    ///         so a fork TP/FN is scored by the same gate as a clean-room TP/FN. No probe is fitted
    ///         to the incident here; a miss surfaces honestly as SAFE (an FN against known ground
    ///         truth), which is itself a reportable generalization result.
    function replayWithBattery(string memory fixtureId, address subject, IProbe[] memory probes) internal {
        assertRealDelegation(subject);
        runBattery(fixtureId, subject, probes);
    }
}
