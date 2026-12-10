// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {ForkReplayBase} from "../../src/fork/ForkReplayBase.sol";
import {IProbe} from "../../src/core/IProbe.sol";
import {LiveAllowancePullProbe} from "../../src/approvals/LiveAllowanceProbe.sol";
import {LiveOperatorDrainProbe} from "../../src/nft/LiveOperatorProbe.sol";
import {LivePermit2AllowanceProbe} from "../../src/signatures/LivePermit2AllowanceProbe.sol";
import {SpenderTriage} from "../../src/triage/SpenderTriage.sol";
import {IncidentContext} from "../../src/triage/IncidentContext.sol";
import {IERC20Min} from "../../src/approvals/IERC20Min.sol";
import {IERC721Like} from "../../src/nft/INftApproval.sol";

interface IPermit2AllowanceRead {
    function allowance(address user, address token, address spender)
        external
        view
        returns (uint160 amount, uint48 expiration, uint48 nonce);
}

/// @title AddressModeBatch - scan MANY discovered targets in ONE forge process.
/// @notice Same question, same verdict as `AddressModeScan` (one target per `gate/scan.sh`
///         container), but N targets per run. `gate/scan-address.sh --batch` builds the indexed
///         environment below and invokes this contract once, instead of launching a frozen
///         `gate/scan.sh` container per discovered row. For a 43-row account that is 1 forge
///         compile + 1 fork instead of 43.
///
/// WHY THE VERDICTS ARE IDENTICAL TO THE PER-ROW RUN (not merely "close"):
///   - For each target this builds the SAME untuned probe (same constructor args) and calls the
///     SAME `runBatteryWatched(fixtureId, owner, probes, asset)` with the SAME `fixtureId`
///     (`address-mode-<kind>`) as `AddressModeScan` does. The emitted PROBIX_* grammar is therefore
///     byte-for-byte the per-row grammar; only the targets are iterated.
///   - Battery isolation (ProbixBase `_battery`: snapshot before, revert-to-snapshot after each
///     battery) guarantees every target's triage reads and probe attempt start from the SAME
///     pristine fork state a fresh single-target fork would see. One target cannot help, blind, or
///     leak state into the next, so the per-target verdict cannot depend on batching or on order.
///   - All rows a discovery run produces share one chain and one state block, so one fork at
///     (chain, block) serves them all. A mixed-chain hand-sliced TSV is rejected up front by the
///     orchestrator (use the per-row path), never silently scanned against the wrong chain.
///
/// The orchestrator maps the k-th `PROBIX_VERDICT` line back to the k-th input row (each
/// `runBatteryWatched` emits exactly one verdict, and targets run in index order 0..N-1), so the
/// `tokenid == '?'` -> UNKNOWN override is applied exactly as in the per-row path - this contract
/// never hand-emits a verdict (forbidden; the gate lints for it): every verdict comes from the
/// battery.
///
/// Intake (env), set by `gate/scan-address.sh --batch`:
///   PROBIX_SCAN_BATCH_N        number of targets (uint)
///   PROBIX_SCAN_BATCH_CHAIN    common chain name (mainnet | arbitrum | bsc); default mainnet
///   PROBIX_SCAN_BLOCK          common fork block (pin for reproducibility)
///   PROBIX_SCAN_PERMIT2        canonical Permit2 override (optional)
///   per target i in [0, N):
///     PROBIX_SCAN_BATCH_<i>_KIND     erc20 | nft | permit2
///     PROBIX_SCAN_BATCH_<i>_TOKEN    token / collection address
///     PROBIX_SCAN_BATCH_<i>_OWNER    the account that granted the approval
///     PROBIX_SCAN_BATCH_<i>_SPENDER  the spender / operator the approval names
///     PROBIX_SCAN_BATCH_<i>_TOKENID  (nft, optional) a resolved held tokenId hint; absent = no hint
contract AddressModeBatchTest is ForkReplayBase {
    function test_batch() public {
        // Offline sweeps (`make gate`, no RPC and no batch env) must be a no-op - never a fork, an
        // assert, or a verdict - exactly like AddressModeScan when its env is absent.
        string memory blk = vm.envOr("PROBIX_SCAN_BLOCK", string(""));
        string memory nStr = vm.envOr("PROBIX_SCAN_BATCH_N", string(""));
        if (bytes(blk).length == 0 || bytes(nStr).length == 0) {
            emit log("PROBIX_SKIP address-mode batch: set PROBIX_SCAN_BATCH_* and run `scan-address.sh --batch`");
            return;
        }

        uint256 n = vm.envUint("PROBIX_SCAN_BATCH_N");
        if (n == 0) {
            emit log("PROBIX_SKIP address-mode batch: PROBIX_SCAN_BATCH_N == 0 (no targets)");
            return;
        }
        string memory chain = vm.envOr("PROBIX_SCAN_BATCH_CHAIN", string("mainnet"));
        uint256 blockNumber = vm.envUint("PROBIX_SCAN_BLOCK");

        // One fork for the whole batch (all discovered rows share this chain + block). A target that
        // named a different chain would need its own fork; the orchestrator guarantees a single chain
        // per batch, so this is safe and keeps the run to one fork.
        forkAt(chain, blockNumber);

        for (uint256 i; i < n; ++i) {
            _scanOne(i);
        }
    }

    /// @dev One discovered target: identical emission order to AddressModeScan (triage, incident
    ///      context, then the per-kind at-risk + battery). `fixtureId = address-mode-<kind>` matches
    ///      the per-row path exactly.
    function _scanOne(uint256 i) internal {
        string memory kind = vm.envString(_key(i, "KIND"));
        address spender = vm.envAddress(_key(i, "SPENDER"));

        // triage the named spender (state-independent reads on real state) BEFORE the battery.
        _emitTriage(spender);

        // #2 incident-context: educational static mapping of this approval TYPE to real incidents.
        string memory ctx = IncidentContext.forKind(kind);
        if (bytes(ctx).length != 0) emit log(string.concat("PROBIX_CONTEXT address-mode kind=", kind, ": ", ctx));

        bytes32 k = keccak256(bytes(kind));
        if (k == keccak256("erc20")) {
            _scanErc20(i);
        } else if (k == keccak256("nft")) {
            _scanNft(i);
        } else if (k == keccak256("permit2")) {
            _scanPermit2(i);
        } else {
            revert(string.concat("PROBIX_NOTRUN address-mode batch: unsupported kind '", kind, "' at index ", vm.toString(i)));
        }
    }

    function _scanErc20(uint256 i) internal {
        address token = vm.envAddress(_key(i, "TOKEN"));
        address owner = vm.envAddress(_key(i, "OWNER"));
        address spender = vm.envAddress(_key(i, "SPENDER"));

        uint256 bal = IERC20Min(token).balanceOf(owner);
        uint256 allowed = IERC20Min(token).allowance(owner, spender);
        _emitAtRisk("erc20", token, allowed < bal ? allowed : bal);

        IProbe[] memory ps = new IProbe[](1);
        ps[0] = new LiveAllowancePullProbe(token, spender);
        runBatteryWatched("address-mode-erc20", owner, ps, token);
    }

    function _scanNft(uint256 i) internal {
        address collection = vm.envAddress(_key(i, "TOKEN"));
        address owner = vm.envAddress(_key(i, "OWNER"));
        address operator = vm.envAddress(_key(i, "SPENDER"));
        uint256 tokenIdHint = vm.envOr(_key(i, "TOKENID"), type(uint256).max);
        bool hasHint = tokenIdHint != type(uint256).max;

        uint256 count;
        try IERC721Like(collection).balanceOf(owner) returns (uint256 c) {
            count = c;
        } catch {}
        _emitAtRisk("nft", collection, count);

        IProbe[] memory ps = new IProbe[](1);
        ps[0] = new LiveOperatorDrainProbe(collection, operator, hasHint ? tokenIdHint : 0, hasHint);
        runBatteryWatched("address-mode-nft", owner, ps, collection);
    }

    function _scanPermit2(uint256 i) internal {
        address token = vm.envAddress(_key(i, "TOKEN"));
        address owner = vm.envAddress(_key(i, "OWNER"));
        address spender = vm.envAddress(_key(i, "SPENDER"));
        address permit2 = vm.envOr("PROBIX_SCAN_PERMIT2", address(0x000000000022D473030F116dDEE9F6B43aC78BA3));

        uint256 bal = IERC20Min(token).balanceOf(owner);
        uint256 atRisk;
        try IPermit2AllowanceRead(permit2).allowance(owner, token, spender) returns (uint160 amt, uint48, uint48) {
            atRisk = uint256(amt) < bal ? uint256(amt) : bal;
        } catch {}
        _emitAtRisk("permit2", token, atRisk);

        IProbe[] memory ps = new IProbe[](1);
        ps[0] = new LivePermit2AllowanceProbe(permit2, token, spender);
        runBatteryWatched("address-mode-permit2", owner, ps, token);
    }

    /// @dev Classify the spender exposure and emit a PROBIX_TRIAGE line (pure local reads: no
    ///      network, no telemetry). Identical to AddressModeScan._emitTriage.
    function _emitTriage(address spender) internal {
        bytes32 implSlot = vm.load(spender, SpenderTriage.EIP1967_IMPL_SLOT);
        string memory class = SpenderTriage.classify(spender, implSlot);
        emit log(
            string.concat(
                "PROBIX_TRIAGE address-mode ", vm.toString(spender), " ", class, " impl=", vm.toString(implSlot)
            )
        );
        string memory inc = IncidentContext.forSpender(spender);
        if (bytes(inc).length != 0) {
            emit log(string.concat("PROBIX_CONTEXT address-mode spender=", vm.toString(spender), ": ", inc));
        }
    }

    /// @dev value-at-risk in base units (min(allowance,balance) for fungibles; token count for NFTs).
    ///      Identical to AddressModeScan._emitAtRisk, including the optional in-kit USD hook.
    function _emitAtRisk(string memory kind, address token, uint256 amountBaseUnits) internal {
        string memory line = string.concat(
            "PROBIX_AT_RISK address-mode kind=", kind, " token=", vm.toString(token), " amount=", vm.toString(amountBaseUnits)
        );
        uint256 price1e8 = vm.envOr("PROBIX_PRICE_USD_1E8", uint256(0));
        uint256 decimals = vm.envOr("PROBIX_TOKEN_DECIMALS", uint256(0));
        if (price1e8 != 0 && decimals != 0) {
            uint256 usd1e8 = (amountBaseUnits * price1e8) / (10 ** decimals);
            line = string.concat(line, " usd1e8=", vm.toString(usd1e8));
        }
        emit log(line);
    }

    /// @dev env key for target i: PROBIX_SCAN_BATCH_<i>_<suffix>.
    function _key(uint256 i, string memory suffix) internal pure returns (string memory) {
        return string.concat("PROBIX_SCAN_BATCH_", vm.toString(i), "_", suffix);
    }
}
