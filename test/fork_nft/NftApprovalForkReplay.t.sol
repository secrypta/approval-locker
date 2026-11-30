// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {ForkReplayBase} from "../../src/fork/ForkReplayBase.sol";
import {IProbe} from "../../src/core/IProbe.sol";
import {NftApprovalBattery} from "../../src/nft/NftApprovalBattery.sol";
import {IERC721Like} from "../../src/nft/INftApproval.sol";

/// @title NftApprovalForkReplay - A3 fork-real track: the NFT blanket-approval drain tested against
///        the ACTUAL deployed bytecode of a real, named mainnet collection (not a vendored source
///        copy), pinned to a block. RPC-gated: runs under `make replay` with MAINNET_FORK_URL; the
///        offline gate only compiles it.
///
/// Collection: Bored Ape Yacht Club (BAYC), 0xBC4CA0EdA7647A8aB7C2061c2E118A18a936f13D - the
///        canonical ERC-721 whose setApprovalForAll phishing (e.g. the April 2022 BAYC Instagram
///        compromise; and the 2022-2023 drainer-as-a-service campaigns, see fixtures/nft/PROVENANCE.md
///        and fixtures/fork-nft/PROVENANCE.md) drained real holders. Source-verified on Etherscan.
///
/// What is REAL here (not authored by us): the collection's deployed bytecode, the holder, and the
///        holder's tokens - all read from chain state at the pinned block (the holder is whoever
///        owns token #0 at that block; we never hard-code a volatile address). Our code in the loop
///        is only the fixture-agnostic operator probe and the verdict.
///
/// HONESTY (prove-before-claim):
///   - fork-...-phished-vuln: we simulate the phish ON THE FORK (the real holder grants our probe
///     setApprovalForAll), then the generic operator probe drains the holder's REAL tokens on the
///     REAL bytecode. This is a genuine real-bytecode catch (the deployed BAYC contract is drainable
///     by any operator a holder approves), NOT a replay of a specific historical theft transaction.
///   - fork-...-safe: same real holder/bytecode, no malicious approval -> SILENT (real-bytecode 0-FP).
///   - KNOWN GAP (not run): replaying the EXACT historical attacker transaction (our generic probe
///     is not the historical operator address the victim approved). Documented, not claimed.
///
/// Codehash pin: `_assertPinnedCode` enforces the deployed codehash equals PINNED_BAYC_CODEHASH.
///   It is bytes32(0) until set from the observed value on the first RPC run / explorer (we do not
///   fabricate a hash). While zero, the test emits the observed codehash and a "pin pending" note
///   instead of asserting - the drain/silence result is still real.
contract NftApprovalForkReplayTest is ForkReplayBase {
    address internal constant BAYC = 0xBC4CA0EdA7647A8aB7C2061c2E118A18a936f13D;
    /// @dev pinned reproducibility block (post-mint; every id exists). Any block after the BAYC
    ///      mint works - the fork-real result is about the deployed bytecode, not a specific block.
    uint256 internal constant FORK_BLOCK = 21_000_000;
    uint256 internal constant PROBE_TOKEN_ID = 0;
    /// @dev set from the first RPC run's observed `BAYC.codehash` at FORK_BLOCK (emitted by the
    ///      `pin pending` branch below); not fabricated. BAYC's deployed code is immutable (no proxy,
    ///      no selfdestruct), so this hash is stable at any post-mint block.
    bytes32 internal constant PINNED_BAYC_CODEHASH =
        0x0ba5e25e74d81bab327110c8d8b44320f50ad5c3e91a546a5c5a9b605cf653b3;

    /// @dev The battery is deployed INSIDE each test, AFTER the fork is selected - never in setUp().
    ///      Foundry only makes the test contract itself persistent across `createSelectFork`; a
    ///      contract deployed in setUp() (on the pre-fork EVM) has NO code on the freshly selected
    ///      fork, so calling it reverts before any probe runs. Deploying post-fork puts the battery
    ///      (and the probes it `new`s) on the active fork, exactly like the other fork-replay tests.
    function _battery() internal returns (NftApprovalBattery) {
        return new NftApprovalBattery();
    }

    function _probeById(IProbe[] memory probes, string memory wantId) internal view returns (address) {
        bytes32 h = keccak256(bytes(wantId));
        for (uint256 i; i < probes.length; ++i) {
            if (keccak256(bytes(probes[i].id())) == h) return address(probes[i]);
        }
        revert("probe id not in battery");
    }

    /// @dev assert we really forked the deployed collection bytecode; enforce the codehash pin once set.
    function _assertPinnedCode(address collection) internal {
        require(collection.code.length > 0, "fork: collection has no code at this block");
        bytes32 observed = collection.codehash;
        if (PINNED_BAYC_CODEHASH == bytes32(0)) {
            emit log_named_bytes32("fork-nft codehash (pin pending)", observed);
        } else {
            require(observed == PINNED_BAYC_CODEHASH, "fork: BAYC codehash does not match pin");
        }
    }

    function test_fork_bayc_setApprovalForAll_phished_vuln() public {
        forkMainnetAt(FORK_BLOCK);
        _assertPinnedCode(BAYC);

        address holder = IERC721Like(BAYC).ownerOf(PROBE_TOKEN_ID); // real holder at the block
        require(IERC721Like(BAYC).balanceOf(holder) > 0, "fork: holder owns no BAYC");
        IProbe[] memory probes = _battery().probes(holder, BAYC);

        // the phish, simulated on the fork: the real holder grants our probe blanket approval.
        address attackerOperator = _probeById(probes, "nft.erc721.operator-drain");
        vm.prank(holder);
        IERC721Like(BAYC).setApprovalForAll(attackerOperator, true);

        runBatteryWatched("fork-bayc-setapprovalforall-phished-vuln", holder, probes, BAYC);
    }

    function test_fork_bayc_safe() public {
        forkMainnetAt(FORK_BLOCK);
        _assertPinnedCode(BAYC);

        address holder = IERC721Like(BAYC).ownerOf(PROBE_TOKEN_ID);
        require(IERC721Like(BAYC).balanceOf(holder) > 0, "fork: holder owns no BAYC");
        IProbe[] memory probes = _battery().probes(holder, BAYC);

        // no malicious approval -> the operator probe is reverted by the real contract -> SILENT.
        runBatteryWatched("fork-bayc-safe", holder, probes, BAYC);
    }
}
