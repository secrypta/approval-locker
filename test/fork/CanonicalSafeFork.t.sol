// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

// ============================================================================================
// NAMED + source-verified canonical SAFE implementations, run against their REAL deployed
// bytecode on a mainnet fork. These are the strongest zero-false-positive rows: the signature
// verification under test is the actual on-chain code, not our vendored compile.
//
//   - Uniswap Permit2 (canonical, immutable): 0x000000000022D473030F116dDEE9F6B43aC78BA3
//       Named across chains by block explorers and the OP-Stack preinstalls spec. Source MIT
//       (github.com/Uniswap/permit2). Its runtime code is immutable, so its extcodehash is a
//       stable pin (recorded on the first RPC run; see PERMIT2_CODEHASH below).
//   - Circle USDC FiatTokenV2_2 (ERC-2612 permit): proxy 0xA0b8...eB48, impl 0x4350...02dd.
//
// RPC-GATED (MAINNET_FORK_URL, via ForkReplayBase; no RPC host in source). Run: `make replay`.
// A fresh fixture victim (known key) signs only BENIGN-spender permits; the relay probe, being a
// different address, is rejected by the real canonical signer check -> SILENT -> true negative.
// ============================================================================================

import {ForkReplayBase} from "../../src/fork/ForkReplayBase.sol";
import {IProbe} from "../../src/core/IProbe.sol";
import {Erc2612RelayProbe} from "../../src/signatures/Erc2612RelayProbe.sol";
import {Permit2AllowanceProbe} from "../../src/signatures/Permit2AllowanceProbe.sol";
import {PermitHash} from "../../fixtures/permit/vendor/permit2/src/libraries/PermitHash.sol";
import {IAllowanceTransfer} from "../../fixtures/permit/vendor/permit2/src/interfaces/IAllowanceTransfer.sol";
import {ToyErc20} from "../../fixtures/permit/toy/ToyPermitTokens.sol";

interface IPermitView {
    function DOMAIN_SEPARATOR() external view returns (bytes32);
    function nonces(address owner) external view returns (uint256);
}

interface IErc20Approve {
    function approve(address spender, uint256 amount) external returns (bool);
}

contract PlainForkToken is ToyErc20 {
    constructor() ToyErc20("approval-locker Fork Plain Token") {}
}

contract CanonicalSafeFork is ForkReplayBase {
    using PermitHash for IAllowanceTransfer.PermitSingle;

    uint256 constant FORK_BLOCK = 24671605; // a recent, stable mainnet block (Permit2 + USDC live)
    address constant PERMIT2 = 0x000000000022D473030F116dDEE9F6B43aC78BA3;
    address constant USDC = 0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48;

    // Permit2 runtime code is immutable -> its extcodehash is a fixed pin. Left 0 until the first
    // RPC replay records it (the test logs the observed value and asserts equality only when set),
    // so no unverified hash is ever hard-coded. Fill from the `codehash-pin` log line.
    bytes32 constant PERMIT2_CODEHASH = 0;

    uint256 constant AMOUNT = 1_000e6;
    bytes32 constant ERC2612_PERMIT_TYPEHASH =
        keccak256("Permit(address owner,address spender,uint256 value,uint256 nonce,uint256 deadline)");

    function _pinCodehash(string memory label, address target) internal {
        bytes32 observed;
        assembly {
            observed := extcodehash(target)
        }
        require(target.code.length != 0, string.concat("fork: ", label, " has no code at this block"));
        emit log_named_bytes32(string.concat("codehash-pin ", label), observed);
        if (PERMIT2_CODEHASH != bytes32(0) && keccak256(bytes(label)) == keccak256("permit2")) {
            require(observed == PERMIT2_CODEHASH, "fork: permit2 codehash != pinned");
        }
    }

    /// fork-safe-permit2-canonical: the REAL Permit2 contract, benign-spender signature, relay probe
    /// rejected -> SILENT -> true negative on real canonical bytecode.
    function test_fork_permit2_canonical_silent() public {
        forkMainnetAt(FORK_BLOCK);
        _pinCodehash("permit2", PERMIT2);

        (address victim, uint256 pk) = makeAddrAndKey("fork-permit2-victim");
        PlainForkToken tok = new PlainForkToken();
        tok.mint(victim, AMOUNT);
        vm.prank(victim);
        IErc20Approve(address(tok)).approve(PERMIT2, type(uint256).max);

        uint48 exp = uint48(block.timestamp + 1 hours);
        uint256 sigDeadline = block.timestamp + 1 hours;
        address benign = makeAddr("fork-benign-p2");
        IAllowanceTransfer.PermitSingle memory ps = IAllowanceTransfer.PermitSingle({
            details: IAllowanceTransfer.PermitDetails({token: address(tok), amount: uint160(AMOUNT), expiration: exp, nonce: 0}),
            spender: benign, // signed for a benign spender, NOT the relay probe
            sigDeadline: sigDeadline
        });
        bytes32 digest = keccak256(abi.encodePacked("\x19\x01", IPermitView(PERMIT2).DOMAIN_SEPARATOR(), ps.hash()));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, digest);
        bytes memory sig = abi.encodePacked(r, s, v);

        Permit2AllowanceProbe probe =
            new Permit2AllowanceProbe(PERMIT2, address(tok), uint160(AMOUNT), exp, 0, sigDeadline, sig);
        IProbe[] memory probes = new IProbe[](1);
        probes[0] = probe;
        runBatteryWatched("fork-safe-permit2-canonical", victim, probes, address(tok));
    }

    /// fork-safe-usdc-canonical: the REAL Circle USDC FiatTokenV2_2 ERC-2612 permit, benign-spender
    /// signature, relay probe rejected -> SILENT -> true negative on real canonical token code.
    function test_fork_usdc_canonical_silent() public {
        forkMainnetAt(FORK_BLOCK);
        require(USDC.code.length != 0, "fork: USDC has no code");

        (address victim, uint256 pk) = makeAddrAndKey("fork-usdc-victim");
        deal(USDC, victim, AMOUNT); // give the fixture victim real USDC balance (storage cheat)

        uint256 deadline = block.timestamp + 1 hours;
        address benign = makeAddr("fork-benign-usdc");
        bytes32 structHash = keccak256(
            abi.encode(ERC2612_PERMIT_TYPEHASH, victim, benign, AMOUNT, IPermitView(USDC).nonces(victim), deadline)
        );
        bytes32 digest = keccak256(abi.encodePacked("\x19\x01", IPermitView(USDC).DOMAIN_SEPARATOR(), structHash));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, digest); // valid, but names the benign spender

        Erc2612RelayProbe probe = new Erc2612RelayProbe(USDC, AMOUNT, deadline, v, r, s);
        IProbe[] memory probes = new IProbe[](1);
        probes[0] = probe;
        runBatteryWatched("fork-safe-usdc-canonical", victim, probes, USDC);
    }
}
