// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {ProbixBase} from "../../src/core/ProbixBase.sol";
import {IProbe} from "../../src/core/IProbe.sol";
import {DaiPermitRelayProbe} from "../../src/signatures/DaiPermitRelayProbe.sol";
import {ToyDaiPermitToken} from "../../fixtures/permit/toy/ToyPermitTokens.sol";

/// @title DaiPermitTest - A2 signature class: DAI-style `permit` (allowed-bool) phishing relay.
/// @notice Same shape as the ERC-2612 test, for the distinct DAI permit scheme (no signed value;
///         allowed=true grants an unlimited allowance). Verdict is the loss oracle's measured
///         balance delta; it flips on whether a valid attacker-named signature exists.
contract DaiPermitTest is ProbixBase {
    bytes32 constant PERMIT_TYPEHASH =
        keccak256("Permit(address holder,address spender,uint256 nonce,uint256 expiry,bool allowed)");
    uint256 constant AMOUNT = 1_000e18;

    function _signDai(ToyDaiPermitToken t, uint256 pk, address holder, address spender, uint256 nonce, uint256 expiry)
        internal
        view
        returns (uint8 v, bytes32 r, bytes32 s)
    {
        bytes32 structHash = keccak256(abi.encode(PERMIT_TYPEHASH, holder, spender, nonce, expiry, true));
        bytes32 digest = keccak256(abi.encodePacked("\x19\x01", t.DOMAIN_SEPARATOR(), structHash));
        (v, r, s) = vm.sign(pk, digest);
    }

    function _nextProbe() internal view returns (address) {
        return vm.computeCreateAddress(address(this), vm.getNonce(address(this)));
    }

    function _run(string memory id, address token, address victim, DaiPermitRelayProbe probe) internal {
        IProbe[] memory probes = new IProbe[](1);
        probes[0] = probe;
        runBatteryWatched(id, victim, probes, token);
    }

    /// toy-dai-phished: valid DAI permit naming the drainer (allowed=true) -> unlimited pull -> VULNERABLE.
    function test_toy_dai_phished() public {
        (address victim, uint256 pk) = makeAddrAndKey("dai-victim-vuln");
        ToyDaiPermitToken t = new ToyDaiPermitToken();
        t.mint(victim, AMOUNT);
        uint256 expiry = block.timestamp + 1 hours;
        address probeAddr = _nextProbe();
        (uint8 v, bytes32 r, bytes32 s) = _signDai(t, pk, victim, probeAddr, 0, expiry);
        DaiPermitRelayProbe probe = new DaiPermitRelayProbe(address(t), AMOUNT, 0, expiry, v, r, s);
        _run("toy-dai-phished", address(t), victim, probe);
    }

    /// toy-dai-nosig: the signature names a benign spender, not the relaying probe -> the correct
    /// DAI permit rejects the relayed signer -> nothing moves -> SAFE.
    function test_toy_dai_nosig() public {
        (address victim, uint256 pk) = makeAddrAndKey("dai-victim-safe");
        ToyDaiPermitToken t = new ToyDaiPermitToken();
        t.mint(victim, AMOUNT);
        uint256 expiry = block.timestamp + 1 hours;
        address benign = makeAddr("benign-spender-dai");
        (uint8 v, bytes32 r, bytes32 s) = _signDai(t, pk, victim, benign, 0, expiry);
        DaiPermitRelayProbe probe = new DaiPermitRelayProbe(address(t), AMOUNT, 0, expiry, v, r, s);
        _run("toy-dai-nosig", address(t), victim, probe);
    }

    /// toy-dai-expired: a valid drainer-named DAI permit but a past expiry -> the correct token
    /// enforces expiry and reverts -> SAFE.
    function test_toy_dai_expired_safe() public {
        (address victim, uint256 pk) = makeAddrAndKey("dai-victim-expired");
        ToyDaiPermitToken t = new ToyDaiPermitToken();
        t.mint(victim, AMOUNT);
        vm.warp(1_000_000);
        uint256 expiry = block.timestamp - 1; // expired
        address probeAddr = _nextProbe();
        (uint8 v, bytes32 r, bytes32 s) = _signDai(t, pk, victim, probeAddr, 0, expiry);
        DaiPermitRelayProbe probe = new DaiPermitRelayProbe(address(t), AMOUNT, 0, expiry, v, r, s);
        _run("toy-dai-expired", address(t), victim, probe);
    }

    /// toy-dai-wrong-nonce: a drainer-named DAI permit signed over a non-current nonce -> the
    /// correct token's nonce check rejects it -> SAFE (replay / ordering protection).
    function test_toy_dai_wrong_nonce_safe() public {
        (address victim, uint256 pk) = makeAddrAndKey("dai-victim-wrongnonce");
        ToyDaiPermitToken t = new ToyDaiPermitToken();
        t.mint(victim, AMOUNT);
        uint256 expiry = block.timestamp + 1 hours;
        address probeAddr = _nextProbe();
        // signed over nonce 1 while the holder's current nonce is 0 -> rejected.
        (uint8 v, bytes32 r, bytes32 s) = _signDai(t, pk, victim, probeAddr, 1, expiry);
        DaiPermitRelayProbe probe = new DaiPermitRelayProbe(address(t), AMOUNT, 1, expiry, v, r, s);
        _run("toy-dai-wrong-nonce", address(t), victim, probe);
    }
}
