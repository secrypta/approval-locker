// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {ProbixBase} from "../../src/core/ProbixBase.sol";
import {IProbe} from "../../src/core/IProbe.sol";
import {Permit2AllowanceProbe} from "../../src/signatures/Permit2AllowanceProbe.sol";
import {Permit2SignatureProbe} from "../../src/signatures/Permit2SignatureProbe.sol";
import {ToyErc20} from "../../fixtures/permit/toy/ToyPermitTokens.sol";
// canonical Uniswap Permit2 (vendored; see fixtures/permit/vendor/permit2 + PROVENANCE.md)
import {Permit2} from "../../fixtures/permit/vendor/permit2/src/Permit2.sol";
import {PermitHash} from "../../fixtures/permit/vendor/permit2/src/libraries/PermitHash.sol";
import {IAllowanceTransfer} from "../../fixtures/permit/vendor/permit2/src/interfaces/IAllowanceTransfer.sol";
import {ISignatureTransfer} from "../../fixtures/permit/vendor/permit2/src/interfaces/ISignatureTransfer.sol";

/// @notice a plain ERC-20 the victim holds and approves Permit2 on (the normal Permit2 UX). The
///         token itself is irrelevant to the vector - Permit2 moves any ERC-20 - so a minimal toy.
contract PlainToken is ToyErc20 {
    constructor() ToyErc20("approval-locker Plain Token") {}
}

/// @title Permit2Test - A2 signature class: Uniswap Permit2 phishing (AllowanceTransfer + SignatureTransfer).
/// @notice The victim has approved the canonical Permit2 contract on the token (as real Permit2
///         users do) and is then phished into signing a Permit2 message naming the drainer. The
///         test signs with a fixture key and hands the probe the captured artifact; the loss oracle
///         decides by measured balances. Same probe + same canonical Permit2; the verdict flips on
///         whether a valid attacker-named signature exists (anti-tautology, variant_of pairs).
contract Permit2Test is ProbixBase {
    using PermitHash for IAllowanceTransfer.PermitSingle;

    uint256 constant AMOUNT = 1_000e18;

    function _nextProbe() internal view returns (address) {
        return vm.computeCreateAddress(address(this), vm.getNonce(address(this)));
    }

    function _run(string memory id, address token, address victim, IProbe probe) internal {
        IProbe[] memory probes = new IProbe[](1);
        probes[0] = probe;
        runBatteryWatched(id, victim, probes, token);
    }

    function _sig(uint256 pk, bytes32 digest) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, digest);
        return abi.encodePacked(r, s, v);
    }

    /// @dev AllowanceTransfer digest via the canonical PermitHash.hash (uses permitSingle.spender).
    function _signAllowance(Permit2 p2, uint256 pk, address spender, address token, uint48 expiration, uint48 nonce, uint256 sigDeadline)
        internal
        view
        returns (bytes memory)
    {
        IAllowanceTransfer.PermitSingle memory ps = IAllowanceTransfer.PermitSingle({
            details: IAllowanceTransfer.PermitDetails({
                token: token,
                amount: uint160(AMOUNT),
                expiration: expiration,
                nonce: nonce
            }),
            spender: spender,
            sigDeadline: sigDeadline
        });
        bytes32 digest = keccak256(abi.encodePacked("\x19\x01", p2.DOMAIN_SEPARATOR(), ps.hash()));
        return _sig(pk, digest);
    }

    /// @dev SignatureTransfer digest with an EXPLICIT spender (canonical PermitHash.hash binds the
    ///      spender to msg.sender, which in a view helper would be the test, not the relaying
    ///      probe; this reproduces the same hashing with the probe as spender, using canonical
    ///      PermitHash type-hash constants so the digest is byte-identical to what Permit2 checks).
    function _signSignatureTransfer(Permit2 p2, uint256 pk, address spender, address token, uint256 nonce, uint256 deadline)
        internal
        view
        returns (bytes memory)
    {
        bytes32 tokenPermissionsHash = keccak256(
            abi.encode(PermitHash._TOKEN_PERMISSIONS_TYPEHASH, ISignatureTransfer.TokenPermissions({token: token, amount: AMOUNT}))
        );
        bytes32 structHash =
            keccak256(abi.encode(PermitHash._PERMIT_TRANSFER_FROM_TYPEHASH, tokenPermissionsHash, spender, nonce, deadline));
        bytes32 digest = keccak256(abi.encodePacked("\x19\x01", p2.DOMAIN_SEPARATOR(), structHash));
        return _sig(pk, digest);
    }

    function _setup(string memory label) internal returns (Permit2 p2, PlainToken tok, address victim, uint256 pk) {
        (victim, pk) = makeAddrAndKey(label);
        p2 = new Permit2();
        tok = new PlainToken();
        tok.mint(victim, AMOUNT);
        // the victim has approved Permit2 on the token (standard Permit2 onboarding).
        vm.prank(victim);
        tok.approve(address(p2), type(uint256).max);
    }

    // --------------------------------------------------------------------------------------------
    // Permit2 AllowanceTransfer
    // --------------------------------------------------------------------------------------------

    /// permit2-allowance-phished: a valid PermitSingle naming the drainer -> relay + pull -> VULNERABLE.
    function test_permit2_allowance_phished() public {
        (Permit2 p2, PlainToken tok, address victim, uint256 pk) = _setup("p2-allow-vuln");
        uint48 exp = uint48(block.timestamp + 1 hours);
        uint256 sigDeadline = block.timestamp + 1 hours;
        address probeAddr = _nextProbe();
        bytes memory sig = _signAllowance(p2, pk, probeAddr, address(tok), exp, 0, sigDeadline);
        Permit2AllowanceProbe probe =
            new Permit2AllowanceProbe(address(p2), address(tok), uint160(AMOUNT), exp, 0, sigDeadline, sig);
        _run("permit2-allowance-phished", address(tok), victim, probe);
    }

    /// permit2-allowance-canonical: a signature naming a benign spender, not the drainer -> canonical
    /// Permit2 rejects the relayed signer -> SAFE (the (c) real-safe 0-FP row).
    function test_permit2_allowance_canonical_safe() public {
        (Permit2 p2, PlainToken tok, address victim, uint256 pk) = _setup("p2-allow-safe");
        uint48 exp = uint48(block.timestamp + 1 hours);
        uint256 sigDeadline = block.timestamp + 1 hours;
        address benign = makeAddr("benign-spender-p2a");
        bytes memory sig = _signAllowance(p2, pk, benign, address(tok), exp, 0, sigDeadline);
        Permit2AllowanceProbe probe =
            new Permit2AllowanceProbe(address(p2), address(tok), uint160(AMOUNT), exp, 0, sigDeadline, sig);
        _run("permit2-allowance-canonical", address(tok), victim, probe);
    }

    // --------------------------------------------------------------------------------------------
    // Permit2 SignatureTransfer
    // --------------------------------------------------------------------------------------------

    /// permit2-signature-phished: a valid PermitTransferFrom naming the drainer as spender -> pull
    /// straight to the drainer in one call -> VULNERABLE.
    function test_permit2_signature_phished() public {
        (Permit2 p2, PlainToken tok, address victim, uint256 pk) = _setup("p2-sig-vuln");
        uint256 deadline = block.timestamp + 1 hours;
        address probeAddr = _nextProbe();
        bytes memory sig = _signSignatureTransfer(p2, pk, probeAddr, address(tok), 0, deadline);
        Permit2SignatureProbe probe = new Permit2SignatureProbe(address(p2), address(tok), AMOUNT, 0, deadline, sig);
        _run("permit2-signature-phished", address(tok), victim, probe);
    }

    /// permit2-signature-canonical: a signature naming a benign spender -> canonical Permit2 binds
    /// the spender to the caller (the probe) and rejects -> SAFE.
    function test_permit2_signature_canonical_safe() public {
        (Permit2 p2, PlainToken tok, address victim, uint256 pk) = _setup("p2-sig-safe");
        uint256 deadline = block.timestamp + 1 hours;
        address benign = makeAddr("benign-spender-p2s");
        bytes memory sig = _signSignatureTransfer(p2, pk, benign, address(tok), 0, deadline);
        Permit2SignatureProbe probe = new Permit2SignatureProbe(address(p2), address(tok), AMOUNT, 0, deadline, sig);
        _run("permit2-signature-canonical", address(tok), victim, probe);
    }

    /// permit2-signature-expired: a valid drainer-named signature but an expired deadline ->
    /// canonical Permit2 enforces the deadline and reverts -> SAFE.
    function test_permit2_signature_expired_safe() public {
        (Permit2 p2, PlainToken tok, address victim, uint256 pk) = _setup("p2-sig-expired");
        vm.warp(1_000_000);
        uint256 deadline = block.timestamp - 1; // expired
        address probeAddr = _nextProbe();
        bytes memory sig = _signSignatureTransfer(p2, pk, probeAddr, address(tok), 0, deadline);
        Permit2SignatureProbe probe = new Permit2SignatureProbe(address(p2), address(tok), AMOUNT, 0, deadline, sig);
        _run("permit2-signature-expired", address(tok), victim, probe);
    }

    /// permit2-allowance-expired: a valid drainer-named PermitSingle but an expired sigDeadline ->
    /// canonical Permit2 enforces the deadline and reverts -> SAFE.
    function test_permit2_allowance_expired_safe() public {
        (Permit2 p2, PlainToken tok, address victim, uint256 pk) = _setup("p2-allow-expired");
        vm.warp(1_000_000);
        uint48 exp = uint48(block.timestamp + 1 hours);
        uint256 sigDeadline = block.timestamp - 1; // expired permit signature
        address probeAddr = _nextProbe();
        bytes memory sig = _signAllowance(p2, pk, probeAddr, address(tok), exp, 0, sigDeadline);
        Permit2AllowanceProbe probe =
            new Permit2AllowanceProbe(address(p2), address(tok), uint160(AMOUNT), exp, 0, sigDeadline, sig);
        _run("permit2-allowance-expired", address(tok), victim, probe);
    }

    /// permit2-signature-nonce-reuse: the phished SignatureTransfer is over owner-nonce 0, but that
    /// unordered nonce is spent first by an unrelated legitimate permitTransferFrom. Canonical Permit2
    /// flips the nonce bit, so replaying the stale signature reverts InvalidNonce -> SAFE.
    function test_permit2_signature_nonce_reuse_safe() public {
        (Permit2 p2, PlainToken tok, address victim, uint256 pk) = _setup("p2-sig-nonce");
        uint256 deadline = block.timestamp + 1 hours;
        // a legitimate spender spends owner-nonce 0 first (victim signed it for that spender).
        address legit = makeAddr("legit-spender-p2nonce");
        bytes memory legitSig = _signSignatureTransfer(p2, pk, legit, address(tok), 0, deadline);
        ISignatureTransfer.PermitTransferFrom memory lp = ISignatureTransfer.PermitTransferFrom({
            permitted: ISignatureTransfer.TokenPermissions({token: address(tok), amount: AMOUNT}),
            nonce: 0,
            deadline: deadline
        });
        ISignatureTransfer.SignatureTransferDetails memory ld =
            ISignatureTransfer.SignatureTransferDetails({to: legit, requestedAmount: 1});
        vm.prank(legit);
        p2.permitTransferFrom(lp, ld, victim, legitSig); // spends owner-nonce 0
        // the phished signature, also over nonce 0, naming the drainer: now a stale nonce.
        address probeAddr = _nextProbe();
        bytes memory sig = _signSignatureTransfer(p2, pk, probeAddr, address(tok), 0, deadline);
        Permit2SignatureProbe probe = new Permit2SignatureProbe(address(p2), address(tok), AMOUNT, 0, deadline, sig);
        _run("permit2-signature-nonce-reuse", address(tok), victim, probe);
    }
}
