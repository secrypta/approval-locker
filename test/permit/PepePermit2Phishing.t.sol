// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {ProbixBase} from "../../src/core/ProbixBase.sol";
import {IProbe} from "../../src/core/IProbe.sol";
import {Permit2AllowanceProbe} from "../../src/signatures/Permit2AllowanceProbe.sol";
import {ToyErc20} from "../../fixtures/permit/toy/ToyPermitTokens.sol";
// canonical Uniswap Permit2 (vendored unchanged; see fixtures/permit/vendor/permit2 + PROVENANCE.md)
import {Permit2} from "../../fixtures/permit/vendor/permit2/src/Permit2.sol";
import {PermitHash} from "../../fixtures/permit/vendor/permit2/src/libraries/PermitHash.sol";
import {IAllowanceTransfer} from "../../fixtures/permit/vendor/permit2/src/interfaces/IAllowanceTransfer.sol";

/// @notice A minimal ERC-20 standing in for the PEPE-class asset the victim held (18 decimals, like
///         real PEPE). The token is incidental: Permit2 moves any ERC-20, and the incident bundled
///         PEPE, MSTR and APU under one signature. The vector lives entirely in the Permit2 flow.
contract PepeLikeToken is ToyErc20 {
    constructor() ToyErc20("approval-locker PEPE-class Token") {}
}

/// @title PepePermit2PhishingTest - A2 signature class, NAMED real incident (clean-room).
/// @notice Clean-room, minimised OFFLINE reproduction of the mechanism of the 2024-10-13 PEPE
///         holder Permit2-phishing drain (~$1.39M in PEPE/MSTR/APU; sources ScamSniffer + Decrypt).
///         See fixtures/permit/PEPE-PERMIT2-PROVENANCE.md.
///
///         Grounding (per the repo's prove-before-claim rule): the allowance-abuse class is
///         RESPONSIBLE for this documented incident; this fixture reproduces that mechanism
///         clean-room on the UNMODIFIED canonical Uniswap Permit2. It is NOT a fork-replay and does
///         NOT claim the on-chain transactions were "caught" - no tx hash, victim or amount from
///         the incident is hard-coded (public reporting does not disclose them; see provenance).
///
///         Mechanism reproduced exactly: a victim who has already approved the canonical Permit2
///         on the token (the normal Permit2 UX) signs - off-chain, unknowingly - a Permit2
///         `PermitSingle` naming the drainer as `spender` with the default unrestricted amount. The
///         drainer relays `permit(owner, permitSingle, sig)` and then sweeps with
///         `transferFrom(owner, drainer, amount, token)` - the "Permit + Transfer From" pair Decrypt
///         describes. The test plays the phished victim (signs with a fixture key) and hands the
///         generic probe the captured artifact; the loss oracle decides VULNERABLE from measured
///         balance deltas. The byte-identical safe twin on the same probe + same canonical Permit2
///         is `permit2-allowance-canonical` (a benign-spender signature -> SILENT, 0 FP).
contract PepePermit2PhishingTest is ProbixBase {
    using PermitHash for IAllowanceTransfer.PermitSingle;

    // Representative holding. NOT the incident's real PEPE amount (per-token figures are not in the
    // public reporting -> class-level, deliberately not fabricated; see provenance).
    uint256 constant AMOUNT = 1_000_000e18;

    function _nextProbe() internal view returns (address) {
        return vm.computeCreateAddress(address(this), vm.getNonce(address(this)));
    }

    function _sig(uint256 pk, bytes32 digest) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, digest);
        return abi.encodePacked(r, s, v);
    }

    /// @dev canonical AllowanceTransfer digest (PermitHash.hash binds the signed `spender`).
    function _signAllowance(
        Permit2 p2,
        uint256 pk,
        address spender,
        address token,
        uint48 expiration,
        uint48 nonce,
        uint256 sigDeadline
    ) internal view returns (bytes memory) {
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

    /// permit2-incident-pepe-phishing: the phished PEPE holder signs a Permit2 PermitSingle naming
    /// the drainer; the drainer relays + sweeps -> VULNERABLE (the named real-incident clean-room row).
    function test_permit2_incident_pepe_phishing() public {
        (address victim, uint256 pk) = makeAddrAndKey("pepe-permit2-victim");
        Permit2 p2 = new Permit2();
        PepeLikeToken tok = new PepeLikeToken();
        tok.mint(victim, AMOUNT);
        // the victim had approved the canonical Permit2 on the token (standard Permit2 onboarding).
        vm.prank(victim);
        tok.approve(address(p2), type(uint256).max);

        uint48 exp = uint48(block.timestamp + 1 hours);
        uint256 sigDeadline = block.timestamp + 1 hours;
        address probeAddr = _nextProbe();
        bytes memory sig = _signAllowance(p2, pk, probeAddr, address(tok), exp, 0, sigDeadline);
        Permit2AllowanceProbe probe =
            new Permit2AllowanceProbe(address(p2), address(tok), uint160(AMOUNT), exp, 0, sigDeadline, sig);

        IProbe[] memory probes = new IProbe[](1);
        probes[0] = probe;
        runBatteryWatched("permit2-incident-pepe-phishing", victim, probes, address(tok));
    }
}
