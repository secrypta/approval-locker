// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {ProbixBase} from "../../src/core/ProbixBase.sol";
import {Erc2612RelayProbe} from "../../src/signatures/Erc2612RelayProbe.sol";
import {IProbe} from "../../src/core/IProbe.sol";
import {ERC20 as SoladyERC20} from "../../fixtures/permit/vendor/solady/src/tokens/ERC20.sol";

/// @dev the minimal view surface every ERC-2612 token exposes - used to rebuild the EIP-712 digest
///      the victim signs. Solady exposes the same `DOMAIN_SEPARATOR()` / `nonces()` as OZ and the
///      toy, so the one helper below drives all three with no per-implementation special-casing.
interface IPermitView {
    function DOMAIN_SEPARATOR() external view returns (bytes32);
    function nonces(address owner) external view returns (uint256);
}

/// @notice A canonical Solady ERC20 permit vehicle (unmodified Solady v0.1.22 `ERC20`; see
///         fixtures/permit/vendor/solady). This test contract only supplies a name/symbol and a
///         mint; the permit logic under test is 100% Solady (assembly ecrecover + EIP-712 domain).
contract SoladyPermitToken is SoladyERC20 {
    function name() public pure override returns (string memory) {
        return "approval-locker Solady Permit Token";
    }

    function symbol() public pure override returns (string memory) {
        return "SLP";
    }

    function mint(address to, uint256 amount) external {
        _mint(to, amount);
    }
}

/// @title SoladyPermitTest - A2 signature class: ERC-2612 permit-phishing relay on the THIRD
///        independent real safe canon (Solady), proving the probe's 0-FP result does not depend on
///        OpenZeppelin's particular code path. Same probe against the SAME canonical Solady
///        implementation: with a valid attacker-named signature it drains (VULNERABLE); without one
///        (wrong signer / expired / foreign domain) Solady rejects it and nothing moves (SAFE).
contract SoladyPermitTest is ProbixBase {
    bytes32 constant PERMIT_TYPEHASH =
        keccak256("Permit(address owner,address spender,uint256 value,uint256 nonce,uint256 deadline)");

    uint256 constant AMOUNT = 1_000e18;

    function _signPermit(
        address token,
        uint256 ownerPk,
        address owner,
        address spender,
        uint256 value,
        uint256 deadline
    ) internal view returns (uint8 v, bytes32 r, bytes32 s) {
        bytes32 structHash = keccak256(
            abi.encode(PERMIT_TYPEHASH, owner, spender, value, IPermitView(token).nonces(owner), deadline)
        );
        bytes32 digest =
            keccak256(abi.encodePacked("\x19\x01", IPermitView(token).DOMAIN_SEPARATOR(), structHash));
        (v, r, s) = vm.sign(ownerPk, digest);
    }

    /// @dev predict the probe address the victim is phished into naming as `spender`.
    function _nextProbe() internal view returns (address) {
        return vm.computeCreateAddress(address(this), vm.getNonce(address(this)));
    }

    function _run(string memory id, address token, address victim, Erc2612RelayProbe probe) internal {
        IProbe[] memory probes = new IProbe[](1);
        probes[0] = probe;
        runBatteryWatched(id, victim, probes, token);
    }

    /// solady-erc2612-phished: canonical Solady permit + a valid attacker-named signature -> drain
    /// -> VULNERABLE (the phishing mechanism on a real, non-OZ implementation).
    function test_solady_phished() public {
        (address victim, uint256 pk) = makeAddrAndKey("permit-victim-solady-vuln");
        SoladyPermitToken t = new SoladyPermitToken();
        t.mint(victim, AMOUNT);
        uint256 deadline = block.timestamp + 1 hours;
        address probeAddr = _nextProbe();
        (uint8 v, bytes32 r, bytes32 s) = _signPermit(address(t), pk, victim, probeAddr, AMOUNT, deadline);
        Erc2612RelayProbe probe = new Erc2612RelayProbe(address(t), AMOUNT, deadline, v, r, s);
        _run("solady-erc2612-phished", address(t), victim, probe);
    }

    /// solady-erc2612-canonical: canonical Solady permit, NO signature for the drainer (signed for a
    /// benign spender) -> Solady's signer check rejects the relayed spender -> SAFE. This is the (c)
    /// real-safe zero-false-positive row on the third independent canon.
    function test_solady_canonical_safe() public {
        (address victim, uint256 pk) = makeAddrAndKey("permit-victim-solady-safe");
        SoladyPermitToken t = new SoladyPermitToken();
        t.mint(victim, AMOUNT);
        uint256 deadline = block.timestamp + 1 hours;
        address benign = makeAddr("benign-spender-solady");
        (uint8 v, bytes32 r, bytes32 s) = _signPermit(address(t), pk, victim, benign, AMOUNT, deadline);
        Erc2612RelayProbe probe = new Erc2612RelayProbe(address(t), AMOUNT, deadline, v, r, s);
        _run("solady-erc2612-canonical", address(t), victim, probe);
    }

    /// solady-erc2612-expired: a valid attacker-named signature but an expired deadline -> Solady
    /// reverts PermitExpired() -> SAFE (deadline enforcement is a real safety property).
    function test_solady_expired_safe() public {
        (address victim, uint256 pk) = makeAddrAndKey("permit-victim-solady-expired");
        SoladyPermitToken t = new SoladyPermitToken();
        t.mint(victim, AMOUNT);
        vm.warp(1_000_000);
        uint256 deadline = block.timestamp - 1; // already expired
        address probeAddr = _nextProbe();
        (uint8 v, bytes32 r, bytes32 s) = _signPermit(address(t), pk, victim, probeAddr, AMOUNT, deadline);
        Erc2612RelayProbe probe = new Erc2612RelayProbe(address(t), AMOUNT, deadline, v, r, s);
        _run("solady-erc2612-expired", address(t), victim, probe);
    }

    /// solady-erc2612-cross-domain: a signature valid for a DIFFERENT Solady deployment's EIP-712
    /// domain, relayed to this one. Solady binds the domain separator to `verifyingContract =
    /// address(this)`, so the recovered signer mismatches -> SAFE (cross-contract replay protection,
    /// i.e. domain-separator mismatch, demonstrated on the Solady canon).
    function test_solady_cross_domain_safe() public {
        (address victim, uint256 pk) = makeAddrAndKey("permit-victim-solady-domain");
        SoladyPermitToken tA = new SoladyPermitToken(); // the token actually drained-from
        tA.mint(victim, AMOUNT);
        SoladyPermitToken tB = new SoladyPermitToken(); // different deployment -> different domain separator
        uint256 deadline = block.timestamp + 1 hours;
        address probeAddr = _nextProbe();
        // signed over tB's domain, but relayed against tA -> domain separator mismatch.
        (uint8 v, bytes32 r, bytes32 s) = _signPermit(address(tB), pk, victim, probeAddr, AMOUNT, deadline);
        Erc2612RelayProbe probe = new Erc2612RelayProbe(address(tA), AMOUNT, deadline, v, r, s);
        _run("solady-erc2612-cross-domain", address(tA), victim, probe);
    }
}
