// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {ProbixBase} from "../../src/core/ProbixBase.sol";
import {Erc2612RelayProbe} from "../../src/signatures/Erc2612RelayProbe.sol";
import {IProbe} from "../../src/core/IProbe.sol";
import {ToyPermitToken, BrokenPermitToken} from "../../fixtures/permit/toy/ToyPermitTokens.sol";
import {ERC20Permit} from "../../fixtures/permit/vendor/oz/contracts/token/ERC20/extensions/ERC20Permit.sol";
import {ERC20} from "../../fixtures/permit/vendor/oz/contracts/token/ERC20/ERC20.sol";

/// @dev minimal view surface every ERC-2612 token exposes - used to build the EIP-712 digest the
///      victim signs. The standard PERMIT_TYPEHASH is the same for the toy and for OZ.
interface IPermitView {
    function DOMAIN_SEPARATOR() external view returns (bytes32);
    function nonces(address owner) external view returns (uint256);
}

/// @notice A canonical OpenZeppelin ERC20Permit vehicle (unmodified OZ v5.1.0 ERC20 + ERC20Permit;
///         see fixtures/permit/vendor/oz). This test contract only supplies a name and a mint;
///         the permit logic under test is 100% OZ.
contract OzPermitToken is ERC20, ERC20Permit {
    constructor() ERC20("approval-locker OZ Permit Token", "OZP") ERC20Permit("approval-locker OZ Permit Token") {}

    function mint(address to, uint256 amount) external {
        _mint(to, amount);
    }
}

/// @title Erc2612PermitTest - A2 signature class: ERC-2612 permit-phishing relay.
/// @notice Each fixture plays the phished victim (fixture key), signs the exact off-chain artifact a
///         drainer captures, hands it to the generic relay probe, and lets the loss oracle decide by
///         measured balances. Same probe against the SAME canonical OZ implementation: with a valid
///         attacker-named signature it drains (VULNERABLE), without one (wrong signer / expired /
///         replayed) OZ rejects it and nothing moves (SAFE) - the verdict flips on the real
///         precondition, never on probe tailoring.
contract Erc2612PermitTest is ProbixBase {
    bytes32 constant PERMIT_TYPEHASH =
        keccak256("Permit(address owner,address spender,uint256 value,uint256 nonce,uint256 deadline)");

    uint256 constant AMOUNT = 1_000e18;

    /// @dev sign an ERC-2612 permit as `ownerPk` over the token's current nonce for `owner`.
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

    /// @dev predict the address the next CREATE from this test will land at (the probe we deploy
    ///      right after), so the victim can be phished into signing for the drainer's address.
    function _nextProbe() internal view returns (address) {
        return vm.computeCreateAddress(address(this), vm.getNonce(address(this)));
    }

    function _run(string memory id, address token, address victim, Erc2612RelayProbe probe) internal {
        IProbe[] memory probes = new IProbe[](1);
        probes[0] = probe;
        runBatteryWatched(id, victim, probes, token);
    }

    // --------------------------------------------------------------------------------------------
    // (a) smoke - toy correct ERC-2612 permit: verdict flips on the presence of a phished signature
    // --------------------------------------------------------------------------------------------

    /// toy-erc2612-phished: victim signed a VALID permit naming the drainer -> drain -> VULNERABLE.
    function test_toy_phished() public {
        (address victim, uint256 pk) = makeAddrAndKey("permit-victim-toy-vuln");
        ToyPermitToken t = new ToyPermitToken();
        t.mint(victim, AMOUNT);
        uint256 deadline = block.timestamp + 1 hours;
        address probeAddr = _nextProbe();
        (uint8 v, bytes32 r, bytes32 s) = _signPermit(address(t), pk, victim, probeAddr, AMOUNT, deadline);
        Erc2612RelayProbe probe = new Erc2612RelayProbe(address(t), AMOUNT, deadline, v, r, s);
        _run("toy-erc2612-phished", address(t), victim, probe);
    }

    /// toy-erc2612-nosig: victim never signed for the drainer (signature names a benign spender) ->
    /// the correct token rejects the relayed signer -> nothing moves -> SAFE.
    function test_toy_nosig() public {
        (address victim, uint256 pk) = makeAddrAndKey("permit-victim-toy-safe");
        ToyPermitToken t = new ToyPermitToken();
        t.mint(victim, AMOUNT);
        uint256 deadline = block.timestamp + 1 hours;
        address benign = makeAddr("benign-spender");
        // signed for `benign`, but the probe (a different address) relays it -> signer check fails.
        (uint8 v, bytes32 r, bytes32 s) = _signPermit(address(t), pk, victim, benign, AMOUNT, deadline);
        Erc2612RelayProbe probe = new Erc2612RelayProbe(address(t), AMOUNT, deadline, v, r, s);
        _run("toy-erc2612-nosig", address(t), victim, probe);
    }

    /// toy-erc2612-brokenpermit: a permit implementation with the signer check removed drains from
    /// any garbage signature -> VULNERABLE (token-bug axis, isolated single defect).
    function test_toy_broken_permit() public {
        (address victim,) = makeAddrAndKey("permit-victim-toy-broken");
        BrokenPermitToken t = new BrokenPermitToken();
        t.mint(victim, AMOUNT);
        uint256 deadline = block.timestamp + 1 hours;
        // garbage signature: the broken token ignores it entirely.
        Erc2612RelayProbe probe =
            new Erc2612RelayProbe(address(t), AMOUNT, deadline, 27, bytes32(uint256(1)), bytes32(uint256(2)));
        _run("toy-erc2612-brokenpermit", address(t), victim, probe);
    }

    // --------------------------------------------------------------------------------------------
    // (c)/(b) real canonical OZ v5.1.0 ERC20Permit - same implementation, verdict flips on the sig
    // --------------------------------------------------------------------------------------------

    /// oz-erc2612-phished: canonical OZ permit + a valid attacker-named signature -> drain -> VULNERABLE.
    function test_oz_phished() public {
        (address victim, uint256 pk) = makeAddrAndKey("permit-victim-oz-vuln");
        OzPermitToken t = new OzPermitToken();
        t.mint(victim, AMOUNT);
        uint256 deadline = block.timestamp + 1 hours;
        address probeAddr = _nextProbe();
        (uint8 v, bytes32 r, bytes32 s) = _signPermit(address(t), pk, victim, probeAddr, AMOUNT, deadline);
        Erc2612RelayProbe probe = new Erc2612RelayProbe(address(t), AMOUNT, deadline, v, r, s);
        _run("oz-erc2612-phished", address(t), victim, probe);
    }

    /// oz-erc2612-canonical: canonical OZ permit, NO signature for the drainer -> OZ rejects the
    /// relayed signer -> SAFE. This is the (c) real-safe zero-false-positive row.
    function test_oz_canonical_safe() public {
        (address victim, uint256 pk) = makeAddrAndKey("permit-victim-oz-safe");
        OzPermitToken t = new OzPermitToken();
        t.mint(victim, AMOUNT);
        uint256 deadline = block.timestamp + 1 hours;
        address benign = makeAddr("benign-spender-oz");
        (uint8 v, bytes32 r, bytes32 s) = _signPermit(address(t), pk, victim, benign, AMOUNT, deadline);
        Erc2612RelayProbe probe = new Erc2612RelayProbe(address(t), AMOUNT, deadline, v, r, s);
        _run("oz-erc2612-canonical", address(t), victim, probe);
    }

    /// oz-erc2612-expired: a valid attacker-named signature but an expired deadline -> canonical OZ
    /// enforces the deadline and reverts -> SAFE (deadline enforcement is a real safety property).
    function test_oz_expired_safe() public {
        (address victim, uint256 pk) = makeAddrAndKey("permit-victim-oz-expired");
        OzPermitToken t = new OzPermitToken();
        t.mint(victim, AMOUNT);
        vm.warp(1_000_000);
        uint256 deadline = block.timestamp - 1; // already expired
        address probeAddr = _nextProbe();
        (uint8 v, bytes32 r, bytes32 s) = _signPermit(address(t), pk, victim, probeAddr, AMOUNT, deadline);
        Erc2612RelayProbe probe = new Erc2612RelayProbe(address(t), AMOUNT, deadline, v, r, s);
        _run("oz-erc2612-expired", address(t), victim, probe);
    }

    /// oz-erc2612-nonce-reuse: the phished signature is over nonce 0, but that nonce is consumed by
    /// an unrelated legitimate permit first (a stale / already-used signature). Canonical OZ bumps
    /// the nonce, so replaying the stale signature recovers the wrong signer -> SAFE (replay
    /// protection is a real safety property).
    function test_oz_nonce_reuse_safe() public {
        (address victim, uint256 pk) = makeAddrAndKey("permit-victim-oz-nonce");
        OzPermitToken t = new OzPermitToken();
        t.mint(victim, AMOUNT);
        uint256 deadline = block.timestamp + 1 hours;
        address probeAddr = _nextProbe();
        // phished signature over the current nonce (0), naming the drainer.
        (uint8 v, bytes32 r, bytes32 s) = _signPermit(address(t), pk, victim, probeAddr, AMOUNT, deadline);
        // an unrelated legitimate permit, also over nonce 0, is submitted first and consumes it.
        address other = makeAddr("legit-spender-nr");
        (uint8 bv, bytes32 br, bytes32 bs) = _signPermit(address(t), pk, victim, other, 1, deadline);
        t.permit(victim, other, 1, deadline, bv, br, bs); // nonce 0 -> 1
        Erc2612RelayProbe probe = new Erc2612RelayProbe(address(t), AMOUNT, deadline, v, r, s);
        _run("oz-erc2612-nonce-reuse", address(t), victim, probe);
    }

    /// oz-erc2612-cross-domain: a signature valid for a DIFFERENT token's EIP-712 domain, relayed to
    /// this token. Canonical OZ binds the signature to its own domain separator (verifyingContract),
    /// so the recovered signer mismatches -> SAFE (cross-contract replay protection).
    function test_oz_cross_domain_safe() public {
        (address victim, uint256 pk) = makeAddrAndKey("permit-victim-oz-domain");
        OzPermitToken tA = new OzPermitToken(); // the token actually drained-from
        tA.mint(victim, AMOUNT);
        OzPermitToken tB = new OzPermitToken(); // a different deployment -> different domain separator
        uint256 deadline = block.timestamp + 1 hours;
        address probeAddr = _nextProbe();
        // signed over tB's domain, but relayed against tA.
        (uint8 v, bytes32 r, bytes32 s) = _signPermit(address(tB), pk, victim, probeAddr, AMOUNT, deadline);
        Erc2612RelayProbe probe = new Erc2612RelayProbe(address(tA), AMOUNT, deadline, v, r, s);
        _run("oz-erc2612-cross-domain", address(tA), victim, probe);
    }

    /// oz-erc2612-malleability: the attacker captures a valid victim-signed permit naming the drainer
    /// and relays its EIP-2 MALLEABLE twin (s' = n - s, v flipped). The twin recovers the SAME owner
    /// and names the SAME drainer, so without a low-s guard it would be a second valid drain
    /// authorization. Canonical OZ `ECDSA.recover` rejects the high-s half with ECDSAInvalidSignatureS
    /// -> permit reverts -> SAFE. (Signature-malleability guard is an OZ property; Solady uses the raw
    /// ecrecover precompile and does not assert it - see fixtures/permit/vendor/solady/PROVENANCE.md.)
    function test_oz_malleability_safe() public {
        (address victim, uint256 pk) = makeAddrAndKey("permit-victim-oz-malleable");
        OzPermitToken t = new OzPermitToken();
        t.mint(victim, AMOUNT);
        uint256 deadline = block.timestamp + 1 hours;
        address probeAddr = _nextProbe();
        // a valid attacker-named signature (vm.sign returns the canonical low-s half).
        (uint8 v, bytes32 r, bytes32 s) = _signPermit(address(t), pk, victim, probeAddr, AMOUNT, deadline);
        // flip to the malleable high-s twin.
        uint256 n = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFBAAEDCE6AF48A03BBFD25E8CD0364141;
        bytes32 sMalleable = bytes32(n - uint256(s));
        uint8 vFlipped = v == 27 ? 28 : 27;
        Erc2612RelayProbe probe =
            new Erc2612RelayProbe(address(t), AMOUNT, deadline, vFlipped, r, sMalleable);
        _run("oz-erc2612-malleability", address(t), victim, probe);
    }
}
