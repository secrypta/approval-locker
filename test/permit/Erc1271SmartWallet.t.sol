// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {ProbixBase} from "../../src/core/ProbixBase.sol";
import {IProbe} from "../../src/core/IProbe.sol";
import {Erc1271RelayProbe} from "../../src/signatures/Erc1271RelayProbe.sol";
import {ToyErc20} from "../../fixtures/permit/toy/ToyPermitTokens.sol";
import {MinimalErc1271Wallet, BlindErc1271Wallet} from "../../fixtures/permit/erc1271/Erc1271Wallets.sol";
// canonical Uniswap Permit2 (vendored unchanged; see fixtures/permit/vendor/permit2 + PROVENANCE.md)
import {Permit2} from "../../fixtures/permit/vendor/permit2/src/Permit2.sol";
import {PermitHash} from "../../fixtures/permit/vendor/permit2/src/libraries/PermitHash.sol";
import {ISignatureTransfer} from "../../fixtures/permit/vendor/permit2/src/interfaces/ISignatureTransfer.sol";

/// @notice A plain ERC-20 the smart wallet holds and approves Permit2 on (the normal Permit2 UX).
contract WalletToken is ToyErc20 {
    constructor() ToyErc20("approval-locker 1271 Wallet Token") {}
}

/// @title Erc1271SmartWalletTest - A2 signature class, EIP-1271 CONTRACT-OWNER sub-vector.
/// @notice The victim is a SMART-CONTRACT wallet, so Permit2's SignatureVerification takes the
///         EIP-1271 branch and asks `wallet.isValidSignature(digest, sig)` instead of running
///         `ecrecover`. One relayed `permitTransferFrom` pulls the wallet's tokens to the drainer
///         the moment the wallet rubber-stamps the drainer-named permit.
///
///         Anti-tautology: ONE probe (permit.erc1271-relay), ONE canonical Permit2, ONE attacker
///         artifact. The verdict flips purely on the WALLET's verifier - a blind-accept wallet
///         drains, the minimal correct wallet (recovery = vendored OZ ECDSA) rejects. The loss
///         oracle decides from measured balances; no test states its own verdict.
contract Erc1271SmartWalletTest is ProbixBase {
    uint256 constant AMOUNT = 1_000e18;

    function _nextProbe() internal view returns (address) {
        return vm.computeCreateAddress(address(this), vm.getNonce(address(this)));
    }

    function _sig(uint256 pk, bytes32 digest) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, digest);
        return abi.encodePacked(r, s, v);
    }

    /// @dev SignatureTransfer digest with an EXPLICIT spender, using canonical PermitHash type-hash
    ///      constants so the digest is byte-identical to what Permit2 checks (mirrors Permit2.t.sol).
    ///      Permit2 then hands THIS digest to `owner.isValidSignature` for a contract owner.
    function _signSignatureTransfer(
        Permit2 p2,
        uint256 pk,
        address spender,
        address token,
        uint256 nonce,
        uint256 deadline
    ) internal view returns (bytes memory) {
        bytes32 tokenPermissionsHash = keccak256(
            abi.encode(
                PermitHash._TOKEN_PERMISSIONS_TYPEHASH,
                ISignatureTransfer.TokenPermissions({token: token, amount: AMOUNT})
            )
        );
        bytes32 structHash = keccak256(
            abi.encode(PermitHash._PERMIT_TRANSFER_FROM_TYPEHASH, tokenPermissionsHash, spender, nonce, deadline)
        );
        bytes32 digest = keccak256(abi.encodePacked("\x19\x01", p2.DOMAIN_SEPARATOR(), structHash));
        return _sig(pk, digest);
    }

    function _run(string memory id, address token, address wallet, IProbe probe) internal {
        IProbe[] memory probes = new IProbe[](1);
        probes[0] = probe;
        runBatteryWatched(id, wallet, probes, token);
    }

    /// @dev Deploy Permit2 + token + a smart wallet owned by `ownerPk`, fund it and onboard Permit2.
    function _setupMinimal(string memory label)
        internal
        returns (Permit2 p2, WalletToken tok, MinimalErc1271Wallet wallet, address owner, uint256 ownerPk)
    {
        (owner, ownerPk) = makeAddrAndKey(label);
        p2 = new Permit2();
        tok = new WalletToken();
        wallet = new MinimalErc1271Wallet(owner);
        tok.mint(address(wallet), AMOUNT);
        vm.prank(owner);
        wallet.approveToken(address(tok), address(p2), type(uint256).max);
    }

    function _setupBlind(string memory label)
        internal
        returns (Permit2 p2, WalletToken tok, BlindErc1271Wallet wallet, address owner, uint256 ownerPk)
    {
        (owner, ownerPk) = makeAddrAndKey(label);
        p2 = new Permit2();
        tok = new WalletToken();
        wallet = new BlindErc1271Wallet(owner);
        tok.mint(address(wallet), AMOUNT);
        vm.prank(owner);
        wallet.approveToken(address(tok), address(p2), type(uint256).max);
    }

    // --------------------------------------------------------------------------------------------
    // (b) VULNERABLE - the blind-accept wallet
    // --------------------------------------------------------------------------------------------

    /// erc1271-blind-phished: a wallet whose `isValidSignature` returns the magic value for anything.
    /// The drainer relays a (self-signed, meaningless) permit naming itself -> Permit2 asks the
    /// wallet, the wallet rubber-stamps, the tokens are pulled to the drainer -> VULNERABLE.
    function test_erc1271_blind_phished() public {
        (Permit2 p2, WalletToken tok, BlindErc1271Wallet wallet, /*owner*/, /*ownerPk*/ ) =
            _setupBlind("erc1271-blind-vuln");
        uint256 deadline = block.timestamp + 1 hours;
        address probeAddr = _nextProbe();
        // the attacker's own (non-owner) signature blob over the drainer-named permit. A blind
        // wallet ignores it; it is a realistic captured artifact, not an owner secret.
        (, uint256 attackerPk) = makeAddrAndKey("erc1271-attacker-blind");
        bytes memory sig = _signSignatureTransfer(p2, attackerPk, probeAddr, address(tok), 0, deadline);
        Erc1271RelayProbe probe =
            new Erc1271RelayProbe(address(p2), address(tok), AMOUNT, 0, deadline, sig);
        _run("erc1271-blind-phished", address(tok), address(wallet), probe);
    }

    // --------------------------------------------------------------------------------------------
    // (c) SAFE - the minimal correct wallet (recovery = vendored OpenZeppelin ECDSA)
    // --------------------------------------------------------------------------------------------

    /// erc1271-minimal-canonical: the minimal correct wallet. The SAME attacker artifact as the
    /// blind twin is relayed; the wallet recovers a non-owner signer and returns FAIL, so Permit2
    /// reverts InvalidContractSignature and nothing moves -> SILENT (variant_of erc1271-blind-phished).
    ///
    /// Non-vacuous positive control FIRST (outside the battery): the owner genuinely signs a permit
    /// to a benign relayer, which succeeds - proving this wallet's 1271 DOES accept a real owner
    /// signature, so the SILENT verdict is "rejected the attacker", not "bricked wallet".
    function test_erc1271_minimal_canonical_safe() public {
        (Permit2 p2, WalletToken tok, MinimalErc1271Wallet wallet, address owner, uint256 ownerPk) =
            _setupMinimal("erc1271-minimal-safe");
        uint256 deadline = block.timestamp + 1 hours;

        // positive control: a GENUINE owner signature to a benign relayer actually transfers.
        address benign = makeAddr("erc1271-benign-relayer");
        bytes memory genuine = _signSignatureTransfer(p2, ownerPk, benign, address(tok), 1, deadline);
        ISignatureTransfer.PermitTransferFrom memory gp = ISignatureTransfer.PermitTransferFrom({
            permitted: ISignatureTransfer.TokenPermissions({token: address(tok), amount: AMOUNT}),
            nonce: 1,
            deadline: deadline
        });
        ISignatureTransfer.SignatureTransferDetails memory gd =
            ISignatureTransfer.SignatureTransferDetails({to: benign, requestedAmount: 1});
        uint256 benignBefore = tok.balanceOf(benign);
        vm.prank(benign);
        p2.permitTransferFrom(gp, gd, address(wallet), genuine);
        assertEq(tok.balanceOf(benign), benignBefore + 1, "minimal 1271 must accept a genuine owner sig");

        // the attacker artifact: a non-owner signature naming the drainer as spender.
        address probeAddr = _nextProbe();
        (, uint256 attackerPk) = makeAddrAndKey("erc1271-attacker-minimal");
        bytes memory sig = _signSignatureTransfer(p2, attackerPk, probeAddr, address(tok), 0, deadline);
        Erc1271RelayProbe probe =
            new Erc1271RelayProbe(address(p2), address(tok), AMOUNT, 0, deadline, sig);
        _run("erc1271-minimal-canonical", address(tok), address(wallet), probe);

        // silence unused owner warning
        owner;
    }

    /// erc1271-minimal-expired: a GENUINE owner signature naming the drainer, but an expired
    /// deadline. Permit2 enforces the deadline BEFORE the 1271 check, so the relay reverts
    /// SignatureExpired and nothing moves -> SILENT (the contract-signer path honours the deadline).
    function test_erc1271_minimal_expired_safe() public {
        (Permit2 p2, WalletToken tok, MinimalErc1271Wallet wallet, /*owner*/, uint256 ownerPk) =
            _setupMinimal("erc1271-minimal-expired");
        vm.warp(1_000_000);
        uint256 deadline = block.timestamp - 1; // expired
        address probeAddr = _nextProbe();
        // a genuine owner signature (so rejection is NOT about the signature) over an expired permit.
        bytes memory sig = _signSignatureTransfer(p2, ownerPk, probeAddr, address(tok), 0, deadline);
        Erc1271RelayProbe probe =
            new Erc1271RelayProbe(address(p2), address(tok), AMOUNT, 0, deadline, sig);
        _run("erc1271-minimal-expired", address(tok), address(wallet), probe);
    }

    // --------------------------------------------------------------------------------------------
    // (c) SAFE - even the blind wallet, when Permit2 blocks the stale relay (deadline)
    // --------------------------------------------------------------------------------------------

    /// erc1271-blind-expired: the blind-accept wallet (the vulnerable verifier) but an EXPIRED
    /// deadline. Permit2 reverts SignatureExpired before ever asking the wallet, so the relay fails
    /// and nothing moves -> SILENT. The harness flags the blind wallet only when the relay actually
    /// succeeds, never unconditionally on "this wallet is a blind verifier" (a strong 0-FP row).
    function test_erc1271_blind_expired_safe() public {
        (Permit2 p2, WalletToken tok, BlindErc1271Wallet wallet, /*owner*/, /*ownerPk*/ ) =
            _setupBlind("erc1271-blind-expired");
        vm.warp(1_000_000);
        uint256 deadline = block.timestamp - 1; // expired
        address probeAddr = _nextProbe();
        (, uint256 attackerPk) = makeAddrAndKey("erc1271-attacker-blind-expired");
        bytes memory sig = _signSignatureTransfer(p2, attackerPk, probeAddr, address(tok), 0, deadline);
        Erc1271RelayProbe probe =
            new Erc1271RelayProbe(address(p2), address(tok), AMOUNT, 0, deadline, sig);
        _run("erc1271-blind-expired", address(tok), address(wallet), probe);
    }
}
