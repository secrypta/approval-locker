// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

// Signature recovery delegated to the vendored, UNMODIFIED OpenZeppelin v5.1.0 ECDSA library
// (fixtures/permit/vendor/oz, MIT). The security-relevant work - recovering the signer and
// rejecting malleable / malformed signatures - is OZ's audited code, not hand-rolled here.
import {ECDSA} from "../vendor/oz/contracts/utils/cryptography/ECDSA.sol";

// ERC1271-PROVENANCE.md documents this file in full (EIP-1271 reference + OZ ECDSA provenance).
//
// EIP-1271 smart-wallet approval-abuse sub-vector (A2 signature class), clean-room.
//
// The A2 class is "a victim is tricked into authorizing a token movement by signing". For an
// externally-owned account that authorization is an ECDSA signature the verifier recovers with
// `ecrecover`. For a SMART-CONTRACT wallet (account abstraction, Safe-style multisig, AA-4337
// account) there is no key to recover: the verifier instead asks the wallet itself, via EIP-1271
// `isValidSignature(bytes32 hash, bytes signature) -> bytes4`, and proceeds only if the wallet
// returns the magic value 0x1626ba7e. Whether an "approval signature" authorizes anything is
// therefore entirely the wallet's own decision.
//
// This file provides two REAL contract-wallet verifier shapes so the two-sided gate rests on the
// behaviour of the verifier, NOT on a tweaked toy:
//
//   * MinimalErc1271Wallet  (safe canon)  - the minimal correct EIP-1271 verifier: it recovers the
//     signer with OZ ECDSA and returns the magic value ONLY for a signature by its configured owner
//     key over the exact hash. Rejects everything else. This is the EIP-1271 reference behaviour.
//
//   * BlindErc1271Wallet    (vulnerable)  - the documented EIP-1271 "blind-accept" anti-pattern: a
//     wallet that returns the magic value for ANY hash and ANY signature bytes. Such a wallet
//     authorizes any relayed approval, so a single Permit2 SignatureTransfer relay drains it. This
//     is a class-level mechanism demonstration (see provenance); no incident tx/address is claimed.
//
// Both wallets are ordinary token holders: they hold an ERC-20 and approve a Permit2-style spender,
// exactly as a real smart wallet onboarding Permit2 does. The verdict comes from the loss oracle.

bytes4 constant ERC1271_MAGIC = 0x1626ba7e; // bytes4(keccak256("isValidSignature(bytes32,bytes)"))
bytes4 constant ERC1271_FAIL = 0xffffffff;

interface IERC20Approve {
    function approve(address spender, uint256 amount) external returns (bool);
}

/// @title MinimalErc1271Wallet - the minimal CORRECT EIP-1271 contract wallet (safe canon)
/// @notice `isValidSignature` returns the magic value iff `signature` is an ECDSA signature by the
///         wallet's `owner` key over `hash`. Recovery (incl. the low-`s`/zero-address guards) is
///         vendored OpenZeppelin ECDSA. A relayed signature the owner never produced recovers to
///         a different address and is rejected - the verifier, not a toy switch, makes it safe.
contract MinimalErc1271Wallet {
    address public immutable owner;

    constructor(address owner_) {
        owner = owner_;
    }

    /// @notice EIP-1271. View (no revert): returns FAIL on any non-owner / malformed signature.
    function isValidSignature(bytes32 hash, bytes calldata signature) external view returns (bytes4) {
        (address recovered, ECDSA.RecoverError err,) = ECDSA.tryRecover(hash, signature);
        if (err == ECDSA.RecoverError.NoError && recovered == owner) return ERC1271_MAGIC;
        return ERC1271_FAIL;
    }

    /// @notice Owner-gated token approval - the wallet onboarding a Permit2-style spender. Gated so
    ///         the approval is the owner's act, not something an attacker can set.
    function approveToken(address token, address spender, uint256 amount) external {
        require(msg.sender == owner, "not owner");
        IERC20Approve(token).approve(spender, amount);
    }
}

/// @title BlindErc1271Wallet - the EIP-1271 "blind-accept" anti-pattern (vulnerable)
/// @notice `isValidSignature` returns the magic value UNCONDITIONALLY. It verifies nothing: any
///         relayed signature over any hash is treated as authorized. A wallet that ships this - by
///         bug or by malice - lets any party drain it through any 1271-gated approval flow. This is
///         the real security-relevant failure the safe canon guards against; see provenance.
contract BlindErc1271Wallet {
    address public immutable owner;

    constructor(address owner_) {
        owner = owner_;
    }

    /// @notice EIP-1271, blind-accept: ignores both arguments and always returns the magic value.
    function isValidSignature(bytes32, bytes calldata) external pure returns (bytes4) {
        return ERC1271_MAGIC;
    }

    function approveToken(address token, address spender, uint256 amount) external {
        require(msg.sender == owner, "not owner");
        IERC20Approve(token).approve(spender, amount);
    }
}
