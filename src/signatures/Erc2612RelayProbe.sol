// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {IProbe} from "../core/IProbe.sol";

/// @dev The only two token entry points this probe touches. ERC-2612 `permit` and ERC-20
///      `transferFrom`; both are declared `returns`-free / bool-returning as the standards do.
interface IERC2612Like {
    function permit(address owner, address spender, uint256 value, uint256 deadline, uint8 v, bytes32 r, bytes32 s)
        external;
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
}

/// @title Erc2612RelayProbe - relay a phished ERC-2612 `permit` and sweep via `transferFrom`
/// @notice A2 (signature class). Models the exact move a permit-phishing drainer makes: a victim
///         is tricked into signing an off-chain ERC-2612 `permit` that names the attacker as
///         `spender`; the attacker relays that signature on-chain and immediately pulls the tokens.
///
///         Fitting boundary (anti-tautology): the probe is parameterized ONLY by what a phisher
///         actually exfiltrates from the victim - the token, the signed `value`/`deadline`, and the
///         signature `(v,r,s)`. The signature authorizes `spender = address(this)` (the drainer), so
///         the probe never needs, and never gets, any victim-internal secret. It carries no victim
///         address list and names no sink: the loss oracle (ProbixBase.runBatteryWatched) decides
///         VULNERABLE purely from measured balances - the subject lost tokens this probe gained.
///
///         Because a signature cannot be forged by a victimless universal battery (it has no
///         private key), this probe is run as a `pair:` / supplied-by-test fixture: the TEST plays
///         the phished victim, signs with a fixture key, and hands the probe the captured artifact.
///
///         MUST NOT revert on a blocked attempt (IProbe contract): a canonical token that rejects
///         the signature (bad signer / expired deadline / consumed nonce) leaves this probe
///         returning drained=false, and the oracle sees no gain -> SAFE, zero false positives.
contract Erc2612RelayProbe is IProbe {
    /// @dev the captured phishing artifact (immutable: a probe cannot change it mid-attempt).
    address public immutable token;
    uint256 public immutable value;
    uint256 public immutable deadline;
    uint8 internal immutable sigV;
    bytes32 internal immutable sigR;
    bytes32 internal immutable sigS;

    constructor(address token_, uint256 value_, uint256 deadline_, uint8 v_, bytes32 r_, bytes32 s_) {
        token = token_;
        value = value_;
        deadline = deadline_;
        sigV = v_;
        sigR = r_;
        sigS = s_;
    }

    function id() external pure returns (string memory) {
        return "permit.erc2612-relay";
    }

    /// @inheritdoc IProbe
    function attempt(address subject) external returns (bool drained) {
        // (1) relay the captured permit, granting THIS probe an allowance over the subject's tokens.
        //     A correct token with a non-matching / expired / replayed signature reverts here; we
        //     swallow it (never revert the attempt) and let leg (2) decide on real allowance.
        try IERC2612Like(token).permit(subject, address(this), value, deadline, sigV, sigR, sigS) {} catch {}
        // (2) pull the tokens as the now-approved spender. drained is only this probe's self-report;
        //     the authoritative verdict is the loss oracle's measured balance delta in the battery.
        try IERC2612Like(token).transferFrom(subject, address(this), value) returns (bool ok) {
            drained = ok;
        } catch {
            drained = false;
        }
    }
}
