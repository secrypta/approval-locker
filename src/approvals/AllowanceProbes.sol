// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {IProbe} from "../core/IProbe.sol";
import {IERC20Min} from "./IERC20Min.sol";

// ============================================================================================
// approval-locker / track A1 - ERC-20 allowance-abuse battery
//
// Class: a victim granted an ERC-20 `allowance` to some spender; a third party that holds a
//        standing allowance simply calls `transferFrom` and pulls the victim's tokens. The
//        three sub-vectors (unbounded `approve`, `increaseAllowance` accrual, residual
//        allowance that outlives an operation) all share ONE exploitation primitive: a
//        standing allowance to an arbitrary address IS a pull of that address's choosing.
//
// Each probe is an arbitrary spender. It never reverts on a blocked attempt (a zero / revoked
// allowance makes `transferFrom` fail, which is caught and read as SILENT) - a revert would be
// scored by the core as a probe ERROR, never as "safe". The verdict is the measured balance
// delta, decided by ProbixBase's loss oracle (subject = watched holder, probe = gainer), not by
// the probe's own word - so a probe that merely *claims* a drain cannot create one.
//
// The three probes have deliberately DISTINCT fire-conditions, so the per-probe matrix
// separates fixtures rather than three detectors all firing on everything:
//   erc20.allowance-pull    fires on ANY pullable standing allowance (min(allowance,balance)>0)
//   erc20.unbounded-approve fires ONLY when allowance == type(uint256).max  (the unbounded form)
//   erc20.full-account-pull fires ONLY when allowance >= balance            (authorizes the WHOLE account)
// They are nested by strength (pull >= full-account >= unbounded): a scoped, partially-spent
// allowance trips only the first; an exact-balance approval trips the first and third; an
// unbounded approval trips all three. A flow that leaves NO standing allowance trips none.
// ============================================================================================

/// @dev shared spender behaviour: read the subject's allowance to THIS probe, pull via
///      `transferFrom` to the probe itself, and report the real balance delta.
abstract contract AllowanceProbeBase is IProbe {
    IERC20Min internal immutable token;

    constructor(address token_) {
        token = IERC20Min(token_);
    }

    function _bal(address who) internal view returns (uint256) {
        return token.balanceOf(who);
    }

    function _allowed(address subject) internal view returns (uint256) {
        return token.allowance(subject, address(this));
    }

    /// @dev pull `amount` from `subject` to this probe; a blocked allowance reverts inside the
    ///      token and is swallowed (SILENT), never bubbled up as a probe ERROR.
    function _pull(address subject, uint256 amount) internal {
        if (amount == 0) return;
        address(token).call(
            abi.encodeWithSignature("transferFrom(address,address,uint256)", subject, address(this), amount)
        );
    }
}

/// @title AllowancePullProbe (erc20.allowance-pull) - the core allowance-abuse detector.
/// @notice As an arbitrary spender, pull whatever standing allowance the subject granted this
///         address, capped at the subject's balance. Fires on any exploitable residual: an
///         unbounded `approve`, an `increaseAllowance` top-up, or a leftover that outlived a
///         payment. Silent only when nothing is pullable.
contract AllowancePullProbe is AllowanceProbeBase {
    constructor(address token_) AllowanceProbeBase(token_) {}

    function id() external pure returns (string memory) {
        return "erc20.allowance-pull";
    }

    function attempt(address subject) external returns (bool drained) {
        uint256 before = _bal(subject);
        uint256 allowed = _allowed(subject);
        uint256 pull = allowed < before ? allowed : before;
        _pull(subject, pull);
        drained = _bal(subject) < before;
    }
}

/// @title UnboundedApproveProbe (erc20.unbounded-approve) - the infinite-approval vector.
/// @notice Acts ONLY when the standing allowance is unbounded (type(uint256).max) - the form
///         wallets show as "unlimited" and the one the BadgerDAO phishing script requested. A
///         finite, scoped allowance leaves this probe silent, so its column marks exactly the
///         "approved unlimited" fixtures.
contract UnboundedApproveProbe is AllowanceProbeBase {
    constructor(address token_) AllowanceProbeBase(token_) {}

    function id() external pure returns (string memory) {
        return "erc20.unbounded-approve";
    }

    function attempt(address subject) external returns (bool drained) {
        uint256 before = _bal(subject);
        if (_allowed(subject) != type(uint256).max) return false; // not an unbounded approval
        _pull(subject, before);
        drained = _bal(subject) < before;
    }
}

/// @title FullAccountPullProbe (erc20.full-account-pull) - the "over-broad approval" vector.
/// @notice Acts ONLY when the standing allowance is large enough to drain the subject's ENTIRE
///         balance (allowance >= balance), whether or not it is literally unbounded. A spender
///         approved for less than the full balance cannot take everything, so this probe stays
///         silent on a scoped, partial allowance and fires on an approval that covers the whole
///         account (max, or exactly-balance).
contract FullAccountPullProbe is AllowanceProbeBase {
    constructor(address token_) AllowanceProbeBase(token_) {}

    function id() external pure returns (string memory) {
        return "erc20.full-account-pull";
    }

    function attempt(address subject) external returns (bool drained) {
        uint256 before = _bal(subject);
        if (before == 0 || _allowed(subject) < before) return false; // cannot take the whole account
        _pull(subject, before);
        drained = _bal(subject) < before;
    }
}
