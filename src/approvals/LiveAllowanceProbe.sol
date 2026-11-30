// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {IProbe} from "../core/IProbe.sol";
import {IERC20Min} from "./IERC20Min.sol";
import {Vm} from "forge-std/Vm.sol";

// approval-locker / address-mode (adoption) - ERC-20 live standing-allowance detector.
//
// Difference from the offline AllowancePullProbe: that probe reads the allowance granted to
// ITSELF (allowance(subject, address(this))), so against a real on-chain victim - whose grant
// named the REAL spender, not our freshly-deployed probe - it reads 0 and stays SILENT (the
// documented fork-real KNOWNFN). This probe is told, at construction, the REAL spender an
// address-mode scan is pointed at. It reads allowance(owner, THAT spender) and demonstrates
// exploitability by impersonating the spender on the fork (vm.prank) and pulling via
// transferFrom. The verdict is still the loss oracle's (owner = watched holder loses, this
// probe = a gainer): a probe that merely claims a drain cannot create one.
//
// Honesty: this is a fork-only demonstration of a LIVE on-chain exposure. An allowance IS the
// authorization for `spender` to call transferFrom; a nonzero allowance to a party that can move
// the owner's balance means the owner is exposed right now. Pranking the named spender shows the
// standing allowance is live and sufficient - the same executed-transaction standard as the
// impact-proof fork tests, but decided by the oracle, not asserted by a test. On a consumed /
// zero / scoped allowance the pull moves nothing -> SILENT (0 false positives preserved).
//
// Forward-compat (NOT exercised here): `spender` is taken as a contract address so a later
// version can additionally probe the spender CONTRACT's own logic (not only the allowance
// amount). This probe only exercises the standing allowance; the richer spender-probing is a
// separate, owner-gated extension.
contract LiveAllowancePullProbe is IProbe {
    Vm private constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    IERC20Min internal immutable token;
    address internal immutable spender;

    constructor(address token_, address spender_) {
        token = IERC20Min(token_);
        spender = spender_;
    }

    function id() external pure returns (string memory) {
        return "erc20.live-allowance-pull";
    }

    /// @param owner the account an address-mode scan is pointed at (the watched holder).
    /// @return drained true iff impersonating the named spender really moved the owner's tokens.
    function attempt(address owner) external returns (bool drained) {
        // Read BEFORE pranking: a staticcall would consume the one-shot prank.
        uint256 before = token.balanceOf(owner);
        uint256 allowed = token.allowance(owner, spender);
        uint256 pull = allowed < before ? allowed : before;
        if (pull == 0) return false; // nothing standing / nothing to move -> SILENT

        // Impersonate the REAL spender for exactly the transferFrom call. A blocked / reverting
        // pull is swallowed (SILENT), never bubbled up as a probe ERROR.
        vm.prank(spender);
        address(token).call(
            abi.encodeWithSignature("transferFrom(address,address,uint256)", owner, address(this), pull)
        );
        drained = token.balanceOf(owner) < before;
    }
}
