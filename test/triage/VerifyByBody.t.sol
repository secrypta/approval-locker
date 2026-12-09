// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {AllowancePullProbe} from "../../src/approvals/AllowanceProbes.sol";

/// @dev Minimal, name-carrying ERC-20. The probe never reads `name`/`symbol` - they exist only to
///      make the point that two DIFFERENTLY identified tokens are drained by the SAME probe, with no
///      token-specific or name-specific code. Only the standard surface the probe touches
///      (balanceOf / allowance / transferFrom) is implemented.
contract ToyToken {
    string public name;
    string public symbol;
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    constructor(string memory n, string memory s, address holder, uint256 supply) {
        name = n;
        symbol = s;
        balanceOf[holder] = supply;
    }

    function approve(address spender, uint256 amount) external returns (bool) {
        allowance[msg.sender][spender] = amount;
        return true;
    }

    function transferFrom(address from, address to, uint256 amount) external returns (bool) {
        uint256 a = allowance[from][msg.sender];
        require(a >= amount, "allowance");
        require(balanceOf[from] >= amount, "balance");
        if (a != type(uint256).max) allowance[from][msg.sender] = a - amount;
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
        return true;
    }
}

/// @title VerifyByBodyTest - the by-body claim, pinned offline (no fork, no named subject).
/// @notice The address-mode catch is the standard `transferFrom` drain primitive measured by balance
///         delta, NOT a match on an incident name or token symbol (see docs/VERIFY-BY-BODY.md). This
///         test shows the ONE generic allowance-abuse probe draining two differently-named tokens with
///         identical code, and staying SILENT with no allowance (its own 0-FP control).
contract VerifyByBodyTest is Test {
    uint256 constant SUPPLY = 1000 ether;

    /// @dev Deploy a freshly-named token, grant the probe a standing allowance as the holder, and
    ///      return whether the standard-selector pull actually moved the holder's balance.
    function _drains(string memory name_, string memory symbol_) internal returns (bool) {
        address holder = makeAddr(name_);
        ToyToken tok = new ToyToken(name_, symbol_, holder, SUPPLY);
        AllowancePullProbe probe = new AllowancePullProbe(address(tok));

        vm.prank(holder);
        tok.approve(address(probe), type(uint256).max);

        bool drained = probe.attempt(holder);
        // by-body: the drain is a real balance movement, not the probe's assertion.
        if (drained) assertEq(tok.balanceOf(holder), 0);
        return drained;
    }

    function test_same_primitive_drains_two_differently_named_tokens() public {
        assertTrue(_drains("Alpha Token", "ALPHA"), "ALPHA must drain via standard transferFrom");
        assertTrue(_drains("Beta Coin", "BETA"), "BETA must drain via the SAME probe, no name match");
    }

    function test_no_allowance_is_silent_zero_fp() public {
        address holder = makeAddr("Gamma");
        ToyToken tok = new ToyToken("Gamma", "GAMMA", holder, SUPPLY);
        AllowancePullProbe probe = new AllowancePullProbe(address(tok));

        // Holder grants NOTHING. The identical primitive must be SILENT and move zero tokens.
        assertFalse(probe.attempt(holder), "no standing allowance -> no drain (0 FP)");
        assertEq(tok.balanceOf(holder), SUPPLY, "nothing moved");
    }
}
