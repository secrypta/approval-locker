// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

// ============================================================================================
// PROVENANCE
//   Fixture:  erc20/MockERC20  (tier a - our own MIT toy; evidence=toy)
//   Purpose:  a faithful, minimal ERC-20 for the allowance-abuse toy and clean-room fixtures.
//             It follows the real ERC-20 allowance semantics the probes rely on: `transferFrom`
//             spends the allowance and reverts when it is insufficient, and an UNLIMITED
//             allowance (type(uint256).max) is not decreased - the same optimisation
//             OpenZeppelin ships, and the reason an "unlimited approve" keeps draining. It also
//             exposes the pre-v5 `increaseAllowance` convenience method (removed in OZ v5) that
//             the BadgerDAO front-end attack abused. Authored in THIS repo; no external source.
// ============================================================================================

import {IERC20Min, IERC20IncreaseAllowance} from "../../src/approvals/IERC20Min.sol";

contract MockERC20 is IERC20Min, IERC20IncreaseAllowance {
    string public name = "Mock Token";
    string public symbol = "MOCK";
    uint8 public decimals = 18;
    uint256 public totalSupply;

    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    event Transfer(address indexed from, address indexed to, uint256 value);
    event Approval(address indexed owner, address indexed spender, uint256 value);

    function mint(address to, uint256 amount) external {
        totalSupply += amount;
        balanceOf[to] += amount;
        emit Transfer(address(0), to, amount);
    }

    function approve(address spender, uint256 amount) external returns (bool) {
        allowance[msg.sender][spender] = amount;
        emit Approval(msg.sender, spender, amount);
        return true;
    }

    /// @dev pre-v5 OpenZeppelin semantics: additive, no zero-reset required (the surface the
    ///      BadgerDAO script used to grant an unbounded allowance behind a benign-looking name).
    function increaseAllowance(address spender, uint256 addedValue) external returns (bool) {
        uint256 updated = allowance[msg.sender][spender] + addedValue;
        allowance[msg.sender][spender] = updated;
        emit Approval(msg.sender, spender, updated);
        return true;
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        _move(msg.sender, to, amount);
        return true;
    }

    function transferFrom(address from, address to, uint256 amount) external returns (bool) {
        uint256 allowed = allowance[from][msg.sender];
        require(allowed >= amount, "ERC20: insufficient allowance");
        if (allowed != type(uint256).max) {
            allowance[from][msg.sender] = allowed - amount; // unlimited allowance is not decreased
        }
        _move(from, to, amount);
        return true;
    }

    function _move(address from, address to, uint256 amount) private {
        uint256 bal = balanceOf[from];
        require(bal >= amount, "ERC20: insufficient balance");
        unchecked {
            balanceOf[from] = bal - amount;
            balanceOf[to] += amount;
        }
        emit Transfer(from, to, amount);
    }
}
