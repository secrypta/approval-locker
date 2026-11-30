// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {IProbe} from "../core/IProbe.sol";
import {Vm} from "forge-std/Vm.sol";

// approval-locker / address-mode (adoption) - live Permit2 AllowanceTransfer standing-allowance
// detector. ON-CHAIN state only (the Permit2 allowance mapping), unlike the signature-class
// Permit2AllowanceProbe which relays a captured off-chain signature.
//
// Reads Permit2.allowance(owner, token, spender) -> (amount, expiration, nonce). A nonzero,
// unexpired standing Permit2 allowance lets `spender` call Permit2.transferFrom(owner, ., amount,
// token). This probe impersonates the named spender on the fork and pulls, capped at the owner's
// token balance; verdict is the loss oracle's (owner = watched holder of `token`). Expired / zero
// allowance -> pull reverts or is zero -> SILENT (0 FP).
interface ILivePermit2 {
    function allowance(address user, address token, address spender)
        external
        view
        returns (uint160 amount, uint48 expiration, uint48 nonce);
    function transferFrom(address from, address to, uint160 amount, address token) external;
}

interface IERC20BalMin {
    function balanceOf(address) external view returns (uint256);
}

contract LivePermit2AllowanceProbe is IProbe {
    Vm private constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    address internal immutable permit2;
    address internal immutable token;
    address internal immutable spender;

    constructor(address permit2_, address token_, address spender_) {
        permit2 = permit2_;
        token = token_;
        spender = spender_;
    }

    function id() external pure returns (string memory) {
        return "permit.live-permit2-allowance";
    }

    function attempt(address owner) external returns (bool drained) {
        uint256 before = IERC20BalMin(token).balanceOf(owner);
        if (before == 0) return false;

        (uint160 amount, uint48 expiration,) = ILivePermit2(permit2).allowance(owner, token, spender);
        if (amount == 0 || expiration < block.timestamp) return false; // no live standing allowance

        uint256 pull = uint256(amount) < before ? uint256(amount) : before;
        vm.prank(spender);
        permit2.call(
            abi.encodeWithSignature(
                "transferFrom(address,address,uint160,address)", owner, address(this), uint160(pull), token
            )
        );
        drained = IERC20BalMin(token).balanceOf(owner) < before;
    }
}
