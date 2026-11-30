// SPDX-License-Identifier: MIT
pragma solidity ^0.8.17;

import {ERC20} from "./ERC20.sol";

// MIT shim (authored in this repo), NOT part of canonical Permit2. See ./ERC20.sol for why
// solmate (AGPL-3.0) is not vendored. This provides the only SafeTransferLib member the vendored
// Permit2 contract uses - `safeTransferFrom` (plus `safeTransfer` for parity) - with semantics
// matching solmate's: the low-level call must succeed and return either no data or a true bool.

/// @notice Safe ERC-20 transfer helpers used by Permit2 via `using SafeTransferLib for ERC20`.
library SafeTransferLib {
    function safeTransferFrom(ERC20 token, address from, address to, uint256 amount) internal {
        (bool ok, bytes memory data) =
            address(token).call(abi.encodeWithSelector(ERC20.transferFrom.selector, from, to, amount));
        require(ok && (data.length == 0 || abi.decode(data, (bool))), "TRANSFER_FROM_FAILED");
    }

    function safeTransfer(ERC20 token, address to, uint256 amount) internal {
        (bool ok, bytes memory data) =
            address(token).call(abi.encodeWithSelector(ERC20.transfer.selector, to, amount));
        require(ok && (data.length == 0 || abi.decode(data, (bool))), "TRANSFER_FAILED");
    }
}
