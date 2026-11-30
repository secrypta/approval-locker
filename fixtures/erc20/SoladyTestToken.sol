// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

// ============================================================================================
// PROVENANCE
//   Fixture:  erc20/SoladyTestToken  (tier c support - REAL safe implementation; evidence=vendored)
//   Source:   Solady v0.0.287, src/tokens/ERC20.sol (MIT), vendored verbatim at
//             fixtures/erc20/vendor/solady/ (see that dir's LICENSE). Solady's ERC20 is a widely
//             deployed, audited, gas-optimised allowance implementation (storage-packed allowances,
//             the same unlimited-approval-not-decreased optimisation real tokens ship).
//   Purpose:  a SECOND real, independent `approve`/`allowance`/`transferFrom` implementation (not
//             OpenZeppelin) for the named-safe corpus, so a 0-FP result is not an artifact of one
//             vendor's code. Only `name`/`symbol`/test `mint` are added; the allowance machinery
//             under test is unmodified Solady.
// ============================================================================================

import {ERC20} from "./vendor/solady/src/tokens/ERC20.sol";

contract SoladyTestToken is ERC20 {
    function name() public pure override returns (string memory) {
        return "Solady Test Token";
    }

    function symbol() public pure override returns (string memory) {
        return "SLDT";
    }

    function mint(address to, uint256 amount) external {
        _mint(to, amount);
    }
}
