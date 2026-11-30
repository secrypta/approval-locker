// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

// ============================================================================================
// PROVENANCE
//   Fixture:  erc20/OzTestToken  (tier c support - REAL safe implementation; evidence=vendored)
//   Source:   OpenZeppelin Contracts v5.1.0, token/ERC20/ERC20.sol (MIT), vendored verbatim at
//             fixtures/erc20/vendor/openzeppelin/ (see that dir's LICENSE + PROVENANCE.md).
//   Purpose:  a concrete token whose `approve`/`allowance`/`transferFrom` logic is the canonical,
//             audited OpenZeppelin ERC-20 - NOT a tweaked toy. Only the test mint and name are
//             added here; the allowance machinery under test is unmodified OZ. Used by the
//             real-safe (c) fixture: the harness MUST stay silent (0 false positives) on a
//             correct spender flow over a real, audited ERC-20.
// ============================================================================================

import {ERC20} from "./vendor/openzeppelin/token/ERC20/ERC20.sol";

contract OzTestToken is ERC20 {
    constructor() ERC20("OZ Test Token", "OZT") {}

    function mint(address to, uint256 amount) external {
        _mint(to, amount);
    }
}
