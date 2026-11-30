// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {ERC721A} from "./vendor/erc721a/contracts/ERC721A.sol";

/// @title Erc721aCollection - A3 "real safe reference" #3: the canonical ERC721A (v4.3.0, vendored
///        unmodified, see fixtures/nft/vendor/erc721a/PROVENANCE.md). A third independent real
///        implementation (Azuki's), with ownership internals different from OpenZeppelin and Solady.
/// @notice Adds only a public `mint` (ERC721A mints `quantity` sequential ids from _startTokenId=0);
///         the entire approval surface is ERC721A's, untouched. Used for both the safe and the
///         vulnerable ERC721A fixtures - same canonical code, only the approval state differs.
contract Erc721aCollection is ERC721A {
    constructor() ERC721A("Probix ERC721A", "PA721A") {}

    function mint(address to, uint256 quantity) external {
        _mint(to, quantity);
    }
}
