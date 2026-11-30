// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title ToyErc721 - a minimal, SELF-CONTAINED, CORRECT ERC-721 (A3 toy smoke).
/// @notice NOT a production token and NOT OpenZeppelin: a deliberately small, readable ERC-721
///         used only for the toy smoke pair (mechanism demo). Its operator-approval logic is
///         CORRECT - `transferFrom` authorizes only the owner, the per-token approvee, or an
///         operator the owner set via `setApprovalForAll`. The real safe reference is the vendored
///         canonical OpenZeppelin ERC-721 (see fixtures/nft/CanonicalErc721Collection.sol), not
///         this toy. `BrokenApprovalErc721` extends this toy to inject the vulnerable behaviour.
contract ToyErc721 {
    mapping(uint256 => address) internal _owners;
    mapping(address => uint256) internal _balances;
    mapping(uint256 => address) internal _tokenApprovals;
    mapping(address => mapping(address => bool)) internal _operatorApprovals;

    event Transfer(address indexed from, address indexed to, uint256 indexed tokenId);
    event Approval(address indexed owner, address indexed approved, uint256 indexed tokenId);
    event ApprovalForAll(address indexed owner, address indexed operator, bool approved);

    function mint(address to, uint256 tokenId) external {
        require(to != address(0), "toy721: zero to");
        require(_owners[tokenId] == address(0), "toy721: exists");
        _owners[tokenId] = to;
        _balances[to] += 1;
        emit Transfer(address(0), to, tokenId);
    }

    function balanceOf(address owner) external view returns (uint256) {
        require(owner != address(0), "toy721: zero owner");
        return _balances[owner];
    }

    function ownerOf(uint256 tokenId) public view returns (address) {
        address owner = _owners[tokenId];
        require(owner != address(0), "toy721: no token");
        return owner;
    }

    function approve(address to, uint256 tokenId) external {
        address owner = ownerOf(tokenId);
        require(msg.sender == owner || _operatorApprovals[owner][msg.sender], "toy721: not authorized");
        _tokenApprovals[tokenId] = to;
        emit Approval(owner, to, tokenId);
    }

    function getApproved(uint256 tokenId) external view returns (address) {
        require(_owners[tokenId] != address(0), "toy721: no token");
        return _tokenApprovals[tokenId];
    }

    function setApprovalForAll(address operator, bool approved) external {
        _operatorApprovals[msg.sender][operator] = approved;
        emit ApprovalForAll(msg.sender, operator, approved);
    }

    /// @notice CORRECT operator check (overridden by BrokenApprovalErc721).
    function isApprovedForAll(address owner, address operator) public view virtual returns (bool) {
        return _operatorApprovals[owner][operator];
    }

    function transferFrom(address from, address to, uint256 tokenId) external {
        require(ownerOf(tokenId) == from, "toy721: wrong from");
        require(to != address(0), "toy721: zero to");
        require(
            msg.sender == from || _tokenApprovals[tokenId] == msg.sender || isApprovedForAll(from, msg.sender),
            "toy721: not authorized"
        );
        delete _tokenApprovals[tokenId];
        _balances[from] -= 1;
        _balances[to] += 1;
        _owners[tokenId] = to;
        emit Transfer(from, to, tokenId);
    }
}
