// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

// Test-only ERC-20 + ERC-2612 vehicles for the A2 (signature) smoke fixtures. Authored in THIS
// repo (MIT), self-contained, NEVER for deployment on a real network. They exist only to give a
// movable token balance and a permit surface so the permit-relay probe's effect is observable
// on measured balances in the harness. The canonical (c) safe implementation is the vendored
// OpenZeppelin ERC20Permit (fixtures/permit/vendor/oz) - these toys are the fast (a) smoke only.

/// @dev minimal shared ERC-20 core (balances, allowance, Transfer/Approval events).
abstract contract ToyErc20 {
    string public name;
    string public constant symbol = "TOY";
    uint8 public constant decimals = 18;

    event Transfer(address indexed from, address indexed to, uint256 value);
    event Approval(address indexed owner, address indexed spender, uint256 value);

    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    constructor(string memory name_) {
        name = name_;
    }

    function mint(address to, uint256 amount) external {
        balanceOf[to] += amount;
        emit Transfer(address(0), to, amount);
    }

    function _approve(address owner, address spender, uint256 amount) internal {
        allowance[owner][spender] = amount;
        emit Approval(owner, spender, amount);
    }

    function approve(address spender, uint256 amount) external returns (bool) {
        _approve(msg.sender, spender, amount);
        return true;
    }

    function transferFrom(address from, address to, uint256 amount) external returns (bool) {
        uint256 a = allowance[from][msg.sender];
        require(a >= amount, "allowance");
        require(balanceOf[from] >= amount, "balance");
        if (a != type(uint256).max) allowance[from][msg.sender] = a - amount;
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
        emit Transfer(from, to, amount);
        return true;
    }
}

/// @title ToyPermitToken - a CORRECT minimal ERC-2612 permit (deadline + nonce + EIP-712 domain
///        + ecrecover signer check). The fast counterpart of the vendored OZ ERC20Permit: a
///        phished signature that names the attacker drains (vuln), but a wrong-signer / expired /
///        replayed signature is rejected and nothing moves (safe). Used for the (a) smoke pair.
contract ToyPermitToken is ToyErc20 {
    bytes32 public constant PERMIT_TYPEHASH =
        keccak256("Permit(address owner,address spender,uint256 value,uint256 nonce,uint256 deadline)");
    bytes32 private immutable _domainSeparator;
    mapping(address => uint256) public nonces;

    constructor() ToyErc20("approval-locker Toy Permit Token") {
        _domainSeparator = keccak256(
            abi.encode(
                keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
                keccak256(bytes(name)),
                keccak256(bytes("1")),
                block.chainid,
                address(this)
            )
        );
    }

    function DOMAIN_SEPARATOR() external view returns (bytes32) {
        return _domainSeparator;
    }

    function permit(address owner, address spender, uint256 value, uint256 deadline, uint8 v, bytes32 r, bytes32 s)
        external
    {
        require(block.timestamp <= deadline, "permit: expired");
        bytes32 structHash = keccak256(abi.encode(PERMIT_TYPEHASH, owner, spender, value, nonces[owner]++, deadline));
        bytes32 digest = keccak256(abi.encodePacked("\x19\x01", _domainSeparator, structHash));
        address signer = ecrecover(digest, v, r, s);
        require(signer != address(0) && signer == owner, "permit: bad-sig");
        _approve(owner, spender, value);
    }
}

/// @title ToyDaiPermitToken - a CORRECT minimal DAI-style `permit` (the allowed-bool / nonce
///        variant, distinct from ERC-2612): no `value` is signed; `allowed=true` grants an
///        unlimited allowance, `allowed=false` revokes it. Signature binds
///        Permit(holder,spender,nonce,expiry,allowed). A phished signature naming the attacker as
///        `spender` drains; a wrong-signer / expired / wrong-nonce signature is rejected -> silent.
contract ToyDaiPermitToken is ToyErc20 {
    bytes32 public constant PERMIT_TYPEHASH =
        keccak256("Permit(address holder,address spender,uint256 nonce,uint256 expiry,bool allowed)");
    bytes32 public immutable DOMAIN_SEPARATOR;
    mapping(address => uint256) public nonces;

    constructor() ToyErc20("approval-locker Toy DAI-style Permit Token") {
        DOMAIN_SEPARATOR = keccak256(
            abi.encode(
                keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
                keccak256(bytes(name)),
                keccak256(bytes("1")),
                block.chainid,
                address(this)
            )
        );
    }

    function permit(address holder, address spender, uint256 nonce, uint256 expiry, bool allowed, uint8 v, bytes32 r, bytes32 s)
        external
    {
        bytes32 digest = keccak256(
            abi.encodePacked(
                "\x19\x01", DOMAIN_SEPARATOR, keccak256(abi.encode(PERMIT_TYPEHASH, holder, spender, nonce, expiry, allowed))
            )
        );
        require(holder != address(0), "dai-permit: zero");
        require(holder == ecrecover(digest, v, r, s), "dai-permit: bad-sig");
        require(expiry == 0 || block.timestamp <= expiry, "dai-permit: expired");
        require(nonce == nonces[holder]++, "dai-permit: bad-nonce");
        _approve(holder, spender, allowed ? type(uint256).max : 0);
    }
}

/// @title BrokenPermitToken - a permit with the signature check REMOVED: it grants the allowance
///        from any (v,r,s) without recovering or comparing the signer (a real, catastrophic
///        permit-implementation bug class). Even a garbage signature drains it -> the harness must
///        fire. Deadline/nonce are kept so the ONLY difference from the correct token is the
///        missing signer check (the bug is isolated).
contract BrokenPermitToken is ToyErc20 {
    mapping(address => uint256) public nonces;

    constructor() ToyErc20("approval-locker Broken Permit Token") {}

    function permit(address owner, address spender, uint256 value, uint256 deadline, uint8, bytes32, bytes32)
        external
    {
        require(block.timestamp <= deadline, "permit: expired");
        nonces[owner]++;
        // BUG: no ecrecover, no signer == owner check. Anyone can set anyone's allowance.
        _approve(owner, spender, value);
    }
}
