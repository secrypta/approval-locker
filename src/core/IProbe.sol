// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title IProbe - one adversarial attempt against a subject account
/// @notice A probe models a single approval-abuse drain scenario. It is driven at RUNTIME against
///         a `subject` (an account that holds approvable assets) and reports whether it actually
///         drained value as / through the account. This is the dynamic counterpart to a static
///         approval linter.
interface IProbe {
    /// @return id     stable probe id, e.g. "erc20.allowance-pull" / "nft.erc721.operator-drain"
    function id() external view returns (string memory);

    /// @notice Run the attempt against `subject`. MUST NOT revert on a blocked attempt;
    ///         a safe subject returns drained=false. A revert is treated as a probe error
    ///         (gate flags it), not as "safe".
    /// @param subject the account under test
    /// @return drained true iff the probe moved value out as / through the account (VULNERABLE signal)
    function attempt(address subject) external returns (bool drained);
}
