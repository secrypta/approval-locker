// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {IProbe} from "./IProbe.sol";

/// @title IBattery - a UNIVERSAL probe battery (one per layer), run unchanged on every subject.
/// @notice A layer implements it (e.g. an approvals default battery); tests
///         run it with `ProbixBase.runBatteryFrom(id, subject, battery, asset)`.
///         A battery receives only the subject and the asset to watch - never fixture specifics -
///         so it cannot be fitted to a fixture: the same probes, with the same parameters, run on
///         every vulnerable and every safe subject, and the per-probe matrix is a real
///         cross-matrix rather than an author-chosen pairing.
interface IBattery {
    /// @return stable, versioned id of the battery (e.g. "approvals.default.v1"); reported per fixture
    ///         so a result always names the exact battery it came from.
    function id() external view returns (string memory);

    /// @notice Fresh probe instances for one subject. MUST depend only on (subject, asset).
    /// @param subject the account under test
    /// @param asset   the asset the battery watches (address(0) = native ETH)
    function probes(address subject, address asset) external returns (IProbe[] memory);
}
