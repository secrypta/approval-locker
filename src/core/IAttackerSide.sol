// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title IAttackerSide - OPTIONAL self-declaration of a probe's own attacker-side addresses
/// @notice Used only by the general loss oracle (`ProbixBase.runBatteryGeneral`). A probe MAY
///         implement it to name the addresses it controls as the attacker (e.g. a sink EOA it
///         sends proceeds to). The probe always counts as attacker side itself; a probe that does
///         not implement this interface has no other attacker-side address.
///
///         The declaration is about the PROBE, never about a victim: the general oracle has no
///         victim list at all, it derives every non-attacker party from the attempt itself. A
///         probe that wrongly lists a victim as "its own" can only hide that victim's loss (a miss),
///         never create a detection: attacker-side addresses are excluded from the victims.
///         Read once, before the attempt (a probe cannot change it mid-attempt).
interface IAttackerSide {
    /// @return sinks addresses controlled by the probe as the attacker (may be empty)
    function attackerSinks() external view returns (address[] memory sinks);
}
