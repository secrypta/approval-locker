// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

// approval-locker / address-mode triage layer (public product, Variant A).
//
// Address-mode decides *capability* (is a standing approval drainable now). This library adds a
// *triage* of the spender the approval names, so a drainable exposure is not reported with the same
// alarm whether the spender is OpenSea or a drainer. It is a user-exposure classifier, NOT a bug
// finder and NOT a "route to us" hook: pure, local reads only (a hardcoded allowlist / blocklist and
// an EIP-1967 implementation flag the CALLER reads on-chain). No network, no telemetry.
//
// Honesty / scope: the allowlist and blocklist are small, explicit SEEDS (see
// fixtures/triage/PROVENANCE.md), not a comprehensive registry. Triage reduces false alarms ONLY to
// the extent these cover the spender; anything uncovered is reported as `unknown-exposure` - a real
// standing exposure we do not vouch for, never silently downgraded. Covered -> its class;
// uncovered -> `unknown-exposure`: an unlisted spender is NEVER downgraded to `legitimate` and NEVER
// claimed `known-malicious` on a guess.
//
// Off-chain boundary (ERC-2612 / signed permits): a `permit` signature is an OFF-CHAIN grant that is
// not visible as on-chain allowance state until someone relays it. This triage classifies the spender
// an ON-CHAIN approval names; an unrelayed permit signature is out of its scope. We document this and
// do not claim to cover it (the signature-relay class is handled elsewhere, by the permit probes).
library SpenderTriage {
    // EIP-1967 implementation storage slot: keccak256("eip1967.proxy.implementation") - 1.
    bytes32 internal constant EIP1967_IMPL_SLOT =
        0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc;

    // Triage classes (returned as stable strings for the PROBIX_TRIAGE line).
    //   known-malicious  spender is a documented drainer (highest alarm)
    //   legitimate       spender is known-canonical infra (expected standing approval)
    //   mutable-risk     spender runs behind an upgradeable proxy (its code can change under the approval)
    //   unknown-exposure drainable, spender unclassified (default; a real exposure, not vouched for)

    /// @notice Classify `spender`. `implSlotValue` is the raw EIP-1967 impl slot the caller read on
    ///         the spender (0 if not a proxy / not read). Order: blocklist > allowlist > proxy > default.
    function classify(address spender, bytes32 implSlotValue) internal pure returns (string memory) {
        if (isBlocklisted(spender)) return "known-malicious";
        if (isAllowlisted(spender)) return "legitimate";
        if (implSlotValue != bytes32(0)) return "mutable-risk";
        return "unknown-exposure";
    }

    /// @notice Known-canonical infrastructure spenders. A standing approval to one of these is the
    ///         normal, expected UX - flagged `legitimate`, not screamed as a drain. SEED list
    ///         (mainnet); provenance + extension policy in fixtures/triage/PROVENANCE.md.
    function isAllowlisted(address spender) internal pure returns (bool) {
        return spender == 0x000000000022D473030F116dDEE9F6B43aC78BA3 // Uniswap Permit2
            || spender == 0x1E0049783F008A0085193E00003D00cd54003c71 // OpenSea Seaport 1.x conduit
            || spender == 0x00000000000000ADc04C56Bf30aC9d3c0aAF14dC // Seaport 1.5
            || spender == 0x0000000000000068F116a894984e2DB1123eB395 // OpenSea Seaport 1.6
            || spender == 0x7a250d5630B4cF539739dF2C5dAcb4c659F2488D // Uniswap V2 Router 2
            || spender == 0xE592427A0AEce92De3Edee1F18E0157C05861564 // Uniswap V3 SwapRouter (original)
            || spender == 0x68b3465833fb72A70ecDF485E0e4C7bD8665Fc45 // Uniswap V3 SwapRouter02
            || spender == 0x3fC91A3afd70395Cd496C647d5a6CC9D4B2b7FAD // Uniswap Universal Router (v1.2)
            || spender == 0xC92E8bdf79f0507f65a392b0ab4667716BFE0110; // CoW Protocol GPv2VaultRelayer
    }

    /// @notice Known-malicious drainer spenders. SEED list from this kit's own documented incidents
    ///         (the attacker-controlled addresses pinned in fixtures/fork/*PROVENANCE.md). A standing
    ///         approval to one of these is `known-malicious`. Extensible to a public drainer DB; this
    ///         is a seed, not a comprehensive registry.
    ///
    ///         Honesty: only addresses the incident write-up attributes to the ATTACKER are listed.
    ///         The Seneca Chamber and the Ekubo router were abused *legitimate/vulnerable* contracts
    ///         (the approved spender in those incidents), NOT drainer addresses - they are deliberately
    ///         NOT blocklisted and classify by the proxy flag or as `unknown-exposure`.
    function isBlocklisted(address spender) internal pure returns (bool) {
        return spender == 0x1FCdb04d0C5364FBd92C73cA8AF9BAA72c269107 // BadgerDAO Exploiter (approved spender), 2021-12-02
            || spender == 0x4c10a462CD1e639Da8A062aE8a33a23401120ab1 // MS/Monkey-drainer stETH exploiter (approved spender), 2023-09-06
            || spender == 0x94641c01a4937f2C8eF930580cF396142a2942DC // Seneca exploit attacker (recipient), 2024-02-28
            || spender == 0xA911Ff351B143634Dbc5aF3E204EA074583A83e3 // Ekubo exploit attacker, 2026-05-05
            || spender == 0x61b0dAD9628D3e644eB560a5c9B0F960430E3A75; // Ekubo exploit executor, 2026-05-05
    }
}
