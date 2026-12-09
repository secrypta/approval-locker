// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {SpenderTriage} from "../../src/triage/SpenderTriage.sol";

/// @title SpenderTriageTest - deterministic, offline coverage of every triage branch.
/// @notice The live address-mode sweep exercises known-malicious / legitimate / unknown-exposure on
///         real state; this pins ALL FOUR branches (including mutable-risk) without a fork, so the
///         classifier's precedence is verified in the offline gate too. Pure logic, no PROBIX verdict.
contract SpenderTriageTest is Test {
    function test_blocklist_is_known_malicious() public pure {
        // BadgerDAO exploiter (blocklist seed). Blocklist wins even if a proxy flag were set.
        string memory c = SpenderTriage.classify(0x1FCdb04d0C5364FBd92C73cA8AF9BAA72c269107, bytes32(uint256(1)));
        assertEq(c, "known-malicious");
    }

    function test_allowlist_is_legitimate() public pure {
        // OpenSea Seaport conduit (allowlist seed), not a proxy.
        string memory c = SpenderTriage.classify(0x1E0049783F008A0085193E00003D00cd54003c71, bytes32(0));
        assertEq(c, "legitimate");
    }

    function test_unlisted_proxy_is_mutable_risk() public pure {
        // Unlisted spender whose EIP-1967 impl slot is non-zero -> upgradeable code behind the approval.
        string memory c = SpenderTriage.classify(address(0xBEEF), bytes32(uint256(uint160(0xA11CE))));
        assertEq(c, "mutable-risk");
    }

    function test_unlisted_nonproxy_is_unknown_exposure() public pure {
        // Unlisted, not a proxy: a real exposure we do not vouch for (never silently downgraded).
        string memory c = SpenderTriage.classify(address(0xCAFE), bytes32(0));
        assertEq(c, "unknown-exposure");
    }

    function test_precedence_blocklist_over_allowlist_impossible_but_proxy_lowest() public pure {
        // An allowlisted spender that also looks like a proxy still classifies legitimate
        // (allowlist precedes the proxy flag): canonical infra is often upgradeable by design.
        string memory c = SpenderTriage.classify(0x000000000022D473030F116dDEE9F6B43aC78BA3, bytes32(uint256(1)));
        assertEq(c, "legitimate");
    }

    // --- seed coverage: every allowlist seed classifies `legitimate` (not a proxy) -----------------

    function test_allowlist_seeds_all_legitimate() public pure {
        address[9] memory seeds = [
            0x000000000022D473030F116dDEE9F6B43aC78BA3, // Permit2
            0x1E0049783F008A0085193E00003D00cd54003c71, // Seaport 1.x conduit
            0x00000000000000ADc04C56Bf30aC9d3c0aAF14dC, // Seaport 1.5
            0x0000000000000068F116a894984e2DB1123eB395, // Seaport 1.6
            0x7a250d5630B4cF539739dF2C5dAcb4c659F2488D, // Uniswap V2 Router 2
            0xE592427A0AEce92De3Edee1F18E0157C05861564, // Uniswap V3 SwapRouter (original)
            0x68b3465833fb72A70ecDF485E0e4C7bD8665Fc45, // Uniswap V3 SwapRouter02
            0x3fC91A3afd70395Cd496C647d5a6CC9D4B2b7FAD, // Uniswap Universal Router (v1.2)
            0xC92E8bdf79f0507f65a392b0ab4667716BFE0110 // CoW Protocol GPv2VaultRelayer
        ];
        for (uint256 i; i < seeds.length; ++i) {
            assertEq(SpenderTriage.classify(seeds[i], bytes32(0)), "legitimate");
        }
    }

    // --- seed coverage: every blocklist seed classifies `known-malicious` (blocklist wins over proxy) -

    function test_blocklist_seeds_all_known_malicious() public pure {
        address[5] memory seeds = [
            0x1FCdb04d0C5364FBd92C73cA8AF9BAA72c269107, // BadgerDAO Exploiter
            0x4c10a462CD1e639Da8A062aE8a33a23401120ab1, // MS/Monkey-drainer stETH exploiter
            0x94641c01a4937f2C8eF930580cF396142a2942DC, // Seneca attacker
            0xA911Ff351B143634Dbc5aF3E204EA074583A83e3, // Ekubo attacker
            0x61b0dAD9628D3e644eB560a5c9B0F960430E3A75 // Ekubo executor
        ];
        for (uint256 i; i < seeds.length; ++i) {
            // blocklist precedence: even with a non-zero proxy slot the class stays known-malicious.
            assertEq(SpenderTriage.classify(seeds[i], bytes32(uint256(1))), "known-malicious");
        }
    }

    // --- honesty boundary (hard): uncovered -> unknown-exposure, NEVER a silent downgrade -----------

    /// @notice An unlisted spender that is plausibly real infrastructure (a DEX router not in our
    ///         seed) must NOT be downgraded to `legitimate`. Covered-only honesty: we vouch for a
    ///         spender only if it is actually in the seed. Here: the Seneca Chamber and Ekubo router -
    ///         real, vulnerable-but-legitimate contracts we deliberately do NOT blocklist - are also
    ///         not allowlisted, so (no proxy flag supplied) they fall to `unknown-exposure`.
    function test_unlisted_real_infra_is_not_legitimate() public pure {
        // Seneca Chamber (EIP-1167 minimal-proxy clone, not blocklisted, not allowlisted).
        assertEq(SpenderTriage.classify(0x65c210c59B43EB68112b7a4f75C8393C36491F06, bytes32(0)), "unknown-exposure");
        // Ekubo router (immutable contract, abused but not a drainer address).
        assertEq(SpenderTriage.classify(0x8CCB1ffD5C2aa6Bd926473425Dea4c8c15DE60fd, bytes32(0)), "unknown-exposure");
    }

    /// @notice 1inch V6 was NOT seeded (mainnet address unconfirmed at seeding time, see PROVENANCE).
    ///         A spender we could not verify must read `unknown-exposure`, never falsely `legitimate`.
    function test_unverified_candidate_is_unknown_not_legitimate() public pure {
        string memory c = SpenderTriage.classify(0x111111125421cA6dc452d289314280a0f8842A65, bytes32(0));
        assertEq(c, "unknown-exposure");
    }

    /// @notice The classifier is pure/deterministic: no network, no state, same input -> same class.
    function test_classify_is_deterministic() public pure {
        address s = address(0xD00D);
        assertEq(SpenderTriage.classify(s, bytes32(0)), SpenderTriage.classify(s, bytes32(0)));
        assertEq(SpenderTriage.classify(s, bytes32(0)), "unknown-exposure");
    }
}
