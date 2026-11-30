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
}
