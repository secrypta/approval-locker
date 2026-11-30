// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

// approval-locker / address-mode incident-context (public product, educational).
//
// Static, verifiable mapping from an approval TYPE (and a known drainer spender) to a real,
// documented incident of that class. Purely educational: it helps a user understand "a standing
// approval of this shape is how <incident> drained <$>". No bug-finding, no network. Loss figures
// are taken from this kit's own provenance (fixtures/fork/*PROVENANCE.md, fixtures/nft/*) and public
// post-mortems; none are invented. Where a figure is an estimate or a single-victim slice of a
// larger incident, the string says so.
library IncidentContext {
    /// @notice Educational context for an approval kind ("erc20" | "nft" | "permit2").
    function forKind(string memory kind) internal pure returns (string memory) {
        bytes32 k = keccak256(bytes(kind));
        if (k == keccak256("erc20")) {
            return
            "ERC-20 standing-allowance abuse: a spender with a live allowance calls transferFrom. Real incidents: BadgerDAO front-end approval phishing ~$120M (Dec 2021); Seneca Chamber arbitrary-call ~$6.4M (Feb 2024); Ekubo router callback ~$1.4M.";
        }
        if (k == keccak256("nft")) {
            return
            "ERC-721 setApprovalForAll abuse: a blanket operator moves any token via transferFrom. Real incidents: Monkey Drainer phishing-as-a-service ~$12.972M (SlowMist est., Oct 2022-early 2023); the 2022 BAYC setApprovalForAll phishing.";
        }
        if (k == keccak256("permit2")) {
            return
            "Permit2 / signature allowance abuse: a phished allowance/signature lets a spender pull via Permit2.transferFrom. Related wallet-drainer incident: MS/Monkey-drainer stETH leg ~$15.88M (Etherscan at tx time; ~$24M with the rETH leg).";
        }
        return "";
    }

    /// @notice Specific incident for a known drainer spender (the blocklist seeds), else "".
    function forSpender(address spender) internal pure returns (string memory) {
        if (spender == 0x1FCdb04d0C5364FBd92C73cA8AF9BAA72c269107) {
            return "BadgerDAO Exploiter (Dec 2021 front-end approval phishing, ~$120M total; ~900 byvWBTC from this single victim).";
        }
        if (spender == 0x4c10a462CD1e639Da8A062aE8a33a23401120ab1) {
            return "MS/Monkey-drainer stETH exploiter (Sep 2023; stETH leg ~$15.88M at tx time, 9,579.21 stETH from this victim).";
        }
        return "";
    }
}
