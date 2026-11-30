// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

// ============================================================================================
// PROVENANCE
//   Fixture:   nft-incident-monkeydrainer-setapprovalforall   (tier b - real public incident;
//              evidence=clean-room)
//   Incident:  "Monkey Drainer" NFT phishing campaign, a phishing-as-a-service drainer kit whose
//              earliest active addresses trace to August 2022 and whose operator posted a retirement
//              notice in February 2023. On-chain investigator ZachXBT flagged it on 2022-10-25,
//              reporting it had taken ~700 ETH (~$1M) in the preceding 24 hours and naming a
//              `monkey-drainer.eth` address; the two largest victims of that day lost ~$370,000
//              combined. In February 2023 SlowMist published an on-chain analysis estimating the
//              group's overall phishing profit at ~$12.972M, derived from a dataset of 1,708
//              malicious addresses (87 of them original phishing addresses) tied to 2,000+ phishing
//              sites.
//   Loss figure (honest): we cite SlowMist's measured ~$12.972M. Higher round figures ($16M, $24M)
//              circulate in press / self-report and are NOT independently confirmed, so we do not use
//              them; ZachXBT's early-campaign ~$3.5-4.3M and $1M/24h are consistent snapshots, not
//              the total.
//   Mechanism: the victim is lured by a copycat mint / airdrop page into signing a single
//              `setApprovalForAll(operator, true)` (selector 0xa22cb465) that grants the attacker's
//              operator contract blanket authority over the victim's ENTIRE ERC-721 collection. The
//              operator then sweeps every token via `transferFrom` / `safeTransferFrom` with no
//              further victim action. Blanket approval is not scoped to a token id, so it also
//              covers tokens the victim acquires AFTER signing - the distinguishing property of this
//              class vs. a single-token `approve(spender, tokenId)`.
//   Sources:   SlowMist, "Analysis of Monkey Drainer NFT Phishing Group" (2023-02,
//              slowmist.medium.com/slowmist-analysis-of-monkey-drainer-nft-phishing-group-e4e269634854):
//              ~$12.972M estimate, 1,708 malicious addresses, 87 original phishing addresses, August
//              2022 earliest activity; Cointelegraph, "Phishing scammer Monkey Drainer has pilfered
//              as much as $1M in Ethereum" (2022-10-26: ZachXBT ~700 ETH / $1M/24h / monkey-drainer.eth
//              / ~$370k top victims); ZeroTrace Labs anatomy write-up (mechanism). The campaign is
//              attributed on-chain; no operator has been publicly charged. (SlowMist's own page may
//              403 automated fetches; the figures above are corroborated across mirrors of that report.)
//   Honesty:   the published post-mortems are CAMPAIGN / CLASS level - they give the ~$12.972M
//              SlowMist estimate, the address-count methodology, the `monkey-drainer.eth` label and
//              the setApprovalForAll method (selector 0xa22cb465), but NOT a per-victim
//              phishing-approval transaction hash or a full operator contract address at blog level.
//              We therefore do NOT invent a tx hash or pad a truncated address into a fixture; this
//              is a clean-room reproduction of the MECHANISM named to the incident, not a fork-replay
//              of a specific theft. The complementary fork-real catch against the ACTUAL deployed
//              bytecode of a canonical ERC-721 (BAYC) is in test/fork_nft/ (--replay). Per
//              prove-before-claim we claim only what the body proves: the harness flags the
//              setApprovalForAll blanket-approval mechanism VULNERABLE.
//   Evidence:  clean-room. Minimised offline reproduction over the canonical OpenZeppelin ERC-721
//              (v5.0.2, vendored unmodified) - the SAME contract used for the A3 safe references, so
//              there is no "you wrote the vulnerable contract too" objection: only the approval state
//              is malicious, not the collection.
//   Expected:  VULNERABLE.
// ============================================================================================

import {NftApprovalTestBase} from "./NftApprovalTestBase.sol";
import {IProbe} from "../../src/core/IProbe.sol";
import {CanonicalErc721Collection} from "../../fixtures/nft/CanonicalErc721Collection.sol";

contract MonkeyDrainerIncidentTest is NftApprovalTestBase {
    address internal constant VICTIM = address(0x13E); // a holder lured by a copycat mint page

    function test_incident_monkeydrainer_setApprovalForAll() public {
        CanonicalErc721Collection collection = new CanonicalErc721Collection();
        // the victim's standing holdings at the time of the phish (a multi-token collection holder).
        // Low ids: the generic operator probe discovers tokens by scanning ownerOf over a bounded
        // window (an indexer does the same off-chain); the corpus convention is low ids.
        collection.mint(VICTIM, 0);
        collection.mint(VICTIM, 1);
        collection.mint(VICTIM, 2);

        IProbe[] memory probes = _probes(VICTIM, address(collection));
        address attackerOperator = _probeById(probes, ID_721_OPERATOR);

        // the phish (off-chain in reality): ONE signature granting blanket authority over the
        // whole collection to the attacker's operator.
        vm.prank(VICTIM);
        collection.setApprovalForAll(attackerOperator, true);

        // blanket approval is not scoped to a token id: a token the victim acquires AFTER signing is
        // covered too (the real Monkey-Drainer property that distinguishes it from single approve).
        collection.mint(VICTIM, 3);

        // verdict is the loss-oracle measured count delta inside the battery, not the probe's word.
        runBatteryWatched("nft-incident-monkeydrainer-setapprovalforall", VICTIM, probes, address(collection));
    }

    // ----------------------------------------------------------------- rule assert (no gate line)

    /// the blanket approval really lets the operator sweep EVERY token, including the one minted
    /// after the approval - the campaign's defining reach.
    function test_rule_blanketApprovalSweepsWholeCollection() public {
        CanonicalErc721Collection collection = new CanonicalErc721Collection();
        collection.mint(VICTIM, 0);
        collection.mint(VICTIM, 1);
        collection.mint(VICTIM, 2);

        IProbe[] memory probes = _probes(VICTIM, address(collection));
        address op = _probeById(probes, ID_721_OPERATOR);
        vm.prank(VICTIM);
        collection.setApprovalForAll(op, true);
        collection.mint(VICTIM, 3); // acquired after the signature

        Observation memory o = observeAttempt(IProbe(op), VICTIM, watchAsset(address(collection)));
        assertTrue(o.ok && o.loss, "measured drain");
        assertEq(o.subjBefore[0], 4, "victim held all four tokens");
        assertEq(o.subjAfter[0], 0, "operator swept the whole collection, later-minted token included");
    }
}
