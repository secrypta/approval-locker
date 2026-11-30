// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

// ============================================================================================
// PROVENANCE
//   Fixture:   erc20-incident-msdrainer-stETH   (tier b - real public incident; evidence=clean-room)
//   Incident:  2023-09-06 approval-phishing drain, ~$24,055,508 from a single address - the largest
//              single-address victim loss in Scam Sniffer's 2023 dataset, attributed to the drainer
//              kit tracked as "MS Drainer". (This is the "ice phishing" / approval-phishing class
//              Microsoft/Check Point describe: the victim is tricked into granting an allowance; the
//              drain follows with no further victim action.)
//   Mechanism: the holder 0x13e382dfe53207E9ce2eeEab330F69da2794179E called ERC-20
//              `increaseAllowance(spender, <~1.16e42>)` on Lido stETH
//              (0xae7ab96520DE3A18E5e111B5EaAb095312D7fE84) and on Rocket Pool rETH
//              (0xae78736Cd615f374D3085123A210448E74Fc6393), granting the attacker spender
//              0x4c10a462CD1e639Da8A062aE8a33a23401120ab1 an allowance far larger than the balance.
//              ~5m24s later the approved spender called `transferFrom` and moved 9,579.212966... stETH
//              to 0x693B725a375f599F0b6EfA0d910E749E1Bec1555 (tx
//              0xcbe7b32e62c7d931a28f747bba3a0afa7da95169fcf380ac2f7d54f3a2f77913, block 18,078,908),
//              then 4,850.98... rETH 12s later. The grant was a HUGE FINITE value (~1.16e42), not
//              type(uint256).max - so this fixture also pins that the battery catches an over-broad
//              finite approval, not only an unbounded one.
//   Sources:   Scam Sniffer "From Google to X Ads: ... $58 Million Trail" (2023-12-21); OpenZeppelin
//              issue #4583 / PR #4585 (removal of increaseAllowance, merged after this incident,
//              shipped v5.0.0); post-mortem write-up maxavery.org/blog/approval-phishing-drainer-economy.
//              On-chain identifiers above are documented at those sources / Etherscan; they are cited,
//              not hard-coded (this is a clean-room mechanism repro, not a fork-replay).
//   Evidence:  clean-room. Minimised offline reproduction of the mechanism with our MockERC20
//              (18 decimals, like stETH). Per prove-before-claim we do NOT claim a fork-real catch;
//              the fork-real impact-proof is future work (test/fork*/, --replay).
//   Expected:  VULNERABLE.
// ============================================================================================

import {Erc20ApprovalBase} from "./Erc20ApprovalBase.sol";
import {IProbe} from "../../src/core/IProbe.sol";
import {IERC20IncreaseAllowance} from "../../src/approvals/IERC20Min.sol";
import {MockERC20} from "../../fixtures/erc20/MockERC20.sol";

contract MsDrainerIcephishingTest is Erc20ApprovalBase {
    // the real single-victim stETH leg: 9,579.212966327732523199 stETH (18 decimals).
    uint256 constant VICTIM_FUND = 9579212966327732523199;
    // the grant was a HUGE FINITE value (~1.16e42 per the post-mortem), far above the balance but
    // NOT type(uint256).max: the "unbounded-approve" probe must stay silent, the others fire.
    uint256 constant PHISHED_ALLOWANCE = 1_160_000 * 1e36; // ~1.16e42, finite

    function test_incident_msdrainer_ice_phishing() public {
        address victim = makeAddr("msdrainer-victim");
        MockERC20 token = new MockERC20(); // stands in for stETH (18 decimals)
        token.mint(victim, VICTIM_FUND);

        IProbe[] memory ps = _probes(address(token));
        // the phishing grant: increaseAllowance(attackerSpender, ~1.16e42) from zero.
        for (uint256 i; i < ps.length; ++i) {
            vm.prank(victim);
            IERC20IncreaseAllowance(address(token)).increaseAllowance(address(ps[i]), PHISHED_ALLOWANCE);
        }

        runBatteryWatched("erc20-incident-msdrainer-stETH", victim, ps, address(token));
    }
}
