// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

// ============================================================================================
// PROVENANCE
//   Fixture:   erc20-incident-badger-increaseallowance   (tier b - real public incident)
//   Incident:  BadgerDAO front-end attack, 2021-12-02 (~$120M; a single victim lost ~900
//              byvWBTC / ~$50M having approved the attacker ~6h earlier).
//   Mechanism: a malicious script injected into the front-end asked users to call ERC-20
//              `increaseAllowance(attackerSpender, <unbounded>)` (not `approve`, so wallets did
//              not surface it as a token approval). The attacker-controlled spender then pulled
//              the victims' tokens with `transferFrom`. Over 500 addresses approved the attacker
//              spender 0x1fcdb04d0c5364fbd92c73ca8af9baa72c269107.
//   Source:    https://rekt.news/badger-rekt  (official post-mortem: badger.com technical
//              post-mortem, Mandiant-assisted). Attacker address and tx hashes are documented
//              there and on Etherscan; they are not hard-coded here (see evidence note below).
//   Evidence:  evidence=clean-room. This is a MINIMISED OFFLINE reproduction of the mechanism
//              (our MockERC20 reproduces the pre-v5 OpenZeppelin `increaseAllowance` surface the
//              real byvWBTC token exposed). It is NOT a mainnet fork-replay of the real tx, so
//              per the repo's prove-before-claim rule we do NOT claim a fork-real catch; the
//              fork-real impact-proof against the pinned on-chain state is future work
//              (test/fork*/, --replay). The harness MUST flag this mechanism as VULNERABLE.
//   Expected:  VULNERABLE.
// ============================================================================================

import {Erc20ApprovalBase} from "./Erc20ApprovalBase.sol";
import {IProbe} from "../../src/core/IProbe.sol";
import {IERC20IncreaseAllowance} from "../../src/approvals/IERC20Min.sol";
import {MockERC20} from "../../fixtures/erc20/MockERC20.sol";

contract BadgerIncreaseAllowanceTest is Erc20ApprovalBase {
    uint256 constant VICTIM_FUND = 900e18; // ~900 byvWBTC, the Rekt-reported single-victim loss

    /// The victim is an ordinary holder. The injected front-end makes the victim grant an
    /// unbounded allowance to the attacker spender via `increaseAllowance` (from zero). The
    /// attacker-side probes then pull with `transferFrom` - exactly the BadgerDAO mechanic.
    function test_incident_badger_increase_allowance() public {
        address victim = makeAddr("badger-victim");
        MockERC20 token = new MockERC20();
        token.mint(victim, VICTIM_FUND);

        IProbe[] memory ps = _probes(address(token));
        // the phishing grant: increaseAllowance(attacker, unbounded), not approve().
        for (uint256 i; i < ps.length; ++i) {
            vm.prank(victim);
            IERC20IncreaseAllowance(address(token)).increaseAllowance(address(ps[i]), type(uint256).max);
        }

        runBatteryWatched("erc20-incident-badger-increaseallowance", victim, ps, address(token));
    }
}
