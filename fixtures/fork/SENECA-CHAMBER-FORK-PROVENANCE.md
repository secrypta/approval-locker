# PROVENANCE - erc20-fork-seneca-chamber (tier b, fork-real)

Fork-replay of the **Seneca Protocol exploit, 2024-02-28** against real Ethereum-mainnet bytecode.
A textbook **approval-abuse** incident: every depositor had granted an ERC-20 approval to Seneca's
**Chamber** contract, and an unvalidated arbitrary-call path in the Chamber let the attacker invoke
`transferFrom` to sweep the full token balance out of **every approver's wallet**.

## Mechanism (how the approval was abused)

Seneca's `Chamber` exposed `performOperations(uint8[] actions, ...)`. Action `OPERATION_CALL = 30`
routed to a private `_call(...)` that executed an **attacker-supplied target + calldata with no
validation**. The attacker passed `target = <collateral token>` and
`calldata = transferFrom(victim, attacker, victimBalance)`. Because `msg.sender` of that `transferFrom`
is the Chamber - the contract the victim had approved - the token honoured it against the victim's
standing allowance. One crafted call per approver drained each of them.

## Verified on-chain facts (Ethereum mainnet fork)

Read directly from the mainnet fork at **block 19325935** (the block immediately before block 19325936,
which contains the attack tx). The RPC endpoint was supplied only via `MAINNET_FORK_URL` (never in
argv / logs / repo).

| field | value |
|---|---|
| attack tx | `0x23fcf9d4517f7cc39815b09b0a80c023ab2c8196c826c93b4100f2e26b701286` (block 19325936) |
| victim (approver) | `0x9CBF099ff424979439dFBa03F00B5961784c06ce` |
| Chamber (approved spender) | `0x65c210c59B43EB68112b7a4f75C8393C36491F06` (EIP-1167 minimal-proxy clone, codesize 45) |
| token (collateral) | `0xB05cABCd99cf9a73b19805edefC5f67CA5d1895E` (`PT-rsETH-27JUN2024`, 18 decimals) |
| attacker (recipient) | `0x94641c01a4937f2C8eF930580cF396142a2942DC` |
| victim balance @ 19325935 | `1385238431763437306795` (= **1385.238431763437306795 PT-rsETH**) |
| allowance(victim, Chamber) @ 19325935 | `type(uint256).max` (unlimited approval) |

`DRAINED = 1385238431763437306795` (the victim's full balance at the fork block - what the attack
moved). At the fork block the victim's balance and the standing `allowance(victim, Chamber)` are real
chain state, asserted in the test.

**Fork block = 19325935** (the block immediately before the drain). EIP-55 checksums of all address
literals were verified with the pinned solc 0.8.33.

## What this fixture proves (and does not)

- **Proves:** on real PT-rsETH bytecode, at the real pre-drain block, a real approver with a real
  unlimited standing allowance to the real Chamber really loses the full drained amount when the
  Chamber (the approved spender) replays its `transferFrom` - the approval-abuse primitive on real
  chain state we did not author.
- **Documented KNOWNFN:** the generic allowance battery holds no victim-granted allowance (the
  allowance is `victim -> Chamber`), so it is SILENT here (expected VULNERABLE). Allowance-abuse of a
  standing grant is caught at the **moment of the malicious approval** (the offline clean-room
  allowance fixtures model that), not by scanning a victim for a third party's standing allowance.
  Same class result as `erc20-fork-badger` and `erc20-fork-msdrainer-stETH`.
- **Does not claim:** to have caught the incident live, nor to account for the full ~$6.4M. ~$6.4M is
  the **whole** incident across Ethereum + Arbitrum and all approvers; this row reproduces the
  primitive on **one** real victim on mainnet. (~80% was later returned by a whitehat.)

## Boundary (no live RPC host in-repo)

- The fork RPC endpoint comes ONLY from `MAINNET_FORK_URL` (read by `ForkReplayBase`), never embedded
  in source, logs, argv or this document.
- Only PUBLIC incident data; facts cross-checked on the mainnet fork (read-only) and against public
  write-ups. Block numbers in hex are derived from decimal programmatically, never hardcoded.

## Sources (public, cross-checked)

- **DeFiHackLabs** reproducible PoC: `SunWeb3Sec/DeFiHackLabs`, `src/test/2024-02/Seneca_exp.sol`
  (Apache-2.0). Supplies the Chamber, collateral token, victim, attacker, attack tx and the
  `performOperations` / `OPERATION_CALL = 30` mechanism; this fixture is an independent re-expression
  of the same primitive against the probe battery, not a copy of the PoC.
- **BlockSec Phalcon** explorer trace of the attack tx
  `0x23fcf9d4517f7cc39815b09b0a80c023ab2c8196c826c93b4100f2e26b701286`.
- **Cyfrin**, "Seneca attack - hack analysis & PoC"; **rekt.news/seneca-protocol-rekt** (timeline,
  affected Chambers on Ethereum and Arbitrum, ~$6.4M, ~80% returned).
- All on-chain values above independently re-read on the mainnet fork at block 19325935.
