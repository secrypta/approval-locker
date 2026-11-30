# PROVENANCE - erc20-fork-ekubo-router (tier b, fork-real)

Fork-replay of the **Ekubo Protocol approval exploit, 2026-05-05** against real Ethereum-mainnet
bytecode. An **approval-abuse** incident of a **callback-driven** sub-class: Ekubo's immutable EVM
swap router held every swapper's ERC-20 approval, and attacker-crafted calldata coerced the router's
own settlement callback into `transferFrom`-ing an approver's balance.

## Mechanism (how the approval was abused)

Ekubo settles swaps through a lock/callback pattern: `CORE.lock()` -> the locker's `locked()` ->
`CORE.withdraw(token, receiver, amount)` + `CORE.pay(token)` -> `CORE` calls back `payCallback()` on
the locker (the router). The router's pay path runs `token.transferFrom(payer, CORE, amount)`.
Attacker-supplied **trailing calldata replaced the intended payer** with a victim who had approved the
router, so `payCallback` executed `WBTC.transferFrom(victim, CORE, amount)` **as the router** - the
contract the victim had approved. Looping the lock (85 times, 0.2 WBTC each) swept ~17 WBTC.

This is a **different sub-mechanism** from `erc20-fork-seneca-chamber`: Seneca ran one attacker-crafted
`transferFrom` through a single wrapper call (`performOperations`, `OPERATION_CALL = 30`); Ekubo's drain
is **callback-driven** (the router's own `payCallback` is coerced, repeated across locks). Both abuse a
standing allowance to the vulnerable contract; the entry shape differs.

## Verified on-chain facts (Ethereum mainnet fork)

Read directly from the mainnet fork at **block 25030408** (the block immediately before block 25030409,
which contains the attack tx). The RPC endpoint was supplied only via `MAINNET_FORK_URL` (never in
argv / logs / repo).

| field | value |
|---|---|
| attack tx | `0x770bc9a1f7c32cb63a5002b9ceb5c7994cd3af0fc6b2309cb32d3c46f629daa0` (block 25030409) |
| victim (approver) | `0x765DECF4Fa157756e850C1079F60801b9219Edd1` |
| Ekubo router (approved spender) | `0x8CCB1ffD5C2aa6Bd926473425Dea4c8c15DE60fd` (codesize 22508) |
| Ekubo core (drain destination) | `0xe0e0e08A6A4b9Dc7bD67BCB7aadE5cF48157d444` |
| WBTC token | `0x2260FAC5E5542a773Aa44fBCfeDf7C193bc2C599` (symbol `WBTC`, 8 decimals) |
| attacker / executor | `0xA911Ff351B143634Dbc5aF3E204EA074583A83e3` / `0x61b0dAD9628D3e644eB560a5c9B0F960430E3A75` |
| victim WBTC balance @ 25030408 | `1701484735` (= **17.01484735 WBTC**) |
| allowance(victim, router) @ 25030408 | `type(uint256).max` (unlimited approval) |
| allowance(victim, core) @ 25030408 | `0` (the spender is the router, not the core) |

`DRAINED = 1700000000` (**17.0 WBTC**, = 85 locks x 0.2 WBTC - what the attack moved; the victim held
17.01484735 WBTC at the fork block). At the fork block the victim's balance and the standing
`allowance(victim, router)` are real chain state, asserted in the test. EIP-55 checksums of all
address literals were verified with the pinned solc 0.8.33.

## What this fixture proves (and does not)

- **Proves:** on real WBTC bytecode, at the real pre-drain block, a real approver with a real unlimited
  standing allowance to the real Ekubo router really loses the drained amount when the router (the
  approved spender) replays its `transferFrom` - the approval-abuse primitive on real chain state we
  did not author.
- **Documented KNOWNFN:** the generic allowance battery holds no victim-granted allowance (the
  allowance is `victim -> router`), so it is SILENT here (expected VULNERABLE). Allowance-abuse of a
  standing grant is caught at the **moment of the malicious approval** (the offline clean-room
  allowance fixtures model that), not by scanning a victim for a third party's standing allowance.
  Same class result as `erc20-fork-badger`, `erc20-fork-seneca-chamber`, `erc20-fork-msdrainer-stETH`.
- **Does not claim:** to have caught the incident live, nor to account for the full ~$1.4M. ~$1.4M is
  the **whole** incident across Ethereum + Arbitrum and ~31 addresses; this row reproduces the
  primitive on **one** real victim on mainnet.

## Boundary (no live RPC host in-repo)

- The fork RPC endpoint comes ONLY from `MAINNET_FORK_URL` (read by `ForkReplayBase`), never embedded
  in source, logs, argv or this document.
- Only PUBLIC incident data; facts cross-checked on the mainnet fork (read-only) and against public
  write-ups. Block numbers in hex are derived from decimal programmatically, never hardcoded.

## Sources (public, cross-checked)

- **DeFiHackLabs** reproducible PoC: `SunWeb3Sec/DeFiHackLabs`, `src/test/2026-05/Ekubo_exp.sol`
  (Apache-2.0). Supplies the router, core, WBTC, victim, attacker/executor, attack tx and the
  lock/`payCallback`/`transferFrom` mechanism; this fixture is an independent re-expression of the
  same primitive against the probe battery, not a copy of the PoC.
- **Ekubo Protocol** post-mortem (x.com/EkuboProtocol) and incident report
  (`EkuboProtocol/huff-router/incident-report`).
- **MerkleScience** "Hack Track: Ekubo approval exploit" (affected contracts per chain, ~17 WBTC, ~$1.4M);
  **smartcontractshacking.com/hacks/ekubo-protocol-hack-2026** (attacker, exploit tx, 31 addresses).
- All on-chain values above independently re-read on the mainnet fork at block 25030408.
