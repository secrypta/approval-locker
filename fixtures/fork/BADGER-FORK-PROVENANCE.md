# PROVENANCE - erc20-fork-badger (tier b, fork-real)

Fork-replay of the **BadgerDAO front-end attack, 2021-12-02** against real mainnet bytecode.

## Verified on-chain facts (Etherscan)

Drain transaction `0x951babdddbfbbba81bbbb7991a959d9815e80cc5d9418d10e692f41541029869`:

| field | value |
|---|---|
| block | **13724086** (Dec-02-2021 12:00:23 AM UTC) |
| function | `transferFrom(address,address,uint256)` (MethodID `0x23b872dd`) |
| msg.sender (attacker spender) | `0x1FCdb04d0C5364FBd92C73cA8AF9BAA72c269107` (Etherscan tag "BadgerDAO Exploiter") |
| token (byvWBTC) | `0x4b92d19c11435614CD49Af1b589001b7c08cD4D5` (8 decimals) |
| from (victim holder) | `0x53461e4fddcc1385f1256ae24ce3505be664f249` (Etherscan tag "Celsius 23") |
| to (sink) | `0x4fbf7701b3078b5bed6f3e64df3ae09650ee7de5` (tag "BadgerDAO Exploiter 9") |
| amount | 896.85987522 byvWBTC (raw `89685987522`) |

Victim's prior approval (increaseAllowance granting the standing allowance to the attacker spender):
tx `0x5e4c7966b0eaddaf63f1c89fc1c4c84812905ea79c6bee9d2ada2d2e5afe1f34`.

**Fork block = 13724085** (the block immediately before the drain): at this block the victim's
byvWBTC balance and the standing `allowance(victim, attacker)` are real chain state.

Sources: https://rekt.news/badger-rekt (attacker address, drain/approval tx hashes, victim address,
$120M / ~900 byvWBTC single-victim figure) + Etherscan (block, token, amount, method, confirmed
above). Official Badger technical post-mortem (Mandiant-assisted) corroborates the timeline.

## What this fixture proves (and does not)

- **Real-state proof:** at block 13724085 the victim really held byvWBTC and really had a standing
  allowance to the attacker spender >= the drained amount (asserted in the test).
- **Impact-proof (`test_fork_badger_impact_proof`):** replaying the real drain primitive - the
  attacker spender's own `transferFrom` - on real bytecode drains exactly 896.85987522 byvWBTC from
  the victim. The incident is real and drainable at this block.
- **Generic battery = honest KNOWNFN:** our fixture-agnostic allowance probes hold no
  victim-granted allowance (the allowance is victim->attacker, and our probes are neither), so the
  generic battery is SILENT. Per **prove-before-claim** we do NOT claim a generic fork-real catch.
  This is the expected, documented limitation (see `RECON.md`): allowance-phishing is caught at the
  moment of the malicious approval (our clean-room `erc20-incident-*` fixtures model exactly that,
  where the victim approves the probe), not by scanning a victim for an arbitrary third party's
  standing allowance after the fact.

## RPC / boundary

Fork endpoint is read ONLY from `MAINNET_FORK_URL` (never embedded in source/logs/provenance/cache).
Offline `make gate` excludes this; run with `make replay` when the endpoint is configured.
