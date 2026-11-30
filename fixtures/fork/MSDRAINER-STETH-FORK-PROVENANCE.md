# PROVENANCE - erc20-fork-msdrainer-stETH (tier b, fork-real)

Fork-replay of the **2023-09-06 approval-phishing stETH drain** against Lido's real mainnet
bytecode. Scam Sniffer attributes the campaign to the drainer kit it tracks as **MS Drainer**.

## Verified on-chain facts (Etherscan explorer-web, not live-RPC)

Drain transaction `0xcbe7b32e62c7d931a28f747bba3a0afa7da95169fcf380ac2f7d54f3a2f77913`
(read on etherscan.io/tx/..., labelled "Phish / Hack"):

| field | value (verbatim from the explorer) |
|---|---|
| block | **18078908** (Sep-06-2023 05:31:35 PM +UTC) |
| status | Success |
| function | `transferFrom(address _sender,address _recipient,uint256 _amount)` (MethodID `0x23b872dd`) |
| from (tx sender = attacker spender) | `0x4c10a462CD1e639Da8A062aE8a33a23401120ab1` (Etherscan tag "Fake_Phishing186944") |
| interacted-with (token) | `0xae7ab96520DE3A18E5e111B5EaAb095312D7fE84` (Etherscan tag "Lido: stETH Token", 18 decimals) |
| transfer from (victim holder) | `0x13e382dfe53207E9ce2eeEab330F69da2794179E` |
| transfer to (sink) | `0x693B725a375f599F0b6EfA0d910E749E1Bec1555` (tag "Fake_Phishing186943") |
| amount | **9,579.212966327732523199 stETH** (raw `9579212966327732523199`); explorer USD at tx time **$15,876,546.16** |

Prior malicious approval (the standing allowance the drain spends):
`increaseAllowance(0x4c10a462CD1e639Da8A062aE8a33a23401120ab1,
1158472395435294898592384258348512586931256000000000000000000)` on stETH, **block 18078881**,
Sep-06-2023 17:26:11 UTC. The granted value is a HUGE FINITE value (~1.16e42 stETH human, i.e.
~1.16e60 raw / 1e18) - far above the balance but NOT `type(uint256).max`.

**Fork block = 18078907** (the block immediately before the drain, after the approval at 18078881):
at this block the victim's stETH balance and the standing `allowance(victim, attacker)` are real
chain state, asserted in the test.

## Sources (public, cross-checked)

- **Etherscan explorer-web** (on-chain provenance per boundary rule; no live-RPC): block, timestamp,
  method, from/to, token, amount, status - all confirmed above.
- **Scam Sniffer, "From Google to X Ads: Tracing the Crypto Wallet Drainer's $58 Million Trail"
  (2023-12-21)** - primary source for the MS Drainer attribution and the largest-victim figure:
  "One victim lost $24 million in September." The $24M is the combined stETH + rETH loss (the stETH
  leg alone is $15.88M per Etherscan at tx time; a second leg moved 4,850.98 rETH ~12s later).
- **maxavery.org/blog/approval-phishing-drainer-economy** - independent post-mortem; its
  Blockscout-sourced figures (block 18078908, 9,579.212966327732523199 stETH, the
  increaseAllowance amount, victim/attacker/sink/token addresses) match the Etherscan reads exactly.
- OpenZeppelin issue #4583 / PR #4585 (remove non-standard `increaseAllowance`/`decreaseAllowance`),
  merged 2023-09-12 and shipped in v5.0.0 - the mechanism's standard-library aftermath.

Attribution note: some September-2023 outlets named "Inferno Drainer" for this victim; Scam Sniffer's
later analysis tracks it as "MS Drainer". The on-chain drain primitive this fork replays does not
depend on the kit label.

## What this fixture proves (and does not)

- **Real-state proof:** at block 18078907 the victim really held >= 9,579.21 stETH and really had a
  standing allowance to the attacker spender >= the drained amount (asserted in
  `test_fork_msdrainer_steth_generic_battery`).
- **Impact-proof (`test_fork_msdrainer_steth_impact_proof`):** replaying the real drain primitive -
  the attacker spender's own `transferFrom` - on Lido's real stETH bytecode drains the drained
  amount from the victim. stETH is a rebasing / share-accounted token (`balanceOf` =
  `getPooledEthByShares(sharesOf)`), so the measured balance delta can differ from the nominal
  amount by 1-2 wei (integer division on shares); the impact-proof therefore asserts the deltas
  within a 2-wei tolerance. This is the correct oracle for a share-accounted token, not a looser
  check: an exact-equality assertion would be wrong for stETH, not more rigorous.
- **Generic battery = honest KNOWNFN:** our fixture-agnostic allowance probes hold no
  victim-granted allowance (the allowance is victim->attacker, and our probes are neither), so the
  generic battery is SILENT. Per **prove-before-claim** we do NOT claim a generic fork-real catch.
  This is the expected, documented limitation (see `RECON.md`): allowance-phishing is caught at the
  moment of the malicious approval (the offline clean-room `erc20-incident-msdrainer-stETH` models
  exactly that, where the victim approves the probe), not by scanning a victim for a third party's
  standing allowance after the fact.

## Incident count (no double-counting)

This fork row is the **fork-real counterpart of the offline clean-room
`erc20-incident-msdrainer-stETH`** - same incident. They live in separate manifests (offline
`fixtures/erc20` vs replay `fixtures/fork`) and separate gate runs (`make gate` vs `make replay`),
so neither run counts the incident twice; and the fork row's generic verdict is a KNOWNFN (not a
TP), so it adds no catch to the tally. The second leg of the same incident (4,850.98 rETH) is **not
a separate row** (one incident = one count).

## RPC / boundary

Fork endpoint is read ONLY from `MAINNET_FORK_URL` (never embedded in source/logs/provenance/cache).
Offline `make gate` excludes this; run with `make replay` when the endpoint is configured.
