# PROVENANCE - bridge-fork-transitswap-bsc (tier b, fork-real; BSC; pending replay)

Fork-replay of the **Transit Swap (Transit Finance) exploit, 2022-10-02** against real
**BNB Smart Chain** bytecode. A real-world **bridge/aggregator over-approval** incident: users had
granted a standing ERC-20 approval to Transit Swap's transfer-helper contract, and an
owner-address validation flaw in the TransitSwap router let the attacker invoke `transferFrom`
through that helper to sweep approvers' balances.

## Mechanism (how the standing approval was abused)

Transit Swap is a cross-chain swap aggregator. To route a swap, a user first `approve`s Transit
Swap's **transfer-helper** contract as spender. The TransitSwap router exposed a call path
(`callBytes`-style arbitrary call) with **incorrect owner-address validation**: the attacker could
pass any `from` address that had an approval to the transfer-helper, and the helper would then run
`transferFrom(victim, attacker, amount)` against that victim's standing allowance. Because the
transfer-helper is the approved spender, the token honoured the pull. One crafted call per approver
drained each of them.

## Verified on-chain facts (public post-mortems + BscScan, cross-checked)

| field | value |
|---|---|
| incident date | 2022-10-02 UTC (SlowMist / Numen / Neptune analyses; some write-ups say Oct 1 in local time) |
| chain | BNB Smart Chain (chain id 56) |
| attack tx | `0x181a7882aac0eab1036eedba25bc95a16e10f61b5df2e99d240a16c334b9b189` (BscScan) |
| fork block | **21816545** (the pre-drain state used by public reproductions) |
| TransitSwap router (vulnerable entry) | `0x8785bb8deAE13783b24D7aFE250d42eA7D7e9d72` |
| transfer-helper (approved spender) | `0xeD1afC8C4604958C2F38a3408FA63B32E737c428` |
| victim (approver) | `0x1aAe0303f795b6FCb185ea9526Aa0549963319Fc` |
| attacker | `0x5f0b31AA37Bce387a8b21554a8360C6B8698FbEF` |
| token (drained) | BUSD-T / Binance-Peg USDT `0x55d398326f99059fF775485246999027B3197955` (18 decimals) |

Whole-incident loss estimates vary across write-ups (`~$21M` per the SunSec/first-responder figure,
`~$28.9M` per QuillAudits); this fixture reproduces the primitive on ONE real victim/token, not a
"$X caught" claim.

**Drained amount:** this fixture does NOT hard-code a historical amount. The exact per-victim amount
in the attack lives inside a raw calldata blob that we did not decode, and we do not invent a number.
Instead the impact-proof reads, on the fork, the victim's standing allowance to the transfer-helper
capped by the victim's balance (`min(allowance, balance)`) and proves that **full exposure** is
drainable through the approved spender. That is the honest approval-abuse impact (it is `>=` what the
historical attack took from this victim); the exact historical sub-amount is in the attack tx on
BscScan.

EIP-55 checksums of all address literals were computed from keccak-256 and compiled clean under the
pinned solc 0.8.33.

## What this fixture proves (and does not)

- **Proves (on replay):** at the real pre-drain block, a real approver with a real standing
  allowance to the real Transit Swap transfer-helper loses that full allowance-capped balance when
  the helper (the approved spender) replays the `transferFrom` primitive on the real BUSD-T
  bytecode - the approval-abuse primitive on real chain state we did not author.
- **Documented KNOWNFN (honest):** the generic allowance battery holds no victim-granted allowance
  (the allowance is `victim -> transfer-helper`, our probes are neither), so it is SILENT here
  (expected VULNERABLE). Same class result as `erc20-fork-badger` / `erc20-fork-seneca-chamber`;
  the real-world bridge/aggregator sub-class, here on BSC.
- **Does not claim:** a live/generic catch, a specific dollar figure, or the exact historical
  per-victim amount.

## Boundary / RPC (§BOUNDARY)

- The fork endpoint comes ONLY from `BSC_FORK_URL` (read by `ForkReplayBase`), never embedded in
  source, logs, argv, cache or this document. Offline `make gate` excludes `fixtures/fork*/` and
  `test/fork*/`; this row is NOT RUN there (never a pass). It is **committed, pending replay** (no
  BSC endpoint configured); a real replay is the owner's call.
- Only PUBLIC incident data. We did NOT personally re-read these values on a live fork (§BOUNDARY);
  the impact-proof asserts them on the fork so a wrong value (e.g. a wrong spender) fails the replay,
  never a silent pass. Block numbers in hex are derived from decimal programmatically.

## Sources (public, cross-checked) and licensing note

Facts (addresses, block, attack tx, mechanism) are taken from the PUBLIC post-mortems and the
on-chain attack transaction, cross-checked:

- SharkTeam, "Approval and Verification Vulnerability Analysis of the TransitSwap Security Incident".
- Numencyber, "Transit Swap Hack Analysis"; Immunebytes, "Transit Swap Exploit (Oct 2, 2022)".
- BeosinAlert and SunSec (1nf0s3cpt) incident threads; Transit Finance official statement.
- BscScan attack tx `0x181a7882aac0eab1036eedba25bc95a16e10f61b5df2e99d240a16c334b9b189`.

**Licensing:** unlike the LI.FI / Socket fixtures (whose facts were cross-checked against
Apache-2.0 DeFiHackLabs PoCs), the DeFiHackLabs PoC for Transit Swap is **GPL-3.0**. It is therefore
**not used as a source and not vendored** here (copyleft); the facts above come solely from the
permissive/public post-mortems and the block explorer. No PoC code is copied.
