# PROVENANCE - erc20-fork-radiant-bsc (tier b, fork-real)

Fork-replay of the **approval-abuse leg of the Radiant Capital compromise, 2024-10-16 (~17:09 UTC)**
on **BNB Smart Chain (BSC, chain id 56)**, against real on-chain bytecode.

> Status: **DOCUMENTED SCAFFOLD - NOT SHIPPED (no scored row).** The attested mechanism and pins are
> below. Fork-discovery on a BSC archive fork **was performed** (owner-approved override): it did NOT
> locate a concrete user-wallet standing-approval `transferFrom` victim in the attack window (the
> locatable BSC drain is the authority-based pool/reserve drain). See **Fork-discovery result** below.
> The test's victim/token/amount/block stay `0` behind a pending-guard, so the test reverts
> (PROBIX_NOTRUN without the endpoint; an explicit pending-guard with it) and **no manifest row is
> scored**. Kept as a documented, honest scaffold to revisit with an archive RPC that allows a
> full-chronology log scan.

## What the incident was (and which leg this fixture reproduces)

A 3-of-11 Radiant multisig was compromised (malware on signer devices, blind-signed Safe
transactions). The attacker took ownership of the Pool Provider and upgraded the lending pool to a
malicious implementation. That implementation **retained the approved-spender access** its legitimate
predecessor held, and used it to drain the **wallets of users who had left standing ERC-20
approvals** to the Radiant contract. This is the **approval-abuse leg** (standing allowance
`victim -> Radiant contract`, abused via `transferFrom`), distinct from the pool-reserve drain.

Industry loss estimates for the **whole** incident (both chains, both legs) are **~$50M-$58M**. This
fixture reproduces **only the BSC approval-abuse leg** on real bytecode - it is a *mechanism
reproduced / class responsible* artifact, not a "$X caught on-chain" claim (cf. `erc20-fork-badger`,
`erc20-fork-msdrainer-stETH`).

## Attested mechanism (public text post-mortems, cross-checked)

- **Halborn** (explainer, 2024-10-21): the malicious pool versions "had the same access as the old
  legitimate versions," which included access "to the funds in the wallets of users who had created
  approvals for the contract" (direct fragment).
- **Ancilia** (first on-chain responder, 2024-10-16): reported several `transferFrom` calls **against
  user accounts** through the BSC contract `0xd50Cf00b6e600Dd036Ba8eF475677d816d6c4281`, and advised
  users to revoke Radiant approvals.
- **De.Fi**: the exploit ran on BSC and Arbitrum "through the `transferFrom` function."

These establish that the BSC leg is **user-wallet approval abuse**, not a pool-reserve drain.

## Attested pins (text-sourced; EIP-55 checksummed, verified with solc 0.8.33)

| field | value | source |
|---|---|---|
| drainer / approved-spender (BSC) | `0xd50Cf00b6e600Dd036Ba8eF475677d816d6c4281` | Ancilia (transferFrom-through-it); rekt.news revoke-list (BSC) |
| malicious implementation (ARB+BSC) | `0x57ba8957ed2ff2e7AE38F4935451E81Ce1eEFbf5` | rekt.news (proxy-upgrade implementation) |
| BSC pool/upgrade drain tx (anchor) | `0xd97b93f633aee356d992b49193e60a571b8c466bf46aaf072368f975dc11841c` | rekt.news ("Attack Transaction on BSC") |

The drainer is the **spender** in the abused standing allowance: users approved this Radiant BSC
contract, and the compromised implementation abused that approval via `transferFrom`. The pool/upgrade
tx is kept only as an incident anchor; it is a **pool-level** transaction, **not** an individual
user-approval `transferFrom`.

## Why the concrete victim is fork-discovered (and not in this file)

No public **text** source pins an individual BSC user-approval `transferFrom` (a victim address, the
token, the amount, the tx/block):

- The **DeFiHackLabs** PoC `src/test/2024-01/RadiantCapital_exp.sol` covers only the **Jan-2024**
  Radiant flash-loan/liquidity-index incident (~$4.5M, Arbitrum) - a **different** incident and
  **different** vector; there is no Oct-2024 PoC.
- The audit write-ups (QuillAudits, De.Fi) are client-rendered / return empty or 403 to non-browser
  clients; the Medium post-mortem and Hacken review return 403.
- The block explorer (BscScan / Arbiscan) is behind a Cloudflare bot-check (a human-verification
  CAPTCHA), which we **do not** bypass.

Per the **owner-approved fork-discovery method**, the concrete victim is obtained on the BSC archive
fork: enumerate the drainer's `transferFrom` calls around the drain block (~17:09 UTC, 2024-10-16),
select a **real** victim with `allowance(victim, DRAINER) >= amount` and a sufficient balance at the
block before the drain, and decode the token/amount from the real `Transfer` log. The fork block is
derived as the block **immediately before** that victim's drain tx.

## Fork-discovery result (BSC archive fork, read-only via `cast`)

Performed under the owner-approved override. The RPC endpoint was passed by env name only (never in
argv / logs / repo). Findings, all read from the fork:

- **Attack tx `0xd97b93f6...` is at block `43172925`** (`from` the exploiter
  `0x0629b104...`, `to` the malicious implementation `0x57ba8957...`). Its 7 ERC-20 `Transfer`
  events all go **to the exploiter**, each `from` a **Radiant rToken reserve** contract (e.g.
  `0x58b0bb56...` = **`rWBNB`**; also rETH, rUSDC, rUSDT, rBTCB, ...).
- **That drain is authority-based, not approval-based:** at the pre-drain block,
  `allowance(reserve, {malicious-impl, exploiter, 0xd50Cf00b}) == 0` for the rWBNB reserve, and the
  reserve held exactly the drained amount - i.e. the rToken transferred its *own* underlying under
  pool authority (`transfer`), **not** a `transferFrom` spending anyone's standing allowance.
- **No user-wallet standing-approval drain was located.** Scanning `Transfer` events over blocks
  `43172915-43173125` (free-tier 10-block `eth_getLogs` chunks) with recipient = exploiter / the
  drainer `0xd50Cf00b` / the secondary attacker `0xcF47c058...` / either malicious implementation
  (`0x57ba8957...`, `0xf0c0a1a1...`) found **only** the 7 rToken reserve transfers; no `Transfer`
  from an EOA wallet to any of those.
- **`0xd50Cf00b` is a Radiant core proxy, not a bespoke "drainer":** an EIP-1967 proxy whose
  implementation was maliciously swapped (`0x210097f2...` -> `0xf0c0a1a1...`, already in effect by
  the attack block); `name()/symbol()/UNDERLYING_ASSET_ADDRESS()` all revert. The press description
  of "`transferFrom` calls against user accounts through `0xd50Cf00b`" most plausibly refers to the
  pooled deposits (held by rToken "accounts") and the general revoke advice, not a distinct on-chain
  sweep of user *wallets* that we could pin.

**Honest conclusion:** a concrete user-wallet approval-abuse victim is **NOT verified on-chain** for
the Radiant BSC leg within reach. Per the no-fabrication rule, no victim is invented and no scored row
is shipped. **Caveat:** the free-tier `eth_getLogs` 10-block cap prevented scanning the full
multi-hour post-upgrade chronology, so this is "not found in the attack window," not "proven absent
everywhere." Revisit with an archive RPC that permits a wide-range log scan.

## What this fixture proves (and does not)

- **Proves (once fork-discovered):** on real BSC token bytecode, at the real pre-drain block, a real
  user with a real standing allowance to the drainer really loses the drained amount when the drainer
  replays its `transferFrom` - the approval-abuse primitive, on real chain state we did not author.
- **Documented KNOWNFN:** the generic allowance battery holds no victim-granted allowance (the
  allowance is `victim -> drainer`), so it is SILENT here (expected VULNERABLE). Allowance-abuse of a
  standing grant is caught at the **moment of the malicious approval** (the offline clean-room
  allowance fixtures model that), not by scanning a victim for a third party's standing allowance.
- **Does not claim:** to have detected the incident live, nor to account for the full ~$50M-$58M
  (that is the whole incident across both chains and both legs).

## Boundary (§BOUNDARY)

- The fork RPC endpoint comes ONLY from `BSC_FORK_URL` (read by `ForkReplayBase`), never embedded in
  source, logs, argv or this document.
- Only PUBLIC incident data; on-chain facts cross-checked via explorer-web / public post-mortems,
  never a live-RPC query committed here. Block numbers in hex are derived from decimal
  programmatically, never hardcoded.

## Sources

- rekt.news/radiant-capital-rekt2 (BSC attack tx, malicious implementation, revoke-list incl. the
  BSC drainer contract)
- Halborn, "Explained: The Radiant Capital Hack (October 2024)" (user-approval mechanism)
- Ancilia on-chain alert, 2024-10-16, as reported by crypto.news / DataBreaches.net (transferFrom
  against user accounts through the BSC drainer contract; revoke advice)
- De.Fi incident summary (exploit via `transferFrom` on BSC and Arbitrum)
- Radiant Capital official post-mortem (timeline, multisig compromise) - corroborating
