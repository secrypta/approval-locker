# PROVENANCE - bridge-fork-socket-gateway (tier b, fork-real)

Fork-replay of the **Socket Gateway exploit, 2024-01-16** against real Ethereum-mainnet
bytecode. A real-world **bridge/aggregator over-approval** incident: users had granted a
standing (typically unlimited) ERC-20 approval to the SocketGateway router, and a freshly added
route with incomplete input validation let the attacker inject a `transferFrom` executed as the
gateway, sweeping approvers' balances.

## Mechanism (how the standing approval was abused)

Socket (Bungee) is a cross-chain bridge aggregator. Users `approve` the `SocketGateway` as
spender, then call `executeRoute(routeId, routeData)`. A route added ~3 days before the hack
took an attacker-supplied `swapExtraData` and forwarded it as a raw call **without validating
the target/calldata**. The attacker called `executeRoute(406, ...)` with the route's
`performAction(fromToken, toToken, amount, receiver, metadata, swapExtraData)` where
`swapExtraData = transferFrom(victim, attacker, balanceOf(victim))`. Because the gateway/route
issues that call, `msg.sender` of the `transferFrom` is the SocketGateway - the contract the
victim had approved - so the token honours it against the victim's standing allowance. One
crafted call per approver drained each of them.

## Verified on-chain facts (public sources, cross-checked)

| field | value |
|---|---|
| incident date | 2024-01-16 |
| chain | Ethereum mainnet (chain id 1) |
| attack tx | `0xc6c3331fa8c2d30e1ef208424c08c039a89e510df2fb6ae31e5aa40722e28fd6` |
| fork block | **19021453** (the block the reproducible PoC pins; state right before the drain) |
| SocketGateway (approved spender) | `0x3a23F943181408EAC424116Af7b7790c94Cb97a5` |
| vulnerable route id | `406` (added ~3 days before the hack, disabled after) |
| victim (approver) | `0x7d03149A2843E4200f07e858d6c0216806Ca4242` |
| attacker | `0x50DF5a2217588772471B84aDBbe4194A2Ed39066` |
| token (drained) | USDC `0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48` (6 decimals) |
| drained amount | the victim's **full USDC balance** at the fork block (PoC reads `balanceOf(victim)`) |

`~$3.3M` is the WHOLE incident across ~200-230 affected wallets (reports vary: e.g. Cointelegraph
219, CertiK ~230, Blockworks ~200; one outlier counts ~712); this fixture reproduces the
primitive on ONE real victim/token. The drained amount is NOT a fabricated constant: it is read
on the fork at replay time (`balanceOf(victim)`), exactly as the reproducible PoC does.

EIP-55 checksums of all address literals were computed from keccak-256 (EIP-55) and compiled
clean under the pinned solc 0.8.33.

## What this fixture proves (and does not)

- **Proves (on `make replay`):** at the real pre-drain block, a real approver with a real
  standing allowance to the real SocketGateway loses its full USDC balance when the gateway (the
  approved spender) replays the `transferFrom` primitive on real USDC bytecode - the
  approval-abuse primitive on real chain state we did not author.
- **Documented KNOWNFN (honest):** the generic allowance battery holds no victim-granted
  allowance (the allowance is `victim -> SocketGateway`, and our probes are neither), so it is
  SILENT here (expected VULNERABLE). Standing-allowance abuse is caught at the **moment of the
  malicious approval**, not by scanning a victim for a third party's standing allowance after the
  fact. Same class result as `erc20-fork-badger` / `erc20-fork-seneca-chamber`; this is the
  **real-world bridge/aggregator sub-class** (approving a router/aggregator is the dominant real
  wallet-approval risk).
- **Does not claim:** a live/generic catch, nor to account for the full ~$3.3M (~$2.3M was later
  recovered).

## Boundary / RPC (§BOUNDARY)

- The fork endpoint comes ONLY from `MAINNET_FORK_URL` (read by `ForkReplayBase`), never embedded
  in source, logs, argv, cache or this document. Offline `make gate` excludes `fixtures/fork*/`
  and `test/fork*/`; this row is NOT RUN there (never a pass). Run via `make replay CHAIN=mainnet`.
- Only PUBLIC incident data. We did NOT personally re-read these values on a live fork (no live
  RPC in-repo, §BOUNDARY); the fork re-read + impact-proof execute on `make replay`. The facts
  above are from public sources, cross-checked; the impact-proof asserts them on the fork so a
  wrong value would surface as a test failure on replay, never a silent pass.
- Block numbers in hex are derived from decimal programmatically, never hardcoded.

## Sources (public, cross-checked)

- **DeFiHackLabs** reproducible PoC: `SunWeb3Sec/DeFiHackLabs`,
  `src/test/2024-01/SocketGateway_exp.sol` - supplies the fork block, SocketGateway, victim,
  token, attacker, route id 406 and the `executeRoute` / injected-`transferFrom` mechanism. This
  fixture is an independent re-expression of the same primitive against the probe battery, not a
  copy of the PoC (no PoC code is vendored; only the public on-chain facts are used). See
  `LICENSE`.
- PeckShield alert (2024-01-16, X/Twitter `peckshield/status/1747353782004900274`): incident,
  >$3.3M, bad route added ~3 days earlier, add-route / disable-route txs.
- Beosin alert (X/Twitter `BeosinAlert/status/1747450173675196674`); Halborn,
  "Explained: The Socket Protocol Hack (January 2024)"; Cointelegraph (~219 affected users,
  ~$2.3M recovered).
