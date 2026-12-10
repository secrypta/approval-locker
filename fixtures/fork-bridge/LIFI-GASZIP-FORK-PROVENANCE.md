# PROVENANCE - bridge-fork-lifi-gaszip (tier b, fork-real)

Fork-replay of the **LI.FI exploit, 2024-07-16** against real Ethereum-mainnet bytecode.
A real-world **bridge/aggregator over-approval** incident: users had granted a standing
(typically unlimited) ERC-20 approval to the LiFiDiamond router, and an unvalidated
arbitrary-call path in a freshly added facet let the attacker invoke `transferFrom` as the
diamond to sweep approvers' balances.

## Mechanism (how the standing approval was abused)

LI.FI is a cross-chain swap/bridge aggregator. To route a swap, a user first `approve`s the
`LiFiDiamond` proxy as spender. A newly added facet exposed
`depositToGasZipERC20(LibSwap.SwapData _swapData, uint256 _destinationChains, address _recipient)`
whose swap step performed an **external call to an attacker-chosen target with
attacker-chosen calldata, without validating either**. The attacker set
`_swapData.callTo = <token>` and `_swapData.callData = transferFrom(victim, attacker, amount)`.
Because the diamond itself issues that call, `msg.sender` of the `transferFrom` is the
LiFiDiamond - the contract the victim had approved - so the token honours it against the
victim's standing allowance. One crafted call per approver drained each of them.

## Verified on-chain facts (public sources, cross-checked)

| field | value |
|---|---|
| incident date | 2024-07-16 |
| chain | Ethereum mainnet (chain id 1) |
| attack tx | `0xd82fe84e63b1aa52e1ce540582ee0895ba4a71ec5e7a632a3faa1aff3e763873` |
| fork block | **20318962** (the block the reproducible PoC pins; state right before the drain) |
| LiFiDiamond (approved spender) | `0x1231DEB6f5749EF6cE6943a275A1D3E7486F4EaE` |
| victim (approver) | `0xABE45eA636df7Ac90Fb7D8d8C74a081b169F92eF` |
| attacker | `0x8B3Cb6Bf982798fba233Bca56749e22EEc42DcF3` |
| token (drained) | USDT `0xdAC17F958D2ee523a2206206994597C13D831ec7` (6 decimals) |
| drained amount | `2276295880553` (= **2,276,295.880553 USDT**) |

`DRAINED = 2276295880553` is the exact `transferFrom` amount in the reproducible PoC for this
victim. `~$10M` is the WHOLE incident across all affected wallets (reports range ~$9.7M-$12M;
~153-184 wallets); this fixture reproduces the primitive on ONE real victim/token.

EIP-55 checksums of all address literals were computed from keccak-256 (EIP-55) and compiled
clean under the pinned solc 0.8.33.

## What this fixture proves (and does not)

- **Proves (on `make replay`):** at the real pre-drain block, a real approver with a real
  standing allowance to the real LiFiDiamond loses exactly the drained USDT when the diamond
  (the approved spender) replays the `transferFrom` primitive on real USDT bytecode - the
  approval-abuse primitive on real chain state we did not author.
- **Documented KNOWNFN (honest):** the generic allowance battery holds no victim-granted
  allowance (the allowance is `victim -> LiFiDiamond`, and our probes are neither), so it is
  SILENT here (expected VULNERABLE). Standing-allowance abuse is caught at the **moment of the
  malicious approval** (the offline clean-room allowance fixtures model that), not by scanning a
  victim for a third party's standing allowance after the fact. Same class result as
  `erc20-fork-badger` / `erc20-fork-seneca-chamber`; this is the **real-world bridge/aggregator
  sub-class** of it (approving a router/aggregator is the dominant real wallet-approval risk).
- **Does not claim:** a live/generic catch, nor to account for the full ~$10M.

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
  `src/test/2024-07/Lifiprotocol_exp.sol` - supplies the fork block, LiFiDiamond, victim, token,
  attacker, drained amount and the `depositToGasZipERC20` arbitrary-call mechanism. This fixture
  is an independent re-expression of the same primitive against the probe battery, not a copy of
  the PoC (no PoC code is vendored; only the public on-chain facts are used). See `LICENSE`.
- **BlockSec Phalcon** explorer trace of the attack tx
  `0xd82fe84e63b1aa52e1ce540582ee0895ba4a71ec5e7a632a3faa1aff3e763873`.
- Public post-mortems / write-ups: LI.FI official post-mortem (2024-07-18); QuillAudits,
  "Decoding LiFi Protocol's $9.7M Exploit"; Cyvers / Unchained / CoinDesk incident reports
  (date, ~$10M, ~153-184 affected wallets, GasZip facet added ~2024-07-11 after audit scope).
