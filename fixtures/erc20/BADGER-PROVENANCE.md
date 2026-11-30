# PROVENANCE - erc20-incident-badger-increaseallowance (tier b, real public incident)

- **Incident:** BadgerDAO front-end attack, 2021-12-02. ~$120M drained across tokens; a single
  victim lost ~900 byvWBTC (~$50M) having approved the attacker spender ~6 hours earlier.
- **Vector:** ERC-20 allowance abuse via `increaseAllowance`.
- **Mechanism:** a malicious script injected into the BadgerDAO front-end (Cloudflare Workers)
  prompted users to call `increaseAllowance(attackerSpender, <unbounded>)` rather than `approve`,
  so wallets did not surface it as a token approval. The attacker-controlled spender then pulled
  the approved tokens with `transferFrom`. Over 500 addresses approved the attacker spender
  `0x1fcdb04d0c5364fbd92c73ca8af9baa72c269107`.
- **Sources (public):**
  - Rekt: https://rekt.news/badger-rekt
  - Official technical post-mortem (Mandiant-assisted): badger.com technical post-mortem.
  - Attacker address + transaction hashes: documented in the above and on Etherscan.

## Evidence class: clean-room (NOT fork-real)

This fixture is a **minimised offline reproduction of the mechanism**, not a mainnet fork-replay
of the real transactions. `fixtures/erc20/MockERC20.sol` reproduces the pre-v5 OpenZeppelin
`increaseAllowance` surface that the real byvWBTC token exposed (OZ removed it in v5). The victim
grants an unbounded allowance through `increaseAllowance` from zero, and the attacker-side probes
pull with `transferFrom` - the exact BadgerDAO primitive.

Per the repo's **prove-before-claim** rule, we do **not** claim a fork-real catch:
the attacker address and tx hashes are cited above but are **not** hard-coded, and the harness is
not run against pinned on-chain state here. The fork-real impact-proof (real token + real approval
state at a pinned block, under `--replay`) is future work. What this fixture proves is that the
A1 battery flags the Badger mechanism as VULNERABLE offline.

- **Expected verdict:** VULNERABLE (all three probes fire: the grant is unbounded).
