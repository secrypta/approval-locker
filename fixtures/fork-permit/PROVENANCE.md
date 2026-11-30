# A2 fork-replay corpus — provenance

These rows run the A2 signature probes against **real deployed mainnet bytecode**, forked at a
pinned block. They are **RPC-gated**: `make replay CHAIN=mainnet` with `MAINNET_FORK_URL` set
(the endpoint is read only from that env var by `ForkReplayBase`; it never appears in source,
logs, provenance or the committed tree — §BOUNDARY). The offline `make gate` skips
`fixtures/fork*/` entirely, so these never affect the offline metrics. Facts below are from a
public post-mortem, cross-checkable on a block explorer (read-only, no live RPC host recorded).

## `usdc-permit-phishing` (vuln, fork-real) — a REAL incident

ERC-2612 `permit` phishing drain of ~1,766,308.43 USDC on Ethereum mainnet, 2026-03-16.

- Post-mortem: DarkNavy, "USDC Permit Phishing Drain",
  https://www.darknavy.org/web3/exploits/usdc-permit-phishing-drain/
- Drain tx `0xfd7417af8433e3d9bcbed3f965307c800a24eb4e98f42cebfab6ca6064f5a642`, block `24671606`
  (we fork at `24671605`, the state right before the drain).
- Victim (permit owner) `0x051bb76Ff78366de530E293FdB1158c2079ab664` (USDC permit nonce 12).
- Drainer contract (the signed `spender`) `0x0927BA1f2A31875b0Dd7b28eEC3A3E74B4620653`.
- Token: USDC proxy `0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48` (FiatTokenV2_2, EIP-2612).
- The phished signature (`value = deadline = type(uint256).max`) is in the test header.

**Two results, both honest (prove-before-claim):**
- `test_usdc_permit_phishing_impact` — IMPACT PROOF (not a scored row): on the real pre-drain
  state the real signature grants the drainer an infinite USDC allowance and the drainer really
  pulls the victim's USDC. This proves the labeled incident is genuinely VULNERABLE, independent
  of our probe (same impact-proof methodology used elsewhere in the probix line).
- `usdc-permit-phishing` (scored row, `known_gap`) — the fixture-agnostic relay probe can only
  sign (with a fixture key) a permit naming ITSELF; it cannot forge the victim's real signature
  (which names the real drainer), so it does not drain the real victim → SAFE, an honest FN
  against known-VULNERABLE ground truth. This is the **signature-class boundary**: a victimless
  battery has no key to produce the victim's off-chain signature. Marked `known_gap`, not a
  failure (the same impact-proof + honest known_gap FN methodology used elsewhere in the probix line).

## `fork-safe-permit2-canonical` / `fork-safe-usdc-canonical` (safe, fork-real) — named 0-FP

Named, source-verified canonical implementations tested against their **real on-chain bytecode**:

- **Uniswap Permit2**, immutable deployment `0x000000000022D473030F116dDEE9F6B43aC78BA3` (MIT;
  named by block explorers across chains and the OP-Stack preinstalls spec). The test logs the
  observed `extcodehash` (`codehash-pin permit2 …`) and asserts it against `PERMIT2_CODEHASH`
  once that constant is filled from the first replay run — no unverified hash is hard-coded.
- **Circle USDC FiatTokenV2_2** ERC-2612 permit, proxy `0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48`.

A fresh fixture victim (known key) signs only a **benign-spender** permit; the relay probe,
being a different address, is rejected by the real canonical signer check → SILENT → true
negative on real bytecode. This is the strongest zero-false-positive evidence: the code under
test is the actual deployed contract, not our vendored compile.
