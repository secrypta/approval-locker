# DESIGN: approval.locker (built on probix)

A dynamic, execution-based test-kit for the **approval-abuse** drain class. You point it at your
own token / spender / collection integration; it grants an approval the way a victim would, drives
a battery of adversarial `transferFrom`-style attempts, and reports **which probe actually moved
value**, decided by executed balance deltas, never by a rule matching the source.

This document states, explicitly, **what runs today and what is roadmap**, and how results are
counted, so nothing here reads as more than it is.

**Address-mode + triage.** The same battery can be pointed at a real on-chain `(token, owner,
spender)` in one command (`make scan`), and a triage layer classifies the exposure (legitimate /
mutable-risk / known-malicious / unknown-exposure). Its coverage, verdict semantics, and the honest
boundary (triage cuts false alarms only on seed-covered spenders; ERC-2612 is an off-chain class)
are in [`ADDRESS-MODE.md`](ADDRESS-MODE.md).

## The class

Approval abuse: a third party moves assets a victim still holds, using an authorization the victim
already granted.

- **ERC-20 allowance**: `approve` / `increaseAllowance` to a spender that later pulls via `transferFrom`.
- **Signature grants**: ERC-2612 `permit`, Permit2 (AllowanceTransfer + SignatureTransfer), DAI-style `permit`.
- **NFT operator approval**: ERC-721 / ERC-1155 `setApprovalForAll` to a malicious operator.

**What the generic catch actually detects.** The kit flags that a subject **grants a dangerous
allowance** (unbounded / over-broad / to an arbitrary spender) that an outside party can then pull,
i.e. a vulnerable *granting* pattern, caught at the moment of the grant, **before** a drain. It is
**not** a claim that the token / collection contract has a code bug: `approve`, `permit` and
`setApprovalForAll` are legitimate functions, and a correctly guarded flow stays silent.

## How a verdict is decided

- Probes implement `IProbe.attempt(subject)` and run through `ProbixBase.runBattery*`; a verdict can
  only come from the battery, never hand-set by a test.
- The loss oracle decides a drain by **measured balance deltas** (the attacker side gains exactly
  what a watched holder loses). A probe that merely *claims* a drain cannot create one.
- Standard: **fire on a vulnerable subject, silent on a safe one, zero false positives**, on executed
  transactions. The gate joins every `PROBIX_VERDICT` against `fixtures/<layer>/manifest.tsv`.

## What it catches: honest counting

Results are reported as a **coverage taxonomy, not a single score**. We do not headline a
precision/recall figure: the labeled corpus is deliberately small, and a single number would
overstate it.

1. **Real incidents: why the class matters, and what we reproduce.** Named public incidents that
   establish the class is real and costly. The dollar magnitudes are an **industry fact from their
   post-mortems, not a claim that this kit caught them on-chain**:
   - BadgerDAO front-end attack, 2021-12-02: `increaseAllowance` phishing (~$120M across the attack).
   - "MS Drainer" ice-phishing, 2023-09-06: over-broad `increaseAllowance` (~$24M, single victim).
   - USDC ERC-2612 permit phishing, 2026-03-16: permit relay (~$1.77M).
   What the kit does with each is stated precisely, and kept separate from the magnitudes above: for
   Badger and MS Drainer it **reproduces the mechanism clean-room**, and the generic battery fires
   **at the moment the dangerous approval is granted**; for the USDC permit incident it provides a
   **fork-real impact-proof** on the real balances at the pinned block, while the generic battery is
   a documented **known gap** there (it cannot forge the victim's signature). The magnitudes show
   *why the class matters*; the catch is the clean-room generic reproduction plus the impact-proof,
   never "we caught $X live."
2. **Class demonstrations (on real / canonical code).** The mechanism reproduced against real,
   source-verified implementations: OpenZeppelin, Solady, ERC721A, canonical Permit2/USDC, and the
   real deployed bytecode of a named collection used purely as a **demonstration subject** (it is
   correct code, not a vulnerable target). These show the class applies to real code, not only toys;
   they are a **separate** category from real incidents.
3. **Toy smoke.** Our own minimal fixtures, used only to pin probe behavior. They are **not** counted
   as catches.

Separately: the **safe corpus** is named, source-verified safe implementations across independent
canons (OZ + Solady + ERC721A for NFTs; OZ + canonical Permit2/USDC for signatures) that the battery
must leave **silent** (zero false positives); and signature-class fixtures whose payload is supplied
by the test (see below), kept out of any headline figure.

## Coverage matrix

What the kit exercises today, by sub-vector × evidence class. "Vulnerable demo" = a subject the
battery must fire on; "Safe canon" = a source-verified correct implementation it must stay silent on
(zero FP); "Clean-room incident" = a minimized repro of a named public incident; "Fork-real incident"
= the same mechanism asserted on real on-chain bytecode at a pinned block (impact-proof; the generic
battery is a documented `KNOWNFN` there, it holds no victim-granted allowance / cannot forge the
victim signature).

| Sub-vector | Vulnerable demo | Safe canon (0-FP) | Clean-room incident | Fork-real incident |
|---|---|---|---|---|
| ERC-20 `approve` / `increaseAllowance` | yes | OZ, Solady | BadgerDAO, MS-Drainer | Badger, MS-Drainer (stETH), Seneca (Chamber), Ekubo (router) |
| ERC-2612 `permit` | yes | OZ, Solady | (none) | USDC permit-phishing |
| Permit2 AllowanceTransfer | yes | canonical Permit2 | PEPE Permit2-phishing | canonical safe |
| Permit2 SignatureTransfer | yes | canonical Permit2 | (none, no verifiable post-mortem, honest gap) | (none) |
| DAI-style `permit` | yes (toy) | (none, copyleft → fork-only) | (none) | (none) |
| EIP-1271 contract-signer | yes (blind wallet) | minimal verifier (OZ ECDSA) | (none) | (none) |
| NFT `setApprovalForAll` (721 / 1155) | yes | OZ, Solady, ERC721A | Monkey Drainer | BAYC |

Two distinct fork-real approval-abuse sub-classes are shown on real code: an **arbitrary-call wrapper**
(Seneca `performOperations`) and a **callback-driven** pull (Ekubo router `payCallback`), beyond the
standing-allowance phishing incidents (Badger / MS-Drainer). A multichain (L2) fork row is scaffolded
internally but not shipped: on-chain the Radiant incident is an authority/reserve drain,
not user-approval abuse, and no clean per-victim Arbitrum provenance was verifiable offline, recorded
honestly in `fixtures/fork/RECON.md` for revisit with an archive RPC.

## Honest boundary

- **Generic catch = at the grant.** The kit catches the dangerous *granting* of an allowance. The
  malicious act in this class is deceiving a user into signing/approving, not a deployed malicious
  contract. So on a historical fork the drain has already happened and there is nothing to
  rediscover blind; the generic probe fires at the moment of a dangerous approval, which the
  clean-room and class-demo fixtures model.
- **Fork-real = impact-proof, not blind catch.** The fork-real tracks assert the real balances /
  allowance / magnitude of a named incident on the pinned block. For a signature incident the
  battery cannot forge the victim's signature, so the generic probe stays silent there, reported as
  a documented **known gap**, honestly, rather than as a catch.
- **No fabricated pins.** Codehash pins for forked contracts are set from the observed value on a run
  (or from explorer bytecode), never guessed; until set they are logged, not asserted.

## Done vs roadmap

**Done (today):**
- Offline batteries for every sub-vector in the matrix above (ERC-20 allowance, ERC-2612 / Permit2
  AllowanceTransfer + SignatureTransfer / DAI signatures, EIP-1271 contract-signer, NFT
  `setApprovalForAll`), verdict by loss oracle, gate green with zero false positives on the corpus.
- Named, source-verified safe corpus across independent canons (OZ, Solady, ERC721A, canonical
  Permit2 / USDC).
- Clean-room reproductions of named incidents (Badger, MS-Drainer, Monkey Drainer, PEPE Permit2).
- Fork-real impact-proofs **run** against real on-chain state at pinned blocks (Badger, MS-Drainer
  stETH, Seneca Chamber, Ekubo router, USDC permit-phishing, BAYC), each a documented `KNOWNFN` for
  the generic battery plus a passing impact-proof; zero false positives on the fork corpus.
- Self-hosted CI runs the offline gate on every push/PR; `gate/EXPECTED.md` is a committed golden
  snapshot reviewers diff against.

**Roadmap (declared, not built):**
- A clean per-victim multichain (L2) fork-real row: scaffolded internally but not shipped
  until verifiable per-victim provenance is available (see `fixtures/fork/RECON.md`).
- More real incidents as verifiable provenance (full signature / calldata) is available, e.g. a
  named Permit2 SignatureTransfer incident (no authoritative post-mortem found yet).
- Further sub-vectors and productization (below).

## Using it (bring your own target)

```
make forge-std   # fetch the pinned forge-std
make build       # compile (pinned solc, via IR)
make gate        # two-sided gate -> coverage taxonomy, zero-FP check
make replay CHAIN=mainnet   # fork-real tracks (requires MAINNET_FORK_URL in the environment)
```

Add a subject by writing a fixture test that runs the battery against your contract and listing it
in `fixtures/<layer>/manifest.tsv` with its expected verdict. The toolchain is pinned (official
`solc 0.8.33`, verified by hash; `forge` never downloads a compiler).

## What this is not

- Not a static analyzer (that reasons about code without executing it).
- Not the self-draining-account classes (separate kits in the line).
- Not an economic-invariant or differential-fuzzing tool.
