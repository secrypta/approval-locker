# Threat model: approval abuse

What approval.locker defends against, what it deliberately does not, and the assumptions behind its
verdicts. The kit is a dynamic test-harness: it decides a drain by **measured balance deltas on an
executed transaction**, forked or live, never by matching source.

## The adversary

A victim grants an on-chain authorization that lets another party move the victim's assets.
**Whoever holds that standing authorization** (or can trigger a contract that holds it) is the
adversary. Victims grant it through a normal-looking action: an over-broad `approve`, a phished
`permit` / Permit2 signature, a blanket `setApprovalForAll`, or an approval to a router/aggregator
that is later abused. No new contract bug is needed; the authorization itself is the capability.

## Primitive classes in scope

| class | authorization | abuse primitive | how the kit models it |
|-------|---------------|-----------------|-----------------------|
| ERC-20 allowance | `approve` / `increaseAllowance` | spender calls `transferFrom` | allowance battery; fires on any pullable standing allowance, capped at balance |
| NFT operator | `setApprovalForAll` / per-token `approve` | operator calls `transferFrom` / `safeTransferFrom` | operator battery over real ERC-721 / ERC-1155 |
| ERC-2612 permit | off-chain `permit` signature | relayer submits signature then `transferFrom` | signature fixtures; relay probe (cannot forge the victim's signature: see borders) |
| Permit2 | AllowanceTransfer standing allowance / SignatureTransfer | spender pulls via Permit2 | canonical Permit2 battery |
| Bridge / aggregator over-approval | standing approval to a router or its transfer-helper | an unvalidated call makes the router inject `transferFrom` as itself | fork-real incidents (LI.FI, Socket, Transit Swap) |

## What the kit catches

- **At the dangerous-approval moment.** When the flow under test grants an over-broad or malicious
  approval, the generic battery (an arbitrary spender) pulls it and the loss oracle records the
  drain: `VULNERABLE`. This is the clean-room and fixture path, proven in the offline gate.
- **A live, drainable standing authorization (address-mode).** Pointed at a real
  `(token, owner, spender)` or discovered from one address, it reports whether the spender **can**
  move the owner's assets right now (capability), and the triage layer says whether that spender is
  `legitimate` / `mutable-risk` / `known-malicious` / `unknown-exposure`.
- **The mechanism on real deployed bytecode.** Fork-real impact-proofs replay the real drain
  primitive of named incidents against actual on-chain bytecode at a pinned block.

## What the kit does NOT catch (by design, stated honestly)

- **Standing-allowance abuse after the fact, blind.** A generic battery scanning a victim for a
  third party's *existing* standing allowance holds no such allowance itself, so it cannot reproduce
  the drain blind: this is a documented `KNOWNFN`, proven instead by a per-incident impact-proof.
  Standing-allowance abuse is caught at the **moment of the malicious approval**, not after it.
- **Un-submitted off-chain signatures.** An ERC-2612 `permit` is off-chain until relayed; there is
  no chain state to read, so address-mode cannot assess an un-submitted permit (signature fixtures
  cover the on-chain effect instead). The victimless relay probe also cannot forge the victim's real
  signature.
- **New contract bugs.** It is not a static analyzer (that is `drain-scan`) and not a fuzzer: it
  finds drainable *authorizations*, not novel logic flaws.
- **Self-draining-account / takeover classes.** Where a contract drains the very account that
  installed it, or an init-hijack takeover: separate kits in the line, not this one.
- **Non-approval drains.** Authority / reserve drains (e.g. a protocol moving its own reserves) are
  not approval abuse and are not counted here (see the Radiant note in `docs/INCIDENTS.md`).

## Assumptions and trust boundaries

- **Verdict source.** Only the loss oracle decides a drain, from measured balance deltas (attacker
  side gains exactly what a watched holder loses). A probe that merely claims a drain cannot create
  one; a hand-set verdict is rejected; a reverting probe is `ERROR`, never read as SAFE.
- **Adversary impersonation.** In address-mode the harness impersonates the spender (`vm.prank`) to
  test capability; this is a read-only local fork, never a live transaction or a write to any real
  contract.
- **Offline by default.** The gate runs with `--network none`; fork-real and address-mode read a
  fork endpoint supplied **only** via an environment variable, never embedded in source, logs or the
  tree. A fork row without an endpoint is `NOT RUN`, never a silent pass.
- **Triage coverage is partial.** The allowlist / blocklist are small, explicit, provenance-backed
  seeds, not a complete registry. A covered spender is classified; an **uncovered** spender is
  `unknown-exposure` (an exposure we do not vouch for), never silently downgraded to legitimate
  and never falsely called malicious.
- **Latent exposure.** A `SAFE` on `balanceOf == 0` means nothing to drain *now*, not safe forever;
  the latent approval stays visible in discovery output.
- **Toolchain integrity.** The compiler is the official `solc 0.8.33`, verified by sha256 and run as
  a real ELF (never an svm download or a wrapper); the Foundry image is digest-pinned. See
  `gate/README.md`.

## Why this matters for adoption

The dominant real wallet-approval loss is not an exotic bug: it is a standing approval to a spender
that turns out to be abusable (a drainer, or a router with an unvalidated call). This kit makes that
capability **measurable** (does the spender actually move value?) and **triaged** (is the spender
one you meant to trust?), on your own address or integration, offline. See `docs/COVERAGE.md` for
what is proven today and `docs/INCIDENTS.md` for the named-incident corpus.
