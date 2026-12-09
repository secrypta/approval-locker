# Verify-by-body: the catch is the drain primitive, not the incident name

A reviewer's first objection to a self-assembled corpus is "it catches its own fixtures because it
matches their names." This document records, with exact file references, that the address-mode catch
(and the KNOWNFN -> TP transition on the fork-real incidents) is decided by the **body** of the
exploitation attempt - a standard interface selector executed against a runtime-supplied address,
whose result the loss oracle measures - and **never** by an incident name, token symbol, or a
hardcoded victim/attacker address. The same probe code, with zero incident-specific branches, catches
four different tokens from four unrelated incidents.

## 1. The drain primitive is a standard selector on a runtime-supplied address

Every live probe is constructed from `(token, spender)` (or `(collection, operator)`) read from the
environment at scan time - nothing about the subject is authored in the probe - and demonstrates
exploitability with the standard interface selector, on whatever address it was handed:

| probe (`id()`) | file | selector executed | construction args |
|---|---|---|---|
| `erc20.live-allowance-pull` | `src/approvals/LiveAllowanceProbe.sol` | `transferFrom(address,address,uint256)` | `(token, spender)` |
| `permit.live-permit2-allowance` | `src/signatures/LivePermit2AllowanceProbe.sol` | `transferFrom(address,address,uint160,address)` (Permit2) | `(permit2, token, spender)` |
| `nft.erc721.live-operator-drain` | `src/nft/LiveOperatorProbe.sol` | `isApprovedForAll` / `getApproved` + `transferFrom(address,address,uint256)` | `(collection, operator, tokenIdHint)` |

None of these reads a name, symbol, or an address literal baked into the probe. The target triple
`(PROBIX_SCAN_TOKEN, PROBIX_SCAN_OWNER, PROBIX_SCAN_SPENDER)` enters from the environment in
`test/address/AddressModeScan.t.sol`; the probe is instantiated with it and nothing else.

## 2. The verdict is the loss oracle's measured balance delta, not a probe's word

In every probe the returned `drained` flag is `balanceOf(owner) < before` (ERC-20 / Permit2) or
`count(owner) < before` (ERC-721), measured after the attempt. A probe that merely *claims* a drain
cannot create one: the oracle in `src/core/ProbixBase.sol` (watched holder loses, probe gains) decides
VULNERABLE/SAFE from the real balance movement. A blocked / zero / scoped / revoked allowance moves
nothing and is SILENT -> SAFE, which is how 0 false positives are preserved. No assertion is keyed to
an incident label.

## 3. Why the fork-real incidents are KNOWNFN under the generic battery, and TP under address-mode

The distinction is a difference in the probe BODY, not a name lookup:

- **Generic / offline battery** (`src/approvals/AllowanceProbes.sol`): each probe reads
  `allowance(subject, address(this))` - the grant made to **itself**. Against a real victim whose
  approval named the REAL spender (not our freshly deployed probe), this reads `0`, so `transferFrom`
  moves nothing and the probe is SILENT. That is the documented fork-real **KNOWNFN** (see each
  `fixtures/fork/*-PROVENANCE.md` "Documented KNOWNFN" paragraph): allowance-abuse of a *standing*
  grant is caught at the moment of the malicious approval, not by scanning a victim for a third
  party's standing allowance after the fact.

- **Address-mode** (`src/approvals/LiveAllowanceProbe.sol`): the probe is told the REAL spender at
  construction, reads `allowance(owner, THAT spender)`, impersonates it (`vm.prank`), and pulls with
  the SAME standard `transferFrom` selector. On real pre-drain state the owner's balance falls, the
  oracle sees it, and the row is a **TP**. The flip from KNOWNFN to TP is purely the consequence of
  supplying the real spender - the catch itself is still the standard selector on an arbitrary token,
  with no name.

## 4. Same probe, four tokens, four incidents - the by-body proof

The one `LiveAllowancePullProbe` class, with no incident-specific code, is what drains all four
fork-real ERC-20 subjects in `test/fork/*ForkReplay.t.sol`:

| incident | token | address (provenance) |
|---|---|---|
| BadgerDAO 2021-12-02 | byvWBTC (8 dec) | `0x4b92d19c11435614CD49Af1b589001b7c08cD4D5` |
| MS/Monkey-drainer stETH 2023-09-06 | stETH (rebasing, 18 dec) | `0xae7ab96520DE3A18E5e111B5EaAb095312D7fE84` |
| Seneca 2024-02-28 | PT-rsETH (18 dec) | `0xB05cABCd99cf9a73b19805edefC5f67CA5d1895E` |
| Ekubo 2026-05-05 | WBTC (8 dec) | `0x2260FAC5E5542a773Aa44fBCfeDf7C193bc2C599` |

Four different tokens (one of them rebasing/share-accounted), four unrelated incident write-ups, one
probe. If the catch were name-based it could not generalize across them; because it is the standard
ERC-20 `transferFrom` primitive measured by balance delta, it does.

## 5. Incident names are educational metadata, never a gate on the verdict

`src/triage/IncidentContext.sol` emits a `PROBIX_CONTEXT` line naming the matching real incident when
a spender (or the approval *kind*) is recognized. This is **output only**: it is emitted *alongside*
the verdict in `AddressModeScan._emitTriage` / `test_scan`, after the battery has already decided
VULNERABLE/SAFE from the oracle. Removing every name string would not change a single verdict.
Likewise `SpenderTriage.classify` (allowlist / blocklist / proxy flag) classifies the *exposure* for
reporting; it does not decide whether the approval is drainable - the battery does, by body.

## 6. What the offline test body verifies (no fork required)

`test/triage/VerifyByBody.t.sol` pins the by-body claim in the offline gate, with no RPC and no named
subject:

- The core allowance-abuse primitive (`erc20.allowance-pull` from `src/approvals/AllowanceProbes.sol`)
  is run against **two toy ERC-20s with different names/symbols**. A holder grants each probe a
  standing allowance; the probe drains both **identically** via the standard `transferFrom` selector.
  Catching both, with no token-specific or name-specific code, is the by-body generalization in
  miniature.
- A **safe control** (no allowance granted) leaves the same probe SILENT (`attempt` returns false),
  so the demonstration carries its own 0-FP check: the primitive fires on the allowance state, not on
  the token's identity.

## Scope / honesty boundary

This document is about *how* a catch is decided, not a claim of completeness. The generic battery's
KNOWNFN on standing third-party allowances is real and documented, not hidden. ERC-2612 signed
permits are an off-chain grant outside the on-chain-allowance scope (see
`fixtures/triage/PROVENANCE.md`). No precision/recall is computed for the fork-real incidents - they
are a by-incident demonstration, counted as caught / missed(known) / safe-silent, not a metric.
