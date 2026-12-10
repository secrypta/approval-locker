# Vendored code and third-party artifacts

**approval.locker** (the approval-abuse kit) is **built on probix**, one kit in the `secrypta`
**probix** line of dynamic wallet-safety test-kits. This document is the full audit of everything
the kit vendors or pins from outside its own source: the shared harness core, the safe-reference
implementations, the test dependency, and the SARIF schema. The licensing policy is strict:
**permissive only (MIT / BSD / Apache); no copyleft (GPL / LGPL / AGPL) is vendored.**

## Licensing policy (and how it is enforced)

- Only MIT / BSD / Apache-licensed code is copied into the tree. Copyleft is never vendored.
- Every vendored directory carries its own `LICENSE` (or `LICENSE.txt`) and a `PROVENANCE.md`
  recording upstream repo, pinned commit/version, and (where applicable) a sha256.
- The one copyleft dependency encountered, **solmate (AGPL-3.0)**, pulled in transitively by
  Uniswap Permit2, is **NOT vendored**: the two symbols Permit2 needed from it are reimplemented
  in a small MIT shim (`fixtures/permit/vendor/permit2/mit-shim/`), so no AGPL bytes enter the
  tree. See that directory's `PROVENANCE.md`.
- Mechanical check: an SPDX scan across every vendored directory and `lib/forge-std` returns only
  `MIT` (x86) and one `MIT OR Apache-2.0` (forge-std), and **zero** GPL / LGPL / AGPL identifiers.
  The only `AGPL` strings in the tree are the comments that document solmate being shimmed out.

## 1. Shared harness core (`@probix/core`)

Copied **verbatim**, as the shared line standard, from the published **probix** core
(**v0.1**, git commit `df20af4`, MIT; see the vendored `src/core` SPDX headers and LICENSE):

| path | role |
|------|------|
| `src/core/IProbe.sol`        | one adversarial attempt against a subject |
| `src/core/IBattery.sol`      | a universal probe battery (one per layer) |
| `src/core/IAttackerSide.sol` | optional attacker-side self-declaration (general oracle) |
| `src/core/ProbixBase.sol`    | shared Foundry base: `runBattery*`, loss oracle, grep-stable verdict protocol |
| `src/fork/ForkReplayBase.sol`| incident-agnostic fork-at-block replay harness (on-chain state); RPC from an env var only, never embedded in source/logs/provenance |
| `gate/run-gate.sh`           | two-sided gate: joins `PROBIX_VERDICT` with `fixtures/<layer>/manifest.tsv`, prints precision/recall |
| `gate/selftest.sh`           | gate runner self-test (no Docker/forge/network) |
| `gate/README.md`             | gate protocol + toolchain pinning |

Only the infrastructure layer is vendored. The gate's user-facing strings carry this kit's id;
nothing about the verdict protocol, the loss oracle, or the toolchain pin (official `solc 0.8.33`)
was changed.

## 2. Safe-reference implementations (the named 0-FP corpus)

Real, source-verified safe implementations, vendored **unmodified** so the "stays silent on safe
code" claim rests on actual canonical code across independent canons, not on our own toys. Each is
used through a thin mint/compile wrapper only; none is altered. All are MIT.

| directory | upstream | license | used as |
|-----------|----------|---------|---------|
| `fixtures/erc20/vendor/openzeppelin` | OpenZeppelin Contracts | MIT (Zeppelin Group Ltd) | ERC-20 allowance safe canon |
| `fixtures/erc20/vendor/solady`       | Solady (`Vectorized/solady`) | MIT (Solady) | ERC-20 allowance safe canon (2nd) |
| `fixtures/permit/vendor/oz`          | OpenZeppelin Contracts | MIT (Zeppelin Group Ltd) | ERC-2612 permit safe canon |
| `fixtures/permit/vendor/solady`      | Solady | MIT (Solady) | ERC-2612 permit safe canon (2nd) |
| `fixtures/permit/vendor/permit2`     | Uniswap Permit2 (`Uniswap/permit2`) | MIT (Uniswap Labs); solmate AGPL shimmed out | Permit2 Allowance/Signature safe canon |
| `fixtures/nft/vendor/openzeppelin`   | OpenZeppelin Contracts | MIT (Zeppelin Group Ltd) | ERC-721/1155 operator safe canon |
| `fixtures/nft/vendor/solady`         | Solady | MIT (Solady) | NFT operator safe canon (2nd) |
| `fixtures/nft/vendor/erc721a`        | ERC721A (`chiru-labs/ERC721A`) | MIT (Chiru Labs) | NFT operator safe canon (3rd) |

Pinned commits / sha and the exact files vendored are in each directory's `PROVENANCE.md`. These
are safe references only: no upstream fixture, test or ground truth is reused (see below).

## 3. SARIF 2.1.0 JSON Schema (`gate/vendor/sarif`)

`gate/sarif.sh` emits a SARIF 2.1.0 log for GitHub code scanning; `gate/sarif-selftest.sh`
validates every generated log against the official schema offline.

| field | value |
|-------|-------|
| artifact | `gate/vendor/sarif/sarif-schema-2.1.0.json` (JSON Schema draft-07) |
| source | SchemaStore redistribution, `https://json.schemastore.org/sarif-2.1.0.json` |
| license | **Apache-2.0** (SchemaStore; full text in that directory's `LICENSE`) |
| sha256 | recorded in `gate/vendor/sarif/PROVENANCE.md` |

The schema **content** is authored by the OASIS SARIF Technical Committee under the OASIS IPR
Policy (not a standard OSS license), so we deliberately vendor the **SchemaStore** redistribution,
which ships under permissive **Apache-2.0**. See that directory's `PROVENANCE.md` before bumping.

## 4. Test dependency: forge-std (`lib/forge-std`)

Foundry's standard test library, fetched (not committed) by `make forge-std`, pinned to tag
**v1.9.4** (`foundry-rs/forge-std`). License: **MIT OR Apache-2.0** (both texts in
`lib/forge-std/`). It is a test-time dependency only; nothing in `lib/` ships in the kit's own
source or affects a runtime verdict.

## What is NOT vendored

- **No class probes.** The shared core ships no class-specific probes here: every approval.locker
  probe is new and lives under `src/approvals/`, `src/signatures/`, `src/nft/` and `src/triage/`.
- **No fixtures and no ground truth.** No upstream fixture is reused. Every approval.locker fixture,
  incident and safe-implementation wrapper is new and independent, so the gate only ever scores
  this kit against its own corpus.
- **No incident PoC code.** The fork-real incident fixtures (`fixtures/fork*/`) are independent
  re-expressions against the probe battery; where a public reproducible PoC (e.g. DeFiHackLabs,
  Apache-2.0) is cited, only the public on-chain facts are used, never its source. See each
  incident directory's `LICENSE` / `PROVENANCE`.
- **No copyleft.** See the policy section above (solmate AGPL shimmed out, not vendored).

## Line principle: one shared, neutral core

Every kit built on probix shares one harness core, governed by a single rule:

1. **Core is common infrastructure**: the probe / battery interfaces, `ProbixBase`, the loss
   oracle, the gate and the fork-replay helpers. The core is class-neutral: it carries no kit's
   class-specific value, so a verdict means the same thing in every kit.
2. **Each kit covers its own class**: approval.locker is the approval-abuse kit; other drain
   classes live in their own kits built on the same core. Anything class-specific goes to its own
   kit, never into the shared core.

## Forward plan

Replace the vendored core copy with a dependency on a published `@probix/core` package once the
shared core is consolidated. Until then the pinned source above (`v0.1`, commit `df20af4`, MIT) is
the single source.
