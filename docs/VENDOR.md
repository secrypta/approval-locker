# Vendored harness core (`@probix/core`)

**approval.locker** (the approval-abuse kit) is **built on probix** — one kit in the `secrypta`
**probix** line of dynamic wallet-safety test-kits. Every kit in the line shares one harness
contract so that a verdict means the same thing everywhere and the release gate is
machine-readable across kits. This doc records what approval.locker vendors from that engine.

## What is vendored

Copied **verbatim**, as the shared line standard, from the published **probix** core
(**v0.1**, git commit `df20af4`, MIT — see the vendored `src/core` SPDX headers and LICENSE):

| path | role |
|------|------|
| `src/core/IProbe.sol`        | one adversarial attempt against a subject |
| `src/core/IBattery.sol`      | a universal probe battery (one per layer) |
| `src/core/IAttackerSide.sol` | optional attacker-side self-declaration (general oracle) |
| `src/core/ProbixBase.sol`    | shared Foundry base: `runBattery*`, loss oracle, grep-stable verdict protocol |
| `src/fork/ForkReplayBase.sol`| incident-agnostic fork-at-block replay harness (real on-chain state); RPC from an env var only, never embedded in source/logs/provenance |
| `gate/run-gate.sh`           | two-sided gate: joins `PROBIX_VERDICT` ↔ `fixtures/<layer>/manifest.tsv`, prints precision/recall |
| `gate/selftest.sh`           | gate runner self-test (no Docker/forge/network) |
| `gate/README.md`             | gate protocol + toolchain pinning |

Only the infrastructure layer is vendored. The gate's user-facing strings carry this kit's id;
nothing about the verdict protocol, the loss oracle, or the toolchain pin (official `solc 0.8.33`)
was changed.

## What is NOT vendored

- **No class probes.** The shared core ships no class-specific probes here: every approval.locker
  probe is new and lives under `src/approvals/`, `src/signatures/`, `src/nft/` and `src/triage/`.
- **No fixtures and no ground truth.** No upstream fixture is reused. Every approval.locker fixture,
  incident and safe-implementation is new and independent, so the gate only ever scores this kit
  against its own corpus.

## Line principle: one shared, neutral core

Every kit built on probix shares one harness core, governed by a single rule:

1. **Core is common infrastructure** — the probe / battery interfaces, `ProbixBase`, the loss
   oracle, the gate and the fork-replay helpers. The core is class-neutral: it carries no kit's
   class-specific value, so a verdict means the same thing in every kit.
2. **Each kit covers its own class** — approval.locker is the approval-abuse kit; other drain
   classes live in their own kits built on the same core. Anything class-specific goes to its own
   kit, never into the shared core.

A shared, neutral core lets approval.locker stand on its own class while reusing a proven,
machine-readable harness.

## Forward plan

Replace this vendored copy with a dependency on a published `@probix/core` package once the shared
core is consolidated. Until then the pinned source above (`v0.1`, commit `df20af4`, MIT) is the
single source.
