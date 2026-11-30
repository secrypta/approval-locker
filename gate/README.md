# approval.locker gate (built on probix)

The two-sided release gate. It runs every fixture's probe battery on an **executed**
transaction, compares the runtime verdict to the expected one, and prints precision /
recall. The standard is the same as wallet-harness: **fire on every vulnerable fixture,
stay silent on every safe one, zero false positives** - but proven dynamically, not from
static AST.

```
export PROBIX_SOLC=/path/to/solc-0.8.33   # official solc 0.8.33 linux-amd64 ELF (see below)
make gate            # run the gate (forge test -> verdicts -> join manifest -> p/r)
make replay          # fork-replay gate (test/fork*/ + fixtures/fork*/; needs MAINNET_FORK_URL)
make gate-selftest   # prove the scoring/exit contract on synthetic logs (no Docker/forge)
```

## How a verdict is produced

Each fixture test inherits `src/core/ProbixBase.sol` and calls
`runBattery(id, subject, probes)` exactly once. That is the **only** verdict source: the
verdict is the OR of what the probes observed on real post-execution state (a balance
moved). A test cannot state its own verdict. `runBattery` emits a per-probe trace and then
the verdict:

```
PROBIX_PROBE   <id> <probe> DRAINED|SILENT|ERROR   # one line per probe, in order
PROBIX_VERDICT <id> VULNERABLE      # some probe moved value as the account
PROBIX_VERDICT <id> SAFE            # every probe ran, none moved value
PROBIX_VERDICT <id> ERROR <reason>  # a probe reverted (<reason> = first errored probe),
                                       # an empty battery ("empty-battery"), or a
                                       # hand-set verdict ("hand-set-verdict")
PROBIX_ENV  <id> <chain-id> <block>  # emitted first: the battery's chain / (fork) block
PROBIX_BAL  <id> <probe> <token|ETH> <before> <after>   # watched only: subject balance per probe
PROBIX_LOSS <id> <probe> <victim> <token|ETH> <delta> <before|?> <after|?>
PROBIX_SPEND <id> <probe> <victim> <asset> <delta> <before> <after>   # opt-in spend-is-loss getter
                                       # runBatteryWatched only: a third-party loss the
                                       # opt-in loss oracle saw (that probe is DRAINED)
```

The prefixes are `ProbixBase.VERDICT_PREFIX` / `PROBE_PREFIX`; the gate greps these lines
out of `forge test -vv` output. A probe (`src/core/IProbe.sol`) must **not revert** on a
blocked attempt: a safe subject returns `drained=false`. A revert is recorded as `ERROR`
(the remaining probes still run, so the trace stays complete), and the gate treats it as a
failure, never as "safe". A failing `balanceOf` in the base helpers reverts too; it is
never read as 0, which would fake a drain.

`runBatteryWatched(id, subject, probes, Watch)` adds the opt-in **third-party loss oracle**
for value held outside the account (e.g. a pool that trusts the account by address). The
test, never a probe, declares what to watch. See `src/core/probes/README.md`. The gate
prints the loss evidence under the fixture line.

**Isolation.** Every probe in a battery starts from the same state: a state snapshot before the
battery, reverted before each probe. No probe is helped or blinded by another, so a quiet probe
in `--matrix` means blindness, not an ordering artifact. State after the battery is undefined:
assert nothing on it, and run positive controls before the battery.

`recordVerdict(id, bool)` still exists so older tests compile, but it ignores the bool
and always records `ERROR hand-set-verdict`.

### Integrity checks (each fails the gate)

| check | catches |
|---|---|
| **trace** | a `PROBIX_LOSS` line for a probe that is not `DRAINED`, or for an id with no trace; a verdict that does not match its probe trace: `VULNERABLE` without a `DRAINED` probe, `SAFE` with a `DRAINED`/`ERROR` probe, or a verdict with no trace at all (not produced by `runBattery`) |
| **lint** | any `.sol` under `src/` or `test/` other than `ProbixBase.sol` that calls `recordVerdict`/`recordError` or spells the verdict/trace prefixes (comment lines ignored); and any `assert*` / `require` / `vm.expect*` after a `runBattery*` call in the same test function, since state after a battery is undefined (heuristic: up to the function's closing `    }`, forge fmt style) |
| **duplicates** | two verdict lines for one id, identical or not (one test per fixture id) |
| **forge** | a failing fixture test (`[FAIL: ...]`, an assertion in the test body). Exit 1, not 2: the suite ran |

## Manifest (ground truth)

`fixtures/<layer>/manifest.tsv`, tab-separated. The first `#`-line that names `id` and
`kind` is the **column header**; columns are matched **by name**, so order and extra
columns are free. Later `#`-lines are comments.

```
layer   id   kind   subject_contract   test_contract   provenance   [split]   [evidence]   [known_gap]   [variant_of]   [battery]   [payload]
```

The **`kind`** column is the expected verdict:

| `kind`                          | expected verdict | validation standard |
|---------------------------------|------------------|---------------------|
| `vuln`, `incident`, `b`, `b-incident` | `VULNERABLE` | (b) real public incident, minimized offline repro |
| `safe`, `c`, `c-safe`, `c-safe-impl`  | `SAFE`       | (c) real/audited safe implementation |

| `control-safe`, `control-vuln` | `SAFE` / `VULNERABLE` | a **control**, not a detection result (e.g. an attacker-gated malicious subject, a differential control): the verdict must match, but it is reported as `controls: N of M as expected` and never counted in TP / TN / precision / recall |

Any other `kind` (including a bare `control`) is a manifest error and fails the gate loudly. Each fixture carries
provenance in its header (incident / tx-hash / audit / repo+commit+license); copyleft is
not vendored (MIT/BSD/Apache only); checks are offline on a pinned fork, in Docker.

### `split` (optional held-out evaluation)

The optional **`split`** column buckets each fixture into `dev` or `holdout` (default
`dev` when the column is absent or a cell is empty). The gate reports precision / recall
**per split** plus overall - a `holdout` split is the grant-grade generalization signal
(the detector battery is not tuned against it). Any other split value is a manifest error.
Manifests without a `split` column score exactly as before (everything is `dev`), so the
column is fully backward compatible.

### `evidence` (optional: how strong is the ground truth?)

| value | meaning |
|---|---|
| `fork-real` | replayed on a fork of the real chain at a pinned block |
| `vendored` | unmodified real code vendored byte-identical (e.g. OZ / Solady) |
| `wrapper` | our thin wrapper (initialize / execute) around a real primitive such as Solady or OZ `Ownable`: the authorization is real code, the account around it is ours |
| `clean-room` | minimized re-implementation of a real, documented incident or code |
| `toy` | our own mechanism toy |

The gate prints precision / recall **per evidence class**, so toy pairs never hide inside a
headline number. An absent column or empty cell is `unspecified` (a NOTE is printed);
`--require-evidence` turns that into a failure. Any other value is a manifest error.

### `known_gap` (optional: a documented miss)

Free text saying why the fixture is missed and where that is documented (empty or `-` =
none). It works like a strict xfail:

- the miss **still counts** as FN/FP in every metric (per split, per evidence, overall)
  and is printed as `KNOWNFN`/`KNOWNFP` with its reason, plus a `known gaps: N` line;
- it does **not** fail the gate;
- if a marked fixture is now scored correctly, the gate fails with `GAPSTAL`: remove the
  marker so it cannot hide a later regression;
- any FN/FP **without** a marker still fails the gate.

```
  [KNOWNFN] usdc-permit-phishing         exp=VULNERABLE act=SAFE       (fork-real)
            known gap: victimless battery has no key to forge the victim's signature (fixtures/fork-permit/PROVENANCE.md)
  fork-real  : TP=0 FP=0 FN=1 TN=0  precision=n/a recall=0.000
               (of which documented known gaps: 1)
```

### `battery` (optional: universal battery or pair test?)

`<battery-id>` (for example `approvals.default.v1` / `custom.default.v1`, or the suffix `default.v1`),
`pair:<probe-id>`, or `frozen:<commit>`: a probe composition frozen at a commit (for example a
replay re-run with the battery as it was), with no `IBattery`. A frozen fixture must not have run
a universal battery, and it gets its own `bat:frozen` slice.
The gate checks the declaration against what actually ran. A universal battery must have run
through `runBatteryFrom` with that id. A pair must not have run a universal battery, and its
probe must be in the trace. A mismatch is `BATTMIS`. The counted fixtures are then sliced by
battery (`bat:<id>`, `bat:pair`) in the report and in JSON `metrics.battery`, so results of the
universal cross-matrix are never mixed with author-chosen pairs.

### `payload` (optional: who supplied the attack payload?)

`generic` or `supplied-by-test`. In a `supplied-by-test` fixture the test hands the probe the
victim's payload (and usually names the victim in the `Watch`). That is a third-party
exploit replay, not a detection. The exclusion is **asymmetric**, so it can only make the
numbers more pessimistic:

- a `TP` / `TN` obtained with the test's hint is moved out of the general metrics onto its own
  line (`payload-supplied: ...`);
- an `FN` / `FP`, documented or not, that happens even with the hint **stays counted**. Hiding
  a miss is never allowed. Such a row is tagged `payload supplied by test - COUNTED`;
- in a replay and on `fork-real` rows (the per-incident demonstration) every primary incident is
  counted, and `payload` is only a marker.

### Counted vs reported-only

Controls, variants and payload-supplied fixtures are scored and must be correct. They are
excluded from every split / evidence / battery / overall number and get their own lines. In JSON
they have `counted: false` and `excluded: "control" | "variant" | "payload-supplied"`.

### `variant_of` (optional: one incident counts once)

Names the **primary** fixture of the same incident, for example a `vm.deal` variant of a
replay (empty or `-` = primary). A variant must still get the correct verdict, and a wrong
variant fails the gate. It is not counted in the split / evidence / overall numbers, so an
incident is never scored twice. Variants get their own `--- variants ---` line. A
`variant_of` that names an unknown id, itself, or another variant is a manifest error
(`BADVAR`).

### Real-incident lines carry counts, not precision / recall

`fork-real`, and every line of a `--replay` run, covers a handful of real incidents. That is a
demonstration, not a statistic, so those lines print counts per incident and deliberately
no precision / recall:

```
  fork-real  : caught 1 / missed 1 (known gap 1) / safe silent 2 / FP 0   (real-incident demonstration, no precision/recall)
```

## Scoring and exit codes

The gate joins verdicts against the manifest by `id` and reports confusion counts
(TP/FP/FN/TN) with `precision = TP/(TP+FP)` and `recall = TP/(TP+FN)` - once per `split`
bucket and once overall:

```
  --- split: dev ---
  dev        : TP=1 FP=0 FN=0 TN=1  precision=1.000 recall=1.000
  --- split: holdout ---
  holdout    : TP=1 FP=0 FN=0 TN=1  precision=1.000 recall=1.000
  --- by evidence class ---
  vendored   : TP=0 FP=0 FN=0 TN=2  precision=n/a recall=n/a
  toy        : TP=2 FP=0 FN=0 TN=0  precision=1.000 recall=1.000
  === overall ===
  overall    : TP=2 FP=0 FN=0 TN=2  precision=1.000 recall=1.000
```

| exit | meaning |
|------|---------|
| `0`  | **PASS** - every gold fixture has the correct verdict or a documented `known_gap` (0 undocumented FP/FN, 0 errors/missing). An empty corpus is vacuously green. |
| `1`  | **gate FAIL** - an undocumented mismatch (FP/FN), an `ERROR` verdict, a missing / unexpected / duplicate / untraced verdict, a stale `known_gap`, a lint hit, a failing forge test, or an unknown `kind`/`split`/`evidence`. |
| `2`  | **environment / usage error** - bad argument, missing `lib/forge-std`, container cap reached, missing / non-ELF / wrong-sha solc, or forge produced no test results (compile error, docker failure). |

### Fork replay (`make replay` / `--replay`)

Fixtures replayed on a fork of the real chain live apart from the offline corpus:
tests in `test/fork*/`, ground truth in `fixtures/fork*/manifest.tsv`. The two sets are
disjoint:

| | offline gate (`make gate`) | replay (`make replay`) |
|---|---|---|
| forge tests | all **except** `test/fork*/**` (`--no-match-path`) | **only** `test/fork*/**` (`--match-path`) |
| manifests | all **except** `fixtures/fork*/` | **only** `fixtures/fork*/` |
| network | `--network none` | default bridge (the RPC must be reachable) |
| report line | `fork-replay : not run (offline gate ...)` | `fork-replay : this run` |

- **Chains.** A fork manifest row may carry a `chain` column: `mainnet` (default when the
  column is absent or empty) or `arbitrum`. Each chain has its own endpoint variable:
  `MAINNET_FORK_URL`, `ARBITRUM_FORK_URL` (archive RPCs serving the pinned blocks). Instead of
  the variable you can set `<VAR>_FILE` to a `chmod 600` file holding the URL (any other mode
  is refused). Tests fork with `ForkReplayBase.forkAt(chain, block)` (`forkMainnetAt`,
  `forkArbitrumAt`), which also checks the endpoint's chain id (1 / 42161).
- **NOT RUN.** The replay needs at least one endpoint (none -> exit 2). The rows of a chain
  WITHOUT an endpoint in this run are reported `[NOT RUN]` - neither a pass, nor a FAIL, nor
  SAFE, and never scored. Their tests revert with `PROBIX_NOTRUN <chain>: <VAR> unset`; the
  gate excuses that forge failure only when it confirms the chain has no endpoint, otherwise
  it is a failure. A verdict for such a row fails (`NRVERD`). `--chain NAME`
  (`make replay CHAIN=arbitrum`) runs one chain only: the other endpoints are not passed to
  forge. `--require-all-chains` turns any NOT RUN row into exit 2 (for a CI that must run all).
  A fork test must never `vm.skip` when its variable is absent.
- In Docker each variable is passed **by name** (`-e MAINNET_FORK_URL -e ARBITRUM_FORK_URL`), so
  the URL, which may embed an API key, never appears in a command line or in the log; the
  report names chains only.
- Arbitrum pitfalls (checked on a real Arbitrum fork): `block.number` and `vm.getBlockNumber()`
  return the **L1** block, not the pinned L2 block - do not assert `block.number == L2 block`;
  `forkAt` keeps the pinned block and `PROBIX_ENV` / the JSON `fork.block` report it. Arbitrum
  precompiles (ArbSys `0x64`, ...) are not executed locally: a code path that calls them reverts
  and shows up as a probe ERROR, never as SAFE. The
  committed rpc-cache layout is per chain name (`fixtures/fork*/rpc-cache/<chain>/<block>`).
- Docker cannot restrict egress to the RPC host alone, so the replay container has
  ordinary outbound network. The compiler still cannot be fetched (`--offline`, `--use`,
  `auto_detect_solc = false`). `--offline` only blocks compiler downloads, not the RPC
  fork; this was checked against a local anvil.
- Every replay row must be `evidence = fork-real`. A manifest row with no verdict fails.
  A documented miss is reported through `known_gap` (counted, shown with its reason, not
  hidden).

### `--json FILE` (machine-readable report)

Writes one JSON document per run (schema in `docs/DESIGN.md` section 4, extended). Every
field comes from what the run itself established:

- `toolchain`: `forge_image_digest` and `solc_sha256` are set only when this run executed
  forge (the digest only in Docker) and verified the solc ELF. For `--raw` logs they are
  `null` (`source: "raw-log"`). `forge_version` / `solc_version_line` are read from the log.
- `fork` / `forks`: from the `PROBIX_ENV <id> <chain-id> <block>` line that `runBattery`
  emits. A subject on chain 31337 (local) has `fork: null`. `fork` is set when the run has
  exactly one fork environment.
- `subjects[]`: `id`, `layer`, `split`, `evidence`, `expected`, `verdict`, `outcome` (`TP`,
  `TN`, `FP`, `FN`, `KNOWNFN`, `KNOWNFP`, `ERROR`, `MISSING`, `UNTRACE`, ...), `error`,
  `known_gap`, `variant_of`, `counted`, `battery` (the universal battery id from
  `PROBIX_BATTERY`, or `null`), `fork`, and `probes[]` from the trace.
- `result.tp_by_basis`: TPs split by what decided them: `loss-oracle`, `probe-return`,
  `spend-is-loss` (the gate also prints this as `TP by basis`).
- `probes[]`: `id`, `outcome`, `drained`, `basis` (`loss-oracle` / `spend-is-loss` /
  `probe-return` / `null`), `subject_balances` (the subject's measured
  before / after per watched asset, from `PROBIX_BAL`; `[]` for an unwatched battery). With `basis: "loss-oracle"` the probe also
  carries `asset`, `victim`, `delta`, `balance_before`, `balance_after` (from `PROBIX_LOSS`;
  the balances are `null` when the victim was found from a log and not snapshotted). With
  `basis: "probe-return"` the probe decided by its own return. Under a watched battery the fields
  then carry the subject's measured drop (`victim: "subject"`, `delta: null`). Under a plain
  `runBattery` they are `null`.
- `metrics`: `overall`, `splits`, `evidence`, each `{tp, fp, fn, tn, precision, recall,
  statistic}`. `statistic: false` (precision / recall `null`) for real-incident lines.
- `result`: `pass`, `exit_code`, `known_gaps`, `variants`. `integrity`: `lint`, `forge_failures`.

### `--require-watched` (v1)

Fails every fixture whose battery did not run under `runBatteryWatched` (no `PROBIX_BAL`
line), so every outcome carries the balances it was decided on. Off by default until the layer
tests are migrated. The v1 one-liner is `runBatteryWatched(id, subject, probes, asset)`: the
subject is the watched holder and each probe a gainer.

### `--oracle general` (general loss oracle, `general.v1`)

Re-scores EVERY battery under the general third-party loss oracle (docs/DESIGN.md section 6.7):
no Watch list, victims / assets / parties are derived from each attempt (ERC-20 `Transfer` logs +
the state diff for native ETH, balances measured before / after), attacker side = the probe and
the sinks it declares about itself (`IAttackerSide`). The gate passes `PROBIX_ORACLE=general`
to forge; each test's own Watch is ignored. Every verdict must then carry
`PROBIX_ORACLE <id> general.v1`, else `ORACMIS` (gate fail). Evidence lines are
`PROBIX_GLOSS` (basis `general-oracle` in the report and JSON). Tests can also call
`runBatteryGeneral` / `runBatteryFromGeneral` directly.

### `--battery-override ID` (re-run the corpus on a new universal battery)

Runs universal battery `ID` instead of `--battery-override-from` (default `approvals.default.v1`) on every
fixture test that calls `runBatteryFrom*` with that battery - no test is edited.
`--battery-artifact File.sol:Contract` names the replacement (no-arg constructor; it must report
exactly `ID`, and it gets the replaced battery's ETH balance, since batteries fund their probes).
Mechanics: the gate runs a full `forge build` first and passes `PROBIX_BATTERY_OVERRIDE*` to forge;
`ProbixBase` loads the replacement from `out/<File.sol>/<Contract>.json` (read-only `./out` fs
permission; `forge test` compiles sparsely, so a by-name `vm.deployCode` would not find a battery no
test imports). Any misconfiguration reverts the fixture test (forge FAIL) - never a silent fallback.
Scoring: manifest rows declaring the FROM battery with `payload != supplied-by-test` are expected to
have run `ID` (BATTMIS otherwise); `pair:` / `frozen:` / payload-supplied rows keep their declared
battery. The report prints `battery override: FROM -> ID (N rows)`; the JSON carries
`result.battery_override` and per subject `battery_overridden_from`.

### Threat layers (`threat_layer` column) and `battery = none`

`threat_layer` = `delegate` (default when empty) or `protocol` (docs/DESIGN.md section 6.8). The gate
scores each layer separately - splits, evidence, battery, controls, payload-supplied and overall are
printed per layer under `threat layer: <x>-side`, with no total across layers; the JSON has
`metrics` (delegate-side) and `metrics_by_threat_layer`. A bad value is `BADTL`.
`battery = none` declares that no probe exists for the row's class: the row has no test, scores SAFE
by construction when run (`... no probe for this class (battery=none)`), and a verdict emitted for it
fails (`NPVERD`). Fork chains now include `bsc` (`BSC_FORK_URL`, chain id 56).

### `--matrix` (probe x fixture report)

`--matrix` adds a report (it never changes the exit code): per probe, how many fixtures it
ran on and whether it fired or stayed quiet on vulnerable vs safe fixtures; then, per
fixture, how many of the distinct probes its battery ran. A fixture whose battery is only
"its own" probe is a pair test, not a cross-matrix result. This is the measurement for
moving to one universal battery per layer.

## Running `forge test`

`forge` is not installed on the host (untrusted fixture code runs only in the pinned
Foundry image). By default the gate runs `forge test --offline --use /opt/solc/solc -vv`
inside the Foundry image with a mandatory `--cpus` cap (anti-freeze), `--network none` and a
3-container ceiling, mirroring wallet-harness. One-time setup: `make forge-std` (clones the
pinned `forge-std` into git-ignored `lib/`).

```
gate/run-gate.sh [options]
  --raw FILE     score a pre-captured `forge test -vv` log (CI / selftest; no Docker/forge)
  --docker       run forge in the Foundry Docker image (default when forge is absent)
  --no-docker    run forge on the host (requires forge on PATH)
  --image IMG    docker image (default: the digest-pinned image below)
  --solc PATH    pinned solc binary (default: $PROBIX_SOLC, then $SOLC_BIN)
  --replay       fork-replay mode (only test/fork*/ + fixtures/fork*/; needs >=1 fork endpoint)
  --chain NAME   replay only the rows of one chain (mainnet | arbitrum)
  --require-all-chains  replay: a NOT RUN row (chain without endpoint) is exit 2
  --check-solc   only verify the pinned solc (ELF + sha256), print its path
  --matrix       also print the probe x fixture matrix (report only)
  --require-evidence  fail fixtures with no `evidence` class
  --require-watched   fail fixtures not run under runBatteryWatched (v1)
  --oracle general    re-score every battery under the general loss oracle (general.v1)
  --battery-override ID --battery-artifact File.sol:Contract   run battery ID instead of approvals.default.v1
  --json F       also write the JSON report to F
  --save-log F   keep a copy of the raw forge log (re-score later with --raw)
  --cpus N       docker CPU cap (default 4; MANDATORY on every docker run)
  --mem M        docker memory cap (default 2g)
  --root DIR     repo root to run forge in (default: the dir above this script)
  --manifest F   use manifest F instead of fixtures/*/manifest.tsv (repeatable; builder repos)
  -h | --help    full protocol
```

### Toolchain pinning

The gate never lets forge (or its `svm` version manager) download a compiler. Every
compile uses one exact, verified binary:

| component | pin |
|---|---|
| solc | **0.8.33** official release `solc-linux-amd64-v0.8.33+commit.64118f21`, sha256 `1274e5c4621ae478090c5a1f48466fd3c5f658ed9e14b15a0b213dc806215468` (from `binaries.soliditylang.org/linux-amd64/list.json`) |
| forge | **1.5.1-stable** (commit `b0a9dd9c`, built 2025-12-22), image `ghcr.io/foundry-rs/foundry@sha256:043752653d5be351c71709091b3db97c4421c907eb40ea294195e7f532aadf46` |

Why 0.8.33: `evm_version = "prague"` (EIP-approvals) needs solc >= 0.8.30, and every fixture
pragma (`^0.8.4` / `^0.8.20` / `^0.8.24`) accepts it.

You provide the solc binary yourself (`--solc`, `PROBIX_SOLC` or `SOLC_BIN`); the repo
hard-codes no path. Before forge starts, the gate checks that the file:

1. resolves (through symlinks) to a regular file whose first bytes are the ELF magic. A
   wrapper script or a symlink to a version-manager entry point is refused: such shims can
   re-execute themselves recursively and exhaust the machine;
2. has exactly the pinned sha256 above.

Any failure exits 2 before anything runs; there is no fallback to `svm`. Defense in depth:
`foundry.toml` sets `offline = true` and `auto_detect_solc = false`, so a bare `forge build`
without `--use` fails with "no compiler versions are available" instead of fetching one. In
Docker the binary is mounted read-only at `/opt/solc/solc` and the container has no network.
The forge log begins with the solc `--version` line and forge reports
`Compiling N files with Solc 0.8.33`, so a run on any other compiler is visible.

`make build` / `make test` (host forge) go through the same check
(`gate/run-gate.sh --check-solc`) and pass `--offline --use` too.

## Self-test

For a builder repo (approval.locker installed as a library) see `examples/ci/`: the subjects are
listed with `kind = safe` in a manifest passed via `--manifest`, so any `VULNERABLE`, `ERROR`
or missing verdict fails the job.

`make gate-selftest` runs `gate/selftest.sh`: 122 deterministic synthetic cases
(pass / FP / FN / missing / error / unexpected / conflict / bad-kind / empty / bad-raw /
bad-arg, split-aware: per-split dev/holdout metrics, holdout-FN, bad-split, empty-cell
default, split-after-provenance; integrity: traced pass, untraced verdict, verdict vs
trace contradictions, identical duplicate, hand-set ERROR, forge assert-fail = 1 and the
"Failing tests" summary not double-counted, lint hits / comments / base ignored; evidence
buckets, bad / required evidence; known_gap pass + in-metrics + reason + stale + unmarked
FN still failing; controls (as expected, not counted, mismatch fails, bare control = error),
battery column (default / full id / pair slices, declared-not-run, pair probe missing, pair but
universal, frozen:<commit> slice / bad commit / frozen but universal, custom universal), payload
(asymmetric: known / unmarked FN stay counted, TP excluded; replay counts every primary) (separate line, bad value); assertion-after-battery lint (hit, no false hits); --manifest builder mode (safe passes, vuln / error fail, relative root,
missing file, no-fixtures refusal, the shipped example manifest); --require-watched pass / fail, BAL lint; loss evidence shown / on a silent probe / without trace / lint;
matrix per-probe + coverage; variant_of (not counted, reported, wrong variant fails, bad
reference); fork-real counts without precision / recall; JSON report (valid, raw-log toolchain
honesty, fork from ENV, loss balances, metrics, outcomes, variants, statistic flag, subject balances for probe-return and silent probes, getter asset label; spend-is-loss evidence (own basis, not shown as a withdrawal, counted in
TP by basis, on a silent probe fails, lint); needs `jq`,
otherwise skipped); fork replay: offline ignores fork manifests
and says "not run", replay scores only fork manifests, missing row fails, non-fork-real
evidence fails, no MAINNET_FORK_URL = exit 2; toolchain: missing solc (also on the `--docker` path),
non-ELF wrapper, symlink to a shim, genuine ELF with the wrong sha256 - each must exit 2
without executing the candidate) that assert the scoring and exit-code contract without
Docker, forge, or network. With `PROBIX_SOLC` set, a 123rd case checks that the
supplied binary verifies.
CI can gate on it cheaply, independent of the Foundry image.
