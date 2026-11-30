#!/usr/bin/env bash
#
# approval-locker two-sided gate runner.
#
# Protocol:
#   1. `forge test -vv` runs every fixture test (erc20 + permit + nft).
#   2. Each test emits exactly one line: `PROBIX_VERDICT <id> VULNERABLE|SAFE|ERROR ...`
#   3. This runner joins verdicts against fixtures/<layer>/manifest.tsv (expected column),
#      then prints precision / recall and the confusion counts.
#   4. Exit non-zero on ANY mismatch, ERROR verdict, or missing verdict.
#
# Standard (same as wallet-harness): fire on every vuln fixture, silent on every safe
# fixture, zero false positives. This is the release gate - but on EXECUTED transactions,
# not on static AST.
#
# ---------------------------------------------------------------------------------------
# Manifest schema (fixtures/<layer>/manifest.tsv, tab-separated; the first `#`-line that
# names `id` and `kind` is the COLUMN HEADER - columns are matched BY NAME, so order and
# extra columns are free; later `#`-lines are comments):
#   layer  id  kind  subject_contract  test_contract  provenance  [split] [evidence] [known_gap]
# The `kind` column is the EXPECTED-verdict column consumed here:
#   kind in {vuln, incident, b, b-incident}  -> expected VULNERABLE   (standard (b))
#   kind in {safe, c, c-safe, c-safe-impl}   -> expected SAFE          (standard (c))
# Any other kind value is a manifest error (gate fails loudly - never scored as a pass).
# The OPTIONAL `split` column buckets a fixture into {dev, holdout} (default dev when the
# column is absent or the cell is empty). The gate prints precision/recall per split plus
# overall; a held-out split is the grant-grade generalization signal. Any other split value
# is a manifest error. Manifests without a `split` column score exactly as before (all dev).
# The OPTIONAL `evidence` column classifies how strong a fixture's ground truth is:
#   fork-real | vendored | wrapper | clean-room | toy      (absent/empty -> "unspecified")
# and the gate prints precision/recall per evidence class, so toy pairs never hide inside a
# headline number. Any other value is a manifest error (--require-evidence: empty = error).
# kind=control-safe / control-vuln marks a CONTROL (e.g. an attacker-gated malicious subject, a differential
# control): its verdict must match, but it is not a detection result - reported as "controls: N of M
# as expected" and never counted in TP/TN/precision/recall. Bare "control" is a manifest error.
# The OPTIONAL `battery` column declares the battery a fixture runs: a universal battery id
# (e.g. approvals.default.v1 / custom.default.v1, or the suffix default.v1), pair:<probe-id>, or
# frozen:<commit> (a probe composition frozen at a commit, no IBattery: must not run a universal
# battery; its own slice, never mixed into a universal one). The gate checks it against
# what ran (PROBIX_BATTERY / the trace; mismatch = BATTMIS) and slices the metrics by it.
# The OPTIONAL `payload` column (generic | supplied-by-test): a fixture whose victim payload is
# supplied by the test is reported on its own line and NOT counted in the general metrics - but
# only as a TP / TN: an FN / FP even with the hint stays counted, and in a replay / on fork-real
# rows every primary incident is counted (payload is only a marker there).
# The OPTIONAL `variant_of` column names the PRIMARY fixture of the same incident (e.g. a vm.deal
# variant of a replay). A variant must still be scored correctly, but it is reported separately
# and NOT counted in the split / evidence / overall metrics (each incident counts once).
# The OPTIONAL `known_gap` column (free text: why, where documented; empty or "-" = none)
# marks a DOCUMENTED miss, like a strict xfail: the FN/FP still counts in every metric and is
# printed as KNOWNFN/KNOWNFP with its reason, but does not fail the gate. A marked fixture
# that is now scored correctly fails (stale marker). Any UNmarked FN/FP still fails.
#
# Lines emitted by src/core/ProbixBase.sol `runBattery` (the ONLY verdict source):
#   PROBIX_PROBE   <id> <probe> DRAINED|SILENT|ERROR  -> one per probe (the trace)
#   PROBIX_VERDICT <id> VULNERABLE      -> a probe drained value as the account
#   PROBIX_VERDICT <id> SAFE            -> no probe moved value
#   PROBIX_VERDICT <id> ERROR <probe>   -> a probe reverted / empty battery /
#                                             hand-set verdict (NEVER scored as safe)
# Keep this in sync with ProbixBase.VERDICT_PREFIX / PROBE_PREFIX.
# Integrity checks (each fails the gate, exit 1):
#   - trace: a verdict must match its probe trace (VULNERABLE <=> some probe DRAINED, SAFE =>
#     all SILENT); a verdict with no trace was not produced by runBattery;
#   - lint: no source outside ProbixBase may call recordVerdict/recordError or spell the
#     verdict/trace prefixes (a test can never state its own verdict);
#   - duplicates: two verdict lines for one id (identical or not);
#   - forge: a failing fixture test ([FAIL] - an assertion in the test body).
#
# ---------------------------------------------------------------------------------------
# Usage:
#   gate/run-gate.sh [options]
#     --raw FILE        Score a pre-captured `forge test -vv` log instead of running forge.
#                       (Used by CI and by the self-test; no Docker/forge needed.)
#     --docker          Run `forge test -vv` inside the pinned Foundry Docker image.
#                       Default when `forge` is not on PATH (untrusted code -> Docker).
#     --no-docker       Run `forge test -vv` on the host (requires `forge` on PATH).
#     --image IMG       Docker image (default: the digest-pinned Foundry image below).
#     --solc PATH       Pinned solc binary (default: $PROBIX_SOLC, then $SOLC_BIN).
#     --replay          Fork-replay mode: run ONLY test/fork*/ against fixtures/fork*/manifest.tsv
#                       (every row must be evidence=fork-real). Needs a fork endpoint in the
#                       environment (exit 2 without it); passed to Docker by NAME only, never
#                       in argv. The default (offline) gate excludes both and says so.
#     --chain NAME      Replay only: run only the rows of chain NAME (mainnet | arbitrum); the
#                       other chains' endpoints are not passed to forge, so their rows are NOT RUN.
#     --require-all-chains  Replay only: a NOT RUN row (chain without endpoint) is exit 2, not 0.
#     --matrix          Also print the probe x fixture matrix (per-probe fire/quiet on vuln and
#                       safe fixtures, battery coverage per fixture). Report only.
#     --json FILE       Also write a machine-readable JSON report (docs/DESIGN.md section 4).
#     --save-log FILE   Keep a copy of the raw forge log (re-score it later with --raw).
#     --require-watched   Fail fixtures whose battery did not run under runBatteryWatched
#                       (v1: every outcome carries the subject balances it was decided on).
#     --require-evidence  Fail fixtures with no `evidence` class.
#     --oracle general  Re-score EVERY battery under the general loss oracle (general.v1: no Watch
#                       list; victims / assets / parties derived from each attempt). Passes
#                       PROBIX_ORACLE=general to forge; every verdict must then carry a
#                       PROBIX_ORACLE <id> general.v1 line (else ORACMIS, gate fail).
#     --battery-override ID   Run universal battery ID instead of the FROM battery (default
#                       approvals.default.v1) on every row that declares FROM with payload != supplied-by-test;
#                       pair: / frozen: / payload-supplied rows are not overridden. Needs
#                       --battery-artifact. BATTMIS is then checked against ID; the report says
#                       "battery override: FROM -> ID". Passed to forge as PROBIX_BATTERY_OVERRIDE*.
#     --battery-artifact ART  forge artifact of the override battery ("File.sol:Contract", no-arg ctor).
#     --battery-override-from ID  the battery id to replace (default approvals.default.v1).
#     --check-solc      Only verify the pinned solc (ELF + sha256), print its path, exit 0/2.
#                       Used by `make build/test` so host forge gets the same check.
#     --cpus N          Docker CPU cap (default: 4). MANDATORY on every docker run (anti-freeze).
#     --mem M           Docker memory cap (default: 2g).
#     --root DIR        repo root to run forge in (default: the dir above this script). For a
#                       builder repo that installed approval-locker as a library: that repo's root.
#     --manifest FILE   Use this manifest instead of discovering fixtures/*/manifest.tsv
#                       (repeatable). A builder lists its own subjects with kind=safe, so any
#                       VULNERABLE (a false positive vs "safe"), ERROR or missing verdict fails.
#     -h | --help       This help.
#
# Toolchain pinning (no implicit compiler download, ever):
#   - solc is NOT fetched by forge/svm. You supply the official solc 0.8.33 linux-amd64
#     release binary (`--solc` / PROBIX_SOLC / SOLC_BIN). Before forge runs, the gate checks
#     that it is a real ELF executable (not a wrapper script / shim symlink) and that its
#     sha256 equals the official release hash pinned below (binaries.soliditylang.org
#     list.json). Any mismatch -> exit 2, nothing runs. There is no svm fallback.
#   - forge runs `forge test --offline --use <that solc>`; foundry.toml sets
#     `offline = true` + `auto_detect_solc = false` as a second line of defense.
#   - Docker: the solc ELF is mounted read-only at /opt/solc/solc, the container has
#     `--network none`, and the Foundry image is pinned by digest (not a moving tag).
#   0.8.33 because evm_version=prague needs solc >= 0.8.30; every fixture pragma
#   (^0.8.4 / ^0.8.20 / ^0.8.24) accepts it.
#
# Exit codes: 0 = gate PASS (every fixture verdict correct, 0 FP, 0 FN, 0 errors/missing).
#             1 = gate FAIL (an undocumented mismatch, an ERROR verdict, a missing / unexpected /
#                 duplicate / untraced verdict, a lint hit, a failing forge test).
#             2 = usage / environment error (bad args, missing forge-std, docker cap,
#                 missing / non-ELF / wrong-sha solc, ...).
set -euo pipefail
export LC_ALL=C        # stable "1.000" decimals + byte-wise sort, regardless of host locale

# --- defaults --------------------------------------------------------------------------
RAW=""
MODE="auto"            # auto | docker | host
PROBIX_VERSION="0.1.0-dev"   # tool version reported in the JSON report
# forge 1.5.1-stable (commit b0a9dd9c, built 2025-12-22) - pinned by content digest.
IMAGE="ghcr.io/foundry-rs/foundry@sha256:043752653d5be351c71709091b3db97c4421c907eb40ea294195e7f532aadf46"
# Official solc 0.8.33 release: solc-linux-amd64-v0.8.33+commit.64118f21
SOLC_VERSION="0.8.33"
SOLC_SHA256="1274e5c4621ae478090c5a1f48466fd3c5f658ed9e14b15a0b213dc806215468"
SOLC="${PROBIX_SOLC:-${SOLC_BIN:-}}"
CHECK_ONLY=0
MATRIX=0
USER_MANIFESTS=()
REQUIRE_WATCHED=0
JSON_OUT=""
REPLAY=0
SAVE_LOG=""
REQUIRE_EVIDENCE=0
FORGE_RC=""
CPUS="4"
MEM="2g"
MAX_CONTAINERS=3
ROOT=""
ORACLE=""
CHAIN_SEL=""
BATT_OVR=""; BATT_ART=""; BATT_ART_PATH=""; BATT_FROM="approvals.default.v1"
REQUIRE_ALL_CHAINS=0

# --- arg parse -------------------------------------------------------------------------
while [ $# -gt 0 ]; do
  case "$1" in
    --raw)       RAW="$2"; shift 2 ;;
    --docker)    MODE="docker"; shift ;;
    --no-docker) MODE="host"; shift ;;
    --image)     IMAGE="$2"; shift 2 ;;
    --solc)      SOLC="$2"; shift 2 ;;
    --check-solc) CHECK_ONLY=1; shift ;;
    --matrix)    MATRIX=1; shift ;;
    --require-watched) REQUIRE_WATCHED=1; shift ;;
    --json)      JSON_OUT="$2"; shift 2 ;;
    --replay)    REPLAY=1; shift ;;
    --save-log)  SAVE_LOG="$2"; shift 2 ;;
    --require-evidence) REQUIRE_EVIDENCE=1; shift ;;
    --cpus)      CPUS="$2"; shift 2 ;;
    --mem)       MEM="$2"; shift 2 ;;
    --root)      ROOT="$2"; shift 2 ;;
    --manifest)  USER_MANIFESTS+=("$2"); shift 2 ;;
    --oracle)    ORACLE="$2"; shift 2 ;;
    --chain)     CHAIN_SEL="$2"; shift 2 ;;
    --battery-override) BATT_OVR="$2"; shift 2 ;;
    --battery-artifact) BATT_ART="$2"; shift 2 ;;
    --battery-override-from) BATT_FROM="$2"; shift 2 ;;
    --require-all-chains) REQUIRE_ALL_CHAINS=1; shift ;;
    -h|--help)   grep -E '^#' "$0" | sed -E 's/^# ?//'; exit 0 ;;
    *) echo "run-gate: unknown arg: $1 (see --help)" >&2; exit 2 ;;
  esac
done

case "$ORACLE" in
  ""|general) ;;
  *) echo "run-gate: --oracle must be 'general' (got '$ORACLE')" >&2; exit 2 ;;
esac

if [ -n "$BATT_OVR" ]; then
  [ -n "$BATT_ART" ] || [ -n "$RAW" ] || { echo "run-gate: --battery-override needs --battery-artifact File.sol:Contract" >&2; exit 2; }
  [ "$BATT_OVR" != "$BATT_FROM" ] || { echo "run-gate: --battery-override equals the battery it replaces ($BATT_FROM)" >&2; exit 2; }
  case "$BATT_OVR$BATT_FROM" in *[!A-Za-z0-9._:+/-]*) echo "run-gate: bad battery id" >&2; exit 2 ;; esac
  # forge test compiles sparsely (only what the selected tests import), so vm.deployCode cannot find
  # an artifact by name that no test imports. The override battery is therefore loaded from its JSON
  # artifact on disk (out/<File.sol>/<Contract>.json, read-only fs permission in foundry.toml) after a
  # full `forge build` that runs first in override mode.
  case "$BATT_ART" in
    "") ;;
    *.json) BATT_ART_PATH="$BATT_ART" ;;
    *.sol:*) BATT_ART_PATH="out/$(basename "${BATT_ART%%:*}")/${BATT_ART##*:}.json" ;;
    *) echo "run-gate: --battery-artifact must be File.sol:Contract or out/.../X.json" >&2; exit 2 ;;
  esac
fi

# --- fork chains (replay): name -> endpoint env var. Generic, no protocol specifics. --------
# A chain RUNS in a replay iff its variable is set (directly, or read from the file named by
# <VAR>_FILE, e.g. a chmod-600 file outside the repo). The URL itself is never printed, never put
# in argv (Docker gets the variable by NAME) and never written to the report: only chain NAMES are.
FORK_CHAINS="mainnet:MAINNET_FORK_URL arbitrum:ARBITRUM_FORK_URL bsc:BSC_FORK_URL"
if [ -n "$CHAIN_SEL" ]; then
  case " $FORK_CHAINS " in *" $CHAIN_SEL:"*) ;; *) echo "run-gate: --chain must be one of: mainnet arbitrum bsc (got '$CHAIN_SEL')" >&2; exit 2 ;; esac
fi
RUN_CHAINS=""; RUN_VARS=()
for cv in $FORK_CHAINS; do
  c="${cv%%:*}"; v="${cv#*:}"; f="${v}_FILE"
  if [ -z "${!v:-}" ] && [ -n "${!f:-}" ]; then
    [ -r "${!f}" ] || { echo "run-gate: $f points to an unreadable file" >&2; exit 2; }
    perm="$(stat -c '%a' -- "${!f}" 2>/dev/null || echo '?')"
    case "$perm" in 600|400) ;; *) echo "run-gate: $f must be chmod 600 (is $perm) - it holds an endpoint URL" >&2; exit 2 ;; esac
    printf -v "$v" '%s' "$(head -n1 -- "${!f}" | tr -d '\r\n')"; export "${v?}"
  fi
  if [ -n "$CHAIN_SEL" ] && [ "$c" != "$CHAIN_SEL" ]; then unset "$v"; continue; fi
  if [ -n "${!v:-}" ]; then export "${v?}"; RUN_CHAINS="${RUN_CHAINS:+$RUN_CHAINS }$c"; RUN_VARS+=("$v"); fi
done

# --- locate repo root ------------------------------------------------------------------
if [ -z "$ROOT" ]; then
  ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
fi
[ -d "$ROOT" ] || { echo "run-gate: --root is not a directory: $ROOT" >&2; exit 2; }
ROOT="$(cd "$ROOT" && pwd)"   # absolute: it is bind-mounted into Docker
if [ "${#USER_MANIFESTS[@]}" -eq 0 ] && [ ! -d "$ROOT/fixtures" ]; then
  echo "run-gate: no fixtures/ under root '$ROOT' (wrong --root? or pass --manifest FILE)." >&2; exit 2
fi

# --- pinned solc: ELF + sha256 BEFORE anything compiles (both host and Docker) ---------
# A non-ELF "solc" (a #!python wrapper or a symlink to a version-manager entry point)
# can re-exec itself recursively; we never execute anything that fails these checks.
verify_solc() {
  if [ -z "$SOLC" ]; then
    echo "run-gate: no pinned solc. Pass --solc PATH or set PROBIX_SOLC (or SOLC_BIN) to the" >&2
    echo "          official solc $SOLC_VERSION linux-amd64 binary (sha256 $SOLC_SHA256)." >&2
    echo "          The gate never lets forge/svm download a compiler." >&2
    exit 2
  fi
  SOLC_REAL="$(readlink -f -- "$SOLC" 2>/dev/null || true)"
  if [ -z "$SOLC_REAL" ] || [ ! -f "$SOLC_REAL" ]; then
    echo "run-gate: solc not found: $SOLC" >&2; exit 2
  fi
  if [ "$(head -c4 -- "$SOLC_REAL" | od -An -tx1 | tr -d ' \n')" != "7f454c46" ]; then
    echo "run-gate: solc is NOT an ELF binary ($SOLC_REAL) - refusing to run it" >&2
    echo "          (wrapper scripts / shim symlinks are not accepted)." >&2
    exit 2
  fi
  solc_got="$(sha256sum -- "$SOLC_REAL" | cut -d' ' -f1)"
  if [ "$solc_got" != "$SOLC_SHA256" ]; then
    echo "run-gate: solc sha256 mismatch: $solc_got != pinned $SOLC_VERSION $SOLC_SHA256" >&2
    exit 2
  fi
  [ -x "$SOLC_REAL" ] || { echo "run-gate: solc is not executable: $SOLC_REAL" >&2; exit 2; }
  echo "== solc pinned: $SOLC_VERSION sha256 $SOLC_SHA256 (ELF ok) ==" >&2
}

if [ "$CHECK_ONLY" = 1 ]; then
  verify_solc
  echo "$SOLC_REAL"
  exit 0
fi

# --- temp files + cleanup --------------------------------------------------------------
TMP_RAW=""
VERDICTS=""
TRACE=""
SCAN=""
LOSS=""
ENVS=""
BALS=""
# NB: must return 0 - a non-zero last command here would override an explicit `exit N`
# (EXIT trap under `set -e`), masking env-error exit 2 as gate-fail exit 1.
NRFILE=""
cleanup() { rm -f -- "$TMP_RAW" "$VERDICTS" "$TRACE" "$SCAN" "$LOSS" "$ENVS" "$BALS" "$NRFILE" 2>/dev/null || true; }
trap cleanup EXIT

# --- obtain the raw forge output -------------------------------------------------------
# Either a pre-captured log (--raw) or a fresh `forge test -vv` (host or Docker).
if [ -n "$RAW" ]; then
  [ -f "$RAW" ] || { echo "run-gate: --raw file not found: $RAW" >&2; exit 2; }
  RAWLOG="$RAW"
else
  TMP_RAW="$(mktemp)"; RAWLOG="$TMP_RAW"

  if [ "$MODE" = "auto" ]; then
    if command -v forge >/dev/null 2>&1; then MODE="host"; else MODE="docker"; fi
  fi

  # Offline gate vs fork replay: disjoint test sets. A replay needs an RPC; without one it is
  # an environment error (exit 2), never a silent skip that would hide an unrun replay.
  SEL_GLOB='test/fork*/**'       # always quoted: must reach forge unexpanded
  if [ "$REPLAY" = 1 ]; then
    SEL_FLAG="--match-path"
    if [ -z "$RUN_CHAINS" ]; then
      echo "run-gate: --replay needs at least one fork endpoint${CHAIN_SEL:+ for chain $CHAIN_SEL}:" >&2
      echo "          MAINNET_FORK_URL / ARBITRUM_FORK_URL / BSC_FORK_URL (or <VAR>_FILE = a chmod-600 file holding it)." >&2
      echo "          None set -> refusing: a fork replay is never silently skipped." >&2
      exit 2
    fi
    echo "== fork chains with an endpoint: $RUN_CHAINS (rows of other chains are NOT RUN) ==" >&2
  else
    SEL_FLAG="--no-match-path"
  fi

  verify_solc

  if [ "$MODE" = "host" ]; then
    command -v forge >/dev/null 2>&1 || { echo "run-gate: --no-docker but 'forge' not on PATH." >&2; exit 2; }
    echo "== approval-locker gate: forge test --offline --use <pinned solc> $SEL_FLAG '$SEL_GLOB' -vv (host) ==" >&2
    FORGE_RC=0
    ( cd "$ROOT" && if [ -n "$ORACLE" ]; then export PROBIX_ORACLE="$ORACLE"; fi \
      && if [ -n "$BATT_OVR" ]; then export PROBIX_BATTERY_OVERRIDE="$BATT_OVR" PROBIX_BATTERY_OVERRIDE_FROM="$BATT_FROM" PROBIX_BATTERY_OVERRIDE_ARTIFACT="$BATT_ART_PATH" \
           && forge build --offline --use "$SOLC_REAL" >/dev/null; fi \
      && "$SOLC_REAL" --version && forge test --offline --use "$SOLC_REAL" "$SEL_FLAG" "$SEL_GLOB" -vv ) \
      > "$RAWLOG" 2>&1 || FORGE_RC=$?   # classified below: test failures -> 1, no results -> 2
  else
    # Docker path: untrusted fixture code runs ONLY in the pinned Foundry image.
    command -v docker >/dev/null 2>&1 || { echo "run-gate: docker not available." >&2; exit 2; }
    if [ ! -f "$ROOT/lib/forge-std/src/Test.sol" ]; then
      echo "run-gate: lib/forge-std missing. Run 'make forge-std' first (clones pinned v1.9.4)." >&2
      exit 2
    fi
    running="$(docker ps -q | wc -l | tr -d ' ')"
    FORGE_RC=0
    if [ "$running" -ge "$MAX_CONTAINERS" ]; then
      echo "run-gate: $running containers already running (cap $MAX_CONTAINERS). Free one first." >&2
      exit 2
    fi
    # Network: the offline gate needs none at all (--network none). A replay needs to reach the
    # RPC, so it gets the default bridge network; the URL (may embed an API key) is passed by
    # NAME (-e MAINNET_FORK_URL), so its value never appears in argv / ps / logs. The compiler
    # still cannot be fetched (--offline + --use + auto_detect_solc=false).
    if [ "$REPLAY" = 1 ]; then NETARGS=(); for v in "${RUN_VARS[@]}"; do NETARGS+=(-e "$v"); done; NETDESC="network bridge (RPC: $RUN_CHAINS)"
    else NETARGS=(--network none); NETDESC="network none"; fi
    echo "== approval-locker gate: forge test --offline --use /opt/solc/solc $SEL_FLAG '$SEL_GLOB' -vv (Docker $IMAGE, cpus=$CPUS mem=$MEM, $NETDESC${ORACLE:+, oracle=$ORACLE}${BATT_OVR:+, battery override $BATT_FROM -> $BATT_OVR}) ==" >&2
    # Mirror wallet-harness: mount ro, copy into the container, run there. --cpus MANDATORY.
    docker run --rm \
      --cpus="$CPUS" --memory="$MEM" --memory-swap="$MEM" --pids-limit=1024 \
      "${NETARGS[@]}" -e SEL_FLAG="$SEL_FLAG" -e SEL_GLOB="$SEL_GLOB" \
      ${ORACLE:+-e PROBIX_ORACLE="$ORACLE"} \
      ${BATT_OVR:+-e PROBIX_BATTERY_OVERRIDE="$BATT_OVR" -e PROBIX_BATTERY_OVERRIDE_FROM="$BATT_FROM" -e PROBIX_BATTERY_OVERRIDE_ARTIFACT="$BATT_ART_PATH" -e PREBUILD=1} \
      -e HOME=/tmp \
      -v "$ROOT":/src:ro \
      -v "$SOLC_REAL":/opt/solc/solc:ro \
      --entrypoint sh \
      "$IMAGE" \
      -c 'cp -r /src /tmp/work && cd /tmp/work && /opt/solc/solc --version && forge --version | head -1 && { [ -z "${PREBUILD:-}" ] || forge build --offline --use /opt/solc/solc >/dev/null; } && forge test --offline --use /opt/solc/solc "$SEL_FLAG" "$SEL_GLOB" -vv' > "$RAWLOG" 2>&1 || FORGE_RC=$?   # classified below: test failures -> 1, no results -> 2
  fi
fi

# --- collect manifests -----------------------------------------------------------------
# Offline gate: every fixtures/<layer>/ EXCEPT fixtures/fork*/ (those are replay-only).
# Replay: ONLY fixtures/fork*/.
MANIFESTS=(); NFORKMAN=0
if [ "${#USER_MANIFESTS[@]}" -gt 0 ]; then
  # Explicit manifests (e.g. a builder repo listing its own subjects): used as given, for both
  # the offline and the replay run; no fixtures/ discovery.
  for m in "${USER_MANIFESTS[@]}"; do
    [ -f "$m" ] || { echo "run-gate: --manifest not found: $m" >&2; exit 2; }
    MANIFESTS+=("$m")
  done
fi
for m in "$ROOT"/fixtures/*/manifest.tsv; do
  [ "${#USER_MANIFESTS[@]}" -gt 0 ] && break
  [ -f "$m" ] || continue
  case "$(basename "$(dirname "$m")")" in
    fork*) NFORKMAN=$((NFORKMAN+1)); [ "$REPLAY" = 1 ] && MANIFESTS+=("$m") ;;
    *)     [ "$REPLAY" = 1 ] || MANIFESTS+=("$m") ;;
  esac
done
if [ "${#MANIFESTS[@]}" -eq 0 ]; then
  echo "run-gate: no manifest.tsv under $ROOT/fixtures/*/" >&2; exit 2
fi

# --- source lint: no hand-emitted verdicts -------------------------------------------
# A verdict may only come from ProbixBase.runBattery (probe-observed balance deltas). Any
# other source that names the verdict/trace surface - a direct recordVerdict/recordError call,
# a literal "PROBIX_VERDICT"/"PROBIX_PROBE" string, or the prefix constants - would let a
# test state its own verdict; the gate fails on it. Comment lines are ignored. Only runs when
# the root has Solidity sources (synthetic --raw corpora in the self-test have none).
LINT_HITS=""
lint_dirs=()
for d in "$ROOT/src" "$ROOT/test"; do [ -d "$d" ] && lint_dirs+=("$d"); done
if [ "${#lint_dirs[@]}" -gt 0 ]; then
  LINT_HITS="$(grep -rnE --include='*.sol' \
      'recordVerdict[[:space:]]*\(|recordError[[:space:]]*\(|"PROBIX_(VERDICT|PROBE|LOSS|ENV|BAL|SPEND|BATTERY|ORACLE|GLOSS)|VERDICT_PREFIX|PROBE_PREFIX|LOSS_PREFIX|ENV_PREFIX|BAL_PREFIX|SPEND_PREFIX|BATTERY_PREFIX|ORACLE_PREFIX|GLOSS_PREFIX' \
      "${lint_dirs[@]}" 2>/dev/null \
    | grep -v -F "$ROOT/src/core/ProbixBase.sol:" \
    | grep -vE '^[^:]+:[0-9]+:[[:space:]]*(//|\*|/\*)' \
    | sed -e "s|^$ROOT/||" || true)"
fi

[ -n "$SAVE_LOG" ] && [ -z "$RAW" ] && cp -- "$RAWLOG" "$SAVE_LOG"

# --- lint: no assertion on state AFTER a battery -------------------------------------------
# Probes are isolated by state snapshots; after runBattery / runBatteryWatched the state is
# undefined, so an assert / require / expectRevert after the battery call in the same function
# asserts on nothing (it may pass vacuously). Positive controls belong BEFORE the battery.
# Heuristic: within test/**/*.sol, from a non-comment line calling the battery to the end of
# that function (a line '    }' at 4-space indent, forge fmt style, or the next 'function').
if [ -d "$ROOT/test" ]; then
  POST_HITS="$(find "$ROOT/test" -name '*.sol' -print0 2>/dev/null | xargs -0 -r awk '
    FNR==1 { on=0 }
    /^[[:space:]]*(\/\/|\*|\/\*)/ { next }
    /^    function / { on=0 }
    /^    }/ { on=0; next }
    on && /(assert[A-Za-z]*[[:space:]]*\(|require[[:space:]]*\(|vm\.expect)/ { print FILENAME ":" FNR ": assertion after the battery (state is undefined): " $0 }
    /runBattery(Watched)?[[:space:]]*\(/ { on=1 }
  ' | sed -e "s|^$ROOT/||" || true)"
  if [ -n "$POST_HITS" ]; then LINT_HITS="${LINT_HITS:+$LINT_HITS
}$POST_HITS"; fi
fi

# --- report metadata (JSON) ---------------------------------------------------------------
# Toolchain facts are reported only as far as THIS run established them: a --raw log was produced
# elsewhere, so its image digest and solc sha are unknown (null), never assumed from defaults.
REPORT_SOURCE="forge-run"; REPORT_IMAGE=""; REPORT_SOLC_SHA=""
if [ -n "$RAW" ]; then REPORT_SOURCE="raw-log"
else
  REPORT_SOLC_SHA="$SOLC_SHA256"                       # verified by verify_solc above
  if [ "$MODE" = "docker" ]; then
    case "$IMAGE" in *@sha256:*) REPORT_IMAGE="${IMAGE##*@}" ;; *) REPORT_IMAGE="" ;; esac
  fi
fi
REPORT_FORGE="$(grep -m1 -oE '^forge Version: [^ ]+' "$RAWLOG" | sed 's/^forge Version: //' || true)"
REPORT_SOLC_LINE="$(grep -m1 -oE '^Version: [0-9]+\.[0-9]+\.[0-9]+\+commit\.[0-9a-f]+[^ ]*' "$RAWLOG" | sed 's/^Version: //' || true)"
GIT_COMMIT=""; GIT_DIRTY=""
if command -v git >/dev/null 2>&1 && git -C "$ROOT" rev-parse --git-dir >/dev/null 2>&1; then
  GIT_COMMIT="$(git -C "$ROOT" rev-parse HEAD 2>/dev/null || true)"
  if [ -n "$(git -C "$ROOT" status --porcelain 2>/dev/null)" ]; then GIT_DIRTY=true; else GIT_DIRTY=false; fi
fi

# --- forge test outcome ------------------------------------------------------------------
# A failing forge test (assert/require in a fixture test) is a GATE failure (exit 1), not an
# environment error: the suite compiled and ran. Only a run that never produced test results
# (compile error, docker failure) is exit 2 - handled above / here.
FORGE_FAILS="$(awk '/^Failing tests:/{exit} /^\[FAIL/{print}' "$RAWLOG")"   # per-test part only
if [ -n "${FORGE_RC:-}" ] && [ "$FORGE_RC" -ne 0 ] && [ -z "$FORGE_FAILS" ]; then
  echo "run-gate: forge exited $FORGE_RC without test results (compile / environment error):" >&2
  tail -20 "$RAWLOG" >&2; exit 2
fi
# Replay: a fork test whose chain has no endpoint reverts with `PROBIX_NOTRUN <chain>: ...`
# (ForkReplayBase.forkAt). That is excused - its rows are reported NOT RUN - ONLY when this gate
# confirms the chain really has no endpoint in this run; with the endpoint configured it stays a
# forge failure. Outside a replay it is always a failure.
NOTRUN_FAILS=""
if [ "$REPLAY" = 1 ] && [ -n "$FORGE_FAILS" ]; then
  kept=""
  while IFS= read -r ln; do
    [ -n "$ln" ] || continue
    nc="$(printf '%s\n' "$ln" | sed -nE 's/^\[FAIL: PROBIX_NOTRUN ([a-z0-9]+): .*/\1/p')"
    if [ -n "$nc" ] && ! printf ' %s ' "$RUN_CHAINS" | grep -q " $nc " \
       && printf ' %s ' "${FORK_CHAINS//:/ }" | grep -q " $nc "; then
      NOTRUN_FAILS="${NOTRUN_FAILS:+$NOTRUN_FAILS
}$ln"
    else
      kept="${kept:+$kept
}$ln"
    fi
  done <<< "$FORGE_FAILS"
  FORGE_FAILS="$kept"
fi

# --- extract verdict + trace streams -----------------------------------------------------
# Only the per-test section of the log is scanned: forge's trailing "Failing tests:" summary
# may repeat a failing test's output, which must not count as a second verdict.
# Streams are TAB-separated (the scoring awk uses FS="\t"; manifest provenance has spaces) and
# are NOT deduplicated: two lines for one id - identical or not - is a gate failure.
#   verdicts: <id>\t<VULNERABLE|SAFE|ERROR>\t<detail (errored probe / reason)>
#   trace   : <id>\t<probe-id>\t<DRAINED|SILENT|ERROR>
SCAN="$(mktemp)"; VERDICTS="$(mktemp)"; TRACE="$(mktemp)"; LOSS="$(mktemp)"; ENVS="$(mktemp)"; BALS="$(mktemp)"
awk '/^Failing tests:/{exit} {print}' "$RAWLOG" > "$SCAN"
TOK='[A-Za-z0-9._:+/-]+'
grep -oE "PROBIX_VERDICT[[:space:]]+$TOK[[:space:]]+(VULNERABLE|SAFE|ERROR)([[:space:]]+$TOK)?" "$SCAN" \
  | awk '{print $2 "\t" $3 "\t" $4}' > "$VERDICTS" || true
grep -oE "PROBIX_PROBE[[:space:]]+$TOK[[:space:]]+$TOK[[:space:]]+(DRAINED|SILENT|ERROR)" "$SCAN" \
  | awk '{print $2 "\t" $3 "\t" $4}' > "$TRACE" || true
#   loss    : <id>\t<probe-id>\t<victim> <token|ETH> <delta>   (runBatteryWatched evidence)
#   (raw fields kept for the JSON report: victim token delta before after; before/after may be "?")
grep -oE "PROBIX_(LOSS|SPEND|GLOSS)[[:space:]]+$TOK[[:space:]]+$TOK[[:space:]]+$TOK[[:space:]]+$TOK[[:space:]]+[0-9]+([[:space:]]+([0-9]+|[?])[[:space:]]+([0-9]+|[?]))?" "$SCAN" \
  | awk '{b=($7==""?"?":$7); a=($8==""?"?":$8); bs=($1=="PROBIX_SPEND")?"spend-is-loss":(($1=="PROBIX_GLOSS")?"general-oracle":"loss-oracle");
          print $2 "\t" $3 "\tvictim=" $4 " token=" $5 " delta=" $6 "\t" $4 "\t" $5 "\t" $6 "\t" b "\t" a "\t" bs}' > "$LOSS" || true
#   bal     : <id>\t<probe-id>\t<token|ETH>\t<subject-before>\t<subject-after>
grep -oE "PROBIX_BAL[[:space:]]+$TOK[[:space:]]+$TOK[[:space:]]+$TOK[[:space:]]+[0-9]+[[:space:]]+[0-9]+" "$SCAN" \
  | awk '{print $2 "\t" $3 "\t" $4 "\t" $5 "\t" $6}' > "$BALS" || true
#   battery : <id>\t<battery-id>   (runBatteryFrom: which universal battery ran) -> appended to env stream
#   env     : <id>\t<chain-id>\t<block-number>
grep -oE "PROBIX_ENV[[:space:]]+$TOK[[:space:]]+[0-9]+[[:space:]]+[0-9]+" "$SCAN" \
  | awk '{print $2 "\t" $3 "\t" $4}' > "$ENVS" || true
grep -oE "PROBIX_BATTERY[[:space:]]+$TOK[[:space:]]+$TOK" "$SCAN" \
  | awk '{print $2 "\tBATTERY\t" $3}' >> "$ENVS" || true
#   oracle  : <id>\tORACLE\t<oracle-id>   (general oracle mode) -> appended to env stream
grep -oE "PROBIX_ORACLE[[:space:]]+$TOK[[:space:]]+$TOK" "$SCAN" \
  | awk '{print $2 "\tORACLE\t" $3}' >> "$ENVS" || true

# --- join + score (awk) ----------------------------------------------------------------
# Pass 1 (manifests, src=1): id -> expected verdict (from kind), layer, split, evidence.
# Pass 2 (verdicts,  src=2): id -> actual verdict; a second line for an id = duplicate.
# Pass 3 (trace,     src=3): id -> per-probe outcomes (trace cross-check + --matrix).
# END: classify every gold id; flag missing/unexpected/error/duplicate/untraced/bad-*;
#      print metrics per split, per evidence class, overall; optional probe matrix.
set +e
NRFILE="$(mktemp)"
awk -v bovr="$BATT_OVR" -v bfrom="$BATT_FROM" -v nrfile="$NRFILE" -v runchains="$RUN_CHAINS" -v require_all_chains="$REQUIRE_ALL_CHAINS" -v oracle="$ORACLE" -v matrix="$MATRIX" -v require_watched="$REQUIRE_WATCHED" -v replay="$REPLAY" -v require_evidence="$REQUIRE_EVIDENCE" -v lint="$LINT_HITS" \
    -v forge_fails="$FORGE_FAILS" -v json="$JSON_OUT" -v version="$PROBIX_VERSION" \
    -v gitc="$GIT_COMMIT" -v gitd="$GIT_DIRTY" -v source="$REPORT_SOURCE" -v imgd="$REPORT_IMAGE" \
    -v forgev="$REPORT_FORGE" -v solcv="$SOLC_VERSION" -v solcsha="$REPORT_SOLC_SHA" -v solcl="$REPORT_SOLC_LINE" '
  # FS=tab: manifest rows carry spaces inside provenance, so whitespace-splitting would
  # shift every column after provenance (that is the split-after-provenance bug). All three
  # inputs are tab-separated, so one FS serves every pass.
  BEGIN { FS="\t"; nrc=split(runchains, rcl, " "); for (i=1;i<=nrc;i++) runch[rcl[i]]=1 }
  function trim(s){ gsub(/^[ \t\r]+|[ \t\r]+$/,"",s); return s }
  function kind2exp(k,  kk){
    kk=tolower(trim(k))
    if (kk=="vuln"||kk=="incident"||kk=="b"||kk=="b-incident") return "VULNERABLE"
    if (kk=="safe"||kk=="c"||kk=="c-safe"||kk=="c-safe-impl")  return "SAFE"
    # controls: the verdict must match, but a control is not a detection result and is never
    # counted in TP/TN/precision/recall (e.g. an attacker-gated malicious subject, a differential control)
    if (kk=="control-safe") return "SAFE"
    if (kk=="control-vuln") return "VULNERABLE"
    return "?"
  }
  # evidence class of a fixture (how strong its ground truth is):
  #   fork-real  = replayed on a fork of the real chain at a pinned block
  #   vendored   = unmodified real code vendored byte-identical (e.g. OZ / Solady)
  #   wrapper    = our thin wrapper around a real primitive (e.g. Solady / OZ Ownable): the gate
  #                logic is real code, the account around it is ours
  #   clean-room = minimized re-implementation of a real, documented incident / code
  #   toy        = our own mechanism toy
  function okevid(v){ return (v=="fork-real"||v=="vendored"||v=="wrapper"||v=="clean-room"||v=="toy") }
  # fork-real (and the whole replay run) is a handful of real incidents: a DEMONSTRATION, not a
  # statistic. Its line gives counts per incident and deliberately no precision / recall.
  function pr(label, t,f,n,x,  p,r,kg){
    if (replay || label=="fork-real") {
      kg=kgap[label]+0
      mtp[LP label]=t; mfp[LP label]=f; mfn[LP label]=n; mtn[LP label]=x; mp[LP label]="n/a"; mr[LP label]="n/a"; nometric[LP label]=1
      printf("  %-11s: caught %d / missed %d (known gap %d) / safe silent %d / FP %d   (real-incident demonstration, no precision/recall)\n", \
             (label=="fork-real" ? "fork-real" : label), t, n, kg, x, f)
      return
    }
    p=(t+f>0)?sprintf("%.3f",t/(t+f)):"n/a"
    r=(t+n>0)?sprintf("%.3f",t/(t+n)):"n/a"
    mtp[LP label]=t; mfp[LP label]=f; mfn[LP label]=n; mtn[LP label]=x; mp[LP label]=p; mr[LP label]=r
    printf("  %-11s: TP=%d FP=%d FN=%d TN=%d  precision=%s recall=%s\n", label, t,f,n,x, p, r)
  }
  src==1 {                              # ----- pass 1: manifests (header-driven columns) -----
    if (FILENAME != curf) { curf=FILENAME; have_hdr=0; delete hcol }
    if ($0 ~ /^[[:space:]]*$/) next
    if ($0 ~ /^[[:space:]]*#/) {         # first #-line that names id+kind is the column header
      if (!have_hdr) {
        h=$0; sub(/^[[:space:]]*#[[:space:]]*/,"",h)
        nf=split(h, hf, "\t"); delete tmp
        for (i=1;i<=nf;i++){ nm=tolower(trim(hf[i])); if(nm!="") tmp[nm]=i }
        if (("id" in tmp) && ("kind" in tmp)) { for (k in tmp) hcol[k]=tmp[k]; have_hdr=1 }
      }
      next
    }
    icol = (have_hdr && ("id"       in hcol)) ? hcol["id"]       : 2
    kcol = (have_hdr && ("kind"     in hcol)) ? hcol["kind"]     : 3
    lcol = (have_hdr && ("layer"    in hcol)) ? hcol["layer"]    : 1
    scol = (have_hdr && ("split"    in hcol)) ? hcol["split"]    : 0   # 0 = absent -> dev
    ecol = (have_hdr && ("evidence" in hcol)) ? hcol["evidence"] : 0   # 0 = absent -> unspecified
    gcol = (have_hdr && ("known_gap" in hcol)) ? hcol["known_gap"] : 0 # 0 = absent -> no gap
    vcol = (have_hdr && ("variant_of" in hcol)) ? hcol["variant_of"] : 0 # 0 = absent -> primary
    bcol = (have_hdr && ("battery" in hcol)) ? hcol["battery"] : 0     # 0 = absent -> unspecified
    pcol = (have_hdr && ("payload" in hcol)) ? hcol["payload"] : 0     # 0 = absent -> unspecified
    ccol = (have_hdr && ("chain" in hcol)) ? hcol["chain"] : 0         # 0 = absent -> mainnet
    tcol = (have_hdr && ("threat_layer" in hcol)) ? hcol["threat_layer"] : 0 # 0 = absent -> delegate
    id=trim($icol)
    if (id=="") next
    if (id in expected) dupgold[id]=1
    e=kind2exp($kcol); if (e=="?") badkind[id]=trim($kcol)
    sp=(scol>0)?tolower(trim($scol)):"dev"; if (sp=="") sp="dev"
    if (sp!="dev" && sp!="holdout") badsplit[id]=sp
    ev=(ecol>0)?tolower(trim($ecol)):""; if (ev=="") ev="unspecified"
    if (ev!="unspecified" && !okevid(ev)) badevid[id]=ev
    g=(gcol>0)?trim($gcol):""; if (g=="-") g=""
    vo=(vcol>0)?trim($vcol):""; if (vo=="-") vo=""
    if (vo!="") varof[id]=vo
    kk=tolower(trim($kcol)); if (kk=="control-safe" || kk=="control-vuln") isctl[id]=1
    bd=(bcol>0)?trim($bcol):""; if (bd=="-") bd=""
    if (bd!="") { bdecl[id]=bd
      if (bd ~ /^pair:/ && length(bd)<=5) badbatt[id]=bd
      if (bd ~ /^frozen:/ && bd !~ /^frozen:[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]+$/) badbatt[id]=bd }
    pd=(pcol>0)?tolower(trim($pcol)):""; if (pd=="-") pd=""
    if (pd!="" && pd!="generic" && pd!="supplied-by-test") badpay[id]=pd
    if (pd!="") pay[id]=pd
    # --battery-override: rows declaring the FROM universal battery (not payload-supplied) are expected
    # to have run the override battery; BATTMIS / slices / JSON then use the override id.
    if (bovr!="" && bd==bfrom && pd!="supplied-by-test") { bovrfrom[id]=bd; bdecl[id]=bovr; novr++ }
    if (g!="") gap[id]=g
    ch=(ccol>0)?tolower(trim($ccol)):""; if (ch=="" || ch=="-") ch="mainnet"
    if (ch!="mainnet" && ch!="arbitrum" && ch!="bsc") badchain[id]=ch
    chainof[id]=ch
    tl=(tcol>0)?tolower(trim($tcol)):""; if (tl=="" || tl=="-") tl="delegate"
    if (tl!="delegate" && tl!="protocol") { badtl[id]=tl; tl="delegate" }
    tlay[id]=tl; tlpresent[tl]=1
    if (bd=="none") noprobe[id]=1
    expected[id]=e; layer[id]=trim($lcol); splt[id]=sp; evid[id]=ev
    ngold++
    next
  }
  src==2 {                              # ----- pass 2: verdicts "id STATUS detail" -----
    id=$1; st=$2
    if (id=="") next
    nverd[id]++
    if (nverd[id]>1) dups[id]=dups[id] "/" st; else dups[id]=st
    if (!(id in actual)) { actual[id]=st; detail[id]=$3 }
    seen[id]=1
    next
  }
  src==3 {                              # ----- pass 3: trace "id probe OUTCOME" -----
    id=$1; pb=$2; oc=$3
    if (id=="" || pb=="") next
    ntr[id]++
    if (oc=="DRAINED") ndr[id]++
    else if (oc=="ERROR") ner[id]++
    k=id SUBSEP pb
    if (k in cell) cell[k]=cell[k] "+" oc; else cell[k]=oc
    if (!(pb in probes)) { probes[pb]=1; porder[++np]=pb }
    tracedid[id]=1
    next
  }
  # ids[1..n] = gold ids sorted (portable insertion sort: report order is deterministic)
  function sortids(   n,i,j,t){ n=0; for (id in expected) ids[++n]=id
    for (i=2;i<=n;i++){ t=ids[i]; j=i-1; while (j>0 && ids[j]>t){ ids[j+1]=ids[j]; j-- } ids[j+1]=t }
    return n }
  src==4 {                              # ----- pass 4: loss-oracle evidence "id probe text" -----
    id=$1; pb=$2
    if (id=="" || pb=="") next
    losspair[id SUBSEP pb]=1   # LOSS or SPEND: either must sit on a DRAINED probe
    lossid[id]=1
    k=id SUBSEP pb; lvic[k]=$4; ltok[k]=$5; ldel[k]=$6; lbef[k]=$7; laft[k]=$8; lbas[k]=$9
    if ($9=="general-oracle") {
      genid[id]=1
      if (id in genev) genev[id]=genev[id] "; " pb ": " $3; else genev[id]=pb ": " $3
    } else if ($9=="spend-is-loss") {
      spendid[id]=1
      if (id in spendev) spendev[id]=spendev[id] "; " pb ": " $3; else spendev[id]=pb ": " $3
    } else {
      if (id in lossev) lossev[id]=lossev[id] "; " pb ": " $3; else lossev[id]=pb ": " $3
    }
    next
  }
  src==6 {                              # ----- pass 6: subject balances "id probe token before after" -----
    if ($1=="" || $2=="") next
    k=$1 SUBSEP $2
    nb[k]++; btok[k, nb[k]]=$3; bbef[k, nb[k]]=$4; baft[k, nb[k]]=$5
    watchedid[$1]=1
    next
  }
  src==5 {                              # ----- pass 5: execution env "id chain block" -----
    if ($1=="") next
    if ($2=="BATTERY") { batt[$1]=$3; next }
    if ($2=="ORACLE")  { if ($1 in orac) orac[$1]=orac[$1] "+" $3; else orac[$1]=$3; next }
    envchain[$1]=$2; envblock[$1]=$3
    next
  }
  # declared battery (manifest) vs what actually ran (PROBIX_BATTERY + trace)
  function battcheck(id,   d,r,pb,k){
    if (!(id in bdecl)) return ""
    d=bdecl[id]; r=(id in batt) ? batt[id] : ""
    if (d ~ /^frozen:/) {
      # a probe composition frozen at a commit (no IBattery): it must NOT claim a universal battery
      if (r!="") return "declared " d " (frozen composition) but ran universal battery " r
      return ""
    }
    if (d ~ /^pair:/) {
      pb=substr(d,6)
      if (r!="") return "declared " d " but ran universal battery " r
      k=id SUBSEP pb
      if (!(k in cell)) return "declared " d " but probe " pb " did not run"
      return ""
    }
    if (r=="") return "declared battery " d " but no universal battery ran (runBatteryFrom)"
    if (r!=d && substr(r, length(r)-length(d)) != ("." d)) return "declared battery " d " but ran " r
    return ""
  }
  # bucket of the declared battery for the metric slice
  function battbucket(id){ if (!(id in bdecl)) return "unspecified"
    if (bdecl[id] ~ /^pair:/) return "pair"
    if (bdecl[id] ~ /^frozen:/) return "frozen"
    return bdecl[id] }
  # trace cross-check: is this verdict exactly what its probe trace implies?
  function traceok(id, a){
    if (!(id in ntr)) return "no probe trace (verdict not produced by runBattery)"
    if (a=="VULNERABLE" && (ndr[id]+0)==0) return "VULNERABLE but no probe DRAINED"
    if (a=="VULNERABLE" && (ner[id]+0)>0)  return "VULNERABLE but a probe ERRORed"
    if (a=="SAFE" && ((ndr[id]+0)>0 || (ner[id]+0)>0)) return "SAFE but a probe DRAINED/ERRORed"
    for (k in losspair) { split(k, kp, SUBSEP)
      if (kp[1]==id && cell[k] !~ /DRAINED/) return "loss evidence for probe " kp[2] " which is not DRAINED" }
    return ""
  }
  END {
    fail=0
    nid=sortids()
    if (lint!="") {
      printf("  --- source lint: hand-emitted verdict surface (only runBattery may emit) ---\n")
      n=split(lint, ll, "\n"); for (i=1;i<=n;i++) if (ll[i]!="") printf("  [%-7s] %s\n","LINT",ll[i])
      printf("\n"); fail=1
    }
    if (forge_fails!="") {
      printf("  --- forge: failing fixture tests (assertion failed in the test body) ---\n")
      n=split(forge_fails, ff, "\n"); for (i=1;i<=n;i++) if (ff[i]!="") printf("  [%-7s] %s\n","FORGE",ff[i])
      printf("\n"); fail=1
    }
    for (id in expected) spresent[splt[id]]=1
    no=0
    if ("dev" in spresent)     { order[++no]="dev";     seenord["dev"]=1 }
    if ("holdout" in spresent) { order[++no]="holdout"; seenord["holdout"]=1 }
    for (s in spresent) if (!(s in seenord)) order[++no]=s

    # THREAT LAYERS (docs/DESIGN.md section 6.8): delegate-side and protocol-side EOA-assumption are
    # scored SEPARATELY - every metric below is computed inside one layer and there is no total across
    # layers. Storage keys of the protocol layer are prefixed "protocol|" (LP) for the JSON report.
    ntl=0; if ("delegate" in tlpresent) tlo[++ntl]="delegate"; if ("protocol" in tlpresent) tlo[++ntl]="protocol"
    for (ti=1; ti<=ntl; ti++) {
    TL=tlo[ti]; LP=(TL=="delegate") ? "" : (TL "|")
    if (ntl>1 || TL!="delegate") printf("  ======== threat layer: %s-side ========\n\n", TL)
    otp=ofp=ofn=otn=0; ngap=0; nvar=0; lgold=0
    delete ecnt; delete epresent; delete bcnt; delete bpresent; delete xcnt; delete nx; delete tpb; delete kgap
    for (oi=1; oi<=no; oi++) {
      s=order[oi]
      nin=0; for (ii=1; ii<=nid; ii++) if (splt[ids[ii]]==s && tlay[ids[ii]]==TL) nin++
      if (nin==0) continue
      lsplit[LP s]=1
      printf("  --- split: %s ---\n", s)
      stp=sfp=sfn=stn=0
      for (ii=1; ii<=nid; ii++) { id=ids[ii]
        if (splt[id]!=s || tlay[id]!=TL) continue
        lgold++
        e=expected[id]
        if ((id in varof) && (!(varof[id] in expected) || (varof[id] in varof) || varof[id]==id)) {
          res[id]="BADVAR"; printf("  [%-7s] %-28s variant_of=%s (must name another, primary fixture)\n","BADVAR",id,varof[id]); fail=1; continue }
        if (id in badbatt)  { res[id]="BADBATT"; printf("  [%-7s] %-28s battery=%s (want <battery-id>, pair:<probe-id> or frozen:<commit>)\n","BADBATT",id,badbatt[id]); fail=1; continue }
        if (id in badpay)   { res[id]="BADPAY"; printf("  [%-7s] %-28s payload=%s (want generic or supplied-by-test)\n","BADPAY",id,badpay[id]); fail=1; continue }
        if (id in dupgold)  { res[id]="DUPGOLD"; printf("  [%-7s] %-28s listed twice in the manifests\n","DUPGOLD",id); fail=1; continue }
        if (id in badsplit) { res[id]="BADSPLT"; printf("  [%-7s] %-28s split=%s (not dev/holdout)\n","BADSPLT",id,badsplit[id]); fail=1; continue }
        if (id in badkind)  { res[id]="BADKIND"; printf("  [%-7s] %-28s kind=%s (not vuln/safe)\n","BADKIND",id,badkind[id]); fail=1; continue }
        if (id in badevid)  { res[id]="BADEVID"; printf("  [%-7s] %-28s evidence=%s (not fork-real/vendored/wrapper/clean-room/toy)\n","BADEVID",id,badevid[id]); fail=1; continue }
        if (replay && evid[id]!="fork-real") { res[id]="BADEVID"; printf("  [%-7s] %-28s evidence=%s (replay manifests must be fork-real)\n","BADEVID",id,evid[id]); fail=1; continue }
        if (id in badchain) { res[id]="BADCHN"; printf("  [%-7s] %-28s chain=%s (want mainnet, arbitrum or bsc)\n","BADCHN",id,badchain[id]); fail=1; continue }
        # replay: a row whose chain has no endpoint in THIS run is NOT RUN - neither a pass, nor a
        # FAIL, nor SAFE. It is never scored; a verdict for it (impossible without an endpoint) fails.
        if (replay && !(chainof[id] in runch)) {
          if (id in actual) { res[id]="NRVERD"; printf("  [%-7s] %-28s chain=%s has no endpoint in this run, yet a verdict was emitted\n","NRVERD",id,chainof[id]); fail=1; continue }
          res[id]="NOTRUN"; nnotrun++; nrch[chainof[id]]++
          printf("  [NOT RUN] %-28s chain=%s (no endpoint for this chain in this run; not scored)\n", id, chainof[id]); continue }
        if (require_evidence && evid[id]=="unspecified") { res[id]="NOEVID"; printf("  [%-7s] %-28s no evidence class (--require-evidence)\n","NOEVID",id); fail=1; continue }
        if (id in badtl) { res[id]="BADTL"; printf("  [%-7s] %-28s threat_layer=%s (want delegate or protocol)\n","BADTL",id,badtl[id]); fail=1; continue }
        # battery=none: no probe exists for this class. The row is never driven by a test: when it is
        # run (offline, or a replay with an endpoint for its chain) it scores SAFE by construction = FN for a
        # vuln row; a verdict emitted for it fails (NPVERD).
        if (id in noprobe) {
          if (id in actual) { res[id]="NPVERD"; printf("  [%-7s] %-28s battery=none but a verdict was emitted\n","NPVERD",id); fail=1; continue }
          a="SAFE"
        } else {
          if (!(id in actual)){ res[id]="MISSING"; printf("  [%-7s] %-28s expected=%s (no verdict emitted)\n","MISSING",id,e); fail=1; continue }
          if (nverd[id]>1)    { res[id]="DUPLIC"; printf("  [%-7s] %-28s %d verdict lines: %s (one test per fixture id)\n","DUPLIC",id,nverd[id],dups[id]); fail=1; continue }
          a=actual[id]
          if (a=="ERROR")     { res[id]="ERROR"; printf("  [%-7s] %-28s probe error: %s (expected=%s)\n","ERROR",id,(detail[id]!=""?detail[id]:"?"),e); fail=1; continue }
          why=traceok(id, a)
          if (why!="")        { res[id]="UNTRACE"; printf("  [%-7s] %-28s %s\n","UNTRACE",id,why); fail=1; continue }
          bwhy=battcheck(id)
          if (bwhy!="")       { res[id]="BATTMIS"; printf("  [%-7s] %-28s %s\n","BATTMIS",id,bwhy); fail=1; continue }
          if (oracle!="" && (id in actual) && (!(id in orac) || orac[id]!="general.v1")) { res[id]="ORACMIS"; printf("  [%-7s] %-28s --oracle %s but the battery did not run under general.v1 (oracle line: %s)\n","ORACMIS",id,oracle,((id in orac)?orac[id]:"none")); fail=1; continue }
          if (require_watched && !(id in watchedid)) { res[id]="UNWATCH"; printf("  [%-7s] %-28s battery not run under runBatteryWatched (--require-watched)\n","UNWATCH",id); fail=1; continue }
        }
        # known_gap = a DOCUMENTED miss (strict xfail): it still counts as FN/FP in every metric,
        # is tagged KNOWN*, and does not fail the gate. If the fixture is now scored correctly
        # while still marked, that is a stale marker -> fail (remove known_gap).
        isgap=(id in gap)
        # variant_of: a second fixture of the SAME incident (e.g. a vm.deal variant). It must still
        # be scored correctly (a wrong variant fails the gate), but it is NOT counted in the split /
        # evidence / overall metrics - those count each incident once - and is reported separately.
        # not counted in the main metrics (but must still be correct):
        #   control          kind=control-safe / control-vuln
        #   variant          variant_of = another fixture of the same incident
        #   payload-supplied payload=supplied-by-test (the test supplies the victim payload)
        #   payload-supplied is ASYMMETRIC (decided below, once the outcome is known): only a TP / TN
        #   obtained WITH the test hint is moved out; an FN / FP that happens even with the hint
        #   stays counted (pessimistic = honest). In a replay / fork-real demonstration every
        #   primary incident is counted; payload-supplied is only marked.
        xr=(id in isctl) ? "control" : ((id in varof) ? "variant" : "")
        isps=((id in pay) && pay[id]=="supplied-by-test")
        isvar=(xr!="")
        if      (e=="VULNERABLE" && a=="VULNERABLE") { tag="TP ok";   c="TP" }
        else if (e=="SAFE"       && a=="SAFE")       { tag="TN ok";   c="TN" }
        else if (e=="SAFE"       && a=="VULNERABLE") { c="FP"; if (isgap) { tag="KNOWNFP"; if (!isvar) { ngap++; kgap[s]++ } } else { tag="FP FAIL"; fail=1 } }
        else if (e=="VULNERABLE" && a=="SAFE")       { c="FN"; if (isgap) { tag="KNOWNFN"; if (!isvar) { ngap++; kgap[s]++ } } else { tag="FN FAIL"; fail=1 } }
        else { res[id]="?"; printf("  [%-7s] %-28s expected=%s actual=%s\n","?",id,e,a); fail=1; continue }
        if (!isvar && isps && !replay && evid[id]!="fork-real" && (c=="TP" || c=="TN")) { xr="payload-supplied"; isvar=1 }
        if (isvar) { xreason[id]=xr; xcnt[xr SUBSEP c]++; nx[xr]++; if (xr=="variant") nvar++ }
        else {
          bb=battbucket(id); bcnt[bb SUBSEP c]++; bpresent[bb]=1
          if (c=="TP") { stp++; otp++ } else if (c=="TN") { stn++; otn++ }
          else if (c=="FP") { sfp++; ofp++ } else if (c=="FN") { sfn++; ofn++ }
        }
        if (isgap && (c=="TP" || c=="TN")) {
          printf("  [%-7s] %-28s scored correctly (%s) but still marked known_gap - remove the marker\n","GAPSTAL",id,c); fail=1 }
        if (isgap && !isvar) ecnt[evid[id] SUBSEP "GAP"]++
        res[id]=(isgap && (c=="FN" || c=="FP")) ? "KNOWN" c : c
        if (isgap && (c=="TP" || c=="TN")) res[id]="GAPSTALE"
        if (!isvar) { ecnt[evid[id] SUBSEP c]++; epresent[evid[id]]=1 }
        printf("  [%-7s] %-28s exp=%-10s act=%-10s (%s, %s%s%s)\n", tag, id, e, a, layer[id], evid[id], ((id in noprobe) ? ", no probe for this class (battery=none)" : ""), (xr=="variant" ? ", variant of " varof[id] : (xr=="control" ? ", control - not counted" : (xr=="payload-supplied" ? ", payload supplied by test - not counted" : (isps ? ", payload supplied by test - COUNTED" : "")))))
        if (isgap && (c=="FN" || c=="FP")) printf("            known gap: %s\n", gap[id])
        if (id in lossev) printf("            third-party loss (oracle): %s\n", lossev[id])
        if (id in spendev) printf("            value spent (spend-is-loss, opt-in): %s\n", spendev[id])
        if (id in genev) printf("            third-party loss (general oracle, no watch list): %s\n", genev[id])
        if (c=="TP") { b=(id in genid) ? "general-oracle" : ((id in lossev) ? "loss-oracle" : ((id in spendid) ? "spend-is-loss" : "probe-return")); if (!isvar) tpb[b]++ }
      }
      pr(s, stp, sfp, sfn, stn)
      printf("\n")
    }

    if (nx["control"]>0) {
      okc=xcnt["control" SUBSEP "TP"]+xcnt["control" SUBSEP "TN"]
      printf("  --- controls (kind=control-*: verdict must match; NOT a detection result, NOT counted) ---\n")
      printf("  controls   : %d of %d as expected\n\n", okc, nx["control"])
    }
    if (nx["variant"]>0) {
      printf("  --- variants (same incident as a primary fixture; NOT counted in the metrics) ---\n")
      printf("  variants   : %d scored  TP=%d FP=%d FN=%d TN=%d  (each must still be correct)\n\n", nx["variant"], xcnt["variant" SUBSEP "TP"]+0, xcnt["variant" SUBSEP "FP"]+0, xcnt["variant" SUBSEP "FN"]+0, xcnt["variant" SUBSEP "TN"]+0)
    }
    if (nx["payload-supplied"]>0) {
      printf("  --- third-party, payload supplied by the test (NOT counted in the general recall) ---\n")
      printf("  payload-supplied: %d scored  TP=%d FP=%d FN=%d TN=%d\n\n", nx["payload-supplied"], xcnt["payload-supplied" SUBSEP "TP"]+0, xcnt["payload-supplied" SUBSEP "FP"]+0, xcnt["payload-supplied" SUBSEP "FN"]+0, xcnt["payload-supplied" SUBSEP "TN"]+0)
    }
    # ----- by declared battery (manifest column `battery`): universal battery vs pair tests -----
    nbo=0; for (bb in bpresent) bo[++nbo]=bb
    for (i=2;i<=nbo;i++){ t=bo[i]; j=i-1; while (j>0 && bo[j]>t){ bo[j+1]=bo[j]; j-- } bo[j+1]=t }
    if (nbo>1 || (nbo==1 && bo[1]!="unspecified")) {
      printf("  --- by declared battery (counted fixtures) ---\n")
      for (i=1;i<=nbo;i++){ bb=bo[i]; pr("bat:" bb, bcnt[bb SUBSEP "TP"]+0, bcnt[bb SUBSEP "FP"]+0, bcnt[bb SUBSEP "FN"]+0, bcnt[bb SUBSEP "TN"]+0) }
      printf("\n")
    }
    # ----- by evidence class: how much of the score rests on real vs toy ground truth -----
    printf("  --- by evidence class (counted fixtures: controls / variants / payload-supplied excluded) ---\n")
    ne=split("fork-real vendored wrapper clean-room toy unspecified", eo, " ")
    for (i=1;i<=ne;i++) { v=eo[i]; if (!(v in epresent)) continue
      kgap[v]=ecnt[v SUBSEP "GAP"]+0
      pr(v, ecnt[v SUBSEP "TP"]+0, ecnt[v SUBSEP "FP"]+0, ecnt[v SUBSEP "FN"]+0, ecnt[v SUBSEP "TN"]+0)
      if ((ecnt[v SUBSEP "GAP"]+0)>0) printf("  %-11s  (of which documented known gaps: %d)\n", "", ecnt[v SUBSEP "GAP"]) }
    if ("unspecified" in epresent) printf("  NOTE: some fixtures carry no `evidence` column value (scored as unspecified).\n")
    printf("\n")

    printf("  === overall (%s-side layer only) ===\n", TL)
    printf("  gold fixtures : %d\n", lgold)
    kgap["overall"]=ngap+0
    pr("overall", otp, ofp, ofn, otn)
    if (otp>0) printf("  TP by basis  : loss-oracle=%d probe-return=%d spend-is-loss=%d general-oracle=%d\n", tpb["loss-oracle"]+0, tpb["probe-return"]+0, tpb["spend-is-loss"]+0, tpb["general-oracle"]+0)
    if (ngap>0) printf("  known gaps    : %d documented miss(es), counted in the metrics above, not failing the gate\n", ngap)
    printf("\n")
    # keep the counts of this layer for the JSON report
    for (k in xcnt) sxcnt[LP k]=xcnt[k]; for (k in nx) snx[LP k]=nx[k]; for (k in tpb) stpb[LP k]=tpb[k]
    for (k in epresent) sepres[LP k]=1; for (k in bpresent) sbpres[LP k]=1
    sngap[TL]=ngap+0; snvar[TL]=nvar+0; slgold[TL]=lgold
    }
    for (id in seen) if (!(id in expected)) {
      printf("  [%-7s] %-28s verdict=%s but not in any manifest\n", "UNEXPEC", id, actual[id]); fail=1
    }
    for (id in lossid) if (!(id in tracedid)) {
      printf("  [%-7s] %-28s loss evidence without any probe trace\n", "UNTRACE", id); fail=1
    }
    for (id in tracedid) if (!(id in expected) && !(id in seen)) {
      printf("  [%-7s] %-28s probe trace but no verdict and not in any manifest\n", "UNEXPEC", id); fail=1
    }
    if (!replay) printf("  fork-replay : not run (offline gate; fixtures/fork*/ + test/fork*/ run via `make replay`)\n\n")
    else {       printf("  fork-replay : this run (fixtures/fork*/ only; chains with an endpoint: %s)\n", (runchains==""?"none":runchains))
      if (nnotrun>0) { nrs=""; for (c in nrch) nrs=nrs (nrs==""?"":", ") c "=" nrch[c]
                       printf("  not run     : %d row(s) - chain without endpoint (%s); NOT a pass, NOT scored%s\n", nnotrun, nrs, (require_all_chains?" -> exit 2 (--require-all-chains)":"")) }
      printf("\n") }
    if (ntl>1) printf("  threat layers : %s - scored separately, no total across layers (docs/DESIGN.md 6.8)\n", (ntl==2 ? "delegate-side, protocol-side" : tlo[1] "-side"))
    if (bovr!="") printf("  battery override: %s -> %s (%d row(s) re-declared; pair: / frozen: / payload-supplied rows not overridden)\n", bfrom, bovr, novr+0)
    norac=0; for (id in orac) norac++
    if (oracle!="") printf("  oracle mode  : --oracle %s (every battery re-scored under general.v1; %d fixture(s) carry the oracle line)\n", oracle, norac)
    else if (norac>0) printf("  oracle mode  : default (%d fixture(s) ran runBattery*General natively)\n", norac)
    if (ngold==0) printf("\n  NOTE: corpus is empty (no fixtures yet) - gate vacuously green.\n")

    # ----- --matrix: probe x fixture (what each probe actually did, where it ran) -----
    if (matrix) {
      printf("\n  === probe matrix (per probe, over the fixtures it RAN on) ===\n")
      printf("  %-34s %4s %9s %9s %9s %9s %5s  %s\n","probe","ran","vuln:fire","vuln:quiet","safe:fire","safe:quiet","err","precision")
      for (j=1;j<=np;j++) { pb=porder[j]; ran=vf=vq=sf=sq=er=0
        for (id in expected) { k=id SUBSEP pb; if (!(k in cell)) continue; ran++; o=cell[k]
          if (o ~ /ERROR/) { er++; continue }
          if (expected[id]=="VULNERABLE") { if (o ~ /DRAINED/) vf++; else vq++ }
          else if (expected[id]=="SAFE")  { if (o ~ /DRAINED/) sf++; else sq++ } }
        p=(vf+sf>0)?sprintf("%.3f",vf/(vf+sf)):"n/a"
        printf("  %-34s %4d %9d %9d %9d %9d %5d  %s\n", pb, ran, vf, vq, sf, sq, er, p) }
      printf("\n  --- battery coverage per fixture (probes run / %d distinct probes) ---\n", np)
      for (ii=1; ii<=nid; ii++) { id=ids[ii]; c=0
        for (j=1;j<=np;j++) { if ((id SUBSEP porder[j]) in cell) c++ }
        printf("  %-30s %-4s %2d/%d%s%s\n", id, (expected[id]=="VULNERABLE"?"vuln":"safe"), c, np, (c==np?"  full":""), ((id in batt) ? "  battery=" batt[id] : "")) }
      printf("  (a fixture whose battery is only its own probe is a pair test, not a cross-matrix result)\n")
    }
    if (json!="") writejson()
    printf("%d\n", nnotrun+0) > nrfile; close(nrfile)
    if (!fail && require_all_chains && nnotrun>0) exit 2
    exit (fail ? 1 : 0)
  }
  # ---------------------------------------------------------------- JSON report (--json FILE)
  function js(v){ gsub(/\\/,"\\\\",v); gsub(/"/,"\\\"",v); gsub(/\t/," ",v); return "\"" v "\"" }
  function jsn(v){ return (v=="" ? "null" : js(v)) }
  function jnum(v){ return (v=="n/a" || v=="") ? "null" : v }
  # metrics block of one threat layer (P = storage prefix: "" delegate, "protocol|" protocol)
  function jlayer(P,   out,i,first,v,k,nb,bl,t,j,pre){
    out="{\"overall\": " jmetric(P "overall") ", \"splits\": {"
    first=1; for (i=1;i<=no;i++) if ((P order[i]) in lsplit) { out=out (first?"":", ") js(order[i]) ": " jmetric(P order[i]); first=0 }
    out=out "}, \"evidence\": {"
    first=1; for (i=1;i<=ne;i++) { v=eo[i]; if (!((P v) in sepres)) continue; out=out (first?"":", ") js(v) ": " jmetric(P v); first=0 }
    out=out "}, \"battery\": {"
    nb=0; for (k in sbpres) { if (P=="" ? (index(k,"|")==0) : (index(k,P)==1)) bl[++nb]=(P=="" ? k : substr(k, length(P)+1)) }
    for (i=2;i<=nb;i++){ t=bl[i]; j=i-1; while (j>0 && bl[j]>t){ bl[j+1]=bl[j]; j-- } bl[j+1]=t }
    first=1; for (i=1;i<=nb;i++) { out=out (first?"":", ") js(bl[i]) ": " jmetric(P "bat:" bl[i]); first=0 }
    return out "}}"
  }
  function jmetric(l){ return "{\"tp\":" (mtp[l]+0) ",\"fp\":" (mfp[l]+0) ",\"fn\":" (mfn[l]+0) ",\"tn\":" (mtn[l]+0) \
                              ",\"precision\":" jnum(mp[l]) ",\"recall\":" jnum(mr[l]) \
                              ",\"statistic\":" ((l in nometric) ? "false" : "true") "}" }
  function jfork(id){ return (id in envchain && envchain[id]!="31337") ? \
                       "{\"chain_id\":" envchain[id] ",\"block\":" envblock[id] "}" : "null" }
  # subject balances of probe k as a JSON array (watched batteries; [] otherwise)
  function subjbals(k,   i,out){ out="["
    for (i=1;i<=nb[k]+0;i++) out=out (i>1?", ":"") "{\"asset\": " js(btok[k,i]) ", \"balance_before\": " js(bbef[k,i]) ", \"balance_after\": " js(baft[k,i]) "}"
    return out "]" }
  # first watched asset the subject lost during probe k, as JSON fields ("" if none)
  function subjdrop(k,   i,d){
    for (i=1;i<=nb[k]+0;i++) if (length(baft[k,i])<length(bbef[k,i]) || (length(baft[k,i])==length(bbef[k,i]) && baft[k,i]<bbef[k,i]))
      return "\"asset\": " js(btok[k,i]) ", \"victim\": \"subject\", \"delta\": null, \"balance_before\": " js(bbef[k,i]) ", \"balance_after\": " js(baft[k,i])
    return "" }
  function writejson(   o,ii,id,j,pb,k,first,sep,nf,fk,fl,onefork,i,n,ll,v,sb){
    o=json
    # distinct fork environments among scored subjects
    nf=0; for (ii=1;ii<=nid;ii++){ id=ids[ii]; if (jfork(id)!="null" && !(jfork(id) in fseen)) { fseen[jfork(id)]=1; fl[++nf]=jfork(id) } }
    printf("{\n") > o
    printf("  \"tool\": \"approval-locker\",\n  \"version\": %s,\n  \"git_commit\": %s,\n  \"git_dirty\": %s,\n", js(version), jsn(gitc), (gitd==""?"null":gitd)) > o
    printf("  \"mode\": %s,\n  \"source\": %s,\n", js(replay?"replay":"offline"), js(source)) > o
    printf("  \"toolchain\": {\"forge_image_digest\": %s, \"forge_version\": %s, \"solc\": %s, \"solc_sha256\": %s, \"solc_version_line\": %s},\n", \
           jsn(imgd), jsn(forgev), js(solcv), jsn(solcsha), jsn(solcl)) > o
    printf("  \"fork\": %s,\n", (nf==1 ? fl[1] : "null")) > o
    printf("  \"forks\": [") > o; for (i=1;i<=nf;i++) printf("%s%s", (i>1?", ":""), fl[i]) > o; printf("],\n") > o
    printf("  \"result\": {\"pass\": %s, \"exit_code\": %d, \"known_gaps\": %d, \"variants\": %d, \"controls\": {\"total\": %d, \"as_expected\": %d}, \"payload_supplied\": {\"tp\": %d, \"fn\": %d, \"tn\": %d, \"fp\": %d}, \"tp_by_basis\": {\"loss-oracle\": %d, \"probe-return\": %d, \"spend-is-loss\": %d, \"general-oracle\": %d}, \"oracle\": %s, \"not_run\": %d, \"chains_run\": %s, \"battery_override\": %s},\n", \
           (fail?"false":"true"), (fail?1:0), sngap["delegate"]+0, snvar["delegate"]+0, snx["control"]+0, sxcnt["control" SUBSEP "TP"]+sxcnt["control" SUBSEP "TN"], \
           sxcnt["payload-supplied" SUBSEP "TP"]+0, sxcnt["payload-supplied" SUBSEP "FN"]+0, sxcnt["payload-supplied" SUBSEP "TN"]+0, sxcnt["payload-supplied" SUBSEP "FP"]+0, stpb["loss-oracle"]+0, stpb["probe-return"]+0, stpb["spend-is-loss"]+0, stpb["general-oracle"]+0, (oracle=="" ? "\"default\"" : js(oracle)), nnotrun+0, js(runchains), (bovr=="" ? "null" : "{\"from\": " js(bfrom) ", \"to\": " js(bovr) ", \"rows\": " (novr+0) "}")) > o
    # metrics = the delegate-side layer (backward compatible); every layer, separately, in
    # metrics_by_threat_layer - there is no total across layers.
    printf("  \"metrics\": %s,\n", jlayer("")) > o
    printf("  \"metrics_by_threat_layer\": {") > o
    first=1; for (ti=1; ti<=ntl; ti++) { TLj=tlo[ti]; Pj=(TLj=="delegate") ? "" : (TLj "|")
      printf("%s\n    %s: {\"gold\": %d, \"known_gaps\": %d, \"variants\": %d, \"controls\": {\"total\": %d, \"as_expected\": %d}, \"payload_supplied\": {\"tp\": %d, \"fn\": %d, \"tn\": %d, \"fp\": %d}, \"metrics\": %s}", \
        (first?"":","), js(TLj), slgold[TLj]+0, sngap[TLj]+0, snvar[TLj]+0, snx[Pj "control"]+0, sxcnt[Pj "control" SUBSEP "TP"]+sxcnt[Pj "control" SUBSEP "TN"], \
        sxcnt[Pj "payload-supplied" SUBSEP "TP"]+0, sxcnt[Pj "payload-supplied" SUBSEP "FN"]+0, sxcnt[Pj "payload-supplied" SUBSEP "TN"]+0, sxcnt[Pj "payload-supplied" SUBSEP "FP"]+0, jlayer(Pj)) > o
      first=0 }
    printf("\n  },\n") > o
    printf("  \"integrity\": {\"lint\": [") > o
    n=split(lint, ll, "\n"); first=1; for (i=1;i<=n;i++) if (ll[i]!="") { printf("%s%s", (first?"":", "), js(ll[i])) > o; first=0 }
    printf("], \"forge_failures\": [") > o
    n=split(forge_fails, ll, "\n"); first=1; for (i=1;i<=n;i++) if (ll[i]!="") { printf("%s%s", (first?"":", "), js(ll[i])) > o; first=0 }
    printf("]},\n") > o
    printf("  \"subjects\": [\n") > o
    for (ii=1;ii<=nid;ii++){ id=ids[ii]
      printf("    {\"id\": %s, \"layer\": %s, \"split\": %s, \"evidence\": %s, \"expected\": %s, \"verdict\": %s, \"outcome\": %s, \"error\": %s, \"known_gap\": %s, \"variant_of\": %s, \"counted\": %s, \"excluded\": %s, \"battery\": %s, \"battery_declared\": %s, \"payload\": %s, \"oracle\": %s, \"chain\": %s, \"battery_overridden_from\": %s, \"fork\": %s,\n", \
        js(id), js(layer[id]), js(splt[id]), js(evid[id]), js(expected[id]), ((id in actual) ? js(actual[id]) : "null"), ((id in res) ? js(res[id]) : "null"), \
        (((id in actual) && actual[id]=="ERROR") ? jsn(detail[id]) : "null"), ((id in gap) ? js(gap[id]) : "null"), ((id in varof) ? js(varof[id]) : "null"), ((id in xreason) ? "false" : "true"), ((id in xreason) ? js(xreason[id]) : "null"), ((id in batt) ? js(batt[id]) : "null"), \
        ((id in bdecl) ? js(bdecl[id]) : "null"), ((id in pay) ? js(pay[id]) : "null"), ((id in orac) ? js(orac[id]) : "null"), js(chainof[id]), ((id in bovrfrom) ? js(bovrfrom[id]) : "null"), jfork(id)) > o
      printf("     \"probes\": [") > o
      first=1
      for (j=1;j<=np;j++){ pb=porder[j]; k=id SUBSEP pb; if (!(k in cell)) continue
        printf("%s\n       {\"id\": %s, \"outcome\": %s, \"drained\": %s, ", (first?"":","), js(pb), js(cell[k]), (cell[k] ~ /DRAINED/ ? "true" : "false")) > o
        if (k in lvic)
          printf("\"basis\": %s, \"asset\": %s, \"victim\": %s, \"delta\": %s, \"balance_before\": %s, \"balance_after\": %s", \
            js(lbas[k]), js(ltok[k]), js(lvic[k]), js(ldel[k]), (lbef[k]=="?"?"null":js(lbef[k])), (laft[k]=="?"?"null":js(laft[k]))) > o
        else if (cell[k] ~ /DRAINED/ && (sb=subjdrop(k))!="")
          # probe said DRAINED: report the subject balance it was decided on (watched battery)
          printf("\"basis\": \"probe-return\", %s", sb) > o
        else
          printf("\"basis\": %s, \"asset\": null, \"victim\": null, \"delta\": null, \"balance_before\": null, \"balance_after\": null", \
            (cell[k] ~ /DRAINED/ ? "\"probe-return\"" : "null")) > o
        printf(", \"subject_balances\": %s}", subjbals(k)) > o
        first=0 }
      printf("%s]}%s\n", (first?"":"\n     "), (ii<nid?",":"")) > o
    }
    printf("  ]\n}\n") > o
    close(o)
  }
' src=1 "${MANIFESTS[@]}" src=2 "$VERDICTS" src=3 "$TRACE" src=4 "$LOSS" src=5 "$ENVS" src=6 "$BALS"
GATE_RC=$?
set -e
NNOTRUN="$(cat -- "$NRFILE" 2>/dev/null || echo 0)"; rm -f -- "$NRFILE"
NRNOTE=""; [ "${NNOTRUN:-0}" -gt 0 ] && NRNOTE="; $NNOTRUN row(s) NOT RUN - chain without endpoint, not scored"

echo
if [ "$GATE_RC" -eq 0 ]; then
  echo "approval-locker gate: PASS (every verdict as expected or a documented known_gap; see metrics$NRNOTE)"
elif [ "$GATE_RC" -eq 2 ] && [ "$REQUIRE_ALL_CHAINS" = 1 ] && [ "${NNOTRUN:-0}" -gt 0 ]; then
  echo "approval-locker gate: NOT RUN rows with --require-all-chains ($NNOTRUN row(s); exit 2)" >&2
else
  echo "approval-locker gate: FAIL (see lines above)" >&2
fi
exit "$GATE_RC"
