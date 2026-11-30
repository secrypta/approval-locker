#!/usr/bin/env bash
# approval-locker GitHub Action runner. Thin wrapper over the published gate (gate/run-gate.sh) -
# the same path as examples/ci/approval-locker.yml:
#   1. inputs: relative paths only; docker present; installed library == this action's release
#   2. official solc 0.8.33 release, sha256-pinned (the gate re-checks ELF + sha256)
#   3. offline gate in the digest-pinned Foundry image: --network none, cpus/mem caps
#   4. optional fork replay (only if fork-url is set): the RPC URL reaches the container by NAME
#      (-e MAINNET_FORK_URL), never in argv or logs
#   5. job summary + outputs; exit 0 = every subject SAFE, 1 = not SAFE, 2 = env
set -uo pipefail
A="$GITHUB_ACTION_PATH"
die() { echo "::error title=approval-locker::$1"; exit 2; }

IMAGE="ghcr.io/foundry-rs/foundry@sha256:043752653d5be351c71709091b3db97c4421c907eb40ea294195e7f532aadf46"
SOLC_FILE="solc-linux-amd64-v0.8.33+commit.64118f21"
SOLC_SHA256="1274e5c4621ae478090c5a1f48466fd3c5f658ed9e14b15a0b213dc806215468"

ROOT="${INPUT_ROOT:-.}"; MANIFEST="${INPUT_MANIFEST:-approval-locker/manifest.tsv}"
LIB="${INPUT_LIB:-lib/approval-locker}"; FORK_MANIFEST="${INPUT_FORK_MANIFEST:-approval-locker/scan-targets.tsv}"
CPUS="${INPUT_CPUS:-2}"; MEM="${INPUT_MEM:-4g}"
read -r -a MANLIST <<< "${MANIFEST//,/ }"
for v in "$ROOT" "${MANLIST[@]}" "$LIB" "$FORK_MANIFEST"; do
  case "$v" in /*|..|../*|*/../*|*/..) die "paths must be relative to the repository and stay inside it (got '$v')";; esac
done
[[ "$CPUS" =~ ^[0-9]+(\.[0-9]+)?$ ]] || die "cpus must be a number (got '$CPUS')"
[[ "$MEM" =~ ^[0-9]+[mg]$ ]] || die "mem must look like 4g or 2048m (got '$MEM')"
[ -d "$ROOT" ] || die "root is not a directory: $ROOT"
MANARGS=()
if [ "$MANIFEST" != auto ]; then
  [ "${#MANLIST[@]}" -gt 0 ] || die "manifest is empty"
  for m in "${MANLIST[@]}"; do
    [ -f "$ROOT/$m" ] || die "manifest not found: $ROOT/$m (list your subjects, see examples/ci/manifest.example.tsv)"
    MANARGS+=(--manifest "$ROOT/$m")
  done
fi
command -v docker >/dev/null || die "docker is required (use a GitHub-hosted ubuntu runner)"

# Release pin: the installed library's gate + verdict core MUST equal this action's, so a single
# `uses: secrypta/approval-locker@<tag>` pins the runner and the verdict protocol / battery together.
for f in gate/run-gate.sh src/core/ProbixBase.sol src/core/IProbe.sol src/core/IBattery.sol; do
  [ -f "$ROOT/$LIB/$f" ] || die "installed library missing $f - run: forge install secrypta/approval-locker@<this action's tag> (lib at '$LIB')"
  cmp -s "$A/$f" "$ROOT/$LIB/$f" || die "installed library differs from the action at $f - install secrypta/approval-locker at the SAME release as 'uses: secrypta/approval-locker@<tag>'"
done

SOLC="$RUNNER_TEMP/approval-locker-solc"
if [ -n "${APPROVAL_LOCKER_SOLC_LOCAL:-}" ]; then   # local testing only: a pre-provisioned official binary
  [ -L "$APPROVAL_LOCKER_SOLC_LOCAL" ] && die "refusing a symlinked local solc"
  cp "$APPROVAL_LOCKER_SOLC_LOCAL" "$SOLC" || die "local solc not readable"
else
  curl -fsSL --retry 3 -o "$SOLC" "https://binaries.soliditylang.org/linux-amd64/$SOLC_FILE" || die "could not download solc"
fi
echo "$SOLC_SHA256  $SOLC" | sha256sum -c - >/dev/null || die "solc sha256 mismatch; refusing to run it"
chmod +x "$SOLC"

OFF="$RUNNER_TEMP/approval-locker-report.json"; REP="$RUNNER_TEMP/approval-locker-replay-report.json"
GATE=(bash "$A/gate/run-gate.sh" --docker --image "$IMAGE" --solc "$SOLC" --cpus "$CPUS" --mem "$MEM" --root "$ROOT")

"${GATE[@]}" "${MANARGS[@]}" --json "$OFF"; off_rc=$?

rep_rc=skipped
if [ -n "${MAINNET_FORK_URL:-}" ]; then
  echo "::add-mask::$MAINNET_FORK_URL"
  [ -f "$ROOT/$FORK_MANIFEST" ] || die "fork-url is set but fork-manifest not found: $ROOT/$FORK_MANIFEST"
  "${GATE[@]}" --replay --chain mainnet --manifest "$ROOT/$FORK_MANIFEST" --json "$REP"; rep_rc=$?
fi

# --- outputs + job summary (from the offline JSON report) ---
vuln=0; notsafe=0
if [ -f "$OFF" ]; then
  vuln=$(jq '[.subjects[] | select(.verdict=="VULNERABLE")] | length' "$OFF" 2>/dev/null || echo 0)
  notsafe=$(jq '[.subjects[] | select((.verdict // "none") != "SAFE")] | length' "$OFF" 2>/dev/null || echo 0)
fi
{
  echo "### approval-locker"
  if [ -f "$OFF" ]; then
    jq -r '"offline gate: pass=\(.result.pass)  (exit \(.result.exit_code))"' "$OFF" 2>/dev/null || true
    echo
    echo "| subject | verdict | outcome |"
    echo "|---|---|---|"
    jq -r '.subjects[] | "| \(.id) | \(.verdict // "none") | \(.outcome) |"' "$OFF" 2>/dev/null || true
  else
    echo "no report produced (environment error)"
  fi
} >> "${GITHUB_STEP_SUMMARY:-/dev/null}"
{
  echo "vulnerable=$vuln"
  echo "not-safe=$notsafe"
  echo "report-file=$OFF"
} >> "${GITHUB_OUTPUT:-/dev/null}"

rc=$off_rc
if [ "$rep_rc" != skipped ]; then
  if [ "$rep_rc" -eq 2 ] || [ "$off_rc" -eq 2 ]; then rc=2
  elif [ "$rep_rc" -ne 0 ] || [ "$off_rc" -ne 0 ]; then rc=1; fi
fi
exit "$rc"
