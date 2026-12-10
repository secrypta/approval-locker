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

MODE="${INPUT_MODE:-gate}"
case "$MODE" in gate|scan) : ;; *) die "mode must be gate or scan (got '$MODE')" ;; esac

# ----------------------------------------------------------------------------------------------
# mode=scan: address-mode on-chain audit -> JSON report (report layer) -> SARIF 2.1.0 (SARIF layer). The gate
# flow below is untouched (mode=gate, the default). scan needs a fork RPC (fork-url -> the chain's
# var) and runs from the action's own tree ($A): targets come from the user's scan-manifest; the
# AddressModeScan test and the pinned solc from the action.
# ----------------------------------------------------------------------------------------------
if [ "$MODE" = scan ]; then
  command -v jq >/dev/null || die "jq is required for scan mode"
  SCAN_MANIFEST="${INPUT_SCAN_MANIFEST:-approval-locker/scan-targets.tsv}"
  SCAN_CHAIN="${INPUT_SCAN_CHAIN:-mainnet}"
  FAIL_POLICY="${INPUT_FAIL_POLICY:-default}"
  case "$SCAN_MANIFEST" in /*|..|../*|*/../*|*/..) die "scan-manifest must be relative and stay inside the repo (got '$SCAN_MANIFEST')";; esac
  case "$FAIL_POLICY" in malicious-only|default|any-vulnerable|none) : ;; *) die "fail-policy must be malicious-only|default|any-vulnerable|none (got '$FAIL_POLICY')";; esac
  case "$SCAN_CHAIN" in mainnet|arbitrum|bsc) : ;; *) die "scan-chain must be mainnet|arbitrum|bsc (got '$SCAN_CHAIN')";; esac
  [ -f "$ROOT/$SCAN_MANIFEST" ] || die "scan-manifest not found: $ROOT/$SCAN_MANIFEST (list your targets, see examples/ci/scan-targets.example.tsv)"
  for f in gate/scan.sh gate/report.sh gate/sarif.sh; do
    [ -f "$A/$f" ] || die "mode=scan needs $f in the action - update 'uses:' to a release that ships it"
  done
  [ -n "${MAINNET_FORK_URL:-}" ] || die "mode=scan needs fork-url (an archive RPC for $SCAN_CHAIN), passed from a secret"

  SARIF_FILE="${INPUT_SARIF_FILE:-$RUNNER_TEMP/approval-locker.sarif}"
  REPORT_JSON="$RUNNER_TEMP/approval-locker-report.json"

  # pinned solc: same discipline as the gate (real ELF + sha256, re-checked by scan.sh)
  SOLC="$RUNNER_TEMP/approval-locker-solc"
  if [ -n "${APPROVAL_LOCKER_SOLC_LOCAL:-}" ]; then
    [ -L "$APPROVAL_LOCKER_SOLC_LOCAL" ] && die "refusing a symlinked local solc"
    cp "$APPROVAL_LOCKER_SOLC_LOCAL" "$SOLC" || die "local solc not readable"
  else
    curl -fsSL --retry 3 -o "$SOLC" "https://binaries.soliditylang.org/linux-amd64/$SOLC_FILE" || die "could not download solc"
  fi
  echo "$SOLC_SHA256  $SOLC" | sha256sum -c - >/dev/null || die "solc sha256 mismatch; refusing to run it"
  chmod +x "$SOLC"

  # the fork endpoint never appears in argv/logs: mask it, then expose it only as the chain's var
  echo "::add-mask::$MAINNET_FORK_URL"
  case "$SCAN_CHAIN" in
    mainnet)  export MAINNET_FORK_URL ;;
    arbitrum) export ARBITRUM_FORK_URL="$MAINNET_FORK_URL" ;;
    bsc)      export BSC_FORK_URL="$MAINNET_FORK_URL" ;;
  esac

  SCANOUT="$RUNNER_TEMP/approval-locker-scan.out"; : > "$SCANOUT"
  n=0
  # TSV rows: kind block token owner spender [tokenid]; '#' and blank lines skipped
  while IFS=$'\t' read -r kind block token owner spender tokenid _rest; do
    case "$kind" in ''|'#'*) continue ;; esac
    n=$((n+1))
    PROBIX_SCAN_KIND="$kind" PROBIX_SCAN_CHAIN="$SCAN_CHAIN" PROBIX_SCAN_BLOCK="$block" \
    PROBIX_SCAN_TOKEN="$token" PROBIX_SCAN_OWNER="$owner" PROBIX_SCAN_SPENDER="$spender" \
    PROBIX_SCAN_TOKENID="${tokenid:-}" \
      bash "$A/gate/scan.sh" --solc "$SOLC" --cpus "$CPUS" --mem "$MEM" >> "$SCANOUT" 2>&1 || true
  done < "$ROOT/$SCAN_MANIFEST"
  [ "$n" -gt 0 ] || die "scan-manifest has no target rows: $ROOT/$SCAN_MANIFEST"

  # report layer: the frozen PROBIX_* stream -> structured JSON report. Pass the audited owner only when
  # the manifest lists exactly one (the report's top-level address is a single account); otherwise
  # leave it null. --chain is explicit; report.sh derives the block from the PROBIX_ENV lines.
  owners="$(grep -vE '^[[:space:]]*#|^[[:space:]]*$' "$ROOT/$SCAN_MANIFEST" | cut -f4 | sort -u)"
  addr_args=()
  [ "$(printf '%s\n' "$owners" | grep -c .)" = 1 ] && addr_args=(--address "$owners")
  bash "$A/gate/report.sh" --chain "$SCAN_CHAIN" "${addr_args[@]}" --json "$REPORT_JSON" < "$SCANOUT" || die "report.sh failed to build the JSON report"
  jq -e . "$REPORT_JSON" >/dev/null 2>&1 || die "report.sh did not emit valid JSON"

  # SARIF layer: JSON report -> SARIF 2.1.0
  bash "$A/gate/sarif.sh" --in "$REPORT_JSON" --src "$SCAN_MANIFEST" --out "$SARIF_FILE" || die "sarif.sh failed"
  jq -e '.version=="2.1.0"' "$SARIF_FILE" >/dev/null 2>&1 || die "sarif.sh did not emit SARIF 2.1.0"

  vuln=$(jq '.summary.vulnerable // 0' "$REPORT_JSON")
  known=$(jq '.summary.known_malicious // 0' "$REPORT_JSON")
  mutv=$(jq '[.findings[]? | select(.triage=="mutable-risk" and .verdict=="VULNERABLE")] | length' "$REPORT_JSON")

  # Build the findings summary ONCE into a markdown file. It is reused for the job summary and as a
  # PR-comment body (the comment-file output). It carries only the measured verdicts/triage - never
  # the fork RPC or any secret - so it is safe to post on a pull request.
  COMMENT_FILE="${INPUT_COMMENT_FILE:-$RUNNER_TEMP/approval-locker-comment.md}"
  {
    echo "### approval.locker address-mode scan ($SCAN_CHAIN)"
    echo
    echo "scanned \`$(jq -r '.address // "?"' "$REPORT_JSON")\` @ block $(jq -r '.block // "?"' "$REPORT_JSON") - fail-policy \`$FAIL_POLICY\` - vulnerable=$vuln known-malicious=$known mutable-risk(VULN)=$mutv"
    echo
    echo "| kind | token | spender | verdict | triage | at-risk (base units) |"
    echo "|---|---|---|---|---|---|"
    jq -r '.findings[]? | "| \(.kind) | \(.token) | \(.spender) | \(.verdict) | \(.triage) | \(.at_risk.base_units // "?") |"' "$REPORT_JSON" 2>/dev/null || true
    echo
    echo "SARIF 2.1.0 written to \`$SARIF_FILE\` (upload with github/codeql-action/upload-sarif)."
    echo
    echo "_A VULNERABLE verdict is a drainable standing approval (a capability), not proof the spender is malicious; allowlisted canonical spenders are suppressed. See docs/CI.md._"
  } > "$COMMENT_FILE"
  cat "$COMMENT_FILE" >> "${GITHUB_STEP_SUMMARY:-/dev/null}"
  {
    echo "sarif-file=$SARIF_FILE"
    echo "report-file=$REPORT_JSON"
    echo "comment-file=$COMMENT_FILE"
    echo "vulnerable=$vuln"
  } >> "${GITHUB_OUTPUT:-/dev/null}"

  rc=0
  case "$FAIL_POLICY" in
    none)           rc=0 ;;
    malicious-only) [ "$known" -gt 0 ] && rc=1 ;;
    default)        { [ "$known" -gt 0 ] || [ "$mutv" -gt 0 ]; } && rc=1 ;;
    any-vulnerable) [ "$vuln" -gt 0 ] && rc=1 ;;
  esac
  exit "$rc"
fi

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
