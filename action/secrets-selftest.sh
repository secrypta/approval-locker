#!/usr/bin/env bash
# Offline guard for the scan-mode secret handling: the fork RPC endpoint (a user secret) must be
# masked in the Actions log and must never reach a command line (argv) or the SARIF/report output.
# This is a STATIC check of action/run.sh + action.yml + the example workflow - no network, no run.
# Run: bash action/secrets-selftest.sh
set -euo pipefail
cd "$(dirname "$0")/.."
RUN="action/run.sh"; YML="action.yml"; WF="examples/ci/approval-locker-sarif.yml"
fail=0
ok()   { echo "  ok   - $1"; }
bad()  { echo "  FAIL - $1"; fail=1; }

echo "== secrets-selftest: the fork RPC never leaks into logs or argv =="

echo "-- action/run.sh: the URL is masked before use and only ever exported --"
# both code paths that touch the URL (scan + gate-replay) must emit ::add-mask:: first
masks=$(grep -c '::add-mask::\$MAINNET_FORK_URL' "$RUN" || true)
[ "$masks" -ge 2 ] && ok "::add-mask:: applied in both scan and replay paths ($masks)" \
                    || bad "expected the URL add-masked in both paths, found $masks"

# in scan mode, the mask must precede the export (mask before anything can echo it)
mask_ln=$( { grep -n '::add-mask::\$MAINNET_FORK_URL' "$RUN" || true; } | head -1 | cut -d: -f1)
exp_ln=$(  { grep -n 'export MAINNET_FORK_URL'        "$RUN" || true; } | head -1 | cut -d: -f1)
if [ -n "$mask_ln" ] && [ -n "$exp_ln" ] && [ "$mask_ln" -lt "$exp_ln" ]; then
  ok "mask (line $mask_ln) precedes export (line $exp_ln)"
else
  bad "mask must precede export (mask=$mask_ln export=$exp_ln)"
fi

# every non-comment use of the URL var must be a guard, a mask, or an export - never a command arg.
leak=0
while IFS= read -r line; do
  case "$line" in
    *'#'*MAINNET_FORK_URL*) continue ;;                                   # a comment
    *'[ -n "${MAINNET_FORK_URL:-}" ]'*) continue ;;                       # presence guard
    *'echo "::add-mask::$MAINNET_FORK_URL"'*) continue ;;                 # the mask
    *'export MAINNET_FORK_URL'*) continue ;;                             # bare re-export
    *'export ARBITRUM_FORK_URL="$MAINNET_FORK_URL"'*) continue ;;         # chain re-export
    *'export BSC_FORK_URL="$MAINNET_FORK_URL"'*) continue ;;             # chain re-export
    *MAINNET_FORK_URL*) echo "    leak? $line"; leak=1 ;;                 # anything else
  esac
done < "$RUN"
[ "$leak" = 0 ] && ok "the URL var appears only in guard / mask / export (never in argv)" \
                || bad "the URL var is used somewhere other than guard/mask/export (see above)"

echo "-- action.yml: fork-url reaches run.sh only as an env var, never spliced into a command --"
# the input must be mapped under the step's env: block ...
grep -qE '^[[:space:]]*MAINNET_FORK_URL:[[:space:]]*\$\{\{[[:space:]]*inputs\.fork-url' "$YML" \
  && ok "fork-url is wired to the MAINNET_FORK_URL env var" \
  || bad "fork-url is not wired via env (expected 'MAINNET_FORK_URL: \${{ inputs.fork-url }}')"
# ... and never interpolated directly into a run: shell line
if grep -nE 'run:.*\$\{\{[[:space:]]*(inputs\.fork-url|secrets\.)' "$YML" >/dev/null; then
  bad "a run: line interpolates the secret directly into the shell (log-leak risk)"
else
  ok "no run: line splices fork-url / a secret into the shell"
fi

echo "-- example workflow: the secret is passed as an action input, not echoed --"
if [ -f "$WF" ]; then
  grep -qE 'fork-url:[[:space:]]*\$\{\{[[:space:]]*secrets\.' "$WF" \
    && ok "fork-url comes from a repo secret (secrets.*)" \
    || bad "example does not source fork-url from secrets.*"
  if grep -nE '(echo|printf|cat).*\$\{\{[[:space:]]*secrets\.' "$WF" >/dev/null; then
    bad "example echoes a secret to the log"
  else
    ok "example never echoes a secret"
  fi
else
  bad "example workflow missing: $WF"
fi

echo
if [ "$fail" = 0 ]; then echo "== secrets-selftest: ALL CHECKS PASSED =="; else echo "== secrets-selftest: FAILURES ABOVE =="; fi
exit "$fail"
