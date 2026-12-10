#!/usr/bin/env bash
# Offline dry-run check of the CI surface: the example workflows parse, the toolchain is pinned, the
# chains are valid, no secret can leak, and the composite action declares what the examples use.
# No network, no GitHub, no Docker. Covers C6 (matrix / solc cache / digest pin) and C10 (release
# shape: action inputs/outputs + versioning). Run: bash action/workflows-dryrun-selftest.sh
set -uo pipefail
cd "$(dirname "$0")/.."
RUN="action/run.sh"; YML="action.yml"; CI="docs/CI.md"
fail=0
ok()  { echo "  ok   - $1"; }
bad() { echo "  FAIL - $1"; fail=1; }
PY="${SARIF_VALIDATE_PYTHON:-python3}"

echo "== workflows-dryrun-selftest: CI surface is well-formed and leak-free =="

echo "-- every example workflow is valid YAML --"
if ! "$PY" -c 'import yaml' 2>/dev/null; then
  echo "  WARN - python 'yaml' (pyyaml) not installed; YAML parse check SKIPPED (not a pass)"
else
  for wf in examples/ci/*.yml; do
    if "$PY" -c 'import sys,yaml; yaml.safe_load(open(sys.argv[1]))' "$wf" 2>/dev/null; then
      ok "parses: $wf"
    else
      bad "does not parse as YAML: $wf"
    fi
  done
fi

echo "-- toolchain is pinned (C6: digest image + sha256 solc) --"
grep -qE 'ghcr\.io/foundry-rs/foundry@sha256:[0-9a-f]{64}' "$RUN" \
  && ok "Foundry image pinned by content digest" || bad "Foundry image is not digest-pinned in $RUN"
grep -qE 'SOLC_SHA256="[0-9a-f]{64}"' "$RUN" \
  && ok "solc pinned by sha256" || bad "solc sha256 not pinned in $RUN"
grep -qE 'sha256sum -c' "$RUN" \
  && ok "solc sha256 is verified before use" || bad "solc sha256 is not verified in $RUN"

echo "-- matrix example: chains valid, per-chain secret, solc cached (C6) --"
MWF="examples/ci/approval-locker-matrix.yml"
if [ -f "$MWF" ]; then
  mout="$("$PY" - "$MWF" <<'PYEOF'
import sys, yaml
wf = yaml.safe_load(open(sys.argv[1]))
chains=[]
for job in wf.get("jobs", {}).values():
    inc=(job.get("strategy",{}) or {}).get("matrix",{}).get("include",[])
    chains+=[e.get("chain") for e in inc]
allowed={"mainnet","arbitrum","bsc"}
print("OK" if chains and all(c in allowed for c in chains) else "BAD")
PYEOF
)"
  [ "$mout" = OK ] && ok "matrix chains all in {mainnet,arbitrum,bsc}" || bad "matrix lists an unknown chain"
  grep -q 'secrets\[matrix.secret\]' "$MWF" && ok "fork-url is a per-chain secret" || bad "matrix does not use a per-chain secret"
  grep -q 'actions/cache' "$MWF" && ok "solc is cached across runs" || bad "matrix does not cache solc"
  grep -q 'fail-fast: false' "$MWF" && ok "one chain failing does not cancel the others" || bad "matrix should set fail-fast: false"
else
  bad "matrix example missing: $MWF"
fi

echo "-- no example can leak a secret into a shell command --"
for wf in examples/ci/*.yml; do
  if grep -nE 'run:.*\$\{\{[[:space:]]*secrets\.' "$wf" >/dev/null; then
    bad "$wf interpolates a secret into a run: line"
  fi
  if grep -nE '(echo|printf|cat)[^|]*\$\{\{[[:space:]]*secrets\.' "$wf" >/dev/null; then
    bad "$wf echoes a secret"
  fi
done
grep -q 'body-file' examples/ci/approval-locker-pr-comment.yml \
  && ok "PR-comment posts via --body-file (no inline body)" || bad "PR-comment should use --body-file"

echo "-- composite action declares what the examples use (C7) --"
grep -q 'comment-file:' "$YML" && ok "action declares the comment-file input/output" || bad "action.yml is missing comment-file"
grep -q 'INPUT_COMMENT_FILE' "$YML" && ok "comment-file is wired to the runner" || bad "comment-file env not wired in action.yml"

echo "-- release shape (C10): versioning + CHANGELOG documented, examples pin a release --"
grep -qiE 'version|release' "$CI" && ok "docs/CI.md documents versioning/release" || bad "docs/CI.md has no versioning/release section"
grep -qi 'changelog' "$CI" && ok "docs/CI.md documents a CHANGELOG policy" || bad "docs/CI.md has no CHANGELOG policy"
badpin=0
for wf in examples/ci/approval-locker-sarif.yml examples/ci/approval-locker-matrix.yml examples/ci/approval-locker-pr-comment.yml; do
  [ -f "$wf" ] || continue
  grep -qE 'uses: secrypta/approval-locker@(v[0-9]+|[0-9a-f]{40})' "$wf" || { echo "    unpinned action in $wf"; badpin=1; }
done
[ "$badpin" = 0 ] && ok "examples pin the action by release tag (vN) or SHA" || bad "an example does not pin the action to a release"

echo
if [ "$fail" = 0 ]; then echo "== workflows-dryrun-selftest: ALL CHECKS PASSED =="; else echo "== workflows-dryrun-selftest: FAILURES ABOVE =="; fi
exit "$fail"
