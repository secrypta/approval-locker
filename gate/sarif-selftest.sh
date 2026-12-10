#!/usr/bin/env bash
# Offline selftest for gate/sarif.sh: runs the converter on the frozen sample report and asserts the
# SARIF 2.1.0 log is structurally valid and that the level/suppression mapping is exactly as specified.
# No network, no Docker, no battery - pure jq transform check. Run: bash gate/sarif-selftest.sh
set -euo pipefail
cd "$(dirname "$0")/.."
command -v jq >/dev/null || { echo "selftest: jq is required" >&2; exit 2; }

SAMPLE="gate/sarif-sample.json"
SCHEMA="gate/vendor/sarif/sarif-schema-2.1.0.json"
TMPD="$(mktemp -d)"; trap 'rm -rf "$TMPD"' EXIT
OUT="$TMPD/sample.sarif"
fail=0
schema_skipped=0
check() { # check <desc> <jq-filter-that-must-be-true>
  if [ "$(jq -e "$2" "$OUT" >/dev/null 2>&1; echo $?)" = 0 ]; then
    echo "  ok   - $1"
  else
    echo "  FAIL - $1"; fail=1
  fi
}

echo "== sarif-selftest: converting $SAMPLE =="
bash gate/sarif.sh --in "$SAMPLE" --src "approval-locker/scan-targets.tsv" --version "selftest" > "$OUT"

echo "-- the output is valid JSON and valid SARIF 2.1.0 shape --"
jq -e . "$OUT" >/dev/null || { echo "  FAIL - output is not valid JSON"; exit 1; }
check "version is 2.1.0"                         '.version == "2.1.0"'
check '$schema points at sarif-2.1.0'            '(."$schema") | test("sarif-2.1.0")'
check "exactly one run"                          '(.runs | length) == 1'
check "driver name set"                          '.runs[0].tool.driver.name == "approval.locker"'
check "driver has 7 rules"                       '(.runs[0].tool.driver.rules | length) == 7'
check "every rule has id/level/security-severity" '[.runs[0].tool.driver.rules[] | (.id and .defaultConfiguration.level and .properties."security-severity")] | all'
check "columnKind set"                           '.runs[0].columnKind == "utf16CodeUnits"'

echo "-- one result per finding, each well-formed --"
check "7 results (one per finding)"              '(.runs[0].results | length) == 7'
check "every result has ruleId/level/message"    '[.runs[0].results[] | (.ruleId and .level and .message.text)] | all'
check "every result has a physicalLocation"      '[.runs[0].results[] | .locations[0].physicalLocation.artifactLocation.uri] | all'
check "every result has a partialFingerprint"    '[.runs[0].results[] | .partialFingerprints."approvalLocker/v1"] | all'
check "every result carries the finding id"      '[.runs[0].results[] | .properties.id] | all'
check "every ruleId resolves to a declared rule" '. as $d | [$d.runs[0].results[] | (.ruleId as $r | $d.runs[0].tool.driver.rules | map(.id) | index($r) != null)] | all'

echo "-- honest level mapping (per triage class) --"
check "known-malicious -> error"   '[.runs[0].results[] | select(.properties.triage=="known-malicious" and .properties.verdict=="VULNERABLE") | .level=="error"]   | all and length>0'
check "mutable-risk    -> warning" '[.runs[0].results[] | select(.properties.triage=="mutable-risk"    and .properties.verdict=="VULNERABLE") | .level=="warning"] | all and length>0'
check "unknown         -> note"    '[.runs[0].results[] | select(.properties.triage=="unknown-exposure" and .properties.verdict=="VULNERABLE") | .level=="note"]  | all and length>0'
check "legitimate      -> none"    '[.runs[0].results[] | select(.properties.triage=="legitimate"      and .properties.verdict=="VULNERABLE") | .level=="none"]  | all and length>0'
check "SAFE verdict    -> none"    '[.runs[0].results[] | select(.properties.verdict=="SAFE") | .level=="none"] | all and length>0'
check "ERROR verdict   -> scan-error rule, note" '[.runs[0].results[] | select(.properties.verdict=="ERROR") | (.ruleId=="approval-locker/scan-error" and .level=="note")] | all and length>0'
check "ERROR not reported as SAFE/none-suppressed" '[.runs[0].results[] | select(.properties.verdict=="ERROR") | ((.suppressions|length // 0)==0)] | all'
check "UNKNOWN verdict -> held-id-undetermined rule, note" '[.runs[0].results[] | select(.properties.verdict=="UNKNOWN") | (.ruleId=="approval-locker/held-id-undetermined" and .level=="note")] | all and length>0'
check "UNKNOWN not reported as SAFE/none-suppressed" '[.runs[0].results[] | select(.properties.verdict=="UNKNOWN") | ((.suppressions|length // 0)==0)] | all'

echo "-- suppressions: legitimate is suppressed, nothing else is --"
check "legitimate findings carry a suppression"  '[.runs[0].results[] | select(.properties.triage=="legitimate") | (.suppressions|length)>0] | all'
check "non-legitimate carry no suppression"      '[.runs[0].results[] | select(.properties.triage!="legitimate") | (.suppressions|length // 0)==0] | all'

echo "-- no overclaim: value figures mirror the input verbatim --"
check "at-risk base_units preserved in message"  '.runs[0].results[0].message.text | test("89686000000")'
check "usd shown only when supplied"             '[.runs[0].results[] | select(.properties.at_risk.usd1e8==null) | (.message.text|test("usd1e8")|not)] | all'

echo "-- rule metadata: every rule carries help text + markdown + a help URI (C2) --"
check "every rule has help.text and help.markdown" '[.runs[0].tool.driver.rules[] | (.help.text and .help.markdown)] | all'
check "every rule has a helpUri"                   '[.runs[0].tool.driver.rules[] | .helpUri] | all'
check "flagging rules give revoke guidance"        '[.runs[0].tool.driver.rules[] | select(.id|test("known-malicious|mutable-risk|unknown-exposure|held-id-undetermined")) | (.help.markdown|test("revoke"))] | all'
check "safe rule gives no revoke step (no action)" '(.runs[0].tool.driver.rules[] | select(.id=="approval-locker/safe") | .help.markdown | test("revoke")) | not'

echo "-- security-severity scale: calibrated to the honest level mapping (C3) --"
check "known-malicious critical (>=9.0)" '(.runs[0].tool.driver.rules[] | select(.id=="approval-locker/known-malicious") | .properties."security-severity"|tonumber) >= 9.0'
check "mutable-risk medium (4.0-6.9)"    '(.runs[0].tool.driver.rules[] | select(.id=="approval-locker/mutable-risk") | .properties."security-severity"|tonumber) as $s | ($s>=4.0 and $s<7.0)'
check "note-tier low (0.1-3.9)"          '[.runs[0].tool.driver.rules[] | select(.id|test("unknown-exposure|held-id-undetermined")) | (.properties."security-severity"|tonumber) | (.>0 and .<4.0)] | all'
check "not-drainable rules score 0.0"    '[.runs[0].tool.driver.rules[] | select(.id|test("legitimate|/safe$|scan-error")) | (.properties."security-severity"=="0.0")] | all'

echo "-- partialFingerprints: deterministic + unique per finding (C1) --"
OUT_B="$TMPD/sample-b.sarif"
bash gate/sarif.sh --in "$SAMPLE" --src "approval-locker/scan-targets.tsv" --version "selftest" > "$OUT_B"
if diff <(jq -S '[.runs[0].results[].partialFingerprints]' "$OUT") \
        <(jq -S '[.runs[0].results[].partialFingerprints]' "$OUT_B") >/dev/null 2>&1; then
  echo "  ok   - fingerprints identical across two runs (deterministic)"
else
  echo "  FAIL - fingerprints differ between runs (non-deterministic dedup key)"; fail=1
fi
check "one fingerprint per result"       '[.runs[0].results[] | .partialFingerprints."approvalLocker/v1"] | all'
check "fingerprints unique per finding"  '([.runs[0].results[].partialFingerprints."approvalLocker/v1"] | length) == ([.runs[0].results[].partialFingerprints."approvalLocker/v1"] | unique | length)'
check "fingerprint keys on chain|kind|token|spender|tokenid" '.runs[0].results[0].partialFingerprints."approvalLocker/v1" | test("^mainnet\\|erc20\\|0x.*\\|0x.*\\|")'

echo "-- SARIF locations: token + spender as logical locations, no false source line (C9) --"
check "two logical locations per result"      '[.runs[0].results[] | (.locations[0].logicalLocations|length)==2] | all'
check "a token logical location"              '[.runs[0].results[] | (.locations[0].logicalLocations[] | select(.fullyQualifiedName|test(":token:")))] | length>0'
check "a spender logical location"            '[.runs[0].results[] | (.locations[0].logicalLocations[] | select(.fullyQualifiedName|test(":spender:")))] | length>0'
check "physical anchor is the targets file"   '[.runs[0].results[] | .locations[0].physicalLocation.artifactLocation.uri | test("scan-targets")] | all'

echo "-- edge cases: empty findings, all-SAFE (converter must stay well-formed) --"
EMPTY="$TMPD/empty.sarif"; ALLSAFE="$TMPD/all-safe.sarif"
bash gate/sarif.sh --in gate/sarif-fixtures/empty.json    --version "selftest" > "$EMPTY"
bash gate/sarif.sh --in gate/sarif-fixtures/all-safe.json --version "selftest" > "$ALLSAFE"
check_file() { # check_file <file> <desc> <jq-filter>
  if [ "$(jq -e "$3" "$1" >/dev/null 2>&1; echo $?)" = 0 ]; then echo "  ok   - $2"; else echo "  FAIL - $2"; fail=1; fi
}
check_file "$EMPTY"   "empty report -> one run, zero results"          '(.runs|length)==1 and (.runs[0].results|length)==0'
check_file "$EMPTY"   "empty report still declares the rule catalogue" '(.runs[0].tool.driver.rules|length)==7'
check_file "$ALLSAFE" "all-SAFE -> every result level none"            '[.runs[0].results[] | .level=="none"] | all and length>0'
check_file "$ALLSAFE" "all-SAFE -> no result carries a suppression"    '[.runs[0].results[] | (.suppressions|length // 0)==0] | all'
check_file "$ALLSAFE" "all-SAFE -> SAFE maps to the safe rule"         '[.runs[0].results[] | .ruleId=="approval-locker/safe"] | all'

echo "-- multi-run: one SARIF run per chain, keyed by chain name (C5) --"
MULTI="$TMPD/multi-chain.sarif"
bash gate/sarif.sh --in gate/sarif-fixtures/multi-chain.json --version "selftest" > "$MULTI"
check_file "$MULTI" "a per-chain report array yields one run each" '(.runs|length)==2'
check_file "$MULTI" "run 0 automationDetails.id keyed on mainnet"  '.runs[0].automationDetails.id=="approval-locker/mainnet/"'
check_file "$MULTI" "run 1 automationDetails.id keyed on arbitrum" '.runs[1].automationDetails.id=="approval-locker/arbitrum/"'
check_file "$MULTI" "each run carries only its own chain findings" '(.runs[0].results|length)==1 and (.runs[1].results|length)==2'
check_file "$MULTI" "run properties.chain matches the run"         '.runs[0].properties.chain=="mainnet" and .runs[1].properties.chain=="arbitrum"'
check_file "$MULTI" "fingerprints carry each run own chain"        '(.runs[0].results[0].partialFingerprints."approvalLocker/v1"|test("^mainnet\\|")) and (.runs[1].results[0].partialFingerprints."approvalLocker/v1"|test("^arbitrum\\|"))'
# a single report object still yields exactly one run (back-compat)
check_file "$OUT"   "a single report object yields one run (back-compat)" '(.runs|length)==1'

echo "-- SARIF 2.1.0 conformance: validate every generated log against the official schema --"
# resolve an interpreter that can import jsonschema: $SARIF_VALIDATE_PYTHON wins, else python3.
PY="${SARIF_VALIDATE_PYTHON:-python3}"
if [ ! -f "$SCHEMA" ]; then
  echo "  FAIL - vendored schema missing: $SCHEMA"; fail=1
else
  set +e
  "$PY" gate/sarif-validate.py "$SCHEMA" "$OUT" "$EMPTY" "$ALLSAFE" "$MULTI"
  vrc=$?
  set -e
  case "$vrc" in
    0) echo "  ok   - sample + empty + all-SAFE all VALID against vendored SARIF 2.1.0 schema"
       # negative controls: a table of distinct schema violations, each of which MUST be rejected
       # (exit 1). This proves the validator enforces the schema, not a no-op that always passes.
       # columns: name|jq-mutation-of-a-valid-log  (C4: version/type/required/enum/additionalProperties)
       echo "  -- negative controls (each broken log must be rejected) --"
       while IFS='|' read -r nm mut; do
         [ -z "$nm" ] && continue
         B="$TMPD/neg.sarif"
         jq "$mut" "$OUT" > "$B"
         set +e; "$PY" gate/sarif-validate.py "$SCHEMA" "$B" >/dev/null 2>&1; nrc=$?; set -e
         if [ "$nrc" = 1 ]; then echo "    ok   - rejected: $nm"
         else echo "    FAIL - NOT rejected ($nm, exit $nrc) - validator is not enforcing the schema"; fail=1; fi
       done <<'CASES'
version const|.version="9.9.9"
results wrong type|.runs[0].results="not-an-array"
missing required runs|del(.runs)
bad level enum|.runs[0].results[0].level="LOUD"
unexpected top-level key|.unexpectedTopLevelKey="x"
CASES
       ;;
    3) echo "  WARN - schema validator unavailable; conformance check SKIPPED (not a pass)"
       echo "         install it to enable:  pip install -r requirements-dev.txt   (or set SARIF_VALIDATE_PYTHON)"
       echo "  WARN - negative controls also SKIPPED (need the validator)"
       schema_skipped=1 ;;
    *) echo "  FAIL - at least one SARIF log is NOT schema-conformant (see errors above)"; fail=1 ;;
  esac
fi

echo
if [ "$fail" = 0 ]; then
  if [ "$schema_skipped" = 1 ]; then
    echo "== sarif-selftest: structural checks PASSED, but SCHEMA VALIDATION WAS SKIPPED (install jsonschema) =="
  else
    echo "== sarif-selftest: ALL CHECKS PASSED (incl. official SARIF 2.1.0 schema conformance) =="
  fi
else
  echo "== sarif-selftest: FAILURES ABOVE =="
fi
exit "$fail"
