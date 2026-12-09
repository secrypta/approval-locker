#!/usr/bin/env bash
# Offline selftest for gate/sarif.sh: runs the converter on the frozen sample report and asserts the
# SARIF 2.1.0 log is structurally valid and that the level/suppression mapping is exactly as specified.
# No network, no Docker, no battery - pure jq transform check. Run: bash gate/sarif-selftest.sh
set -euo pipefail
cd "$(dirname "$0")/.."
command -v jq >/dev/null || { echo "selftest: jq is required" >&2; exit 2; }

SAMPLE="gate/sarif-sample.json"
OUT="$(mktemp)"; trap 'rm -f "$OUT"' EXIT
fail=0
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

echo
if [ "$fail" = 0 ]; then echo "== sarif-selftest: ALL CHECKS PASSED =="; else echo "== sarif-selftest: FAILURES ABOVE =="; fi
exit "$fail"
