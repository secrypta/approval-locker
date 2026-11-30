#!/usr/bin/env bash
#
# approval-locker gate self-test. Proves the gate's join / precision-recall / exit-code
# contract deterministically on SYNTHETIC verdict logs - no Docker, no forge, no network.
# Complements the live end-to-end smoke (`make gate` on real fixtures). Run: bash gate/selftest.sh
#
# Each case builds a throwaway corpus + a canned `forge test -vv` log, runs the gate in
# --raw mode, and asserts the exit code (0 gate-pass, 1 gate-fail, 2 env/usage error).
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
GATE="$HERE/run-gate.sh"
WORK="$(mktemp -d)"; trap 'rm -rf "$WORK"' EXIT
pass=0; fail=0
# --raw replay cases never contact an endpoint; a mainnet one is configured (dummy) so replay rows
# are scored, and arbitrum is unset unless a case sets it - the user's shell must not leak in.
export MAINNET_FORK_URL="http://selftest.invalid"
unset ARBITRUM_FORK_URL ARBITRUM_FORK_URL_FILE MAINNET_FORK_URL_FILE BSC_FORK_URL BSC_FORK_URL_FILE

mkcorpus() {  # $1=dir : writes a 2-layer corpus (approvals vuln+safe, demo vuln+safe)
  mkdir -p "$1/fixtures/approvals" "$1/fixtures/demo"
  { printf '# layer\tid\tkind\tsubject\ttest\tprov\n'
    printf 'approvals\tv7\tvuln\tA\tT\ttoy\n'; printf 'approvals\ts7\tsafe\tB\tT\ttoy\n'; } > "$1/fixtures/approvals/manifest.tsv"
  { printf '# layer\tid\tkind\tsubject\ttest\tprov\n'
    printf 'demo\tv4\tincident\tC\tT\ttoy\n'; printf 'demo\ts4\tc-safe\tD\tT\ttoy\n'; } > "$1/fixtures/demo/manifest.tsv"
}

# Scoring cases below are written as verdict-only logs. withtrace() adds the probe trace that
# runBattery would have emitted for each verdict (VULNERABLE->DRAINED, SAFE->SILENT,
# ERROR->ERROR), so those cases test SCORING; the trace/lint/dup checks have their own raw
# cases (check_raw / check_raw_out run the log exactly as written).
withtrace() {  # $1=log -> prints path of a traced copy
  local out="$1.traced"
  awk '{print} $1=="PROBIX_VERDICT"{o=($3=="VULNERABLE")?"DRAINED":(($3=="SAFE")?"SILENT":"ERROR");
        print "PROBIX_PROBE " $2 " test.probe " o}' "$1" > "$out"
  printf '%s\n' "$out"
}

check() {  # $1=name $2=expected_rc $3=root $4=logfile
  local name="$1" want="$2" root="$3" raw
  raw="$(withtrace "$4")"
  bash "$GATE" --root "$root" --raw "$raw" >/dev/null 2>&1; local got=$?
  if [ "$got" = "$want" ]; then echo "  ok   $name (rc=$got)"; pass=$((pass+1))
  else echo "  FAIL $name (rc=$got, want $want)"; fail=$((fail+1)); fi
}

check_out() {  # $1=name $2=expected_rc $3=root $4=logfile $5=grep-ERE expected in output [$6.. extra gate args]
  local name="$1" want="$2" root="$3" pat="$5" out got raw
  raw="$(withtrace "$4")"; shift 5
  out="$(bash "$GATE" --root "$root" --raw "$raw" "$@" 2>&1)"; got=$?
  if [ "$got" = "$want" ] && printf '%s\n' "$out" | grep -qE "$pat"; then
    echo "  ok   $name (rc=$got, matched /$pat/)"; pass=$((pass+1))
  else
    echo "  FAIL $name (rc=$got want $want; /$pat/ not matched)"; fail=$((fail+1))
  fi
}

C="$WORK/c"; mkcorpus "$C"

# 1. all correct -> PASS (0)
cat > "$C/all.log" <<'EOF'
PROBIX_VERDICT v7 VULNERABLE
PROBIX_VERDICT s7 SAFE
PROBIX_VERDICT v4 VULNERABLE
PROBIX_VERDICT s4 SAFE
EOF
check "all-correct" 0 "$C" "$C/all.log"

# 2. false positive (safe fired) -> FAIL (1)
cat > "$C/fp.log" <<'EOF'
PROBIX_VERDICT v7 VULNERABLE
PROBIX_VERDICT s7 VULNERABLE
PROBIX_VERDICT v4 VULNERABLE
PROBIX_VERDICT s4 SAFE
EOF
check "false-positive" 1 "$C" "$C/fp.log"

# 3. false negative (vuln silent) -> FAIL (1)
cat > "$C/fn.log" <<'EOF'
PROBIX_VERDICT v7 SAFE
PROBIX_VERDICT s7 SAFE
PROBIX_VERDICT v4 VULNERABLE
PROBIX_VERDICT s4 SAFE
EOF
check "false-negative" 1 "$C" "$C/fn.log"

# 4. missing verdict -> FAIL (1)
cat > "$C/miss.log" <<'EOF'
PROBIX_VERDICT v7 VULNERABLE
PROBIX_VERDICT v4 VULNERABLE
PROBIX_VERDICT s4 SAFE
EOF
check "missing-verdict" 1 "$C" "$C/miss.log"

# 5. ERROR verdict -> FAIL (1)  (a reverted probe is never scored as safe)
cat > "$C/err.log" <<'EOF'
PROBIX_VERDICT v7 ERROR approvals.some-probe
PROBIX_VERDICT s7 SAFE
PROBIX_VERDICT v4 VULNERABLE
PROBIX_VERDICT s4 SAFE
EOF
check "error-verdict" 1 "$C" "$C/err.log"

# 6. unexpected verdict (id not in manifest) -> FAIL (1)
cat > "$C/extra.log" <<'EOF'
PROBIX_VERDICT v7 VULNERABLE
PROBIX_VERDICT s7 SAFE
PROBIX_VERDICT v4 VULNERABLE
PROBIX_VERDICT s4 SAFE
PROBIX_VERDICT ghost VULNERABLE
EOF
check "unexpected-verdict" 1 "$C" "$C/extra.log"

# 7. conflicting duplicate verdicts for one id -> FAIL (1)
cat > "$C/conf.log" <<'EOF'
PROBIX_VERDICT v7 VULNERABLE
PROBIX_VERDICT v7 SAFE
PROBIX_VERDICT s7 SAFE
PROBIX_VERDICT v4 VULNERABLE
PROBIX_VERDICT s4 SAFE
EOF
check "conflicting-dup" 1 "$C" "$C/conf.log"

# 8. unknown kind in manifest -> FAIL (1)
BADK="$WORK/badk"; mkdir -p "$BADK/fixtures/approvals"
{ printf '# layer\tid\tkind\tsubject\ttest\tprov\n'
  printf 'approvals\tbk\tmystery\tA\tT\ttoy\n'; } > "$BADK/fixtures/approvals/manifest.tsv"
cat > "$BADK/bk.log" <<'EOF'
PROBIX_VERDICT bk VULNERABLE
EOF
check "bad-kind" 1 "$BADK" "$BADK/bk.log"

# 9. empty corpus -> vacuously PASS (0)
EMPTY="$WORK/empty"; mkdir -p "$EMPTY/fixtures/approvals"
printf '# layer\tid\tkind\tsubject\ttest\tprov\n' > "$EMPTY/fixtures/approvals/manifest.tsv"
: > "$EMPTY/none.log"
check "empty-corpus" 0 "$EMPTY" "$EMPTY/none.log"

# 10. bad --raw path -> env error (2)
bash "$GATE" --root "$C" --raw "$WORK/nope.log" >/dev/null 2>&1
if [ $? = 2 ]; then echo "  ok   bad-raw-path (rc=2)"; pass=$((pass+1)); else echo "  FAIL bad-raw-path"; fail=$((fail+1)); fi

# 11. unknown arg -> usage error (2)
bash "$GATE" --bogus >/dev/null 2>&1
if [ $? = 2 ]; then echo "  ok   bad-arg (rc=2)"; pass=$((pass+1)); else echo "  FAIL bad-arg"; fail=$((fail+1)); fi

# ---- split-aware cases (optional `split` column, header matched by name) ----
# split corpus: approvals header carries a `split` col; two dev + two holdout fixtures.
S="$WORK/split"; mkdir -p "$S/fixtures/approvals"
{ printf '# layer\tid\tkind\tsubject\ttest\tprov\tsplit\n'
  printf 'approvals\tdv\tvuln\tA\tT\ttoy\tdev\n';      printf 'approvals\tds\tsafe\tB\tT\ttoy\tdev\n'
  printf 'approvals\thv\tvuln\tC\tT\ttoy\tholdout\n';  printf 'approvals\ths\tsafe\tD\tT\ttoy\tholdout\n'
} > "$S/fixtures/approvals/manifest.tsv"

# 12. split: all correct -> PASS (0), and dev+holdout each reported p/r=1.000
cat > "$S/ok.log" <<'EOF'
PROBIX_VERDICT dv VULNERABLE
PROBIX_VERDICT ds SAFE
PROBIX_VERDICT hv VULNERABLE
PROBIX_VERDICT hs SAFE
EOF
check_out "split-all-correct" 0 "$S" "$S/ok.log" 'split: holdout'
check_out "split-dev-metrics" 0 "$S" "$S/ok.log" 'dev +: TP=1 FP=0 FN=0 TN=1  precision=1.000 recall=1.000'
check_out "split-holdout-metrics" 0 "$S" "$S/ok.log" 'holdout +: TP=1 FP=0 FN=0 TN=1  precision=1.000 recall=1.000'

# 13. holdout FN only -> FAIL (1); dev stays clean, holdout recall drops
cat > "$S/hfn.log" <<'EOF'
PROBIX_VERDICT dv VULNERABLE
PROBIX_VERDICT ds SAFE
PROBIX_VERDICT hv SAFE
PROBIX_VERDICT hs SAFE
EOF
check_out "split-holdout-fn" 1 "$S" "$S/hfn.log" 'holdout +: TP=0 FP=0 FN=1 TN=1  precision=n/a recall=0.000'

# 14. unknown split value -> FAIL (1)
BS="$WORK/badsplit"; mkdir -p "$BS/fixtures/approvals"
{ printf '# layer\tid\tkind\tsubject\ttest\tprov\tsplit\n'
  printf 'approvals\tx\tvuln\tA\tT\ttoy\tmystery\n'; } > "$BS/fixtures/approvals/manifest.tsv"
printf 'PROBIX_VERDICT x VULNERABLE\n' > "$BS/bs.log"
check "bad-split" 1 "$BS" "$BS/bs.log"

# 15. split column present but a cell empty -> that row defaults to dev (backward compat)
EC="$WORK/emptycell"; mkdir -p "$EC/fixtures/approvals"
{ printf '# layer\tid\tkind\tsubject\ttest\tprov\tsplit\n'
  printf 'approvals\te\tvuln\tA\tT\ttoy\t\n'; } > "$EC/fixtures/approvals/manifest.tsv"
printf 'PROBIX_VERDICT e VULNERABLE\n' > "$EC/e.log"
check_out "split-empty-cell-defaults-dev" 0 "$EC" "$EC/e.log" 'split: dev'

# 16. REGRESSION: split column AFTER a provenance column whose cells contain SPACES.
# Whitespace field-splitting would shift columns and misread split -> this must still pass.
# (documented order `...provenance split`; provenance = free text with spaces)
SP="$WORK/splitlast"; mkdir -p "$SP/fixtures/approvals"
{ printf '# layer\tid\tkind\tsubject_contract\ttest_contract\tprovenance\tsplit\n'
  printf 'approvals\tpv\tvuln\tfixtures/approvals/A.sol\ttest/demo/A.t.sol\tsven.eth approvals drain 2026-10-14 (~9.12 ETH)\tdev\n'
  printf 'approvals\tph\tsafe\tfixtures/approvals/B.sol\ttest/demo/B.t.sol\tunmodified Solady v0.1.22 (owner-gated)\tholdout\n'
} > "$SP/fixtures/approvals/manifest.tsv"
cat > "$SP/sp.log" <<'EOF'
PROBIX_VERDICT pv VULNERABLE
PROBIX_VERDICT ph SAFE
EOF
check_out "split-after-provenance-spaces" 0 "$SP" "$SP/sp.log" 'holdout +: TP=0 FP=0 FN=0 TN=1  precision=n/a recall=n/a'

# ---- integrity cases: raw logs exactly as written (no synthesized trace) ----
check_raw_out() {  # $1=name $2=expected_rc $3=root $4=logfile $5=ERE [$6.. extra gate args]
  local name="$1" want="$2" root="$3" raw="$4" pat="$5" out got; shift 5
  out="$(bash "$GATE" --root "$root" --raw "$raw" "$@" 2>&1)"; got=$?
  if [ "$got" = "$want" ] && printf '%s\n' "$out" | grep -qE -- "$pat"; then
    echo "  ok   $name (rc=$got, matched /$pat/)"; pass=$((pass+1))
  else
    echo "  FAIL $name (rc=$got want $want; /$pat/ not matched)"; fail=$((fail+1))
  fi
}
I="$WORK/integ"; mkdir -p "$I/fixtures/approvals"
{ printf '# layer\tid\tkind\tsubject\ttest\tprov\n'
  printf 'approvals\tv\tvuln\tA\tT\ttoy\n'; printf 'approvals\ts\tsafe\tB\tT\ttoy\n'; } > "$I/fixtures/approvals/manifest.tsv"

# a real runBattery-shaped log (trace + verdicts, forge -vv indentation) -> PASS
cat > "$I/ok.log" <<'EOF'
[PASS] test_v() (gas: 1)
Logs:
  PROBIX_PROBE v approvals.p1 SILENT
  PROBIX_PROBE v approvals.p2 DRAINED
  drained-by: approvals.p2
  PROBIX_VERDICT v VULNERABLE
[PASS] test_s() (gas: 1)
Logs:
  PROBIX_PROBE s approvals.p1 SILENT
  PROBIX_PROBE s approvals.p2 SILENT
  PROBIX_VERDICT s SAFE
EOF
check_raw_out "traced-pass" 0 "$I" "$I/ok.log" 'overall +: TP=1 FP=0 FN=0 TN=1'

# hand-set verdict: verdict line with NO probe trace -> UNTRACE fail
printf 'PROBIX_PROBE s approvals.p1 SILENT\nPROBIX_VERDICT s SAFE\nPROBIX_VERDICT v VULNERABLE\n' > "$I/untraced.log"
check_raw_out "untraced-verdict" 1 "$I" "$I/untraced.log" 'UNTRACE.*v .*no probe trace'

# verdict contradicting its trace (VULNERABLE, but every probe SILENT) -> fail
printf 'PROBIX_PROBE v approvals.p1 SILENT\nPROBIX_VERDICT v VULNERABLE\nPROBIX_PROBE s approvals.p1 SILENT\nPROBIX_VERDICT s SAFE\n' > "$I/contra.log"
check_raw_out "verdict-contradicts-trace" 1 "$I" "$I/contra.log" 'VULNERABLE but no probe DRAINED'

# SAFE verdict while a probe DRAINED -> fail
printf 'PROBIX_PROBE v approvals.p1 DRAINED\nPROBIX_VERDICT v VULNERABLE\nPROBIX_PROBE s approvals.p1 DRAINED\nPROBIX_VERDICT s SAFE\n' > "$I/contra2.log"
check_raw_out "safe-contradicts-trace" 1 "$I" "$I/contra2.log" 'SAFE but a probe DRAINED'

# identical duplicate verdicts (sort -u used to hide this) -> DUPLIC fail
printf 'PROBIX_PROBE v approvals.p1 DRAINED\nPROBIX_VERDICT v VULNERABLE\nPROBIX_PROBE s approvals.p1 SILENT\nPROBIX_VERDICT s SAFE\nPROBIX_PROBE s approvals.p1 SILENT\nPROBIX_VERDICT s SAFE\n' > "$I/dup.log"
check_raw_out "identical-duplicate" 1 "$I" "$I/dup.log" 'DUPLIC .*s .*2 verdict lines'

# ERROR verdicts name their reason (empty battery / hand-set / probe)
printf 'PROBIX_VERDICT v ERROR hand-set-verdict\nPROBIX_PROBE s approvals.p1 SILENT\nPROBIX_VERDICT s SAFE\n' > "$I/hand.log"
check_raw_out "hand-set-is-error" 1 "$I" "$I/hand.log" 'ERROR .*v .*probe error: hand-set-verdict'

# failing forge test ([FAIL]) -> gate fail (1), not env error (2); "Failing tests:" summary
# repeats output and must not be counted as a second verdict.
cat > "$I/forgefail.log" <<'EOF'
[PASS] test_v() (gas: 1)
Logs:
  PROBIX_PROBE v approvals.p1 DRAINED
  PROBIX_VERDICT v VULNERABLE
[FAIL: assertion failed] test_s() (gas: 1)
Logs:
  PROBIX_PROBE s approvals.p1 SILENT
  PROBIX_VERDICT s SAFE
Failing tests:
Encountered 1 failing test in test/S.t.sol:S
[FAIL: assertion failed] test_s() (gas: 1)
Logs:
  PROBIX_PROBE s approvals.p1 SILENT
  PROBIX_VERDICT s SAFE
EOF
check_raw_out "forge-assert-fail-is-1" 1 "$I" "$I/forgefail.log" 'FORGE .*\[FAIL: assertion failed\] test_s'
out="$(bash "$GATE" --root "$I" --raw "$I/forgefail.log" 2>&1)"
if printf '%s\n' "$out" | grep -q DUPLIC; then echo "  FAIL failing-summary-not-dup"; fail=$((fail+1))
else echo "  ok   failing-summary-not-dup"; pass=$((pass+1)); fi

# source lint: a test calling recordVerdict / spelling the prefix -> LINT fail; comments ignored
L="$WORK/lint"; mkdir -p "$L/fixtures/approvals" "$L/test" "$L/src/core"
cp "$I/fixtures/approvals/manifest.tsv" "$L/fixtures/approvals/"
printf '// recordVerdict("x", true) in a comment is fine\n/// emits PROBIX_VERDICT ...\n' > "$L/test/Ok.t.sol"
printf 'contract T { function t() public { recordVerdict("v", true); } }\n' > "$L/test/Bad.t.sol"
printf 'contract U { function t() public { emit log("PROBIX_VERDICT s SAFE"); } }\n' > "$L/test/Bad2.t.sol"
printf 'contract ProbixBase { function recordVerdict() internal {} }\n' > "$L/src/core/ProbixBase.sol"
check_raw_out "lint-hand-set-call" 1 "$L" "$I/ok.log" 'LINT .*test/Bad\.t\.sol:1'
check_raw_out "lint-literal-prefix" 1 "$L" "$I/ok.log" 'LINT .*test/Bad2\.t\.sol:1'
out="$(bash "$GATE" --root "$L" --raw "$I/ok.log" 2>&1)"
if printf '%s\n' "$out" | grep -qE 'LINT .*(Ok\.t\.sol|ProbixBase)'; then echo "  FAIL lint-ignores-comments-and-base"; fail=$((fail+1))
else echo "  ok   lint-ignores-comments-and-base"; pass=$((pass+1)); fi

# ---- third-party loss oracle evidence (PROBIX_LOSS) ----
printf 'PROBIX_PROBE v deleg.arbitrary-call DRAINED\nPROBIX_LOSS v deleg.arbitrary-call 0xPool 0xTok 100\nPROBIX_VERDICT v VULNERABLE\nPROBIX_PROBE s deleg.arbitrary-call SILENT\nPROBIX_VERDICT s SAFE\n' > "$I/loss.log"
check_raw_out "loss-evidence-shown" 0 "$I" "$I/loss.log" 'third-party loss \(oracle\): deleg\.arbitrary-call: victim=0xPool token=0xTok delta=100'
printf 'PROBIX_PROBE v p1 DRAINED\nPROBIX_VERDICT v VULNERABLE\nPROBIX_PROBE s p1 SILENT\nPROBIX_LOSS s p1 0xPool 0xTok 100\nPROBIX_VERDICT s SAFE\n' > "$I/loss-silent.log"
check_raw_out "loss-on-silent-probe-fails" 1 "$I" "$I/loss-silent.log" 'UNTRACE.*loss evidence for probe p1'
printf 'PROBIX_PROBE v p1 DRAINED\nPROBIX_VERDICT v VULNERABLE\nPROBIX_PROBE s p1 SILENT\nPROBIX_VERDICT s SAFE\nPROBIX_LOSS ghost p1 0xPool 0xTok 1\n' > "$I/loss-ghost.log"
check_raw_out "loss-without-trace-fails" 1 "$I" "$I/loss-ghost.log" 'UNTRACE.*ghost.*loss evidence without any probe trace'
printf 'contract W { function t() public { emit log("PROBIX_LOSS a b c d 1"); } }\n' > "$L/test/Bad3.t.sol"
check_raw_out "lint-loss-prefix" 1 "$L" "$I/ok.log" 'LINT .*test/Bad3\.t\.sol:1'

# lint: assertion on state AFTER a battery (state is undefined after it)
P="$WORK/postlint"; mkdir -p "$P/fixtures/approvals" "$P/test"
cp "$I/fixtures/approvals/manifest.tsv" "$P/fixtures/approvals/"
cat > "$P/test/Post.t.sol" <<'EOF'
contract T {
    function test_bad() public {
        assertEq(a, b, "before is fine");
        runBattery("v", account, probes);
        assertEq(token.balanceOf(x), 0, "after: vacuous");
    }

    function test_good() public {
        // assertEq(...) in a comment after is fine
        runBatteryWatched("s", account, probes, address(token));
    }

    function test_unrelated() public {
        assertTrue(true);
    }
}
EOF
check_raw_out "lint-assert-after-battery" 1 "$P" "$I/ok.log" 'LINT .*test/Post\.t\.sol:5: assertion after the battery'
out="$(bash "$GATE" --root "$P" --raw "$I/ok.log" 2>&1)"
if printf '%s\n' "$out" | grep -qE 'Post\.t\.sol:(3|10|14):'; then echo "  FAIL lint-post-battery-no-false-hits"; fail=$((fail+1))
else echo "  ok   lint-post-battery-no-false-hits"; pass=$((pass+1)); fi

# ---- evidence + known_gap columns ----
E="$WORK/evid"; mkdir -p "$E/fixtures/approvals"
{ printf '# layer\tid\tkind\tsubject\ttest\tprov\tsplit\tevidence\tknown_gap\n'
  printf 'approvals\tfr\tvuln\tA\tT\treal tx\tholdout\tfork-real\tprobes silent on real bytecode (DESIGN.md#known-gaps)\n'
  printf 'approvals\ttv\tvuln\tB\tT\ttoy\tdev\ttoy\t\n'
  printf 'approvals\tvs\tsafe\tC\tT\tsolady\tdev\tvendored\t-\n'
} > "$E/fixtures/approvals/manifest.tsv"
printf 'PROBIX_VERDICT fr SAFE\nPROBIX_VERDICT tv VULNERABLE\nPROBIX_VERDICT vs SAFE\n' > "$E/gap.log"
check_out "known-gap-fn-passes"   0 "$E" "$E/gap.log" 'KNOWNFN.*fr'
check_out "known-gap-in-metrics"  0 "$E" "$E/gap.log" 'fork-real +: caught 0 / missed 1 \(known gap 1\) / safe silent 0 / FP 0'
out="$(bash "$GATE" --root "$E" --raw "$(withtrace "$E/gap.log")" 2>&1)"
if printf '%s\n' "$out" | grep -E '^  fork-real' | grep -q 'precision='; then echo "  FAIL fork-real-has-no-precision-recall"; fail=$((fail+1))
else echo "  ok   fork-real-has-no-precision-recall"; pass=$((pass+1)); fi
check_out "known-gap-reason"      0 "$E" "$E/gap.log" 'known gap: probes silent on real bytecode'
check_out "evidence-toy-bucket"   0 "$E" "$E/gap.log" 'toy +: TP=1 FP=0 FN=0 TN=0'
check_out "overall-counts-gap-fn" 0 "$E" "$E/gap.log" 'overall +: TP=1 FP=0 FN=1 TN=1'
printf 'PROBIX_VERDICT fr VULNERABLE\nPROBIX_VERDICT tv VULNERABLE\nPROBIX_VERDICT vs SAFE\n' > "$E/stale.log"
check_out "known-gap-stale-fails" 1 "$E" "$E/stale.log" 'GAPSTAL.*fr'
printf 'PROBIX_VERDICT fr SAFE\nPROBIX_VERDICT tv SAFE\nPROBIX_VERDICT vs SAFE\n' > "$E/unk.log"
check_out "unmarked-fn-still-fails" 1 "$E" "$E/unk.log" 'FN FAIL.*tv'
BE="$WORK/badevid"; mkdir -p "$BE/fixtures/approvals"
{ printf '# layer\tid\tkind\tsubject\ttest\tprov\tevidence\n'; printf 'approvals\tx\tvuln\tA\tT\ttoy\tmaybe-real\n'; } > "$BE/fixtures/approvals/manifest.tsv"
printf 'PROBIX_VERDICT x VULNERABLE\n' > "$BE/x.log"
WR="$WORK/wrapper"; mkdir -p "$WR/fixtures/approvals"
{ printf '# layer\tid\tkind\tsubject\ttest\tprov\tevidence\n'; printf 'approvals\tw1\tsafe\tA\tT\tsolady wrapper\twrapper\n'; printf 'approvals\tt1\tvuln\tB\tT\ttoy\ttoy\n'; } > "$WR/fixtures/approvals/manifest.tsv"
printf 'PROBIX_VERDICT w1 SAFE\nPROBIX_VERDICT t1 VULNERABLE\n' > "$WR/w.log"
check_out "evidence-wrapper-bucket" 0 "$WR" "$WR/w.log" 'wrapper +: TP=0 FP=0 FN=0 TN=1'
check_out "bad-evidence-fails" 1 "$BE" "$BE/x.log" 'BADEVID'
check_out "no-evidence-ok-by-default" 0 "$C" "$C/all.log" 'unspecified'
check_out "require-evidence-fails" 1 "$C" "$C/all.log" 'NOEVID' --require-evidence

# ---- --matrix report ----
check_raw_out "matrix-per-probe" 0 "$I" "$I/ok.log" 'approvals\.p2 +2 +1 +0 +0 +1 +0  1\.000' --matrix
check_raw_out "matrix-coverage"  0 "$I" "$I/ok.log" 'v +vuln +2/2  full' --matrix

# ---- fork replay: disjoint from the offline gate ----
F="$WORK/fork"; mkdir -p "$F/fixtures/approvals" "$F/fixtures/fork"
{ printf '# layer\tid\tkind\tsubject\ttest\tprov\n'; printf 'approvals\toff\tvuln\tA\tT\ttoy\n'; } > "$F/fixtures/approvals/manifest.tsv"
{ printf '# layer\tid\tkind\tsubject\ttest\tprov\tevidence\tknown_gap\n'
  printf 'fork\tqf\tvuln\tQ\tT\treal tx\tfork-real\tprobes silent on real bytecode\n'; } > "$F/fixtures/fork/manifest.tsv"
printf 'PROBIX_VERDICT off VULNERABLE\n' > "$F/off.log"
printf 'PROBIX_VERDICT qf SAFE\n' > "$F/rep.log"
check_out "offline-ignores-fork-manifests" 0 "$F" "$F/off.log" 'gold fixtures : 1'
check_out "offline-says-replay-not-run"    0 "$F" "$F/off.log" 'fork-replay : not run'
check_out "replay-only-fork-manifests"     0 "$F" "$F/rep.log" 'KNOWNFN.*qf' --replay
check_out "replay-missing-row-fails"       1 "$F" "$F/off.log" 'MISSING.*qf' --replay
FE="$WORK/forkev"; mkdir -p "$FE/fixtures/fork"
{ printf '# layer\tid\tkind\tsubject\ttest\tprov\tevidence\n'; printf 'fork\tqt\tvuln\tQ\tT\tx\ttoy\n'; } > "$FE/fixtures/fork/manifest.tsv"
printf 'PROBIX_VERDICT qt VULNERABLE\n' > "$FE/q.log"
check_out "replay-requires-fork-real"      1 "$FE" "$FE/q.log" 'replay manifests must be fork-real' --replay
out="$(env -u MAINNET_FORK_URL bash "$GATE" --root "$F" --replay --docker 2>&1)"; rc=$?
if [ "$rc" = 2 ] && printf '%s\n' "$out" | grep -q 'needs at least one fork endpoint'; then
  echo "  ok   replay-without-url-refuses (rc=2)"; pass=$((pass+1))
else echo "  FAIL replay-without-url-refuses (rc=$rc)"; fail=$((fail+1)); fi

# ---- variant_of: one incident counts once ----
V="$WORK/variant"; mkdir -p "$V/fixtures/fork"
{ printf '# layer\tid\tkind\tsubject\ttest\tprov\tevidence\tknown_gap\tvariant_of\n'
  printf 'fork\teera\tvuln\tA\tT\tx\tfork-real\t\t\n'
  printf 'fork\teera.dealt\tvuln\tA\tT\tx\tfork-real\t\teera\n'
  printf 'fork\tqnt\tvuln\tB\tT\tx\tfork-real\tbattery cannot route through the pool\t-\n'
  printf 'fork\tsafe1\tsafe\tC\tT\tx\tfork-real\t\t\n'
  printf 'fork\tsafe2\tsafe\tD\tT\tx\tfork-real\t\t\n'
} > "$V/fixtures/fork/manifest.tsv"
printf 'PROBIX_VERDICT eera VULNERABLE\nPROBIX_VERDICT eera.dealt VULNERABLE\nPROBIX_VERDICT qnt SAFE\nPROBIX_VERDICT safe1 SAFE\nPROBIX_VERDICT safe2 SAFE\n' > "$V/ok.log"
check_out "variant-not-counted"    0 "$V" "$V/ok.log" 'fork-real +: caught 1 / missed 1 \(known gap 1\) / safe silent 2 / FP 0' --replay
check_out "variant-reported"       0 "$V" "$V/ok.log" 'variants +: 1 scored  TP=1' --replay
check_out "variant-tagged"         0 "$V" "$V/ok.log" 'eera\.dealt .*variant of eera' --replay
printf 'PROBIX_VERDICT eera VULNERABLE\nPROBIX_VERDICT eera.dealt SAFE\nPROBIX_VERDICT qnt SAFE\nPROBIX_VERDICT safe1 SAFE\nPROBIX_VERDICT safe2 SAFE\n' > "$V/bad.log"
check_out "wrong-variant-still-fails" 1 "$V" "$V/bad.log" 'FN FAIL.*eera\.dealt' --replay
BV="$WORK/badvar"; mkdir -p "$BV/fixtures/approvals"
{ printf '# layer\tid\tkind\tsubject\ttest\tprov\tvariant_of\n'; printf 'approvals\tx\tvuln\tA\tT\ttoy\tnope\n'; } > "$BV/fixtures/approvals/manifest.tsv"
printf 'PROBIX_VERDICT x VULNERABLE\n' > "$BV/x.log"
check_out "variant-of-unknown-fails" 1 "$BV" "$BV/x.log" 'BADVAR'

# ---- --json report (docs/DESIGN.md section 4) ----
J="$WORK/r.json"
cat > "$I/json.log" <<'EOF'
forge Version: 1.5.1-stable
Version: 0.8.33+commit.64118f21.Linux.g++
  PROBIX_ENV v 1 24978817
  PROBIX_PROBE v deleg.arbitrary-call DRAINED
  PROBIX_LOSS v deleg.arbitrary-call 0xPool 0xTok 100 150 50
  PROBIX_VERDICT v VULNERABLE
  PROBIX_ENV s 31337 1
  PROBIX_PROBE s deleg.arbitrary-call SILENT
  PROBIX_VERDICT s SAFE
EOF
bash "$GATE" --root "$I" --raw "$I/json.log" --json "$J" >/dev/null 2>&1; rc=$?
json_check() {  # $1=name $2=jq expression that must be true
  if command -v jq >/dev/null 2>&1; then
    if [ "$rc" = 0 ] && jq -e "$2" "$J" >/dev/null 2>&1; then echo "  ok   $1"; pass=$((pass+1))
    else echo "  FAIL $1 (rc=$rc; jq: $2)"; fail=$((fail+1)); fi
  else echo "  skip $1 (no jq)"; fi
}
json_check "json-valid-and-pass"      '.tool=="approval-locker" and .result.pass==true and .result.exit_code==0'
json_check "json-raw-toolchain-honest" '.source=="raw-log" and .toolchain.forge_image_digest==null and .toolchain.solc_sha256==null and .toolchain.forge_version=="1.5.1-stable" and (.toolchain.solc_version_line|startswith("0.8.33+commit.64118f21"))'
json_check "json-fork-from-env"       '.fork=={"chain_id":1,"block":24978817} and (.subjects[]|select(.id=="s")|.fork)==null'
json_check "json-loss-balances"       '(.subjects[]|select(.id=="v")|.probes[0]) as $p | $p.drained==true and $p.basis=="loss-oracle" and $p.balance_before=="150" and $p.balance_after=="50" and $p.victim=="0xPool" and $p.asset=="0xTok"'
json_check "json-metrics"             '.metrics.overall.tp==1 and .metrics.overall.tn==1 and .metrics.overall.precision==1.000 and .metrics.overall.statistic==true'
json_check "json-subject-outcome"     '[.subjects[]|.outcome]==["TN","TP"]'
JW="$WORK/rw.json"; bash "$GATE" --root "$WR" --raw "$(withtrace "$WR/w.log")" --json "$JW" >/dev/null 2>&1; rc=$?
J_SAVE="$J"; J="$JW"
json_check "json-evidence-wrapper" '.metrics.evidence.wrapper.tn==1 and (.subjects[]|select(.id=="w1")|.evidence)=="wrapper"'
J="$J_SAVE"
cat > "$I/batt.log" <<'EOF'
  PROBIX_BATTERY v core.default.v1
  PROBIX_ENV v 31337 1
  PROBIX_PROBE v deleg.storage-collision DRAINED
  PROBIX_VERDICT v VULNERABLE
  PROBIX_ENV s 31337 1
  PROBIX_PROBE s deleg.storage-collision SILENT
  PROBIX_VERDICT s SAFE
EOF
JB="$WORK/rbat.json"; bash "$GATE" --root "$I" --raw "$I/batt.log" --json "$JB" >/dev/null 2>&1; rc=$?
J_SAVE="$J"; J="$JB"
json_check "json-battery-id" '(.subjects[]|select(.id=="v")|.battery)=="core.default.v1" and (.subjects[]|select(.id=="s")|.battery)==null'
J="$J_SAVE"
check_raw_out "matrix-shows-battery" 0 "$I" "$I/batt.log" 'v +vuln +1/1  full  battery=core\.default\.v1' --matrix
printf 'contract Z { function t() public { emit log("PROBIX_BATTERY a b"); } }\n' > "$L/test/Bad6.t.sol"
check_raw_out "lint-battery-prefix" 1 "$L" "$I/ok.log" 'LINT .*test/Bad6\.t\.sol:1'
# watched battery: subject balances per probe (PROBIX_BAL) + --require-watched
cat > "$I/bal.log" <<'EOF'
  PROBIX_ENV v 31337 1
  PROBIX_BAL v p.self 0xTok 500 0
  PROBIX_PROBE v p.self DRAINED
  PROBIX_VERDICT v VULNERABLE
  PROBIX_ENV s 31337 1
  PROBIX_BAL s p.self 0xTok 500 500
  PROBIX_PROBE s p.self SILENT
  PROBIX_VERDICT s SAFE
EOF
J3="$WORK/rb.json"
bash "$GATE" --root "$I" --raw "$I/bal.log" --require-watched --json "$J3" >/dev/null 2>&1; rc=$?
J_SAVE="$J"; J="$J3"
json_check "json-probe-return-has-subject-balances" '(.subjects[]|select(.id=="v")|.probes[0]) as $p | $p.basis=="probe-return" and $p.asset=="0xTok" and $p.victim=="subject" and $p.balance_before=="500" and $p.balance_after=="0"'
json_check "json-subject-balances-listed" '(.subjects[]|select(.id=="s")|.probes[0].subject_balances)==[{"asset":"0xTok","balance_before":"500","balance_after":"500"}]'
J="$J_SAVE"
check_raw_out "require-watched-passes-watched" 0 "$I" "$I/bal.log" 'overall +: TP=1' --require-watched
check_raw_out "require-watched-fails-plain"    1 "$I" "$I/ok.log"  'UNWATCH.*battery not run under runBatteryWatched' --require-watched
printf 'contract X { function t() public { emit log("PROBIX_BAL a b c 1 2"); } }\n' > "$L/test/Bad4.t.sol"
check_raw_out "lint-bal-prefix" 1 "$L" "$I/ok.log" 'LINT .*test/Bad4\.t\.sol:1'

# getter asset label "<target>:<selector>" in BAL / LOSS lines reaches the JSON report
cat > "$I/getter.log" <<'EOF'
  PROBIX_ENV v 31337 1
  PROBIX_BAL v p.g 0xBook:0xb760faf9 3000 0
  PROBIX_PROBE v p.g DRAINED
  PROBIX_LOSS v p.g 0xAcct 0xBook:0xb760faf9 3000 3000 0
  PROBIX_VERDICT v VULNERABLE
  PROBIX_ENV s 31337 1
  PROBIX_BAL s p.g 0xBook:0xb760faf9 3000 3000
  PROBIX_PROBE s p.g SILENT
  PROBIX_VERDICT s SAFE
EOF
J4="$WORK/rg.json"
bash "$GATE" --root "$I" --raw "$I/getter.log" --require-watched --json "$J4" >/dev/null 2>&1; rc=$?
J_SAVE="$J"; J="$J4"
json_check "json-getter-asset-label" '(.subjects[]|select(.id=="v")|.probes[0]) as $p | $p.basis=="loss-oracle" and $p.asset=="0xBook:0xb760faf9" and $p.balance_before=="3000" and $p.balance_after=="0" and $p.subject_balances[0].asset=="0xBook:0xb760faf9"'
J="$J_SAVE"

# opt-in spend-is-loss evidence (PROBIX_SPEND): own basis, never mixed with a withdrawal
cat > "$I/spend.log" <<'EOF'
  PROBIX_ENV v 31337 1
  PROBIX_BAL v p.s 0xEP:0xb760faf9 3000 3000
  PROBIX_PROBE v p.s DRAINED
  PROBIX_SPEND v p.s 0xPaymaster 0xEP:0xb760faf9 1000 3000 2000
  PROBIX_VERDICT v VULNERABLE
  PROBIX_ENV s 31337 1
  PROBIX_BAL s p.s 0xEP:0xb760faf9 3000 3000
  PROBIX_PROBE s p.s SILENT
  PROBIX_VERDICT s SAFE
EOF
check_raw_out "spend-evidence-shown"   0 "$I" "$I/spend.log" 'value spent \(spend-is-loss, opt-in\): p\.s: victim=0xPaymaster'
check_raw_out "spend-tp-basis-counted" 0 "$I" "$I/spend.log" 'TP by basis  : loss-oracle=0 probe-return=0 spend-is-loss=1'
out="$(bash "$GATE" --root "$I" --raw "$I/spend.log" 2>&1)"
if printf '%s\n' "$out" | grep -q 'third-party loss (oracle)'; then echo "  FAIL spend-not-shown-as-withdrawal"; fail=$((fail+1))
else echo "  ok   spend-not-shown-as-withdrawal"; pass=$((pass+1)); fi
J5="$WORK/rs.json"
bash "$GATE" --root "$I" --raw "$I/spend.log" --json "$J5" >/dev/null 2>&1; rc=$?
J_SAVE="$J"; J="$J5"
json_check "json-spend-basis" '(.subjects[]|select(.id=="v")|.probes[0].basis)=="spend-is-loss" and .result.tp_by_basis["spend-is-loss"]==1 and .result.tp_by_basis["loss-oracle"]==0'
J="$J_SAVE"
printf 'PROBIX_PROBE v p1 DRAINED\nPROBIX_VERDICT v VULNERABLE\nPROBIX_PROBE s p1 SILENT\nPROBIX_SPEND s p1 0xPm 0xEP:0x1 1 2 1\nPROBIX_VERDICT s SAFE\n' > "$I/spend-silent.log"
check_raw_out "spend-on-silent-probe-fails" 1 "$I" "$I/spend-silent.log" 'UNTRACE.*loss evidence for probe p1'
printf 'contract Y { function t() public { emit log("PROBIX_SPEND a b c d 1 2 1"); } }\n' > "$L/test/Bad5.t.sol"
check_raw_out "lint-spend-prefix" 1 "$L" "$I/ok.log" 'LINT .*test/Bad5\.t\.sol:1'

# general loss oracle (general.v1): PROBIX_ORACLE mode line + PROBIX_GLOSS evidence
cat > "$I/gen.log" <<'EOF'
  PROBIX_ENV v 31337 1
  PROBIX_ORACLE v general.v1
  PROBIX_BAL v p.g ETH 0 0
  PROBIX_PROBE v p.g DRAINED
  PROBIX_GLOSS v p.g 0xPool 0xTok 1000 1000 0
  PROBIX_VERDICT v VULNERABLE
  PROBIX_ENV s 31337 1
  PROBIX_ORACLE s general.v1
  PROBIX_BAL s p.g ETH 0 0
  PROBIX_PROBE s p.g SILENT
  PROBIX_VERDICT s SAFE
EOF
check_raw_out "general-evidence-shown"   0 "$I" "$I/gen.log" 'third-party loss \(general oracle, no watch list\): p\.g: victim=0xPool token=0xTok delta=1000'
check_raw_out "general-tp-basis-counted" 0 "$I" "$I/gen.log" 'TP by basis  : loss-oracle=0 probe-return=0 spend-is-loss=0 general-oracle=1'
check_raw_out "general-mode-pass"        0 "$I" "$I/gen.log" 'oracle mode  : --oracle general .*2 fixture' --oracle general
grep -v 'PROBIX_ORACLE s ' "$I/gen.log" > "$I/gen-miss.log"
check_raw_out "general-mode-missing-oracle-line-fails" 1 "$I" "$I/gen-miss.log" 'ORACMIS.*s .*oracle line: none' --oracle general
sed 's/PROBIX_ORACLE s general.v1/PROBIX_ORACLE s general.v0/' "$I/gen.log" > "$I/gen-ver.log"
check_raw_out "general-mode-wrong-oracle-id-fails" 1 "$I" "$I/gen-ver.log" 'ORACMIS.*s .*oracle line: general.v0' --oracle general
check_raw_out "general-line-in-default-mode-reported" 0 "$I" "$I/gen.log" 'oracle mode  : default \(2 fixture'
printf 'PROBIX_PROBE v p1 DRAINED\nPROBIX_VERDICT v VULNERABLE\nPROBIX_PROBE s p1 SILENT\nPROBIX_GLOSS s p1 0xPool 0xTok 1 2 1\nPROBIX_VERDICT s SAFE\n' > "$I/gen-silent.log"
check_raw_out "general-loss-on-silent-probe-fails" 1 "$I" "$I/gen-silent.log" 'UNTRACE.*loss evidence for probe p1'
bash "$GATE" --root "$I" --raw "$I/gen.log" --oracle bogus >/dev/null 2>&1; rc=$?
if [ "$rc" = 2 ]; then echo "  ok   general-bad-oracle-arg-refuses (rc=2)"; pass=$((pass+1)); else echo "  FAIL general-bad-oracle-arg-refuses (rc=$rc)"; fail=$((fail+1)); fi
J6="$WORK/rg.json"
bash "$GATE" --root "$I" --raw "$I/gen.log" --oracle general --json "$J6" >/dev/null 2>&1; rc=$?
J_SAVE="$J"; J="$J6"
json_check "json-general-basis" '(.subjects[]|select(.id=="v")|.probes[0]) as $p | $p.basis=="general-oracle" and $p.victim=="0xPool" and $p.balance_before=="1000" and .result.tp_by_basis["general-oracle"]==1 and .result.oracle=="general" and ([.subjects[].oracle]|all(.=="general.v1"))'
J="$J_SAVE"
printf 'contract Y { function t() public { emit log("PROBIX_GLOSS a b c d 1 2 1"); } }\n' > "$L/test/Bad6.t.sol"
check_raw_out "lint-gloss-prefix" 1 "$L" "$I/ok.log" 'LINT .*test/Bad6\.t\.sol:1'
printf 'contract Y { function t() public { emit log("PROBIX_ORACLE a general.v1"); } }\n' > "$L/test/Bad7.t.sol"
check_raw_out "lint-oracle-prefix" 1 "$L" "$I/ok.log" 'LINT .*test/Bad7\.t\.sol:1'

# ---- fork chains: rows of a chain without an endpoint are NOT RUN (never FAIL, never SAFE) ----
CH="$WORK/chains"; mkdir -p "$CH/fixtures/fork"
{ printf '# layer\tid\tkind\tsubject\ttest\tprov\tevidence\tchain\n'
  printf 'fork\tm1\tvuln\tA\tT\tx\tfork-real\t\n'
  printf 'fork\tm2\tsafe\tB\tT\tx\tfork-real\tmainnet\n'
  printf 'fork\ta1\tvuln\tC\tT\tx\tfork-real\tarbitrum\n'; } > "$CH/fixtures/fork/manifest.tsv"
printf 'PROBIX_VERDICT m1 VULNERABLE\nPROBIX_VERDICT m2 SAFE\n' > "$CH/m.log"
printf '[FAIL: PROBIX_NOTRUN arbitrum: ARBITRUM_FORK_URL unset] test_a1() (gas: 0)\n' >> "$CH/m.log"
withtrace "$CH/m.log" >/dev/null
printf 'PROBIX_VERDICT m1 VULNERABLE\nPROBIX_VERDICT m2 SAFE\nPROBIX_VERDICT a1 VULNERABLE\n' > "$CH/all.log"
withtrace "$CH/all.log" >/dev/null
# mainnet endpoint only: a1 NOT RUN, its NOTRUN forge failure excused, gate passes
check_raw_out "chain-notrun-row-reported"   0 "$CH" "$CH/m.log.traced" 'NOT RUN\] a1 .*chain=arbitrum' --replay
check_raw_out "chain-notrun-summary"        0 "$CH" "$CH/m.log.traced" 'not run     : 1 row\(s\) .*arbitrum=1' --replay
check_raw_out "chain-notrun-not-scored"     0 "$CH" "$CH/m.log.traced" 'caught 1 / missed 0 .*safe silent 1' --replay
out="$(bash "$GATE" --root "$CH" --raw "$CH/m.log.traced" --replay 2>&1)"
if printf '%s\n' "$out" | grep -q 'FORGE'; then echo "  FAIL chain-notrun-forge-fail-excused"; fail=$((fail+1))
else echo "  ok   chain-notrun-forge-fail-excused"; pass=$((pass+1)); fi
check_raw_out "chain-require-all-chains-is-2" 2 "$CH" "$CH/m.log.traced" 'exit 2 \(--require-all-chains\)' --replay --require-all-chains
# both endpoints: everything runs; a NOTRUN reason with the endpoint configured is a forge FAIL
ARBITRUM_FORK_URL=http://selftest.invalid check_raw_out "chain-both-endpoints-all-scored" 0 "$CH" "$CH/all.log.traced" 'chains with an endpoint: mainnet arbitrum' --replay
ARBITRUM_FORK_URL=http://selftest.invalid check_raw_out "chain-notrun-with-endpoint-fails" 1 "$CH" "$CH/m.log.traced" 'FORGE .*PROBIX_NOTRUN arbitrum' --replay
# a verdict for a chain without endpoint is impossible -> fail
check_raw_out "chain-verdict-without-endpoint-fails" 1 "$CH" "$CH/all.log.traced" 'NRVERD.*a1' --replay
# --chain arbitrum with only... both set: mainnet rows NOT RUN (endpoint not passed)
ARBITRUM_FORK_URL=http://selftest.invalid check_raw_out "chain-select-arbitrum" 1 "$CH" "$CH/all.log.traced" 'NRVERD.*m1' --replay --chain arbitrum
printf 'PROBIX_VERDICT a1 VULNERABLE\n[FAIL: PROBIX_NOTRUN mainnet: MAINNET_FORK_URL unset] test_m() (gas: 0)\n' > "$CH/a.log"; withtrace "$CH/a.log" >/dev/null
ARBITRUM_FORK_URL=http://selftest.invalid check_raw_out "chain-select-arbitrum-pass" 0 "$CH" "$CH/a.log.traced" 'not run     : 2 row\(s\) .*mainnet=2' --replay --chain arbitrum
check_raw_out "chain-bad-select-refuses" 2 "$CH" "$CH/m.log.traced" 'chain must be one of' --replay --chain optimism
BC="$WORK/badchain"; mkdir -p "$BC/fixtures/fork"
{ printf '# layer\tid\tkind\tsubject\ttest\tprov\tevidence\tchain\n'; printf 'fork\tz\tvuln\tA\tT\tx\tfork-real\tbase\n'; } > "$BC/fixtures/fork/manifest.tsv"
printf 'PROBIX_VERDICT z VULNERABLE\n' > "$BC/z.log"; withtrace "$BC/z.log" >/dev/null
check_raw_out "chain-bad-value-fails" 1 "$BC" "$BC/z.log.traced" 'BADCHN.*z .*chain=base' --replay
# no endpoint at all, live run -> refuse (exit 2), names both variables
out="$(env -u MAINNET_FORK_URL -u ARBITRUM_FORK_URL bash "$GATE" --root "$CH" --replay --docker 2>&1)"; rc=$?
if [ "$rc" = 2 ] && printf '%s\n' "$out" | grep -q 'MAINNET_FORK_URL / ARBITRUM_FORK_URL'; then echo "  ok   chain-no-endpoint-live-refuses (rc=2)"; pass=$((pass+1))
else echo "  FAIL chain-no-endpoint-live-refuses (rc=$rc)"; fail=$((fail+1)); fi
# <VAR>_FILE: read from a chmod-600 file, URL never printed; wrong mode refused
UF="$WORK/arb-url"; printf 'http://secret-selftest-host.invalid/key123\n' > "$UF"; chmod 600 "$UF"
out="$(ARBITRUM_FORK_URL_FILE="$UF" bash "$GATE" --root "$CH" --raw "$CH/all.log.traced" --replay 2>&1)"; rc=$?
if [ "$rc" = 0 ] && ! printf '%s\n' "$out" | grep -q 'secret-selftest-host' && printf '%s\n' "$out" | grep -q 'mainnet arbitrum'; then
  echo "  ok   chain-url-file-read-not-printed (rc=0)"; pass=$((pass+1))
else echo "  FAIL chain-url-file-read-not-printed (rc=$rc)"; fail=$((fail+1)); fi
chmod 644 "$UF"
ARBITRUM_FORK_URL_FILE="$UF" bash "$GATE" --root "$CH" --raw "$CH/all.log.traced" --replay >/dev/null 2>&1; rc=$?
if [ "$rc" = 2 ]; then echo "  ok   chain-url-file-bad-mode-refuses (rc=2)"; pass=$((pass+1)); else echo "  FAIL chain-url-file-bad-mode-refuses (rc=$rc)"; fail=$((fail+1)); fi
J7="$WORK/rc.json"
bash "$GATE" --root "$CH" --raw "$CH/m.log.traced" --replay --json "$J7" >/dev/null 2>&1; rc=$?
J_SAVE="$J"; J="$J7"
json_check "json-chain-notrun" '(.subjects[]|select(.id=="a1")) as $a | $a.outcome=="NOTRUN" and $a.chain=="arbitrum" and .result.not_run==1 and .result.chains_run=="mainnet" and ((.subjects[]|select(.id=="m1")).chain=="mainnet")'
J="$J_SAVE"

# ---- --battery-override: FROM universal battery replaced by ID; BATTMIS checked against ID ----
BO="$WORK/battovr"; mkdir -p "$BO/fixtures/approvals"
{ printf '# layer\tid\tkind\tsubject\ttest\tprov\tbattery\tpayload\n'
  printf 'approvals\tu1\tvuln\tA\tT\tx\tapprovals.default.v1\tgeneric\n'
  printf 'approvals\tu2\tsafe\tB\tT\tx\tapprovals.default.v1\tgeneric\n'
  printf 'approvals\tp1\tvuln\tC\tT\tx\tpair:approvals.p\tsupplied-by-test\n'
  printf 'approvals\tf1\tsafe\tD\tT\tx\tfrozen:abcdef0\tgeneric\n'
  printf 'approvals\ts1\tsafe\tE\tT\tx\tapprovals.default.v1\tsupplied-by-test\n'
  printf 'approvals\to1\tsafe\tF\tT\tx\taademo.default.v1\tgeneric\n'; } > "$BO/fixtures/approvals/manifest.tsv"
mkovr() {  # $1=out $2=battery id that u1/u2 ran $3=battery id that s1 ran
  { printf 'PROBIX_BATTERY u1 %s\nPROBIX_PROBE u1 approvals.q DRAINED\nPROBIX_VERDICT u1 VULNERABLE\n' "$2"
    printf 'PROBIX_BATTERY u2 %s\nPROBIX_PROBE u2 approvals.q SILENT\nPROBIX_VERDICT u2 SAFE\n' "$2"
    printf 'PROBIX_PROBE p1 approvals.p DRAINED\nPROBIX_VERDICT p1 VULNERABLE\n'
    printf 'PROBIX_PROBE f1 approvals.q SILENT\nPROBIX_VERDICT f1 SAFE\n'
    printf 'PROBIX_BATTERY s1 %s\nPROBIX_PROBE s1 approvals.q SILENT\nPROBIX_VERDICT s1 SAFE\n' "$3"
    printf 'PROBIX_BATTERY o1 aademo.default.v1\nPROBIX_PROBE o1 demo.q SILENT\nPROBIX_VERDICT o1 SAFE\n'; } > "$1"
}
mkovr "$BO/v2.log" approvals.default.v2 approvals.default.v1
mkovr "$BO/v1.log" approvals.default.v1 approvals.default.v1
mkovr "$BO/s2.log" approvals.default.v2 approvals.default.v2
check_raw_out "battovr-pass"                 0 "$BO" "$BO/v2.log" 'battery override: approvals\.default\.v1 -> approvals\.default\.v2 \(2 row' --battery-override approvals.default.v2
check_raw_out "battovr-not-applied-fails"    1 "$BO" "$BO/v1.log" 'BATTMIS.*u1 .*declared battery approvals\.default\.v2 but ran approvals\.default\.v1' --battery-override approvals.default.v2
check_raw_out "battovr-default-mode-v2-fails" 1 "$BO" "$BO/v2.log" 'BATTMIS.*u1 .*declared battery approvals\.default\.v1 but ran approvals\.default\.v2'
check_raw_out "battovr-default-mode-v1-pass" 0 "$BO" "$BO/v1.log" 'gate: PASS'
check_raw_out "battovr-payload-row-not-overridden" 1 "$BO" "$BO/s2.log" 'BATTMIS.*s1 .*declared battery approvals\.default\.v1 but ran approvals\.default\.v2' --battery-override approvals.default.v2
out="$(bash "$GATE" --root "$BO" --raw "$BO/v2.log" --battery-override approvals.default.v2 2>&1)"
if printf '%s\n' "$out" | grep -qE 'BATTMIS.*(p1|f1|o1)'; then echo "  FAIL battovr-pair-frozen-other-untouched"; fail=$((fail+1))
else echo "  ok   battovr-pair-frozen-other-untouched"; pass=$((pass+1)); fi
out="$(bash "$GATE" --root "$BO" --battery-override approvals.default.v2 --docker 2>&1)"; rc=$?
if [ "$rc" = 2 ] && printf '%s\n' "$out" | grep -q 'needs --battery-artifact'; then echo "  ok   battovr-needs-artifact (rc=2)"; pass=$((pass+1))
else echo "  FAIL battovr-needs-artifact (rc=$rc)"; fail=$((fail+1)); fi
bash "$GATE" --root "$BO" --raw "$BO/v1.log" --battery-override approvals.default.v1 >/dev/null 2>&1; rc=$?
if [ "$rc" = 2 ]; then echo "  ok   battovr-same-as-from-refuses (rc=2)"; pass=$((pass+1)); else echo "  FAIL battovr-same-as-from-refuses (rc=$rc)"; fail=$((fail+1)); fi
J8="$WORK/ro.json"
bash "$GATE" --root "$BO" --raw "$BO/v2.log" --battery-override approvals.default.v2 --json "$J8" >/dev/null 2>&1; rc=$?
J_SAVE="$J"; J="$J8"
json_check "json-battovr" '.result.battery_override.from=="approvals.default.v1" and .result.battery_override.to=="approvals.default.v2" and .result.battery_override.rows==2 and ((.subjects[]|select(.id=="u1")) | .battery_overridden_from=="approvals.default.v1" and .battery_declared=="approvals.default.v2") and ((.subjects[]|select(.id=="s1")).battery_overridden_from==null)'
J="$J_SAVE"

# ---- threat layers: delegate-side / protocol-side scored separately, no total across layers ----
TLC="$WORK/threat"; mkdir -p "$TLC/fixtures/approvals"
{ printf '# layer\tid\tkind\tsubject\ttest\tprov\tthreat_layer\n'
  printf 'approvals\td1\tvuln\tA\tT\tx\t\n'
  printf 'approvals\td2\tsafe\tB\tT\tx\tdelegate\n'
  printf 'approvals\tp1\tvuln\tC\tT\tx\tprotocol\n'
  printf 'approvals\tp2\tsafe\tD\tT\tx\tprotocol\n'; } > "$TLC/fixtures/approvals/manifest.tsv"
printf 'PROBIX_VERDICT d1 VULNERABLE\nPROBIX_VERDICT d2 SAFE\nPROBIX_VERDICT p1 VULNERABLE\nPROBIX_VERDICT p2 SAFE\n' > "$TLC/ok.log"
withtrace "$TLC/ok.log" >/dev/null
check_raw_out "tl-delegate-header"  0 "$TLC" "$TLC/ok.log.traced" 'threat layer: delegate-side'
check_raw_out "tl-protocol-header"  0 "$TLC" "$TLC/ok.log.traced" 'threat layer: protocol-side'
check_raw_out "tl-delegate-overall" 0 "$TLC" "$TLC/ok.log.traced" 'overall \(delegate-side layer only\)'
check_raw_out "tl-protocol-overall" 0 "$TLC" "$TLC/ok.log.traced" 'overall \(protocol-side layer only\)'
check_raw_out "tl-separate-note"    0 "$TLC" "$TLC/ok.log.traced" 'scored separately, no total across layers'
out="$(bash "$GATE" --root "$TLC" --raw "$TLC/ok.log.traced" 2>&1)"
if printf '%s\n' "$out" | grep -qE 'TP=2|TN=2'; then echo "  FAIL tl-no-cross-layer-sum"; fail=$((fail+1))
elif [ "$(printf '%s\n' "$out" | grep -cE '^  overall +: TP=1 FP=0 FN=0 TN=1')" = 2 ]; then echo "  ok   tl-no-cross-layer-sum"; pass=$((pass+1))
else echo "  FAIL tl-no-cross-layer-sum (want two per-layer overall lines TP=1 TN=1)"; fail=$((fail+1)); fi
# a protocol-side FN fails the gate like any FN, and shows up only in its own layer
printf 'PROBIX_VERDICT d1 VULNERABLE\nPROBIX_VERDICT d2 SAFE\nPROBIX_VERDICT p1 SAFE\nPROBIX_VERDICT p2 SAFE\n' > "$TLC/pfn.log"; withtrace "$TLC/pfn.log" >/dev/null
out="$(bash "$GATE" --root "$TLC" --raw "$TLC/pfn.log.traced" 2>&1)"; rc=$?
if [ "$rc" = 1 ] && printf '%s\n' "$out" | grep -qE '^  overall +: TP=1 FP=0 FN=0 TN=1' && printf '%s\n' "$out" | grep -qE '^  overall +: TP=0 FP=0 FN=1 TN=1'; then
  echo "  ok   tl-protocol-fn-own-layer (rc=1)"; pass=$((pass+1)); else echo "  FAIL tl-protocol-fn-own-layer (rc=$rc)"; fail=$((fail+1)); fi
{ printf '# layer\tid\tkind\tsubject\ttest\tprov\tthreat_layer\n'; printf 'approvals\tz\tvuln\tA\tT\tx\twallet\n'; } > "$WORK/badtl.tsv"
mkdir -p "$WORK/badtl/fixtures/approvals"; cp "$WORK/badtl.tsv" "$WORK/badtl/fixtures/approvals/manifest.tsv"
printf 'PROBIX_VERDICT z VULNERABLE\n' > "$WORK/badtl/z.log"; withtrace "$WORK/badtl/z.log" >/dev/null
check_raw_out "tl-bad-value-fails" 1 "$WORK/badtl" "$WORK/badtl/z.log.traced" 'BADTL.*z .*threat_layer=wallet'
J9="$WORK/rtl.json"
bash "$GATE" --root "$TLC" --raw "$TLC/ok.log.traced" --json "$J9" >/dev/null 2>&1; rc=$?
J_SAVE="$J"; J="$J9"
json_check "json-threat-layers" '.metrics.overall.tp==1 and .metrics.overall.tn==1 and .metrics_by_threat_layer.delegate.metrics.overall.tp==1 and .metrics_by_threat_layer.protocol.metrics.overall.tp==1 and .metrics_by_threat_layer.protocol.gold==2 and .metrics_by_threat_layer.delegate.gold==2'
J="$J_SAVE"

# ---- battery=none: no probe for the class; run = SAFE by construction (FN for vuln) ----
NP="$WORK/noprobe"; mkdir -p "$NP/fixtures/approvals"
{ printf '# layer\tid\tkind\tsubject\ttest\tprov\tbattery\tknown_gap\n'
  printf 'approvals\tn1\tvuln\tA\t-\tx\tnone\t\n'
  printf 'approvals\tn2\tvuln\tB\t-\tx\tnone\tno probe for this class\n'; } > "$NP/fixtures/approvals/manifest.tsv"
printf '' > "$NP/empty.log"
check_raw_out "noprobe-unmarked-fn-fails" 1 "$NP" "$NP/empty.log" 'FN FAIL.*n1 .*no probe for this class \(battery=none\)'
check_raw_out "noprobe-known-gap"         1 "$NP" "$NP/empty.log" 'KNOWNFN.*n2 .*battery=none'
printf 'PROBIX_PROBE n2 x SILENT\nPROBIX_VERDICT n2 SAFE\n' > "$NP/v.log"
check_raw_out "noprobe-verdict-fails"     1 "$NP" "$NP/v.log" 'NPVERD.*n2'
# replay: battery=none row on bsc -> NOT RUN without BSC_FORK_URL, KNOWNFN with it
NB="$WORK/noprobe-bsc"; mkdir -p "$NB/fixtures/fork"
{ printf '# layer\tid\tkind\tsubject\ttest\tprov\tevidence\tbattery\tchain\tthreat_layer\tknown_gap\n'
  printf 'fork\tg1\tvuln\tP\t-\tx\tfork-real\tnone\tbsc\tprotocol\tno probe for this class\n'; } > "$NB/fixtures/fork/manifest.tsv"
check_raw_out "noprobe-bsc-notrun"        0 "$NB" "$NB/../noprobe/empty.log" 'NOT RUN\] g1 .*chain=bsc' --replay
BSC_FORK_URL=http://selftest.invalid check_raw_out "noprobe-bsc-run-is-fn" 0 "$NB" "$NB/../noprobe/empty.log" 'KNOWNFN.*g1' --replay
BSC_FORK_URL=http://selftest.invalid check_raw_out "noprobe-bsc-protocol-layer" 0 "$NB" "$NB/../noprobe/empty.log" 'missed 1 \(known gap 1\)' --replay

J2="$WORK/rv.json"
bash "$GATE" --root "$V" --raw "$(withtrace "$V/ok.log")" --replay --json "$J2" >/dev/null 2>&1; rc=$?
J_SAVE="$J"; J="$J2"
json_check "json-variant-not-counted" '([.subjects[]|select(.id=="eera.dealt")|.counted]==[false]) and ([.subjects[]|select(.id!="eera.dealt")|.counted]|all) and .result.variants==1'
json_check "json-fork-real-no-statistic" '.metrics.evidence["fork-real"].statistic==false and .metrics.evidence["fork-real"].precision==null and .metrics.overall.statistic==false'
J="$J_SAVE"

# ---- --manifest: builder repo without fixtures/ (examples/ci) ----
BR="$WORK/builder"; mkdir -p "$BR/approval-locker"
{ printf '# layer\tid\tkind\tsubject_contract\ttest_contract\tprovenance\n'; printf 'approvals\tmy-wallet\tsafe\tsrc/D.sol\ttest/D.t.sol\tours\n'; } > "$BR/approval-locker/manifest.tsv"
printf 'PROBIX_VERDICT my-wallet SAFE\n' > "$BR/ok.log"
printf 'PROBIX_VERDICT my-wallet VULNERABLE\n' > "$BR/vuln.log"
printf 'PROBIX_VERDICT my-wallet ERROR approvals.p\n' > "$BR/err.log"
check_out "manifest-flag-safe-passes"   0 "$BR" "$BR/ok.log"   'TN ok.*my-wallet' --manifest "$BR/approval-locker/manifest.tsv"
check_out "manifest-flag-vuln-fails"    1 "$BR" "$BR/vuln.log" 'FP FAIL.*my-wallet' --manifest "$BR/approval-locker/manifest.tsv"
check_out "manifest-flag-error-fails"   1 "$BR" "$BR/err.log"  'ERROR.*my-wallet' --manifest "$BR/approval-locker/manifest.tsv"
withtrace "$BR/ok.log" >/dev/null
out="$(cd "$WORK" && bash "$GATE" --root builder --raw builder/ok.log.traced --manifest builder/approval-locker/manifest.tsv 2>&1)"; rc=$?
if [ "$rc" = 0 ] && printf '%s\n' "$out" | grep -q 'TN ok.*my-wallet'; then echo "  ok   manifest-flag-relative-root (rc=0)"; pass=$((pass+1))
else echo "  FAIL manifest-flag-relative-root (rc=$rc)"; fail=$((fail+1)); fi
bash "$GATE" --root "$BR" --raw "$BR/ok.log" >/dev/null 2>&1; rc=$?
if [ "$rc" = 2 ]; then echo "  ok   no-fixtures-no-manifest-refuses (rc=2)"; pass=$((pass+1)); else echo "  FAIL no-fixtures-no-manifest-refuses (rc=$rc)"; fail=$((fail+1)); fi
bash "$GATE" --root "$BR" --raw "$BR/ok.log" --manifest "$BR/nope.tsv" >/dev/null 2>&1; rc=$?
if [ "$rc" = 2 ]; then echo "  ok   manifest-flag-missing-file (rc=2)"; pass=$((pass+1)); else echo "  FAIL manifest-flag-missing-file (rc=$rc)"; fail=$((fail+1)); fi
printf 'PROBIX_VERDICT my-token-spender SAFE\n' > "$WORK/ex.log"
# the shipped example manifest parses and scores
check_out "example-manifest-parses" 0 "$BR" "$WORK/ex.log" 'TN ok.*my-token-spender' --manifest "$HERE/../examples/ci/manifest.example.tsv"

# ---- 2d: kind=control, battery / payload columns ----
K="$WORK/r2d"; mkdir -p "$K/fixtures/approvals"
{ printf '# layer\tid\tkind\tsubject\ttest\tprov\tbattery\tpayload\n'
  printf 'approvals\tuv\tvuln\tA\tT\tx\tdefault.v1\tgeneric\n'
  printf 'approvals\tus\tsafe\tB\tT\tx\tapprovals.default.v1\tgeneric\n'
  printf 'approvals\tpv\tvuln\tC\tT\tx\tpair:p.pair\t\n'
  printf 'approvals\ttp\tvuln\tD\tT\tx\tpair:p.pair\tsupplied-by-test\n'
  printf 'approvals\tgatedctl\tcontrol-safe\tE\tT\tattacker-gated malicious subject\tdefault.v1\t\n'
} > "$K/fixtures/approvals/manifest.tsv"
cat > "$K/ok.log" <<'EOF'
  PROBIX_BATTERY uv approvals.default.v1
  PROBIX_PROBE uv p.a DRAINED
  PROBIX_VERDICT uv VULNERABLE
  PROBIX_BATTERY us approvals.default.v1
  PROBIX_PROBE us p.a SILENT
  PROBIX_VERDICT us SAFE
  PROBIX_PROBE pv p.pair DRAINED
  PROBIX_VERDICT pv VULNERABLE
  PROBIX_PROBE tp p.pair DRAINED
  PROBIX_VERDICT tp VULNERABLE
  PROBIX_BATTERY gatedctl approvals.default.v1
  PROBIX_PROBE gatedctl p.a SILENT
  PROBIX_VERDICT gatedctl SAFE
EOF
check_raw_out "control-as-expected-line"   0 "$K" "$K/ok.log" 'controls   : 1 of 1 as expected'
check_raw_out "control-not-in-metrics"     0 "$K" "$K/ok.log" 'overall +: TP=2 FP=0 FN=0 TN=1'
check_raw_out "payload-supplied-separate"  0 "$K" "$K/ok.log" 'payload-supplied: 1 scored  TP=1 FP=0 FN=0 TN=0'
check_raw_out "battery-slice-default"      0 "$K" "$K/ok.log" 'bat:default\.v1: TP=1 FP=0 FN=0 TN=0'
check_raw_out "battery-slice-full-id"      0 "$K" "$K/ok.log" 'bat:approvals\.default\.v1: TP=0 FP=0 FN=0 TN=1'
check_raw_out "battery-slice-pair"         0 "$K" "$K/ok.log" 'bat:pair +: TP=1 FP=0 FN=0 TN=0'
sed 's/PROBIX_VERDICT gatedctl SAFE/PROBIX_VERDICT gatedctl VULNERABLE/; s/PROBIX_PROBE gatedctl p.a SILENT/PROBIX_PROBE gatedctl p.a DRAINED/' "$K/ok.log" > "$K/ctl.log"
check_raw_out "control-mismatch-fails"     1 "$K" "$K/ctl.log" 'FP FAIL.*gatedctl.*control - not counted'
grep -v 'BATTERY uv' "$K/ok.log" > "$K/nobat.log"
check_raw_out "battery-declared-not-run"   1 "$K" "$K/nobat.log" 'BATTMIS.*uv .*no universal battery ran'
sed 's/PROBIX_PROBE pv p.pair DRAINED/PROBIX_PROBE pv p.other DRAINED/' "$K/ok.log" > "$K/pairmis.log"
check_raw_out "battery-pair-probe-missing" 1 "$K" "$K/pairmis.log" 'BATTMIS.*pv .*probe p\.pair did not run'
sed 's/^  PROBIX_PROBE pv /  PROBIX_BATTERY pv approvals.default.v1\n  PROBIX_PROBE pv /' "$K/ok.log" > "$K/pairuni.log"
check_raw_out "battery-pair-but-universal" 1 "$K" "$K/pairuni.log" 'BATTMIS.*pv .*ran universal battery'
# frozen:<commit> composition and a second universal battery (aademo.default.v1)
KF="$WORK/r2dfrozen"; mkdir -p "$KF/fixtures/approvals"
{ printf '# layer\tid\tkind\tsubject\ttest\tprov\tbattery\n'
  printf 'fork\tfz\tvuln\tA\tT\tx\tfrozen:033ad41\n'
  printf 'fork\taa\tsafe\tB\tT\tx\taademo.default.v1\n'
  printf 'fork\tbadfz\tvuln\tC\tT\tx\tfrozen:nothex\n'
} > "$KF/fixtures/approvals/manifest.tsv"
cat > "$KF/ok.log" <<'EOF'
  PROBIX_PROBE fz p.a DRAINED
  PROBIX_VERDICT fz VULNERABLE
  PROBIX_BATTERY aa aademo.default.v1
  PROBIX_PROBE aa p.b SILENT
  PROBIX_VERDICT aa SAFE
  PROBIX_PROBE badfz p.a DRAINED
  PROBIX_VERDICT badfz VULNERABLE
EOF
check_raw_out "battery-frozen-slice"      1 "$KF" "$KF/ok.log" 'bat:frozen +: TP=1 FP=0 FN=0 TN=0'
check_raw_out "battery-aademo-universal"  1 "$KF" "$KF/ok.log" 'bat:aademo\.default\.v1: TP=0 FP=0 FN=0 TN=1'
check_raw_out "battery-frozen-bad-commit" 1 "$KF" "$KF/ok.log" 'BADBATT.*badfz .*frozen:nothex'
sed 's/^  PROBIX_PROBE fz /  PROBIX_BATTERY fz approvals.default.v1\n  PROBIX_PROBE fz /' "$KF/ok.log" > "$KF/fzuni.log"
check_raw_out "battery-frozen-but-universal" 1 "$KF" "$KF/fzuni.log" 'BATTMIS.*fz .*frozen composition.*universal battery'

# payload-supplied is ASYMMETRIC: a miss obtained even WITH the test hint stays counted
KA="$WORK/r2dasym"; mkdir -p "$KA/fixtures/approvals"
{ printf '# layer\tid\tkind\tsubject\ttest\tprov\tpayload\tknown_gap\n'
  printf 'approvals\tg\tvuln\tA\tT\tx\tgeneric\t\n'
  printf 'approvals\tpk\tvuln\tB\tT\tx\tsupplied-by-test\tdocumented miss\n'
  printf 'approvals\tpt\tvuln\tC\tT\tx\tsupplied-by-test\t\n'
} > "$KA/fixtures/approvals/manifest.tsv"
printf 'PROBIX_VERDICT g VULNERABLE\nPROBIX_VERDICT pk SAFE\nPROBIX_VERDICT pt VULNERABLE\n' > "$KA/a.log"
check_out "payload-known-fn-stays-counted" 0 "$KA" "$KA/a.log" 'overall +: TP=1 FP=0 FN=1 TN=0'
check_out "payload-tp-still-excluded"      0 "$KA" "$KA/a.log" 'payload-supplied: 1 scored  TP=1 FP=0 FN=0 TN=0'
check_out "payload-counted-tag"            0 "$KA" "$KA/a.log" 'KNOWNFN.*pk .*payload supplied by test - COUNTED'
printf 'PROBIX_VERDICT g VULNERABLE\nPROBIX_VERDICT pk SAFE\nPROBIX_VERDICT pt SAFE\n' > "$KA/b.log"
check_out "payload-unmarked-fn-fails-counted" 1 "$KA" "$KA/b.log" 'overall +: TP=1 FP=0 FN=2 TN=0'
KR="$WORK/r2dreplay"; mkdir -p "$KR/fixtures/fork"
{ printf '# layer\tid\tkind\tsubject\ttest\tprov\tevidence\tknown_gap\tpayload\n'
  printf 'fork\teera\tvuln\tA\tT\tx\tfork-real\t\tgeneric\n'
  printf 'fork\tqnt\tvuln\tB\tT\tx\tfork-real\tbattery cannot route through the pool\tsupplied-by-test\n'
  printf 'fork\ts1\tsafe\tC\tT\tx\tfork-real\t\tgeneric\n'
  printf 'fork\ts2\tsafe\tD\tT\tx\tfork-real\t\tsupplied-by-test\n'
} > "$KR/fixtures/fork/manifest.tsv"
printf 'PROBIX_VERDICT eera VULNERABLE\nPROBIX_VERDICT qnt SAFE\nPROBIX_VERDICT s1 SAFE\nPROBIX_VERDICT s2 SAFE\n' > "$KR/r.log"
check_out "replay-counts-all-primaries" 0 "$KR" "$KR/r.log" 'overall +: caught 1 / missed 1 \(known gap 1\) / safe silent 2 / FP 0' --replay
out="$(bash "$GATE" --root "$KR" --raw "$(withtrace "$KR/r.log")" --replay 2>&1)"
if printf '%s\n' "$out" | grep -q 'payload-supplied:'; then echo "  FAIL replay-no-payload-exclusion"; fail=$((fail+1))
else echo "  ok   replay-no-payload-exclusion"; pass=$((pass+1)); fi

KB="$WORK/r2dbad"; mkdir -p "$KB/fixtures/approvals"
{ printf '# layer\tid\tkind\tsubject\ttest\tprov\tpayload\n'; printf 'approvals\tx\tcontrol\tA\tT\tx\t\n'; printf 'approvals\ty\tvuln\tA\tT\tx\tmaybe\n'; } > "$KB/fixtures/approvals/manifest.tsv"
printf 'PROBIX_VERDICT x SAFE\nPROBIX_VERDICT y VULNERABLE\n' > "$KB/b.log"
check_out "control-needs-direction"   1 "$KB" "$KB/b.log" 'BADKIND.*x .*kind=control'
check_out "payload-bad-value"         1 "$KB" "$KB/b.log" 'BADPAY.*y .*payload=maybe'
JK="$WORK/r2d.json"; bash "$GATE" --root "$K" --raw "$K/ok.log" --json "$JK" >/dev/null 2>&1; rc=$?
J_SAVE="$J"; J="$JK"
json_check "json-control-excluded" '(.subjects[]|select(.id=="gatedctl")) as $c | $c.counted==false and $c.excluded=="control" and .result.controls=={"total":1,"as_expected":1}'
json_check "json-payload-excluded" '(.subjects[]|select(.id=="tp")) as $t | $t.excluded=="payload-supplied" and $t.payload=="supplied-by-test" and .result.payload_supplied.tp==1'
json_check "json-battery-metrics"  '.metrics.battery.pair.tp==1 and .metrics.battery["default.v1"].tp==1 and (.subjects[]|select(.id=="pv")|.battery_declared)=="pair:p.pair"'
json_check "json-overall-excludes" '.metrics.overall.tp==2 and .metrics.overall.tn==1'
J="$J_SAVE"

# 17-21. Toolchain pinning: the solc check must refuse BEFORE forge/docker ever start
# (exit 2), with nothing executed. None of these cases runs the candidate binary.
solc_case() {  # $1=name $2=ERE expected in stderr ; rest = gate args (solc env cleared)
  local name="$1" pat="$2"; shift 2
  local out rc
  out="$(env -u PROBIX_SOLC -u SOLC_BIN bash "$GATE" --root "$SP" "$@" 2>&1 >/dev/null)"; rc=$?
  if [ "$rc" = 2 ] && printf '%s\n' "$out" | grep -qE -- "$pat"; then
    echo "  ok   $name (rc=2)"; pass=$((pass+1))
  else
    echo "  FAIL $name (rc=$rc want 2; /$pat/ not matched)"; fail=$((fail+1))
  fi
}
T="$WORK/toolchain"; mkdir -p "$T"
printf '#!/usr/bin/env python3\nprint("not a compiler")\n' > "$T/solc-wrapper"; chmod +x "$T/solc-wrapper"
ln -s "$T/solc-wrapper" "$T/solc-link"
cp "$(type -P true)" "$T/solc-wrong-elf"   # a genuine ELF, but not the pinned release
solc_case "solc-missing-refuses"        'no pinned solc'        --check-solc
solc_case "solc-missing-docker-refuses" 'no pinned solc'        --docker
solc_case "solc-not-elf-refuses"        'NOT an ELF'            --check-solc --solc "$T/solc-wrapper"
solc_case "solc-symlink-to-shim-refuses" 'NOT an ELF'           --check-solc --solc "$T/solc-link"
solc_case "solc-wrong-sha-refuses"      'sha256 mismatch'       --docker --solc "$T/solc-wrong-elf"

# 22. (optional) positive: if a pinned solc is supplied in the environment, it must verify.
if [ -n "${PROBIX_SOLC:-${SOLC_BIN:-}}" ]; then
  if bash "$GATE" --root "$SP" --check-solc >/dev/null 2>&1; then
    echo "  ok   solc-pinned-verifies (rc=0)"; pass=$((pass+1))
  else echo "  FAIL solc-pinned-verifies"; fail=$((fail+1)); fi
fi

echo
echo "gate selftest: $pass passed, $fail failed"
[ "$fail" = 0 ]
