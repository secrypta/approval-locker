#!/usr/bin/env bash
#
# gate/report-selftest.sh - deterministic self-test for gate/report.sh and gate/price-hook.sh.
# No Docker, no forge, no network: feeds a FIXED sample of the frozen PROBIX_* scan stream (three
# real-shaped targets + an ERROR + a SKIP) into the report builder and asserts the JSON schema,
# the finding fields, the summary counts, and the price-hook's exact decimal->1e8 conversion.
# Run: bash gate/report-selftest.sh
#
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPORT="$HERE/report.sh"
PRICE="$HERE/price-hook.sh"
WORK="$(mktemp -d)"; trap 'rm -rf "$WORK"' EXIT
pass=0; fail=0
ok()   { echo "  ok   $1"; pass=$((pass+1)); }
bad()  { echo "  FAIL $1"; fail=$((fail+1)); }
chk()  { if [ "$2" = "$3" ]; then ok "$1 ($2)"; else bad "$1 (got '$2', want '$3')"; fi; }
# valid <label> <json-file>: asserts the file parses as JSON. Defined here (not later) so every
# section can call it - bash binds a function when its definition RUNS, so a call above the
# definition would hit `command not found` and silently skip the check.
valid() { if jq empty "$2" 2>/dev/null; then ok "$1 (valid JSON)"; else bad "$1 (INVALID JSON)"; fi; }

# --- fixed sample scan stream (exactly the line shapes AddressModeScan.t.sol emits) ------------
SAMPLE="$WORK/scan.log"
cat > "$SAMPLE" <<'EOF'
PROBIX_TRIAGE address-mode 0x1FCdb04d0C5364FBd92C73cA8AF9BAA72c269107 known-malicious impl=0x0000000000000000000000000000000000000000000000000000000000000000
PROBIX_CONTEXT address-mode kind=erc20: ERC-20 standing-allowance abuse: a spender with a live allowance calls transferFrom.
PROBIX_CONTEXT address-mode spender=0x1FCdb04d0C5364FBd92C73cA8AF9BAA72c269107: BadgerDAO Exploiter (Dec 2021 front-end approval phishing, ~$120M total; ~900 byvWBTC from this single victim).
PROBIX_AT_RISK address-mode kind=erc20 token=0x2260FAC5E5542a773Aa44fBCfeDf7C193bc2C599 amount=90000000000 usd1e8=5400000000000000
PROBIX_ENV address-mode-erc20 1 18476512
PROBIX_PROBE address-mode-erc20 live-allowance-pull DRAINED
PROBIX_VERDICT address-mode-erc20 VULNERABLE
PROBIX_TRIAGE address-mode 0x1E0049783F008A0085193E00003D00cd54003c71 legitimate impl=0x0000000000000000000000000000000000000000000000000000000000000000
PROBIX_CONTEXT address-mode kind=nft: ERC-721 setApprovalForAll abuse: a blanket operator moves any token via transferFrom.
PROBIX_AT_RISK address-mode kind=nft token=0xBC4CA0EdA7647A8aB7C2061c2E118A18a936f13D amount=4
PROBIX_ENV address-mode-nft 1 18476512
PROBIX_PROBE address-mode-nft live-operator-drain SILENT
PROBIX_VERDICT address-mode-nft SAFE
PROBIX_TRIAGE address-mode 0x000000000000000000000000000000000000dEaD unknown-exposure impl=0x000000000000000000000000abababababababababababababababababababab
PROBIX_AT_RISK address-mode kind=permit2 token=0x6B175474E89094C44Da98b954EedeAC495271d0F amount=1000000000000000000000
PROBIX_ENV address-mode-permit2 1 18476512
PROBIX_PROBE address-mode-permit2 live-permit2-allowance DRAINED
PROBIX_VERDICT address-mode-permit2 VULNERABLE
PROBIX_SKIP address-mode: set PROBIX_SCAN_* and run `make scan`
EOF
# (A mutable-risk/ERROR finding: proxy spender, probe reverted.)
cat >> "$SAMPLE" <<'EOF'
PROBIX_TRIAGE address-mode 0x00000000000000000000000000000000DeaDBeef mutable-risk impl=0x000000000000000000000000cccccccccccccccccccccccccccccccccccccccc
PROBIX_AT_RISK address-mode kind=erc20 token=0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48 amount=0
PROBIX_ENV address-mode-erc20 1 18476512
PROBIX_PROBE address-mode-erc20 live-allowance-pull ERROR
PROBIX_VERDICT address-mode-erc20 ERROR live-allowance-pull
EOF

GEN="2026-12-09T00:00:00Z"
J="$WORK/report.json"
bash "$REPORT" --address 0x1111111111111111111111111111111111111111 --json "$J" --generated "$GEN" "$SAMPLE" >/dev/null 2>&1

# --- 1. valid JSON ---
if jq empty "$J" 2>/dev/null; then ok "JSON parses"; else bad "JSON parses"; fi

# --- 2. top-level ---
chk "tool"      "$(jq -r '.tool' "$J")"       "approval.locker"
chk "address"   "$(jq -r '.address' "$J")"    "0x1111111111111111111111111111111111111111"
chk "chain"     "$(jq -r '.chain' "$J")"      "mainnet"
chk "block"     "$(jq -r '.block' "$J")"      "18476512"
chk "generated" "$(jq -r '.generated' "$J")"  "$GEN"

# --- 3. finding count + summary (4 verdicts; SKIP yields none) ---
chk "findings count"      "$(jq '.findings|length' "$J")"           "4"
chk "summary.total"       "$(jq '.summary.total' "$J")"             "4"
chk "summary.vulnerable"  "$(jq '.summary.vulnerable' "$J")"        "2"
chk "summary.known_mal"   "$(jq '.summary.known_malicious' "$J")"   "1"
chk "summary.mutable"     "$(jq '.summary.mutable_risk' "$J")"      "1"

# Findings are now severity-ranked, so assert by a stable key (triage is unique per sample finding)
# rather than by array position - the order itself is checked separately in section 4b.
f() { jq -r "(.findings[]|select(.triage==\"$1\"))|$2" "$J"; }

# --- 4. the known-malicious erc20: VULNERABLE with usd + grounded incident ref ---
chk "f0.kind"       "$(f known-malicious .kind)"              "erc20"
chk "f0.verdict"    "$(f known-malicious .verdict)"          "VULNERABLE"
chk "f0.triage"     "$(f known-malicious .triage)"           "known-malicious"
chk "f0.token"      "$(f known-malicious .token)"            "0x2260FAC5E5542a773Aa44fBCfeDf7C193bc2C599"
chk "f0.spender"    "$(f known-malicious .spender)"          "0x1FCdb04d0C5364FBd92C73cA8AF9BAA72c269107"
chk "f0.base_units" "$(f known-malicious .at_risk.base_units)" "90000000000"
chk "f0.usd1e8"     "$(f known-malicious .at_risk.usd1e8)"   "5400000000000000"
chk "f0.inc.class"  "$(f known-malicious .incident.class)"   "erc20-allowance"
if jq -e '(.findings[]|select(.triage=="known-malicious")).incident.ref | startswith("BadgerDAO Exploiter")' "$J" >/dev/null; then
  ok "f0.incident.ref grounded"; else bad "f0.incident.ref grounded"; fi
chk "f0.tokenid"    "$(f known-malicious .tokenid)"          "null"

# --- 4b. severity ranking: order is VULNERABLE > UNKNOWN > ERROR > SAFE, usd desc within tier,
#         and each finding carries a 1-based rank. Sample has no UNKNOWN, so expect V,V,ERROR,SAFE.
chk "rank order"    "$(jq -rc '[.findings[].verdict]' "$J")" '["VULNERABLE","VULNERABLE","ERROR","SAFE"]'
chk "rank field 1..n" "$(jq -rc '[.findings[].rank]' "$J")" '[1,2,3,4]'
# within the VULNERABLE tier, the priced finding (known-malicious, usd set) outranks the unpriced one
chk "rank1 triage"  "$(jq -r '.findings[0].triage' "$J")"   "known-malicious"
chk "rank2 triage"  "$(jq -r '.findings[1].triage' "$J")"   "unknown-exposure"

# --- 5. the legitimate nft: SAFE, no usd, ref null ---
chk "f1.kind"     "$(f legitimate .kind)"             "nft"
chk "f1.verdict"  "$(f legitimate .verdict)"         "SAFE"
chk "f1.triage"   "$(f legitimate .triage)"          "legitimate"
chk "f1.inc.cls"  "$(f legitimate .incident.class)"  "nft-operator"
chk "f1.usd1e8"   "$(f legitimate .at_risk.usd1e8)"  "null"
chk "f1.ref"      "$(f legitimate .incident.ref)"    "null"

# --- 6. the permit2 unknown-exposure finding ---
chk "f2.kind"     "$(f unknown-exposure .kind)"             "permit2"
chk "f2.triage"   "$(f unknown-exposure .triage)"          "unknown-exposure"
chk "f2.inc.cls"  "$(f unknown-exposure .incident.class)"  "permit2-signature"

# --- 7. the ERROR verdict is preserved, mutable-risk, base_units 0 ---
chk "f3.verdict"  "$(f mutable-risk .verdict)"         "ERROR"
chk "f3.triage"   "$(f mutable-risk .triage)"          "mutable-risk"
chk "f3.base"     "$(f mutable-risk .at_risk.base_units)" "0"

# --- 8. decimals default null; filled when supplied ---
chk "decimals default null" "$(f known-malicious .at_risk.decimals)" "null"
J2="$WORK/report-dec.json"
bash "$REPORT" --decimals 8 --generated "$GEN" --json "$J2" "$SAMPLE" >/dev/null 2>&1
chk "decimals supplied"     "$(jq -r '(.findings[]|select(.triage=="known-malicious")).at_risk.decimals' "$J2")" "8"

# --- 8b. USD aggregation (B2): exact big-int total, honest priced/unpriced split ---
chk "usd total (sample)"    "$(jq -r '.summary.at_risk_usd1e8_total' "$J")"    "5400000000000000"
chk "usd priced count"      "$(jq -r '.summary.at_risk_usd1e8_priced' "$J")"   "1"
chk "usd unpriced count"    "$(jq -r '.summary.at_risk_usd1e8_unpriced' "$J")" "3"
# exact sum beyond 2^53 (double would round): 9e15 + 9e15 = 18e15, kept as a string
JU="$WORK/usd.json"
printf 'PROBIX_AT_RISK address-mode kind=erc20 token=0xA amount=1 usd1e8=9000000000000000\nPROBIX_VERDICT a VULNERABLE\nPROBIX_AT_RISK address-mode kind=erc20 token=0xB amount=1 usd1e8=9000000000000000\nPROBIX_VERDICT b VULNERABLE\n' \
  | bash "$REPORT" --generated "$GEN" --json "$JU" >/dev/null 2>&1
chk "usd bigint exact"      "$(jq -r '.summary.at_risk_usd1e8_total' "$JU")"   "18000000000000000"
# no price supplied anywhere -> total is null (honest), not 0
JN="$WORK/noprice.json"
printf 'PROBIX_VERDICT a SAFE\n' | bash "$REPORT" --generated "$GEN" --json "$JN" >/dev/null 2>&1
chk "usd null when unpriced" "$(jq -r '.summary.at_risk_usd1e8_total' "$JN")"  "null"
chk "usd priced 0"           "$(jq -r '.summary.at_risk_usd1e8_priced' "$JN")" "0"

# --- 8c. by_spender grouping (B6): roll-up per drainer, exact subtotal, no finding duplication ---
chk "by_spender count"      "$(jq -r '.by_spender|length' "$J")" "4"   # 4 distinct spenders in sample
chk "by_spender ordered"    "$(jq -rc '[.by_spender[].worst_rank]' "$J")" '[1,2,3,4]'
chk "drainer subtotal"      "$(jq -r '(.by_spender[]|select(.spender=="0x1FCdb04d0C5364FBd92C73cA8AF9BAA72c269107")).at_risk_usd1e8' "$J")" "5400000000000000"
chk "unpriced spender null" "$(jq -r '(.by_spender[]|select(.priced==0))|.at_risk_usd1e8' "$J" | head -1)" "null"
# one drainer across two priced tokens: exact big-int aggregate, findings NOT duplicated
JS="$WORK/spender.json"
printf 'PROBIX_TRIAGE address-mode 0xDRAIN known-malicious impl=0x0\nPROBIX_AT_RISK address-mode kind=erc20 token=0xAA amount=1 usd1e8=3000000000000000\nPROBIX_VERDICT a VULNERABLE\nPROBIX_TRIAGE address-mode 0xDRAIN known-malicious impl=0x0\nPROBIX_AT_RISK address-mode kind=erc20 token=0xBB amount=1 usd1e8=4000000000000000\nPROBIX_VERDICT b VULNERABLE\n' \
  | bash "$REPORT" --generated "$GEN" --json "$JS" >/dev/null 2>&1
chk "drainer agg exact"     "$(jq -r '.by_spender[0].at_risk_usd1e8' "$JS")" "7000000000000000"
chk "drainer tokens"        "$(jq -r '.by_spender[0].tokens' "$JS")" "2"
chk "by_spender rollup only" "$(jq -r '"\(.findings|length) \(.by_spender|length)"' "$JS")" "2 1"

# --- 8d. --fail-on CI exit policy (B8): report always written, exit code gates. ---
rc() { bash "$REPORT" --generated "$GEN" --format json "$@" >/dev/null 2>&1; echo $?; }
chk "fail-on default rc0"    "$(rc "$SAMPLE")"                       "0"   # SAMPLE has VULN but no flag
chk "fail-on vulnerable rc3" "$(rc --fail-on vulnerable "$SAMPLE")"  "3"
chk "fail-on any rc3"        "$(rc --fail-on any "$SAMPLE")"         "3"   # ERROR present -> non-SAFE
AONLY="$WORK/allsafe.log"; printf 'PROBIX_VERDICT a SAFE\nPROBIX_VERDICT b SAFE\n' > "$AONLY"
chk "fail-on vulnerable rc0 (clean)" "$(rc --fail-on vulnerable "$AONLY")" "0"
chk "fail-on any rc0 (clean)"        "$(rc --fail-on any "$AONLY")"        "0"
VONLY="$WORK/vonly.log"; printf 'PROBIX_VERDICT a VULNERABLE\n' > "$VONLY"
chk "fail-on unknown rc0 (no unknown)" "$(rc --fail-on unknown "$VONLY")"  "0"
chk "fail-on bad value rc2"  "$(rc --fail-on bogus "$AONLY")"       "2"
# the report is still emitted alongside a tripped exit (CI gets the artifact AND the gate)
JF="$WORK/failon.json"
bash "$REPORT" --generated "$GEN" --format json --fail-on any --json "$JF" "$SAMPLE" >/dev/null 2>&1 || true
if jq empty "$JF" 2>/dev/null; then ok "fail-on still emits report (valid JSON)"; else bad "fail-on still emits report"; fi

# --- 8e. markdown format (B3): a row per finding (incl. unpriced ones), escaped cells. ---
MD="$WORK/sample.md"
bash "$REPORT" --generated "$GEN" --format md "$SAMPLE" > "$MD" 2>/dev/null
chk "md has table header"   "$(grep -c '^| # | verdict' "$MD")" "1"
# one data row per finding (4 in SAMPLE) - the regression that dropped unpriced rows must stay fixed
chk "md data rows == 4"     "$(grep -cE '^\| [0-9]+ \|' "$MD")" "4"
# a '|' inside an incident string is escaped so it cannot break the table
MDP="$WORK/pipe.md"
printf 'PROBIX_TRIAGE address-mode 0xS known-malicious impl=0x0\nPROBIX_CONTEXT address-mode spender=0xS: danger | pipe\nPROBIX_VERDICT a VULNERABLE\n' \
  | bash "$REPORT" --generated "$GEN" --format md > "$MDP" 2>/dev/null
if grep -qF 'danger \| pipe' "$MDP"; then ok "md escapes pipe in incident"; else bad "md escapes pipe in incident"; fi
# empty stream -> a readable note, still valid markdown (no broken table)
MDE="$WORK/empty.md"
printf '' | bash "$REPORT" --generated "$GEN" --format md > "$MDE" 2>/dev/null
if grep -qF 'No findings' "$MDE"; then ok "md empty note"; else bad "md empty note"; fi

# --- 8f. csv format (B9): fixed header, one row per finding, RFC-4180 escaping. ---
CSV="$WORK/sample.csv"
bash "$REPORT" --generated "$GEN" --format csv "$SAMPLE" > "$CSV" 2>/dev/null
chk "csv header"       "$(head -1 "$CSV")" '"rank","verdict","triage","kind","token","spender","tokenid","base_units","usd1e8","incident_class","incident_ref"'
chk "csv row count"    "$(tail -n +2 "$CSV" | grep -c .)" "4"
# a comma + a double-quote inside an incident string: field quoted, inner quotes doubled
CSVE="$WORK/esc.csv"
printf 'PROBIX_TRIAGE address-mode 0xS known-malicious impl=0x0\nPROBIX_CONTEXT address-mode spender=0xS: a, "b" c\nPROBIX_VERDICT a VULNERABLE\n' \
  | bash "$REPORT" --generated "$GEN" --format csv > "$CSVE" 2>/dev/null
if grep -qF '"a, ""b"" c"' "$CSVE"; then ok "csv rfc4180 escaping"; else bad "csv rfc4180 escaping"; fi
# null fields render as empty (adjacent commas), not the string "null"
if grep -q 'null' "$CSVE"; then bad "csv null leaked as text"; else ok "csv null fields empty"; fi

# --- 9. empty input -> empty findings, valid JSON, summary zeros ---
J3="$WORK/empty.json"
printf '' | bash "$REPORT" --generated "$GEN" --json "$J3" >/dev/null 2>&1
if jq empty "$J3" 2>/dev/null; then ok "empty input valid JSON"; else bad "empty input valid JSON"; fi
chk "empty total"   "$(jq '.summary.total' "$J3")"  "0"
chk "empty address" "$(jq -r '.address' "$J3")"     "null"

# --- 10. price-hook exact decimal -> 1e8 (no float drift) ---
eval "$(bash "$PRICE" --price-usd 2345.67 --decimals 18)"
chk "price 2345.67 -> 1e8"  "${PROBIX_PRICE_USD_1E8:-}" "234567000000"
chk "price decimals"        "${PROBIX_TOKEN_DECIMALS:-}" "18"
eval "$(bash "$PRICE" --price-usd 0.5 --decimals 6)"
chk "price 0.5 -> 1e8"      "${PROBIX_PRICE_USD_1E8:-}" "50000000"
eval "$(bash "$PRICE" --price-usd 1 --decimals 18)"
chk "price 1 -> 1e8"        "${PROBIX_PRICE_USD_1E8:-}" "100000000"
eval "$(bash "$PRICE" --price-usd 0.000123 --decimals 18)"
chk "price 0.000123 -> 1e8" "${PROBIX_PRICE_USD_1E8:-}" "12300"
# over-long fractional is truncated to 8 dp (deterministic, documented)
eval "$(bash "$PRICE" --price-usd 1.123456789 --decimals 18)"
chk "price 8dp truncation"  "${PROBIX_PRICE_USD_1E8:-}" "112345678"

# --- 10b. price-hook robustness (B7): offline source, null path, guards, determinism ---
# idempotent / deterministic: same inputs -> byte-identical output, every time
o1="$(bash "$PRICE" --price-usd 2345.67 --decimals 18)"; o2="$(bash "$PRICE" --price-usd 2345.67 --decimals 18)"
chk "price deterministic"   "$([ "$o1" = "$o2" ] && echo same)" "same"
chk "decimals 0 safe"       "$(bash "$PRICE" --price-usd 1.5 --decimals 0 | sed -n 's/^PROBIX_PRICE_USD_1E8=//p')" "150000000"
# deterministic offline source (committed-fixture lookup), case-insensitive on the address
PF="$WORK/prices.tsv"; printf '# token\tprice_usd\n0xAAAA\t100.25\n0xBBBB\t0\n' > "$PF"
eval "$(bash "$PRICE" --prices-file "$PF" --token 0xaaaa --decimals 6)"
chk "prices-file lookup"    "${PROBIX_PRICE_USD_1E8:-}" "10025000000"
chk "prices-file price 0"   "$(bash "$PRICE" --prices-file "$PF" --token 0xBBBB --decimals 18 | sed -n 's/^PROBIX_PRICE_USD_1E8=//p')" "0"
# a miss: default is a hard error (rc1); --null-if-missing is the honest null path (rc0, no stdout)
prc() { bash "$PRICE" "$@" >/dev/null 2>&1; echo $?; }
chk "prices-file miss rc1"  "$(prc --prices-file "$PF" --token 0xZZZZ --decimals 18)" "1"
missout="$(bash "$PRICE" --prices-file "$PF" --token 0xZZZZ --decimals 18 --null-if-missing 2>/dev/null)"
chk "null-if-missing rc0"   "$(prc --prices-file "$PF" --token 0xZZZZ --decimals 18 --null-if-missing)" "0"
chk "null-if-missing empty" "$missout" ""
# guards: never crash, clear usage errors (rc2)
chk "negative price rc2"    "$(prc --price-usd -5 --decimals 18)"   "2"
chk "huge price rc2"        "$(prc --price-usd 1000000000000000 --decimals 18)" "2"
chk "non-numeric price rc2" "$(prc --price-usd abc --decimals 18)"  "2"
chk "no source rc2"         "$(prc --decimals 18)"                  "2"
chk "missing-token rc2"     "$(prc --live --api-url 'https://x/{TOKEN}' --jq .p --decimals 18)" "2"

# --- 10c. diff mode (B4): new / closed / changed approvals between two reports ---
DOLD="$WORK/d-old.json"; DNEW="$WORK/d-new.json"; DOUT="$WORK/d-out.json"
# OLD: A(0xX/0xT VULNERABLE), B(0xY/0xU SAFE)
printf 'PROBIX_TRIAGE address-mode 0xX known-malicious impl=0x0\nPROBIX_AT_RISK address-mode kind=erc20 token=0xT amount=100\nPROBIX_VERDICT a VULNERABLE\nPROBIX_TRIAGE address-mode 0xY legitimate impl=0x0\nPROBIX_AT_RISK address-mode kind=nft token=0xU amount=1\nPROBIX_VERDICT b SAFE\n' \
  | bash "$REPORT" --generated "$GEN" --json "$DOLD" >/dev/null 2>&1
# NEW: A changed VULNERABLE->SAFE, C(0xZ/0xW) new, B removed (closed)
printf 'PROBIX_TRIAGE address-mode 0xX known-malicious impl=0x0\nPROBIX_AT_RISK address-mode kind=erc20 token=0xT amount=100\nPROBIX_VERDICT a SAFE\nPROBIX_TRIAGE address-mode 0xZ unknown-exposure impl=0x0\nPROBIX_AT_RISK address-mode kind=erc20 token=0xW amount=50\nPROBIX_VERDICT c VULNERABLE\n' \
  | bash "$REPORT" --generated "$GEN" --json "$DNEW" >/dev/null 2>&1
bash "$REPORT" --generated "$GEN" --diff "$DOLD" "$DNEW" --json "$DOUT" >/dev/null 2>&1
valid "diff valid JSON" "$DOUT"
chk "diff mode tag"      "$(jq -r '.mode' "$DOUT")" "diff"
chk "diff new count"     "$(jq -r '.delta.summary.new' "$DOUT")" "1"
chk "diff closed count"  "$(jq -r '.delta.summary.closed' "$DOUT")" "1"
chk "diff changed count" "$(jq -r '.delta.summary.changed' "$DOUT")" "1"
chk "diff new spender"   "$(jq -r '.delta.new[0].spender' "$DOUT")" "0xZ"
chk "diff closed spender" "$(jq -r '.delta.closed[0].spender' "$DOUT")" "0xY"
chk "diff changed from/to" "$(jq -r '.delta.changed[0] | "\(.from.verdict)->\(.to.verdict)"' "$DOUT")" "VULNERABLE->SAFE"
# identical reports -> all-zero delta, deterministic
bash "$REPORT" --generated "$GEN" --diff "$DOLD" "$DOLD" --json "$WORK/d-same.json" >/dev/null 2>&1
chk "diff identical new=0"    "$(jq -r '.delta.summary.new' "$WORK/d-same.json")" "0"
chk "diff identical closed=0" "$(jq -r '.delta.summary.closed' "$WORK/d-same.json")" "0"
chk "diff identical changed=0" "$(jq -r '.delta.summary.changed' "$WORK/d-same.json")" "0"
chk "diff OLD missing rc2"   "$(bash "$REPORT" --diff "$WORK/nope.json" "$DNEW" >/dev/null 2>&1; echo $?)" "2"

# --- 11. ROBUSTNESS / property tests: a malformed or hostile stream must never panic and must ---
#         always yield valid JSON. Each case asserts both (jq empty) and the expected shape.
# 11a. CRLF line endings (captured log / Windows editor): the verdict word must not carry a \r,
#      or the summary counts silently miss it. We feed indented CRLF lines (forge -vv shape).
RJ="$WORK/crlf.json"
printf '  PROBIX_TRIAGE address-mode 0xAAA known-malicious impl=0x0\r\n  PROBIX_AT_RISK address-mode kind=erc20 token=0xBBB amount=5\r\n  PROBIX_ENV x 1 777\r\n  PROBIX_VERDICT x VULNERABLE\r\n' \
  | bash "$REPORT" --generated "$GEN" --json "$RJ" >/dev/null 2>&1
valid "crlf stream" "$RJ"
chk "crlf verdict counted"   "$(jq -r '.summary.vulnerable' "$RJ")" "1"
chk "crlf verdict clean"     "$(jq -r '.findings[0].verdict' "$RJ")" "VULNERABLE"
chk "crlf block numeric"     "$(jq -r '.block' "$RJ")" "777"

# 11b. forge -vv indentation + non-PROBIX noise lines: indentation absorbed, noise ignored.
RJ="$WORK/indent.json"
printf 'Compiler run successful!\n[PASS] t() (gas: 1)\nLogs:\n  PROBIX_TRIAGE address-mode 0xAAA legitimate impl=0x0\n  PROBIX_ENV x 1 42\n  PROBIX_VERDICT x SAFE\nSuite result: ok. 1 passed\n' \
  | bash "$REPORT" --generated "$GEN" --json "$RJ" >/dev/null 2>&1
valid "indented+noise stream" "$RJ"
chk "indent finding parsed"  "$(jq -r '.findings[0].verdict' "$RJ")" "SAFE"
chk "indent total==1"        "$(jq -r '.summary.total' "$RJ")" "1"

# 11c. non-numeric block in PROBIX_ENV: must not crash a downstream tonumber -> block null.
RJ="$WORK/badblock.json"
printf 'PROBIX_ENV x 1 zzGARBAGE\nPROBIX_VERDICT x SAFE\n' \
  | bash "$REPORT" --generated "$GEN" --json "$RJ" >/dev/null 2>&1
valid "non-numeric block" "$RJ"
chk "bad block -> null"      "$(jq -r '.block' "$RJ")" "null"
chk "bad block total==1"     "$(jq -r '.summary.total' "$RJ")" "1"

# 11d. pure garbage stream (no PROBIX_VERDICT at all): valid JSON, zero findings, no panic.
RJ="$WORK/garbage.json"
printf 'hello world\nrandom junk 123\nPROBIX_nonsense tag\n== some runner banner ==\n' \
  | bash "$REPORT" --generated "$GEN" --json "$RJ" >/dev/null 2>&1
valid "pure garbage" "$RJ"
chk "garbage total==0"      "$(jq -r '.summary.total' "$RJ")" "0"

# 11e. duplicate id across two findings: both are kept (id is not a dedup key).
RJ="$WORK/dup.json"
printf 'PROBIX_VERDICT dup SAFE\nPROBIX_VERDICT dup VULNERABLE\n' \
  | bash "$REPORT" --generated "$GEN" --json "$RJ" >/dev/null 2>&1
valid "duplicate id" "$RJ"
chk "dup kept both"         "$(jq -r '.summary.total' "$RJ")" "2"
chk "dup ids equal"         "$(jq -r '[.findings[].id]|unique|length' "$RJ")" "1"

# 11f. verdict with NO companion lines (no triage/context/at-risk): a finding with null fields.
RJ="$WORK/bare.json"
printf 'PROBIX_VERDICT lonely SAFE\n' | bash "$REPORT" --generated "$GEN" --json "$RJ" >/dev/null 2>&1
valid "bare verdict" "$RJ"
chk "bare total==1"         "$(jq -r '.summary.total' "$RJ")" "1"
chk "bare kind null"        "$(jq -r '.findings[0].kind' "$RJ")" "null"
chk "bare triage null"      "$(jq -r '.findings[0].triage' "$RJ")" "null"
chk "bare base_units null"  "$(jq -r '.findings[0].at_risk.base_units' "$RJ")" "null"

# 11g. malformed lone PROBIX_VERDICT (no id/verdict words, NF<3): dropped, not an empty finding.
RJ="$WORK/malformed.json"
printf 'PROBIX_VERDICT\nPROBIX_ENV x 1 1\n' | bash "$REPORT" --generated "$GEN" --json "$RJ" >/dev/null 2>&1
valid "malformed verdict" "$RJ"
chk "malformed dropped"     "$(jq -r '.summary.total' "$RJ")" "0"

# 11h. missing AT_RISK line: finding still emitted, base_units null (no at-risk to report).
RJ="$WORK/noatrisk.json"
printf 'PROBIX_TRIAGE address-mode 0xAAA mutable-risk impl=0x0\nPROBIX_VERDICT x VULNERABLE\n' \
  | bash "$REPORT" --generated "$GEN" --json "$RJ" >/dev/null 2>&1
valid "missing at-risk" "$RJ"
chk "no-atrisk base null"   "$(jq -r '.findings[0].at_risk.base_units' "$RJ")" "null"
chk "no-atrisk triage kept" "$(jq -r '.findings[0].triage' "$RJ")" "mutable-risk"

# 11i. non-numeric amount/usd1e8 are sanitized away (not shipped as a bogus number-as-string).
RJ="$WORK/badnum.json"
printf 'PROBIX_AT_RISK address-mode kind=erc20 token=0xBBB amount=NaN usd1e8=oops\nPROBIX_VERDICT x VULNERABLE\n' \
  | bash "$REPORT" --generated "$GEN" --json "$RJ" >/dev/null 2>&1
valid "non-numeric amount/usd" "$RJ"
chk "bad amount -> null"     "$(jq -r '.findings[0].at_risk.base_units' "$RJ")" "null"
chk "bad usd -> null"        "$(jq -r '.findings[0].at_risk.usd1e8' "$RJ")" "null"

# 11j. full mixed-verdict stream (VULNERABLE/SAFE/ERROR/UNKNOWN) -> every summary bucket counted.
RJ="$WORK/mixed.json"
printf '%s\n' \
  'PROBIX_TRIAGE address-mode 0x1 known-malicious impl=0x0' 'PROBIX_VERDICT a VULNERABLE' \
  'PROBIX_TRIAGE address-mode 0x2 legitimate impl=0x0'      'PROBIX_VERDICT b SAFE' \
  'PROBIX_TRIAGE address-mode 0x3 mutable-risk impl=0x0'    'PROBIX_VERDICT c ERROR' \
  'PROBIX_TRIAGE address-mode 0x4 unknown-exposure impl=0x0' 'PROBIX_VERDICT d UNKNOWN' \
  | bash "$REPORT" --generated "$GEN" --json "$RJ" >/dev/null 2>&1
valid "mixed verdicts" "$RJ"
chk "mixed total==4"        "$(jq -r '.summary.total' "$RJ")" "4"
chk "mixed vulnerable==1"   "$(jq -r '.summary.vulnerable' "$RJ")" "1"
chk "mixed known_mal==1"    "$(jq -r '.summary.known_malicious' "$RJ")" "1"
chk "mixed mutable==1"      "$(jq -r '.summary.mutable_risk' "$RJ")" "1"
chk "mixed undetermined==1" "$(jq -r '.summary.undetermined' "$RJ")" "1"

# --- 12. GOLDEN worked-example: regenerate the committed chain and diff byte-for-byte. ----------
#         input.probix -> report.json -> results.sarif must reproduce exactly (determinism proof).
WE="$HERE/../examples/worked-example"
WE_OWNER="0x1111111111111111111111111111111111111111"
WE_GEN="2026-01-01T00:00:00Z"
WE_VER="v2"
WE_SRC="approval-locker/scan-targets.tsv"
if [ -f "$WE/input.probix" ] && [ -f "$WE/report.json" ]; then
  RGEN="$WORK/we-report.json"
  bash "$REPORT" --address "$WE_OWNER" --chain mainnet --generated "$WE_GEN" --version "$WE_VER" \
       --json "$RGEN" "$WE/input.probix" >/dev/null 2>&1
  valid "worked-example report regen" "$RGEN"
  if diff -u "$WE/report.json" "$RGEN" >/dev/null 2>&1; then
    ok "worked-example report.json matches golden"
  else bad "worked-example report.json DRIFTED from golden (regen diff)"; fi
  # markdown golden (B3): regenerate --format md and diff against the committed report.md
  if [ -f "$WE/report.md" ]; then
    RMD="$WORK/we-report.md"
    bash "$REPORT" --address "$WE_OWNER" --chain mainnet --generated "$WE_GEN" --version "$WE_VER" \
         --format md "$WE/input.probix" > "$RMD" 2>/dev/null
    if diff -u "$WE/report.md" "$RMD" >/dev/null 2>&1; then
      ok "worked-example report.md matches golden"
    else bad "worked-example report.md DRIFTED from golden (regen diff)"; fi
  fi
  # csv golden (B9): regenerate --format csv and diff against the committed report.csv
  if [ -f "$WE/report.csv" ]; then
    RCSV="$WORK/we-report.csv"
    bash "$REPORT" --address "$WE_OWNER" --chain mainnet --generated "$WE_GEN" --version "$WE_VER" \
         --format csv "$WE/input.probix" > "$RCSV" 2>/dev/null
    if diff -u "$WE/report.csv" "$RCSV" >/dev/null 2>&1; then
      ok "worked-example report.csv matches golden"
    else bad "worked-example report.csv DRIFTED from golden (regen diff)"; fi
  fi
  # SARIF leg is produced by gate/sarif.sh (SARIF layer); exercise it read-only when present.
  if [ -f "$HERE/sarif.sh" ] && [ -f "$WE/results.sarif" ]; then
    RSAR="$WORK/we-results.sarif"
    bash "$HERE/sarif.sh" --in "$WE/report.json" --out "$RSAR" --version "$WE_VER" --src "$WE_SRC" >/dev/null 2>&1
    valid "worked-example sarif regen" "$RSAR"
    if diff -u "$WE/results.sarif" "$RSAR" >/dev/null 2>&1; then
      ok "worked-example results.sarif matches golden"
    else bad "worked-example results.sarif DRIFTED from golden (regen diff)"; fi
  fi
else
  bad "worked-example artifacts missing (examples/worked-example/)"
fi

# --- 14. PROPERTY tests (B10): determinism, order-independence, scale, unicode/escape. ---
# determinism / idempotence by meaning: the same input yields byte-identical JSON every run.
PD1="$WORK/det1.json"; PD2="$WORK/det2.json"
bash "$REPORT" --generated "$GEN" --json "$PD1" "$SAMPLE" >/dev/null 2>&1
bash "$REPORT" --generated "$GEN" --json "$PD2" "$SAMPLE" >/dev/null 2>&1
if diff -q "$PD1" "$PD2" >/dev/null 2>&1; then ok "property: deterministic (byte-identical repeat)"; else bad "property: non-deterministic output"; fi
# order-independence: permuting the input findings must not change the ranked output order.
ORDA="$WORK/orda.log"; ORDB="$WORK/ordb.log"
A='PROBIX_TRIAGE address-mode 0x1 known-malicious impl=0x0
PROBIX_AT_RISK address-mode kind=erc20 token=0xA amount=300 usd1e8=300
PROBIX_VERDICT x1 VULNERABLE'
B='PROBIX_TRIAGE address-mode 0x2 legitimate impl=0x0
PROBIX_VERDICT x2 SAFE'
C='PROBIX_TRIAGE address-mode 0x3 unknown-exposure impl=0x0
PROBIX_VERDICT x3 UNKNOWN'
printf '%s\n%s\n%s\n' "$A" "$B" "$C" > "$ORDA"
printf '%s\n%s\n%s\n' "$C" "$B" "$A" > "$ORDB"
oa="$(bash "$REPORT" --generated "$GEN" --format json "$ORDA" 2>/dev/null | jq -c '[.findings[].id]')"
ob="$(bash "$REPORT" --generated "$GEN" --format json "$ORDB" 2>/dev/null | jq -c '[.findings[].id]')"
chk "property: order-independent" "$oa" "$ob"
chk "property: ranked order value" "$oa" '["x1","x3","x2"]'   # VULNERABLE, UNKNOWN, SAFE
# scale: a large N still builds valid JSON with the right count and no crash.
BIG="$WORK/big.log"; : > "$BIG"
for i in $(seq 1 500); do printf 'PROBIX_AT_RISK address-mode kind=erc20 token=0x%03d amount=%d\nPROBIX_VERDICT id%03d VULNERABLE\n' "$i" "$i" "$i"; done >> "$BIG"
BJ="$WORK/big.json"; bash "$REPORT" --generated "$GEN" --json "$BJ" "$BIG" >/dev/null 2>&1
valid "property: large-N valid JSON" "$BJ"
chk "property: large-N total"    "$(jq '.summary.total' "$BJ")" "500"
chk "property: large-N ranks"    "$(jq -r '[.findings[].rank] | "\(min),\(max)"' "$BJ")" "1,500"
# unicode + escape in an incident string: output stays valid JSON and the value round-trips.
UJ="$WORK/uni.json"
printf 'PROBIX_TRIAGE address-mode 0xS known-malicious impl=0x0\nPROBIX_CONTEXT address-mode spender=0xS: caf\xc3\xa9 \xe4\xb8\xad "q" back\\slash\nPROBIX_VERDICT a VULNERABLE\n' \
  | bash "$REPORT" --generated "$GEN" --json "$UJ" >/dev/null 2>&1
valid "property: unicode valid JSON" "$UJ"
if jq -e '(.findings[0].incident.ref) | contains("café") and contains("\"q\"") and contains("back\\slash")' "$UJ" >/dev/null 2>&1; then
  ok "property: unicode/escape round-trip"; else bad "property: unicode/escape round-trip"; fi

# --- 13. JSON-schema conformance (B5): validate the golden report; loud-SKIP without the lib. ---
SCHEMA="$HERE/vendor/report-schema/report.schema.json"
VALIDATE="$HERE/vendor/report-schema/validate.py"
# Which python runs the validator: default python3, or REPORT_VALIDATE_PYTHON (e.g. a venv that has
# jsonschema) so a sweep can really exercise validation where this env has no jsonschema installed.
PYBIN="${REPORT_VALIDATE_PYTHON:-python3}"
if [ -f "$SCHEMA" ] && [ -f "$VALIDATE" ] && command -v "$PYBIN" >/dev/null 2>&1; then
  if jq empty "$SCHEMA" 2>/dev/null; then ok "schema is valid JSON"; else bad "schema is valid JSON"; fi
  "$PYBIN" "$VALIDATE" "$SCHEMA" "$WE/report.json" >/dev/null 2>&1; vrc=$?
  case "$vrc" in
    0)
      ok "schema: golden report.json VALID"
      # negative control: a structurally broken report MUST be rejected (proves the check bites)
      BR="$WORK/broken.json"; jq '.summary.total = "not-an-int"' "$WE/report.json" > "$BR"
      "$PYBIN" "$VALIDATE" "$SCHEMA" "$BR" >/dev/null 2>&1; nrc=$?
      if [ "$nrc" -eq 1 ]; then ok "schema: negative control rejected"; else bad "schema: negative control NOT rejected (rc=$nrc)"; fi
      ;;
    3) echo "  SKIP schema validation (python 'jsonschema' not installed; loud-skip, same as SARIF layer)" ;;
    2) bad "schema: the schema itself is malformed (rc2)" ;;
    *) bad "schema: golden report.json INVALID against its own schema (rc=$vrc)" ;;
  esac
fi

echo "--------------------------------------------------"
echo "report-selftest: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
