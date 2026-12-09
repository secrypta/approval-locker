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

# --- 4. finding[0]: erc20 known-malicious VULNERABLE with usd + incident ref ---
chk "f0.kind"       "$(jq -r '.findings[0].kind' "$J")"              "erc20"
chk "f0.verdict"    "$(jq -r '.findings[0].verdict' "$J")"          "VULNERABLE"
chk "f0.triage"     "$(jq -r '.findings[0].triage' "$J")"           "known-malicious"
chk "f0.token"      "$(jq -r '.findings[0].token' "$J")"            "0x2260FAC5E5542a773Aa44fBCfeDf7C193bc2C599"
chk "f0.spender"    "$(jq -r '.findings[0].spender' "$J")"          "0x1FCdb04d0C5364FBd92C73cA8AF9BAA72c269107"
chk "f0.base_units" "$(jq -r '.findings[0].at_risk.base_units' "$J")" "90000000000"
chk "f0.usd1e8"     "$(jq -r '.findings[0].at_risk.usd1e8' "$J")"   "5400000000000000"
chk "f0.inc.class"  "$(jq -r '.findings[0].incident.class' "$J")"   "erc20-allowance"
if jq -e '.findings[0].incident.ref | startswith("BadgerDAO Exploiter")' "$J" >/dev/null; then
  ok "f0.incident.ref grounded"; else bad "f0.incident.ref grounded"; fi
chk "f0.tokenid"    "$(jq -r '.findings[0].tokenid' "$J")"          "null"

# --- 5. finding[1]: nft SAFE legitimate, no usd, ref null ---
chk "f1.kind"     "$(jq -r '.findings[1].kind' "$J")"             "nft"
chk "f1.verdict"  "$(jq -r '.findings[1].verdict' "$J")"         "SAFE"
chk "f1.triage"   "$(jq -r '.findings[1].triage' "$J")"          "legitimate"
chk "f1.inc.cls"  "$(jq -r '.findings[1].incident.class' "$J")"  "nft-operator"
chk "f1.usd1e8"   "$(jq -r '.findings[1].at_risk.usd1e8' "$J")"  "null"
chk "f1.ref"      "$(jq -r '.findings[1].incident.ref' "$J")"    "null"

# --- 6. finding[2]: permit2 unknown-exposure ---
chk "f2.kind"     "$(jq -r '.findings[2].kind' "$J")"             "permit2"
chk "f2.triage"   "$(jq -r '.findings[2].triage' "$J")"          "unknown-exposure"
chk "f2.inc.cls"  "$(jq -r '.findings[2].incident.class' "$J")"  "permit2-signature"

# --- 7. finding[3]: ERROR verdict preserved, mutable-risk, base_units 0 ---
chk "f3.verdict"  "$(jq -r '.findings[3].verdict' "$J")"         "ERROR"
chk "f3.triage"   "$(jq -r '.findings[3].triage' "$J")"          "mutable-risk"
chk "f3.base"     "$(jq -r '.findings[3].at_risk.base_units' "$J")" "0"

# --- 8. decimals default null; filled when supplied ---
chk "decimals default null" "$(jq -r '.findings[0].at_risk.decimals' "$J")" "null"
J2="$WORK/report-dec.json"
bash "$REPORT" --decimals 8 --generated "$GEN" --json "$J2" "$SAMPLE" >/dev/null 2>&1
chk "decimals supplied"     "$(jq -r '.findings[0].at_risk.decimals' "$J2")" "8"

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

echo "--------------------------------------------------"
echo "report-selftest: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
