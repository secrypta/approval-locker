#!/usr/bin/env bash
# OFFLINE dry-run for gate/discover.sh - no Docker, no network, no RPC key.
#
# It drives discover.sh with PROBIX_DISCOVER_CAST_STUB pointing at a canned `cast` so the full
# parse / dedup / live-confirm / emit pipeline runs on a FIXED set of logs and current-state reads,
# and asserts the exact TSV. This proves the output contract and the tricky paths:
#   - a historical Approval whose CURRENT allowance is 0 is dropped (revoked/spent, not live);
#   - an ERC-721 single-token Approval (4 topics, same topic0 as ERC-20) is NOT counted as ERC-20;
#   - an ApprovalForAll whose isApprovedForAll is now false is dropped;
#   - a Permit2 standing allowance that is EXPIRED is dropped, a future one kept;
#   - the same (token,spender) seen in two getLogs chunks is de-duplicated;
#   - all three kinds (erc20 / nft / permit2) are emitted in the fixed column order.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# --- fixed actors (lowercase, deterministic) ---
OWNER="0x00000000000000000000000000000000000000aa"
TOK1="0x1111111111111111111111111111111111111111";  SPA="0x2222222222222222222222222222222222222222"  # live erc20
TOK2="0x3333333333333333333333333333333333333333";  SPB="0x4444444444444444444444444444444444444444"  # erc20, allowance now 0 -> drop
COLX="0x5555555555555555555555555555555555555555";  APX="0x6666666666666666666666666666666666666666"  # ERC-721 single Approval (4 topics) -> ignored
COLN="0x7777777777777777777777777777777777777777";  OPN="0x8888888888888888888888888888888888888888"  # live nft, Enumerable -> held id 4310
COLM="0x9999999999999999999999999999999999999999";  OPM="0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"  # nft, now false -> drop
COLR="0x1212121212121212121212121212121212121212";  OPR="0x1313131313131313131313131313131313131313"  # live nft, non-Enumerable, Transfer-hit -> held id 777
COLS="0x1414141414141414141414141414141414141414";  OPS="0x1515151515151515151515151515151515151515"  # live nft, non-Enumerable, held but no hit -> '?'
COLT="0x1616161616161616161616161616161616161616";  OPT="0x1717171717171717171717171717171717171717"  # live nft, balanceOf 0 -> '-'
COLU="0x1818181818181818181818181818181818181818";  OPU="0x1919191919191919191919191919191919191919"  # live nft, balanceOf reverts (ERC-1155/nonstd) -> '?'
TOKP="0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";  SPP="0xcccccccccccccccccccccccccccccccccccccccc"  # live permit2
TOKQ="0xdddddddddddddddddddddddddddddddddddddddd";  SPQ="0xeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"  # permit2, expired -> drop
PERMIT2="0x000000000022d473030f116ddee9f6b43ac78ba3"

TOPIC_ERC20="0x8c5be1e5ebec7d5bd14f71427d1e84f3dd0314c0f7b2291e5b200ac8c7c3b925"
TOPIC_AFA="0x17307eab39ab6107e8899845ad3d59bd9653f200f220920489ca2b5937696c31"
TOPIC_P2A="0xda9fa7c1b00402c17d0161b249b1ab8bbec047c5a52207b9c112deffd817036b"
TOPIC_P2P="0xc6a377bfc4eb120024a8ac08eef205be16b817020812c73223e81d1bdb9708ec"
TOPIC_TRANSFER="0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"
ZERO="0x0000000000000000000000000000000000000000"

t32() { printf '0x%064s' "${1#0x}" | tr ' ' '0'; }  # 20-byte addr -> 32-byte topic
id32() { printf '0x%064x' "$1"; }                     # uint tokenId -> 32-byte topic

# --- the canned cast: dispatch on arguments, echo node-shaped JSON / call results ---
cat > "$WORK/cast-stub.sh" <<STUB
#!/usr/bin/env bash
set -euo pipefail
all="\$*"
log() { printf '{"address":"%s","topics":[%s],"data":"0x"}' "\$1" "\$2"; }

case "\$1" in
  rpc)
    method="\$2"; params="\$3"
    case "\$method" in
      eth_getBlockByNumber)
        # TO_BLOCK timestamp = 1700000000 (0x6553f100)
        echo '{"number":"0x77","timestamp":"0x6553f100"}' ;;
      eth_getLogs)
        # one array per chunk; return the full set only on the first chunk (fromBlock 0x64=100),
        # except TOK1 erc20 which ALSO appears on chunk 2 (0x6e) to exercise cross-chunk dedup.
        first=0; case "\$params" in *'"fromBlock":"0x64"'*) first=1 ;; esac
        case "\$params" in
          *"$TOPIC_ERC20"*)
            if [ "\$first" = 1 ]; then
              printf '['
              log "$TOK1" '"$TOPIC_ERC20","'"$(t32 $OWNER)"'","'"$(t32 $SPA)"'"'; printf ','
              log "$TOK2" '"$TOPIC_ERC20","'"$(t32 $OWNER)"'","'"$(t32 $SPB)"'"'; printf ','
              # ERC-721 single-token Approval: 4 topics (owner, approved, tokenId) - must be ignored
              log "$COLX" '"$TOPIC_ERC20","'"$(t32 $OWNER)"'","'"$(t32 $APX)"'","0x0000000000000000000000000000000000000000000000000000000000000001"'
              printf ']'
            else
              printf '['; log "$TOK1" '"$TOPIC_ERC20","'"$(t32 $OWNER)"'","'"$(t32 $SPA)"'"'; printf ']'
            fi ;;
          *"$TOPIC_AFA"*)
            if [ "\$first" = 1 ]; then
              printf '['
              log "$COLN" '"$TOPIC_AFA","'"$(t32 $OWNER)"'","'"$(t32 $OPN)"'"'; printf ','
              log "$COLM" '"$TOPIC_AFA","'"$(t32 $OWNER)"'","'"$(t32 $OPM)"'"'; printf ','
              log "$COLR" '"$TOPIC_AFA","'"$(t32 $OWNER)"'","'"$(t32 $OPR)"'"'; printf ','
              log "$COLS" '"$TOPIC_AFA","'"$(t32 $OWNER)"'","'"$(t32 $OPS)"'"'; printf ','
              log "$COLT" '"$TOPIC_AFA","'"$(t32 $OWNER)"'","'"$(t32 $OPT)"'"'; printf ','
              log "$COLU" '"$TOPIC_AFA","'"$(t32 $OWNER)"'","'"$(t32 $OPU)"'"'
              printf ']'
            else echo '[]'; fi ;;
          *"$TOPIC_TRANSFER"*)
            # Transfer(from,to,tokenId) scan, scoped per collection + to=owner (4-topic ERC-721).
            # COLR has a hit (tokenId 777 into owner on the first chunk); COLS has none -> '?'.
            if [ "\$first" = 1 ]; then
              case "\$params" in
                *"$COLR"*) printf '['; log "$COLR" '"$TOPIC_TRANSFER","'"$(t32 $ZERO)"'","'"$(t32 $OWNER)"'","'"$(id32 777)"'"'; printf ']' ;;
                *) echo '[]' ;;
              esac
            else echo '[]'; fi ;;
          *"$TOPIC_P2A"*|*"$TOPIC_P2P"*)
            if [ "\$first" = 1 ]; then
              printf '['
              log "$PERMIT2" '"$TOPIC_P2A","'"$(t32 $OWNER)"'","'"$(t32 $TOKP)"'","'"$(t32 $SPP)"'"'; printf ','
              log "$PERMIT2" '"$TOPIC_P2P","'"$(t32 $OWNER)"'","'"$(t32 $TOKQ)"'","'"$(t32 $SPQ)"'"'
              printf ']'
            else echo '[]'; fi ;;
          *) echo '[]' ;;
        esac ;;
      *) echo 'null' ;;
    esac ;;
  call)
    # call <to> <sig> <args...>
    case "\$all" in
      *"$TOK1"*allowance*"$SPA"*) echo 1000 ;;
      *"$TOK2"*allowance*"$SPB"*) echo 0 ;;
      # --- live ApprovalForAll confirmations ---
      *"$COLN"*isApprovedForAll*"$OPN"*) echo true ;;
      *"$COLM"*isApprovedForAll*"$OPM"*) echo false ;;
      *"$COLR"*isApprovedForAll*"$OPR"*) echo true ;;
      *"$COLS"*isApprovedForAll*"$OPS"*) echo true ;;
      *"$COLT"*isApprovedForAll*"$OPT"*) echo true ;;
      *"$COLU"*isApprovedForAll*"$OPU"*) echo true ;;
      # --- COLN: ERC721Enumerable -> held id 4310 via tokenOfOwnerByIndex ---
      *"$COLN"*supportsInterface*) echo true ;;
      *"$COLN"*tokenOfOwnerByIndex*) echo 4310 ;;
      *"$COLN"*balanceOf*) echo 3 ;;
      # --- COLR: non-Enumerable, 2 held; Transfer scan + ownerOf==owner -> id 777 ---
      *"$COLR"*supportsInterface*) echo false ;;
      *"$COLR"*balanceOf*) echo 2 ;;
      *"$COLR"*ownerOf*) echo "$OWNER" ;;
      # --- COLS: non-Enumerable, 5 held, NO Transfer hit -> held id undetermined -> '?' ---
      *"$COLS"*supportsInterface*) echo false ;;
      *"$COLS"*balanceOf*) echo 5 ;;
      # --- COLT: balanceOf 0 -> nothing to drain now -> '-' (resolved before supportsInterface) ---
      *"$COLT"*balanceOf*) echo 0 ;;
      # --- COLU: balanceOf reverts (ERC-1155 / nonstandard) -> holdings undetermined -> '?' ---
      *"$COLU"*balanceOf*) echo "execution reverted" >&2; exit 1 ;;
      *allowance*"$TOKP"*"$SPP"*) printf '5000\n2000000000\n1\n' ;;   # future expiration
      *allowance*"$TOKQ"*"$SPQ"*) printf '7000\n1000000000\n2\n' ;;   # past expiration -> expired
      *) echo 0 ;;
    esac ;;
  *) echo "stub: unhandled: \$all" >&2; exit 3 ;;
esac
STUB
chmod +x "$WORK/cast-stub.sh"

EXPECTED="$(printf \
  'erc20\tmainnet\t%s\t%s\t%s\t-\t1000\t-\t-\nnft\tmainnet\t%s\t%s\t%s\t4310\t-\t-\t-\nnft\tmainnet\t%s\t%s\t%s\t777\t-\t-\t-\nnft\tmainnet\t%s\t%s\t%s\t?\t-\t-\t-\nnft\tmainnet\t%s\t%s\t%s\t-\t-\t-\t-\nnft\tmainnet\t%s\t%s\t%s\t?\t-\t-\t-\npermit2\tmainnet\t%s\t%s\t%s\t-\t5000\t2000000000\t1\n' \
  "$TOK1" "$OWNER" "$SPA" \
  "$COLN" "$OWNER" "$OPN" \
  "$COLR" "$OWNER" "$OPR" \
  "$COLS" "$OWNER" "$OPS" \
  "$COLT" "$OWNER" "$OPT" \
  "$COLU" "$OWNER" "$OPU" \
  "$TOKP" "$OWNER" "$SPP" | LC_ALL=C sort -u)"

GOT="$(
  PROBIX_DISCOVER_CAST_STUB="$WORK/cast-stub.sh" \
  PROBIX_DISCOVER_ADDRESS="$OWNER" \
  PROBIX_DISCOVER_CHAIN="mainnet" \
  PROBIX_DISCOVER_FROM_BLOCK=100 \
  PROBIX_DISCOVER_TO_BLOCK=119 \
  PROBIX_DISCOVER_CHUNK=10 \
  PROBIX_SCAN_PERMIT2="$PERMIT2" \
  bash "$HERE/discover.sh" 2>/dev/null
)"

if [ "$GOT" != "$EXPECTED" ]; then
  echo "discover-selftest: FAIL (discover TSV)" >&2
  echo "--- expected ---" >&2; printf '%s\n' "$EXPECTED" | cat -A >&2
  echo "--- got ---" >&2;      printf '%s\n' "$GOT"      | cat -A >&2
  exit 1
fi

# --- A1: permit2 detail (cols 8-9 = expiration, nonce) + LOUD drop of an expired/zero candidate -----
# The live TOKP/SPP row carries its real expiration (2000000000) and nonce (1); every non-permit2 row
# carries '-' '-'. The expired TOKQ/SPQ candidate is NOT emitted but MUST be reported loudly on stderr.
A1_ERR="$(
  PROBIX_DISCOVER_CAST_STUB="$WORK/cast-stub.sh" PROBIX_DISCOVER_ADDRESS="$OWNER" \
  PROBIX_DISCOVER_CHAIN="mainnet" PROBIX_DISCOVER_FROM_BLOCK=100 PROBIX_DISCOVER_TO_BLOCK=119 \
  PROBIX_DISCOVER_CHUNK=10 PROBIX_SCAN_PERMIT2="$PERMIT2" \
  bash "$HERE/discover.sh" 2>&1 >/dev/null
)"
A1_P2LINE="$(printf 'permit2\tmainnet\t%s\t%s\t%s\t-\t5000\t2000000000\t1' "$TOKP" "$OWNER" "$SPP")"
A1_TAILRE="-$(printf '\t')-$"
if ! printf '%s\n' "$GOT" | grep -qF "$A1_P2LINE" \
   || printf '%s\n' "$GOT" | grep "^erc20" | grep -qv -- "$A1_TAILRE" \
   || ! printf '%s\n' "$A1_ERR" | grep -q "permit2 candidate token=$TOKQ spender=$SPQ dropped: expired"; then
  echo "discover-selftest: FAIL (A1 permit2 detail): live row must carry exp/nonce, non-permit2 '-' '-', expired dropped LOUDLY" >&2
  echo "--- got (want permit2 ...5000 2000000000 1) ---" >&2; printf '%s\n' "$GOT" | cat -A >&2
  echo "--- stderr (want 'permit2 candidate ... dropped: expired') ---" >&2; printf '%s\n' "$A1_ERR" | grep -i permit2 >&2 || true
  exit 1
fi

# --- orchestrator mapping: scan-address --plan must turn each TSV row into the frozen scan.sh env ---
PLAN="$(
  PROBIX_SCAN_ADDRESS_DRYRUN=1 \
  PROBIX_DISCOVER_CAST_STUB="$WORK/cast-stub.sh" \
  PROBIX_DISCOVER_ADDRESS="$OWNER" PROBIX_DISCOVER_CHAIN=mainnet \
  PROBIX_DISCOVER_FROM_BLOCK=100 PROBIX_DISCOVER_TO_BLOCK=119 PROBIX_DISCOVER_CHUNK=10 \
  PROBIX_SCAN_PERMIT2="$PERMIT2" PROBIX_SOLC=/offline/solc-0.8.33 \
  bash "$HERE/scan-address.sh" --plan 2>/dev/null
)"
# seven targets (1 erc20 + 5 nft + 1 permit2), each pinned to the state block, each mapping
# token->PROBIX_SCAN_TOKEN. A resolved nft id passes a TOKENID hint; '-'/'?' pass none.
targets="$(printf '%s\n' "$PLAN" | grep -c '^# target ')"
blocks="$(printf '%s\n' "$PLAN" | grep -c '^  PROBIX_SCAN_BLOCK=119$')"
if [ "$targets" != "7" ] || [ "$blocks" != "7" ] \
   || ! printf '%s\n' "$PLAN" | grep -q "PROBIX_SCAN_KIND=erc20" \
   || ! printf '%s\n' "$PLAN" | grep -q "PROBIX_SCAN_KIND=nft" \
   || ! printf '%s\n' "$PLAN" | grep -q "PROBIX_SCAN_KIND=permit2" \
   || ! printf '%s\n' "$PLAN" | grep -q "PROBIX_SCAN_TOKEN=$TOKP" \
   || ! printf '%s\n' "$PLAN" | grep -q "PROBIX_SCAN_TOKENID=4310" \
   || ! printf '%s\n' "$PLAN" | grep -q "PROBIX_SCAN_TOKENID=777" \
   || printf '%s\n' "$PLAN" | grep -q "PROBIX_SCAN_TOKENID=?" \
   || printf '%s\n' "$PLAN" | grep -q "PROBIX_SCAN_TOKENID=-"; then
  echo "discover-selftest: FAIL (scan-address --plan mapping): targets=$targets blocks=$blocks" >&2
  printf '%s\n' "$PLAN" >&2
  exit 1
fi

# --- live orchestration: tokenid -> verdict mapping (scan.sh stubbed; no solc/Docker) ---
# The orchestrator must: feed a resolved id to the battery (VULNERABLE path), keep a balance-0 row's
# SAFE as-is, and OVERRIDE a '?' row to UNKNOWN (never hide a possible drain behind the battery's
# low-id SAFE). A stub scan.sh stands in for the frozen battery via PROBIX_SCAN_BIN: VULNERABLE when
# a TOKENID hint is present, SAFE otherwise, always emitting a triage line.
cat > "$WORK/scan-stub.sh" <<'SSTUB'
#!/usr/bin/env bash
set -euo pipefail
# NOTE: lines are INDENTED (two leading spaces) on purpose - the real battery reaches scan-address
# through forge -vv, which indents every emitted log. The orchestrator's probix-stream extractor must
# tolerate that; a stub that emitted left-anchored lines would hide an anchored-grep regression.
if [ -n "${PROBIX_SCAN_TOKENID:-}" ]; then echo "  PROBIX_VERDICT addr VULNERABLE"
else echo "  PROBIX_VERDICT addr SAFE"; fi
echo "  PROBIX_TRIAGE address-mode ${PROBIX_SCAN_SPENDER:-0x0} unknown-exposure impl=0x0"
SSTUB
chmod +x "$WORK/scan-stub.sh"

RUN="$(
  PROBIX_SCAN_BIN="$WORK/scan-stub.sh" \
  PROBIX_DISCOVER_CAST_STUB="$WORK/cast-stub.sh" \
  PROBIX_DISCOVER_ADDRESS="$OWNER" PROBIX_DISCOVER_CHAIN=mainnet \
  PROBIX_DISCOVER_FROM_BLOCK=100 PROBIX_DISCOVER_TO_BLOCK=119 PROBIX_DISCOVER_CHUNK=10 \
  PROBIX_SCAN_PERMIT2="$PERMIT2" \
  bash "$HERE/scan-address.sh" 2>/dev/null
)"
coln_line="$(printf '%s\n' "$RUN" | grep "$COLN" || true)"   # id 4310 resolved -> hint -> VULNERABLE
cols_line="$(printf '%s\n' "$RUN" | grep "$COLS" || true)"   # '?' -> stub SAFE overridden -> UNKNOWN
colt_line="$(printf '%s\n' "$RUN" | grep "$COLT" || true)"   # '-' -> no hint -> SAFE, NOT overridden
if ! printf '%s' "$coln_line" | grep -q "VULNERABLE" \
   || ! printf '%s' "$coln_line" | grep -q "unknown-exposure" \
   || ! printf '%s' "$cols_line" | grep -q "UNKNOWN held-id-undetermined" \
   || printf '%s' "$cols_line" | grep -q "SAFE" \
   || ! printf '%s' "$cols_line" | grep -q "unknown-exposure" \
   || ! printf '%s' "$colt_line" | grep -q "SAFE" \
   || printf '%s' "$colt_line" | grep -q "UNKNOWN"; then
  echo "discover-selftest: FAIL (verdict mapping)" >&2
  printf 'COLN(4310): %s\nCOLS(?): %s\nCOLT(-): %s\n' "$coln_line" "$cols_line" "$colt_line" >&2
  exit 1
fi

# --- address-flow CI chain: scan-address --emit probix -> report.sh -> sarif.sh (UNKNOWN reaches JSON+SARIF) ---
# The human TSV is unchanged (asserted above). The probix stream must carry each target as a grammar-
# correct `PROBIX_VERDICT <id|marker> <STATUS>` (STATUS in slot 3), with the two '?' rows (COLS held-
# but-no-hit, COLU balanceOf-reverts) forced to UNKNOWN. report.sh must then count summary.undetermined,
# and sarif.sh must emit a held-id-undetermined result at level note, NOT suppressed, NOT none.
command -v jq >/dev/null || { echo "discover-selftest: jq required for the address-flow CI-chain check" >&2; exit 2; }
STREAM="$(
  PROBIX_SCAN_BIN="$WORK/scan-stub.sh" \
  PROBIX_DISCOVER_CAST_STUB="$WORK/cast-stub.sh" \
  PROBIX_DISCOVER_ADDRESS="$OWNER" PROBIX_DISCOVER_CHAIN=mainnet \
  PROBIX_DISCOVER_FROM_BLOCK=100 PROBIX_DISCOVER_TO_BLOCK=119 PROBIX_DISCOVER_CHUNK=10 \
  PROBIX_SCAN_PERMIT2="$PERMIT2" \
  bash "$HERE/scan-address.sh" --emit probix 2>/dev/null
)"
# every verdict line must be grammar-correct: STATUS (col 3) in the known set; never UNKNOWN in slot 2.
bad_grammar="$(printf '%s\n' "$STREAM" | awk '$1=="PROBIX_VERDICT" && $3 !~ /^(VULNERABLE|SAFE|ERROR|UNKNOWN)$/ {print} $1=="PROBIX_VERDICT" && $2=="UNKNOWN" {print}')"
unknown_v="$(printf '%s\n' "$STREAM" | awk '$1=="PROBIX_VERDICT" && $3=="UNKNOWN"' | wc -l | tr -d ' ')"
total_v="$(printf '%s\n' "$STREAM" | grep -c '^PROBIX_VERDICT ' || true)"
if [ -n "$bad_grammar" ] || [ "$unknown_v" != "2" ] || [ "$total_v" != "7" ]; then
  echo "discover-selftest: FAIL (probix stream grammar): total_verdicts=$total_v unknown=$unknown_v" >&2
  [ -n "$bad_grammar" ] && { echo "--- offending verdict lines ---" >&2; printf '%s\n' "$bad_grammar" >&2; }
  printf '%s\n' "$STREAM" >&2
  exit 1
fi

REPORT="$(printf '%s\n' "$STREAM" | bash "$HERE/report.sh" --address "$OWNER" --chain mainnet --format json --generated 1970-01-01T00:00:00Z)"
r_total="$(printf '%s' "$REPORT" | jq -r '.summary.total')"
r_undet="$(printf '%s' "$REPORT" | jq -r '.summary.undetermined')"
r_vuln="$(printf '%s' "$REPORT" | jq -r '.summary.vulnerable')"
r_unkfind="$(printf '%s' "$REPORT" | jq -r '[.findings[]|select(.verdict=="UNKNOWN")]|length')"
if [ "$r_total" != "7" ] || [ "$r_undet" != "2" ] || [ "$r_vuln" != "2" ] || [ "$r_unkfind" != "2" ]; then
  echo "discover-selftest: FAIL (report ingest): total=$r_total undetermined=$r_undet vulnerable=$r_vuln unknown_findings=$r_unkfind (want 7/2/2/2)" >&2
  printf '%s\n' "$REPORT" >&2
  exit 1
fi

SARIF="$(printf '%s' "$REPORT" | bash "$HERE/sarif.sh")"
s_held="$(printf '%s' "$SARIF" | jq -r '[.runs[0].results[]|select(.ruleId=="approval-locker/held-id-undetermined")]|length')"
s_held_note="$(printf '%s' "$SARIF" | jq -r '[.runs[0].results[]|select(.ruleId=="approval-locker/held-id-undetermined" and .level=="note")]|length')"
s_held_supp="$(printf '%s' "$SARIF" | jq -r '[.runs[0].results[]|select(.ruleId=="approval-locker/held-id-undetermined" and (has("suppressions")))]|length')"
s_rule_lvl="$(printf '%s' "$SARIF" | jq -r '.runs[0].tool.driver.rules[]|select(.id=="approval-locker/held-id-undetermined")|.defaultConfiguration.level')"
s_rule_sev="$(printf '%s' "$SARIF" | jq -r '.runs[0].tool.driver.rules[]|select(.id=="approval-locker/held-id-undetermined")|.properties."security-severity"')"
if [ "$s_held" != "2" ] || [ "$s_held_note" != "2" ] || [ "$s_held_supp" != "0" ] || [ "$s_rule_lvl" != "note" ] || [ "$s_rule_sev" != "3.9" ]; then
  echo "discover-selftest: FAIL (sarif held-id-undetermined): results=$s_held note=$s_held_note suppressed=$s_held_supp rule_level=$s_rule_lvl sev=$s_rule_sev (want 2/2/0/note/3.9)" >&2
  printf '%s\n' "$SARIF" >&2
  exit 1
fi

# --- --tsv: re-score a pre-discovered (cached/sliced) TSV without re-running discovery ------------
# A hand-written slice (comment + blank lines must be ignored) with the full verdict spectrum: a
# resolved id (-> VULNERABLE via the hint), a '?' held-id (-> UNKNOWN), and a '-' balance-0 (-> SAFE).
# The --tsv path must feed these straight into the per-row scan and carry UNKNOWN to report + SARIF.
SLICE="$WORK/slice.tsv"
{
  printf 'nft\tmainnet\t%s\t%s\t%s\t4310\t1\n' "$COLN" "$OWNER" "$OPN"
  printf '# comment + the blank line below must be skipped (not scanned)\n'
  printf '\n'
  printf 'nft\tmainnet\t%s\t%s\t%s\t?\t3\n' "$COLS" "$OWNER" "$OPS"
  printf 'nft\tmainnet\t%s\t%s\t%s\t-\t0\n' "$COLT" "$OWNER" "$OPT"
} > "$SLICE"
TSTREAM="$(
  PROBIX_SCAN_BIN="$WORK/scan-stub.sh" \
  PROBIX_DISCOVER_CHAIN=mainnet PROBIX_DISCOVER_TO_BLOCK=119 PROBIX_SCAN_PERMIT2="$PERMIT2" \
  bash "$HERE/scan-address.sh" --emit probix --tsv "$SLICE" 2>/dev/null
)"
t_total="$(printf '%s\n' "$TSTREAM" | grep -c '^PROBIX_VERDICT ' || true)"
t_unknown="$(printf '%s\n' "$TSTREAM" | awk '$1=="PROBIX_VERDICT" && $3=="UNKNOWN"' | wc -l | tr -d ' ')"
TREPORT="$(printf '%s\n' "$TSTREAM" | bash "$HERE/report.sh" --address "$OWNER" --chain mainnet --format json --generated 1970-01-01T00:00:00Z)"
tr_total="$(printf '%s' "$TREPORT" | jq -r '.summary.total')"
tr_undet="$(printf '%s' "$TREPORT" | jq -r '.summary.undetermined')"
tr_vuln="$(printf '%s' "$TREPORT" | jq -r '.summary.vulnerable')"
TSARIF="$(printf '%s' "$TREPORT" | bash "$HERE/sarif.sh")"
ts_held="$(printf '%s' "$TSARIF" | jq -r '[.runs[0].results[]|select(.ruleId=="approval-locker/held-id-undetermined")]|length')"
ts_supp="$(printf '%s' "$TSARIF" | jq -r '[.runs[0].results[]|select(.ruleId=="approval-locker/held-id-undetermined" and (has("suppressions")))]|length')"
# the default (no --tsv) path must be unaffected - a stray env must not silently skip discovery.
if [ "$t_total" != "3" ] || [ "$t_unknown" != "1" ] \
   || [ "$tr_total" != "3" ] || [ "$tr_undet" != "1" ] || [ "$tr_vuln" != "1" ] \
   || [ "$ts_held" != "1" ] || [ "$ts_supp" != "0" ]; then
  echo "discover-selftest: FAIL (--tsv path): stream total=$t_total unknown=$t_unknown | report total=$tr_total undet=$tr_undet vuln=$tr_vuln | sarif held=$ts_held suppressed=$ts_supp (want 3/1 | 3/1/1 | 1/0)" >&2
  printf '%s\n' "$TSTREAM" >&2; printf '%s\n' "$TREPORT" >&2
  exit 1
fi

# --- error path: a rejected on-chain read must HARD-FAIL, not report an empty (misleading) result ---
# (A free-tier endpoint rejects a too-wide eth_getLogs; swallowing it would print "0 approvals".)
cat > "$WORK/cast-stub-fail.sh" <<'FSTUB'
#!/usr/bin/env bash
set -euo pipefail
case "$1" in
  rpc)
    if [ "$2" = "eth_getLogs" ]; then echo "error: query returned more than 10000 results / range too wide" >&2; exit 1; fi
    echo '{"timestamp":"0x6553f100"}' ;;
  call) echo 0 ;;
  *) exit 3 ;;
esac
FSTUB
chmod +x "$WORK/cast-stub-fail.sh"

set +e
FAILOUT="$(
  PROBIX_DISCOVER_CAST_STUB="$WORK/cast-stub-fail.sh" \
  PROBIX_DISCOVER_ADDRESS="$OWNER" PROBIX_DISCOVER_CHAIN=mainnet \
  PROBIX_DISCOVER_FROM_BLOCK=100 PROBIX_DISCOVER_TO_BLOCK=119 PROBIX_DISCOVER_CHUNK=10 \
  PROBIX_DISCOVER_RETRIES=2 PROBIX_DISCOVER_BACKOFF=0 \
  PROBIX_SCAN_PERMIT2="$PERMIT2" \
  bash "$HERE/discover.sh" 2>&1
)"
FAILRC=$?
set -e
# the honest hard-fail survives A9's retry layer: it RETRIES (bounded) and then still aborts non-zero
# with the hint - never a silent empty - and the per-attempt diagnostic is loud.
if [ "$FAILRC" = "0" ] || ! printf '%s\n' "$FAILOUT" | grep -q "on-chain read failed" \
   || ! printf '%s\n' "$FAILOUT" | grep -q "Refusing to emit" \
   || ! printf '%s\n' "$FAILOUT" | grep -q "attempt 1/3 failed"; then
  echo "discover-selftest: FAIL (error path): a rejected eth_getLogs must retry then abort non-zero with a hint, got rc=$FAILRC" >&2
  printf '%s\n' "$FAILOUT" >&2
  exit 1
fi

# --- A9 free-tier resilience: a TRANSIENT getLogs failure is retried and recovered (not fatal) ----
# A flaky cast fails the first two eth_getLogs calls (429 rate-limit), then behaves exactly like the
# real stub. With two retries the first logs read succeeds on its third attempt and discovery
# completes with the full, correct TSV - resilience without ever hiding a real failure.
cat > "$WORK/cast-stub-flaky.sh" <<FLAKY
#!/usr/bin/env bash
set -euo pipefail
CF="$WORK/flaky.count"
if [ "\$1" = "rpc" ] && [ "\$2" = "eth_getLogs" ]; then
  nn=\$(cat "\$CF" 2>/dev/null || echo 0); nn=\$((nn + 1)); echo "\$nn" > "\$CF"
  if [ "\$nn" -le 2 ]; then echo "error: 429 Too Many Requests (rate limited)" >&2; exit 1; fi
fi
exec "$WORK/cast-stub.sh" "\$@"
FLAKY
chmod +x "$WORK/cast-stub-flaky.sh"
rm -f "$WORK/flaky.count"

set +e
FLAKY_OUT="$(
  PROBIX_DISCOVER_CAST_STUB="$WORK/cast-stub-flaky.sh" \
  PROBIX_DISCOVER_ADDRESS="$OWNER" PROBIX_DISCOVER_CHAIN=mainnet \
  PROBIX_DISCOVER_FROM_BLOCK=100 PROBIX_DISCOVER_TO_BLOCK=119 PROBIX_DISCOVER_CHUNK=10 \
  PROBIX_DISCOVER_RETRIES=2 PROBIX_DISCOVER_BACKOFF=0 \
  PROBIX_SCAN_PERMIT2="$PERMIT2" \
  bash "$HERE/discover.sh" 2>"$WORK/flaky.err"
)"
FLAKY_RC=$?
set -e
FLAKY_ERR="$(cat "$WORK/flaky.err")"
if [ "$FLAKY_RC" != "0" ] || [ "$FLAKY_OUT" != "$EXPECTED" ] \
   || ! printf '%s\n' "$FLAKY_ERR" | grep -q "retrying" \
   || ! printf '%s\n' "$FLAKY_ERR" | grep -q "attempt 1/3 failed"; then
  echo "discover-selftest: FAIL (A9 resilience): a transient getLogs must be retried and recovered (rc=$FLAKY_RC)" >&2
  echo "--- stdout ---" >&2; printf '%s\n' "$FLAKY_OUT" | cat -A >&2
  echo "--- stderr ---" >&2; printf '%s\n' "$FLAKY_ERR" >&2
  exit 1
fi
rm -f "$WORK/flaky.count" "$WORK/flaky.err"

# =================================================================================================
# A1 - batch runner: scan every target in ONE forge process, verdicts BYTE-IDENTICAL to per-row.
# =================================================================================================
# A single shared stand-in stands for the real forge run in BOTH modes (per-row: one call with
# PROBIX_SCAN_*; batch: one call with PROBIX_SCAN_BATCH_*). Because the two orchestration paths get
# byte-identical per-target output from it, ANY difference in scan-address's final output is a real
# orchestration bug, not a stub artifact. It reproduces forge -vv format: every emitted log is
# INDENTED two spaces (the format lesson - a left-anchored stub would hide an anchored-grep
# regression), and emission order is the real contract's (TRIAGE, AT_RISK, ENV, PROBE, VERDICT), so
# report.sh's "lines since the last verdict" segmentation aligns each triage to its own row.
cat > "$WORK/scan-shared-stub.sh" <<'SHSTUB'
#!/usr/bin/env bash
set -euo pipefail
IMPL0="0x0000000000000000000000000000000000000000000000000000000000000000"
emit_target() {   # <kind> <token> <spender> <hint:0|1>
  local kind="$1" token="$2" spender="$3" hint="$4" id="address-mode-$1"
  local amount verdict probe
  if [ "$hint" = "1" ]; then amount=1000; verdict=VULNERABLE; probe=DRAINED
  else amount=0; verdict=SAFE; probe=SILENT; fi
  printf '  PROBIX_TRIAGE address-mode %s unknown-exposure impl=%s\n' "$spender" "$IMPL0"
  printf '  PROBIX_AT_RISK address-mode kind=%s token=%s amount=%s\n' "$kind" "$token" "$amount"
  printf '  PROBIX_ENV %s 1 %s\n' "$id" "${PROBIX_SCAN_BLOCK:-0}"
  printf '  PROBIX_PROBE %s probe %s\n' "$id" "$probe"
  printf '  PROBIX_VERDICT %s %s\n' "$id" "$verdict"
}
if [ -n "${PROBIX_SCAN_BATCH_N:-}" ]; then
  i=0
  while [ "$i" -lt "$PROBIX_SCAN_BATCH_N" ]; do
    k="PROBIX_SCAN_BATCH_${i}_KIND"; t="PROBIX_SCAN_BATCH_${i}_TOKEN"
    s="PROBIX_SCAN_BATCH_${i}_SPENDER"; tid="PROBIX_SCAN_BATCH_${i}_TOKENID"
    hint=0; [ -n "${!tid:-}" ] && hint=1
    emit_target "${!k}" "${!t}" "${!s}" "$hint"
    i=$((i+1))
  done
else
  hint=0; [ -n "${PROBIX_SCAN_TOKENID:-}" ] && hint=1
  emit_target "${PROBIX_SCAN_KIND:-erc20}" "${PROBIX_SCAN_TOKEN:-0x0}" "${PROBIX_SCAN_SPENDER:-0x0}" "$hint"
fi
SHSTUB
chmod +x "$WORK/scan-shared-stub.sh"

# a TSV with the full verdict spectrum across all three kinds: a resolved nft id (-> VULNERABLE), an
# erc20 (no hint -> SAFE), a '?' held-id (-> UNKNOWN via the orchestrator override), a '-' balance-0
# (-> SAFE), and a permit2 (no hint -> SAFE).
BATCH_TSV="$WORK/batch.tsv"
{
  printf 'nft\tmainnet\t%s\t%s\t%s\t4310\t-\n'    "$COLN" "$OWNER" "$OPN"
  printf 'erc20\tmainnet\t%s\t%s\t%s\t-\t1000\n'  "$TOK1" "$OWNER" "$SPA"
  printf 'nft\tmainnet\t%s\t%s\t%s\t?\t-\n'       "$COLS" "$OWNER" "$OPS"
  printf 'nft\tmainnet\t%s\t%s\t%s\t-\t-\n'       "$COLT" "$OWNER" "$OPT"
  printf 'permit2\tmainnet\t%s\t%s\t%s\t-\t5000\n' "$TOKP" "$OWNER" "$SPP"
} > "$BATCH_TSV"

run_scan() {   # <emit> [extra scan-address args...] -> stdout stream (stderr dropped)
  local emit="$1"; shift
  PROBIX_SCAN_BIN="$WORK/scan-shared-stub.sh" \
  PROBIX_SCAN_BATCH_BIN="$WORK/scan-shared-stub.sh" \
  PROBIX_DISCOVER_CHAIN=mainnet PROBIX_DISCOVER_TO_BLOCK=119 PROBIX_SCAN_PERMIT2="$PERMIT2" \
  bash "$HERE/scan-address.sh" --emit "$emit" --tsv "$BATCH_TSV" "$@" 2>/dev/null
}

P_HUMAN="$(run_scan human)";   B_HUMAN="$(run_scan human --batch)"
P_PROBIX="$(run_scan probix)"; B_PROBIX="$(run_scan probix --batch)"

# (1) the per-row and batch verdicts are byte-identical, both in the human TSV and in the
#     report-ingestible probix stream.
if [ "$P_HUMAN" != "$B_HUMAN" ]; then
  echo "discover-selftest: FAIL (batch human TSV != per-row)" >&2
  echo "--- per-row ---" >&2; printf '%s\n' "$P_HUMAN" | cat -A >&2
  echo "--- batch ---"   >&2; printf '%s\n' "$B_HUMAN" | cat -A >&2
  exit 1
fi
if [ "$P_PROBIX" != "$B_PROBIX" ]; then
  echo "discover-selftest: FAIL (batch probix stream != per-row)" >&2
  echo "--- per-row ---" >&2; printf '%s\n' "$P_PROBIX" | cat -A >&2
  echo "--- batch ---"   >&2; printf '%s\n' "$B_PROBIX" | cat -A >&2
  exit 1
fi

# (2) the spectrum is really exercised (VULNERABLE, SAFE, UNKNOWN) and the override reaches the
#     report identically to per-row: 5 findings, 1 vulnerable, 1 undetermined.
b_v="$(printf '%s\n' "$B_PROBIX" | awk '$1=="PROBIX_VERDICT" && $3=="VULNERABLE"' | wc -l | tr -d ' ')"
b_u="$(printf '%s\n' "$B_PROBIX" | awk '$1=="PROBIX_VERDICT" && $3=="UNKNOWN"'    | wc -l | tr -d ' ')"
b_total="$(printf '%s\n' "$B_PROBIX" | grep -c '^PROBIX_VERDICT ' || true)"
BREPORT="$(printf '%s\n' "$B_PROBIX" | bash "$HERE/report.sh" --address "$OWNER" --chain mainnet --format json --generated 1970-01-01T00:00:00Z)"
PREPORT="$(printf '%s\n' "$P_PROBIX" | bash "$HERE/report.sh" --address "$OWNER" --chain mainnet --format json --generated 1970-01-01T00:00:00Z)"
br_total="$(printf '%s' "$BREPORT" | jq -r '.summary.total')"
br_vuln="$(printf '%s' "$BREPORT" | jq -r '.summary.vulnerable')"
br_undet="$(printf '%s' "$BREPORT" | jq -r '.summary.undetermined')"
if [ "$b_total" != "5" ] || [ "$b_v" != "1" ] || [ "$b_u" != "1" ] \
   || [ "$br_total" != "5" ] || [ "$br_vuln" != "1" ] || [ "$br_undet" != "1" ] \
   || [ "$BREPORT" != "$PREPORT" ]; then
  echo "discover-selftest: FAIL (batch spectrum/report): verdicts total=$b_total vuln=$b_v unknown=$b_u | report total=$br_total vuln=$br_vuln undet=$br_undet (want 5/1/1 | 5/1/1; report==per-row)" >&2
  printf '%s\n' "$B_PROBIX" >&2
  exit 1
fi

# (3) a mixed-chain TSV cannot be forked once: --batch must refuse it (and point at the per-row path),
#     never scan rows against the wrong chain.
MIXED_TSV="$WORK/mixed.tsv"
{ printf 'erc20\tmainnet\t%s\t%s\t%s\t-\t1\n' "$TOK1" "$OWNER" "$SPA"
  printf 'erc20\tarbitrum\t%s\t%s\t%s\t-\t1\n' "$TOK1" "$OWNER" "$SPB"; } > "$MIXED_TSV"
set +e
MIXOUT="$(PROBIX_SCAN_BATCH_BIN="$WORK/scan-shared-stub.sh" PROBIX_DISCOVER_TO_BLOCK=119 \
  bash "$HERE/scan-address.sh" --batch --tsv "$MIXED_TSV" 2>&1)"
MIXRC=$?
set -e
if [ "$MIXRC" = "0" ] || ! printf '%s\n' "$MIXOUT" | grep -q "single chain"; then
  echo "discover-selftest: FAIL (batch mixed-chain must be refused): rc=$MIXRC" >&2
  printf '%s\n' "$MIXOUT" >&2
  exit 1
fi

# =================================================================================================
# A6 - batch parallelism: --jobs N splits the batch into N chunks (bounded by the container ceiling)
#      and merges deterministically by target order, verdicts BYTE-IDENTICAL to serial batch AND
#      per-row. Chunk boundaries must not shift, drop, duplicate, or reorder any target.
# =================================================================================================
# jobs=2 and jobs=3 partition the 5-target TSV into uneven contiguous chunks ([3,2] and [2,2,1]); the
# ordered merge must rebuild the exact serial stream. jobs=9 proves the cap: more jobs than the
# ceiling (or than targets) collapses to a valid run, still byte-identical.
B2_HUMAN="$(run_scan human --batch --jobs 2)";  B3_HUMAN="$(run_scan human --batch --jobs 3)"
B9_HUMAN="$(run_scan human --batch --jobs 9)"
B2_PROBIX="$(run_scan probix --batch --jobs 2)"; B3_PROBIX="$(run_scan probix --batch --jobs 3)"
if [ "$B2_HUMAN" != "$P_HUMAN" ] || [ "$B3_HUMAN" != "$P_HUMAN" ] || [ "$B9_HUMAN" != "$P_HUMAN" ] \
   || [ "$B2_PROBIX" != "$P_PROBIX" ] || [ "$B3_PROBIX" != "$P_PROBIX" ]; then
  echo "discover-selftest: FAIL (A6 parallel batch != per-row/serial): the ordered merge must be byte-identical" >&2
  echo "--- serial/per-row human ---" >&2; printf '%s\n' "$P_HUMAN"  | cat -A >&2
  echo "--- jobs=2 human ---"         >&2; printf '%s\n' "$B2_HUMAN" | cat -A >&2
  echo "--- jobs=3 human ---"         >&2; printf '%s\n' "$B3_HUMAN" | cat -A >&2
  exit 1
fi
# an invalid --jobs is rejected (never silently treated as serial).
set +e
JOUT="$(PROBIX_SCAN_BATCH_BIN="$WORK/scan-shared-stub.sh" PROBIX_DISCOVER_TO_BLOCK=119 PROBIX_SCAN_PERMIT2="$PERMIT2" \
  bash "$HERE/scan-address.sh" --batch --jobs 0 --tsv "$BATCH_TSV" 2>&1)"
JRC=$?
set -e
if [ "$JRC" = "0" ] || ! printf '%s\n' "$JOUT" | grep -q "jobs"; then
  echo "discover-selftest: FAIL (A6 --jobs 0 must be rejected): rc=$JRC" >&2
  printf '%s\n' "$JOUT" >&2
  exit 1
fi

# =================================================================================================
# A2 - multi-chain discovery: arbitrum + bsc (chain column + the right endpoint variable).
# =================================================================================================
# The canned cast is chain-agnostic (it dispatches on method/params), so running discovery with
# PROBIX_DISCOVER_CHAIN set to arbitrum / bsc must yield the SAME 7 live rows, each carrying that
# chain in column 2 (the value that flows into PROBIX_SCAN_CHAIN downstream).
for CH in arbitrum bsc optimism base polygon; do
  GOT_CH="$(
    PROBIX_DISCOVER_CAST_STUB="$WORK/cast-stub.sh" \
    PROBIX_DISCOVER_ADDRESS="$OWNER" PROBIX_DISCOVER_CHAIN="$CH" \
    PROBIX_DISCOVER_FROM_BLOCK=100 PROBIX_DISCOVER_TO_BLOCK=119 PROBIX_DISCOVER_CHUNK=10 \
    PROBIX_SCAN_PERMIT2="$PERMIT2" \
    bash "$HERE/discover.sh" 2>/dev/null
  )"
  rows_ch="$(printf '%s\n' "$GOT_CH" | grep -c . || true)"
  bad_ch="$(printf '%s\n' "$GOT_CH" | awk -F'\t' -v c="$CH" 'NF>0 && $2!=c{print}')"
  if [ "$rows_ch" != "7" ] || [ -n "$bad_ch" ]; then
    echo "discover-selftest: FAIL (multi-chain $CH): rows=$rows_ch, wrong chain column:" >&2
    printf '%s\n' "$bad_ch" >&2
    exit 1
  fi
done

# Endpoint-variable mapping, OFFLINE (no Docker, no RPC): with no cast stub and the chain's
# *_FORK_URL unset, discovery references EXACTLY that chain's variable - the URL is read before any
# `docker run`, so the mapping is proven without a container ever starting.
check_endpoint_var() {   # <chain> <expected-var>
  local ch="$1" var="$2" out rc
  set +e
  out="$(env -u MAINNET_FORK_URL -u ARBITRUM_FORK_URL -u BSC_FORK_URL \
    -u OPTIMISM_FORK_URL -u BASE_FORK_URL -u POLYGON_FORK_URL \
    PROBIX_DISCOVER_ADDRESS="$OWNER" PROBIX_DISCOVER_CHAIN="$ch" \
    PROBIX_DISCOVER_FROM_BLOCK=100 PROBIX_DISCOVER_TO_BLOCK=119 PROBIX_DISCOVER_CHUNK=10 \
    bash "$HERE/discover.sh" 2>&1)"
  rc=$?
  set -e
  if [ "$rc" = "0" ] || ! printf '%s\n' "$out" | grep -q "$var"; then
    echo "discover-selftest: FAIL (endpoint var for $ch): rc=$rc, expected a reference to $var" >&2
    printf '%s\n' "$out" >&2
    exit 1
  fi
}
check_endpoint_var arbitrum ARBITRUM_FORK_URL
check_endpoint_var bsc      BSC_FORK_URL
check_endpoint_var optimism OPTIMISM_FORK_URL
check_endpoint_var base     BASE_FORK_URL
check_endpoint_var polygon  POLYGON_FORK_URL

# =================================================================================================
# A2 - ERC-1155 held-id resolution (ApprovalForAll shared with ERC-721; id lives in log DATA).
# =================================================================================================
# A dedicated stub: three ERC-1155 collections the owner granted ApprovalForAll. 1155A resolves a
# held id via TransferSingle (data=id,value) confirmed by balanceOfBatch>0; 1155B via TransferBatch
# (ABI id array) where only the second id is still held; 1155C has a TransferSingle candidate but
# balanceOfBatch=0 -> no confirmed id -> '?'. The ERC-721 1-arg balanceOf reverts (as a real 1155
# does), so only the 1155 path can resolve these.
C11A="0x0000000000000000000000000000000000001a01"; O11A="0x0000000000000000000000000000000000001a0b"
C11B="0x0000000000000000000000000000000000001b01"; O11B="0x0000000000000000000000000000000000001b0b"
C11C="0x0000000000000000000000000000000000001c01"; O11C="0x0000000000000000000000000000000000001c0b"
cat > "$WORK/cast-stub-1155.sh" <<'STUB1155'
#!/usr/bin/env bash
set -euo pipefail
all="$*"
OWNER="0x00000000000000000000000000000000000000aa"
C11A="0x0000000000000000000000000000000000001a01"; O11A="0x0000000000000000000000000000000000001a0b"
C11B="0x0000000000000000000000000000000000001b01"; O11B="0x0000000000000000000000000000000000001b0b"
C11C="0x0000000000000000000000000000000000001c01"; O11C="0x0000000000000000000000000000000000001c0b"
T_AFA="0x17307eab39ab6107e8899845ad3d59bd9653f200f220920489ca2b5937696c31"
T_SINGLE="0xc3d58168c5ae7397731d063d5bbf3d657854427343f4c083240f7aacaa2d0f62"
T_BATCH="0x4a39dc06d4c0dbc64b70af90fd698a233a518aa5d07e595d983b8c0526c8f7fb"
t32() { printf '0x%064s' "${1#0x}" | tr ' ' '0'; }
w()   { printf '%064x' "$1"; }
log() { printf '{"address":"%s","topics":[%s],"data":"%s"}' "$1" "$2" "$3"; }
case "$1" in
  rpc)
    method="$2"; params="$3"
    case "$method" in
      eth_getBlockByNumber) echo '{"timestamp":"0x6553f100"}' ;;
      eth_getLogs)
        first=0; case "$params" in *'"fromBlock":"0x64"'*) first=1 ;; esac
        if [ "$first" != 1 ]; then echo '[]'; exit 0; fi
        case "$params" in
          *"$T_AFA"*)
            printf '['
            log "$C11A" "\"$T_AFA\",\"$(t32 "$OWNER")\",\"$(t32 "$O11A")\"" "0x"; printf ','
            log "$C11B" "\"$T_AFA\",\"$(t32 "$OWNER")\",\"$(t32 "$O11B")\"" "0x"; printf ','
            log "$C11C" "\"$T_AFA\",\"$(t32 "$OWNER")\",\"$(t32 "$O11C")\"" "0x"
            printf ']' ;;
          *"$T_SINGLE"*)
            # TransferSingle data = id,value. A -> id 8803; C -> id 5. B has none.
            case "$params" in
              *"$C11A"*) printf '['; log "$C11A" "\"$T_SINGLE\",\"$(t32 "$O11A")\",\"$(t32 0)\",\"$(t32 "$OWNER")\"" "0x$(w 8803)$(w 1)"; printf ']' ;;
              *"$C11C"*) printf '['; log "$C11C" "\"$T_SINGLE\",\"$(t32 "$O11C")\",\"$(t32 0)\",\"$(t32 "$OWNER")\"" "0x$(w 5)$(w 1)"; printf ']' ;;
              *) echo '[]' ;;
            esac ;;
          *"$T_BATCH"*)
            # TransferBatch data = ABI(uint256[] ids, uint256[] values). B -> ids [1, 42].
            case "$params" in
              *"$C11B"*) printf '['; log "$C11B" "\"$T_BATCH\",\"$(t32 "$O11B")\",\"$(t32 0)\",\"$(t32 "$OWNER")\"" "0x$(w 64)$(w 160)$(w 2)$(w 1)$(w 42)$(w 2)$(w 100)$(w 200)"; printf ']' ;;
              *) echo '[]' ;;
            esac ;;
          *) echo '[]' ;;
        esac ;;
      *) echo 'null' ;;
    esac ;;
  call)
    case "$all" in
      *isApprovedForAll*) echo true ;;
      # balanceOfBatch confirm (match BEFORE the 1-arg balanceOf): A holds, B holds only the 2nd, C none
      *"$C11A"*balanceOfBatch*) echo '[7]' ;;
      *"$C11B"*balanceOfBatch*) echo '[0, 3]' ;;
      *"$C11C"*balanceOfBatch*) echo '[0]' ;;
      # ERC-1155 interface yes, ERC721Enumerable no
      *'supportsInterface(bytes4)(bool)'*0xd9b67a26*) echo true ;;
      *'supportsInterface(bytes4)(bool)'*0x780e9d63*) echo false ;;
      # ERC-721 1-arg balanceOf(address) reverts on a real 1155
      *'balanceOf(address)(uint256)'*) echo "execution reverted" >&2; exit 1 ;;
      *) echo 0 ;;
    esac ;;
  *) echo "stub1155: unhandled: $all" >&2; exit 3 ;;
esac
STUB1155
chmod +x "$WORK/cast-stub-1155.sh"

GOT_1155="$(
  PROBIX_DISCOVER_CAST_STUB="$WORK/cast-stub-1155.sh" \
  PROBIX_DISCOVER_ADDRESS="$OWNER" PROBIX_DISCOVER_CHAIN=mainnet \
  PROBIX_DISCOVER_FROM_BLOCK=100 PROBIX_DISCOVER_TO_BLOCK=119 PROBIX_DISCOVER_CHUNK=10 \
  PROBIX_DISCOVER_RETRIES=0 PROBIX_DISCOVER_BACKOFF=0 PROBIX_SCAN_PERMIT2="$PERMIT2" \
  bash "$HERE/discover.sh" 2>/dev/null
)"
EXP_1155="$(printf \
  'nft\tmainnet\t%s\t%s\t%s\t8803\t-\t-\t-\nnft\tmainnet\t%s\t%s\t%s\t42\t-\t-\t-\nnft\tmainnet\t%s\t%s\t%s\t?\t-\t-\t-\n' \
  "$C11A" "$OWNER" "$O11A" "$C11B" "$OWNER" "$O11B" "$C11C" "$OWNER" "$O11C" | LC_ALL=C sort -u)"
if [ "$GOT_1155" != "$EXP_1155" ]; then
  echo "discover-selftest: FAIL (A2 erc1155 held-id): TransferSingle->8803, TransferBatch->42 (2nd held), no-hold->'?'" >&2
  echo "--- expected ---" >&2; printf '%s\n' "$EXP_1155" | cat -A >&2
  echo "--- got ---"      >&2; printf '%s\n' "$GOT_1155" | cat -A >&2
  exit 1
fi

# =================================================================================================
# A7 - ERC-777 authorizeOperator discovery (OPT-IN: PROBIX_DISCOVER_ERC777=1; default TSV unchanged).
# =================================================================================================
# An isolated stub: the erc20/nft/permit2 getLogs all return empty, and one AuthorizedOperator log
# names operator OP777 (still authorized -> kept) and one names OP777X (revoked, isOperatorFor now
# false -> dropped). Confirms the opt-in flag surfaces exactly the live operator with the holder's
# current balance, and that WITHOUT the flag nothing ERC-777 is emitted (default path untouched).
# AuthorizedOperator(address,address) topic0 (derived via `cast keccak`, matching gate/discover.sh)
TOPIC_AUTH="0xf4caeb2d6ca8932a215a353d0703c326ec2d81fc68170f320eb2ab49e9df61f9"
TOK777="0x0000000000000000000000000000000000000771"
OP777="0x0000000000000000000000000000000000000077"
OP777X="0x0000000000000000000000000000000000000078"
cat > "$WORK/cast-stub-777.sh" <<STUB777
#!/usr/bin/env bash
set -euo pipefail
all="\$*"
log() { printf '{"address":"%s","topics":[%s],"data":"0x"}' "\$1" "\$2"; }
t32() { printf '0x%064s' "\${1#0x}" | tr ' ' '0'; }
case "\$1" in
  rpc)
    method="\$2"; params="\$3"
    case "\$method" in
      eth_getBlockByNumber) echo '{"timestamp":"0x6553f100"}' ;;
      eth_getLogs)
        first=0; case "\$params" in *'"fromBlock":"0x64"'*) first=1 ;; esac
        case "\$params" in
          *"$TOPIC_AUTH"*)
            if [ "\$first" = 1 ]; then
              printf '['
              log "$TOK777" '"$TOPIC_AUTH","'"\$(t32 $OP777)"'","'"\$(t32 $OWNER)"'"'; printf ','
              log "$TOK777" '"$TOPIC_AUTH","'"\$(t32 $OP777X)"'","'"\$(t32 $OWNER)"'"'
              printf ']'
            else echo '[]'; fi ;;
          *) echo '[]' ;;
        esac ;;
      *) echo 'null' ;;
    esac ;;
  call)
    case "\$all" in
      *"$TOK777"*isOperatorFor*"$OP777X"*) echo false ;;
      *"$TOK777"*isOperatorFor*"$OP777"*)  echo true ;;
      *"$TOK777"*balanceOf*) echo 500 ;;
      *) echo 0 ;;
    esac ;;
  *) echo "stub777: unhandled: \$all" >&2; exit 3 ;;
esac
STUB777
chmod +x "$WORK/cast-stub-777.sh"

run_777() {   # <erc777-flag 0|1> -> discovery TSV (stderr dropped)
  PROBIX_DISCOVER_CAST_STUB="$WORK/cast-stub-777.sh" \
  PROBIX_DISCOVER_ADDRESS="$OWNER" PROBIX_DISCOVER_CHAIN=mainnet \
  PROBIX_DISCOVER_FROM_BLOCK=100 PROBIX_DISCOVER_TO_BLOCK=119 PROBIX_DISCOVER_CHUNK=10 \
  PROBIX_SCAN_PERMIT2="$PERMIT2" PROBIX_DISCOVER_ERC777="$1" \
  bash "$HERE/discover.sh" 2>/dev/null
}
OFF_777="$(run_777 0)"
ON_777="$(run_777 1)"
EXP_777="$(printf 'erc777\tmainnet\t%s\t%s\t%s\t-\t500\t-\t-' "$TOK777" "$OWNER" "$OP777")"
if [ -n "$OFF_777" ] || [ "$ON_777" != "$EXP_777" ]; then
  echo "discover-selftest: FAIL (A7 erc777): default must be empty, opt-in must surface the live operator only" >&2
  echo "--- off (want empty) ---" >&2; printf '%s\n' "$OFF_777" | cat -A >&2
  echo "--- on  (want 1 row) ---" >&2; printf '%s\n' "$ON_777" | cat -A >&2
  exit 1
fi

# =================================================================================================
# A8 - discovery snapshot/diff (pure offline transform; no RPC/Docker). Added / gone / changed.
# =================================================================================================
OLD_SNAP="$WORK/snap.old.tsv"; NEW_SNAP="$WORK/snap.new.tsv"
{
  printf 'erc20\tmainnet\t%s\t%s\t%s\t-\t1000\n' "$TOK1" "$OWNER" "$SPA"   # unchanged
  printf 'erc20\tmainnet\t%s\t%s\t%s\t-\t500\n'  "$TOK2" "$OWNER" "$SPB"   # gone in NEW
  printf 'nft\tmainnet\t%s\t%s\t%s\t4310\t-\n'   "$COLN" "$OWNER" "$OPN"   # tokenid changes
} > "$OLD_SNAP"
{
  printf '# a comment line and the blank below must be ignored\n\n'
  printf 'erc20\tmainnet\t%s\t%s\t%s\t-\t1000\n' "$TOK1" "$OWNER" "$SPA"   # unchanged -> no line
  printf 'nft\tmainnet\t%s\t%s\t%s\t5000\t-\n'   "$COLN" "$OWNER" "$OPN"   # changed 4310 -> 5000
  printf 'permit2\tmainnet\t%s\t%s\t%s\t-\t9999\n' "$TOKP" "$OWNER" "$SPP" # added
} > "$NEW_SNAP"
DIFF_OUT="$(bash "$HERE/discover.sh" --diff "$OLD_SNAP" "$NEW_SNAP" 2>/dev/null)"
d_add="$(printf '%s\n' "$DIFF_OUT" | grep -c '^+' || true)"
d_gone="$(printf '%s\n' "$DIFF_OUT" | grep -c '^-' || true)"
d_chg="$(printf '%s\n' "$DIFF_OUT" | grep -c '^~' || true)"
d_lines="$(printf '%s\n' "$DIFF_OUT" | grep -c . || true)"
# the unchanged row must NOT appear; added=permit2, gone=TOK2, changed=COLN carrying both 4310 and 5000
if [ "$d_lines" != "3" ] || [ "$d_add" != "1" ] || [ "$d_gone" != "1" ] || [ "$d_chg" != "1" ] \
   || ! printf '%s\n' "$DIFF_OUT" | grep '^+' | grep -q "$TOKP" \
   || ! printf '%s\n' "$DIFF_OUT" | grep '^-' | grep -q "$TOK2" \
   || ! printf '%s\n' "$DIFF_OUT" | grep '^~' | grep -q "$COLN" \
   || ! printf '%s\n' "$DIFF_OUT" | grep '^~' | grep -q '4310' \
   || ! printf '%s\n' "$DIFF_OUT" | grep '^~' | grep -q '5000' \
   || printf '%s\n' "$DIFF_OUT" | grep -q "$SPA"; then
  echo "discover-selftest: FAIL (A8 snapshot diff): want +1/-1/~1 (3 lines), unchanged omitted" >&2
  printf '%s\n' "$DIFF_OUT" | cat -A >&2
  exit 1
fi
# determinism: re-running the diff gives byte-identical output.
DIFF_OUT2="$(bash "$HERE/discover.sh" --diff "$OLD_SNAP" "$NEW_SNAP" 2>/dev/null)"
if [ "$DIFF_OUT" != "$DIFF_OUT2" ]; then
  echo "discover-selftest: FAIL (A8 snapshot diff not deterministic)" >&2; exit 1
fi

# =================================================================================================
# A3 - eth_getLogs pagination: adaptive block-range bisection on a provider result cap, with dedup.
# =================================================================================================
# A stub that rejects ANY range wider than 3 blocks (as a free tier caps by result count), so the
# window must be bisected down to narrow pages. The SAME TOK1/SPA Approval is visible on two separate
# pages (block 100 and block 118); discovery must bisect, fetch every page, and collapse the
# duplicate to ONE deterministic row.
cat > "$WORK/cast-stub-page.sh" <<'PAGESTUB'
#!/usr/bin/env bash
set -euo pipefail
TOK1="0x1111111111111111111111111111111111111111"
SPA="0x2222222222222222222222222222222222222222"
OWNER="0x00000000000000000000000000000000000000aa"
T_ERC20="0x8c5be1e5ebec7d5bd14f71427d1e84f3dd0314c0f7b2291e5b200ac8c7c3b925"
t32() { printf '0x%064s' "${1#0x}" | tr ' ' '0'; }
log() { printf '{"address":"%s","topics":[%s],"data":"0x"}' "$1" "$2"; }
case "$1" in
  rpc)
    method="$2"; params="$3"
    case "$method" in
      eth_getBlockByNumber) echo '{"timestamp":"0x6553f100"}' ;;
      eth_getLogs)
        fh=$(printf '%s' "$params" | sed -n 's/.*"fromBlock":"0x\([0-9a-fA-F]*\)".*/\1/p')
        th=$(printf '%s' "$params" | sed -n 's/.*"toBlock":"0x\([0-9a-fA-F]*\)".*/\1/p')
        from=$((16#$fh)); to=$((16#$th)); span=$((to - from + 1))
        if [ "$span" -gt 3 ]; then echo "error: query returned more than 10000 results (range too wide)" >&2; exit 1; fi
        case "$params" in
          *"$T_ERC20"*)
            hit=0
            if [ "$from" -le 100 ] && [ "$to" -ge 100 ]; then
              printf '['; log "$TOK1" "\"$T_ERC20\",\"$(t32 "$OWNER")\",\"$(t32 "$SPA")\""; printf ']'; hit=1
            fi
            if [ "$from" -le 118 ] && [ "$to" -ge 118 ]; then
              printf '['; log "$TOK1" "\"$T_ERC20\",\"$(t32 "$OWNER")\",\"$(t32 "$SPA")\""; printf ']'; hit=1
            fi
            if [ "$hit" = 0 ]; then echo '[]'; fi ;;
          *) echo '[]' ;;
        esac ;;
      *) echo 'null' ;;
    esac ;;
  call)
    case "$*" in
      *"$TOK1"*allowance*"$SPA"*) echo 1000 ;;
      *) echo 0 ;;
    esac ;;
  *) echo "stubpage: unhandled: $*" >&2; exit 3 ;;
esac
PAGESTUB
chmod +x "$WORK/cast-stub-page.sh"

PAGE_OUT="$(
  PROBIX_DISCOVER_CAST_STUB="$WORK/cast-stub-page.sh" \
  PROBIX_DISCOVER_ADDRESS="$OWNER" PROBIX_DISCOVER_CHAIN=mainnet \
  PROBIX_DISCOVER_FROM_BLOCK=100 PROBIX_DISCOVER_TO_BLOCK=119 PROBIX_DISCOVER_CHUNK=20 \
  PROBIX_DISCOVER_RETRIES=0 PROBIX_DISCOVER_BACKOFF=0 PROBIX_SCAN_PERMIT2="$PERMIT2" \
  bash "$HERE/discover.sh" 2>"$WORK/page.err"
)"
PAGE_ERR="$(cat "$WORK/page.err")"
PAGE_EXP="$(printf 'erc20\tmainnet\t%s\t%s\t%s\t-\t1000\t-\t-' "$TOK1" "$OWNER" "$SPA")"
if [ "$PAGE_OUT" != "$PAGE_EXP" ] || ! printf '%s\n' "$PAGE_ERR" | grep -q "bisecting"; then
  echo "discover-selftest: FAIL (A3 pagination): a capped range must bisect and dedup to one row" >&2
  echo "--- stdout ---" >&2; printf '%s\n' "$PAGE_OUT" | cat -A >&2
  echo "--- stderr (want 'bisecting') ---" >&2; printf '%s\n' "$PAGE_ERR" | grep -i "bisect\|getLogs" >&2 || true
  exit 1
fi
rm -f "$WORK/page.err"

# =================================================================================================
# A5 - revoke plan: scan-address.sh --revoke-plan emits the EXACT revoke calldata per approval.
# =================================================================================================
# Pure offline transform of a cached TSV (no Docker/scan). The expected calldata below is NOT built by
# the same code under test - it is the verified output of `cast calldata` in the pinned Foundry image
# for these exact inputs, pasted here, so a mistake in the encoder is caught (anti-tautology).
REV_TSV="$WORK/revoke.tsv"
{
  printf 'erc20\tmainnet\t0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\t%s\t0x2222222222222222222222222222222222222222\t-\t1000\t-\t-\n' "$OWNER"
  printf 'nft\tmainnet\t0x1212121212121212121212121212121212121212\t%s\t0x1313131313131313131313131313131313131313\t4310\t-\t-\t-\n' "$OWNER"
  printf 'permit2\tmainnet\t0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\t%s\t0xcccccccccccccccccccccccccccccccccccccccc\t-\t5000\t2000000000\t1\n' "$OWNER"
  printf 'erc777\tmainnet\t0x7777777777777777777777777777777777777777\t%s\t0x8888888888888888888888888888888888888888\t-\t500\t-\t-\n' "$OWNER"
} > "$REV_TSV"
REV_OUT="$(PROBIX_DISCOVER_TO_BLOCK=119 PROBIX_SCAN_PERMIT2="$PERMIT2" bash "$HERE/scan-address.sh" --revoke-plan --tsv "$REV_TSV" 2>/dev/null)"
CD_ERC20="0x095ea7b300000000000000000000000022222222222222222222222222222222222222220000000000000000000000000000000000000000000000000000000000000000"
CD_NFT="0xa22cb46500000000000000000000000013131313131313131313131313131313131313130000000000000000000000000000000000000000000000000000000000000000"
CD_P2="0xcc53287f00000000000000000000000000000000000000000000000000000000000000200000000000000000000000000000000000000000000000000000000000000001000000000000000000000000bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb000000000000000000000000cccccccccccccccccccccccccccccccccccccccc"
CD_777="0xfad8b32a0000000000000000000000008888888888888888888888888888888888888888"
rev_lines="$(printf '%s\n' "$REV_OUT" | grep -c '^revoke' || true)"
if [ "$rev_lines" != "4" ] \
   || ! printf '%s\n' "$REV_OUT" | grep -qF "revoke	erc20	0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa	$CD_ERC20	" \
   || ! printf '%s\n' "$REV_OUT" | grep -qF "revoke	nft	0x1212121212121212121212121212121212121212	$CD_NFT	" \
   || ! printf '%s\n' "$REV_OUT" | grep -qF "revoke	permit2	$PERMIT2	$CD_P2	" \
   || ! printf '%s\n' "$REV_OUT" | grep -qF "revoke	erc777	0x7777777777777777777777777777777777777777	$CD_777	"; then
  echo "discover-selftest: FAIL (A5 revoke-plan): calldata must match cast calldata byte-for-byte for all 4 kinds" >&2
  printf '%s\n' "$REV_OUT" | cat -A >&2
  exit 1
fi

# =================================================================================================
# A10 - property/fuzz: seeded random TSVs must (a) never panic, (b) map N input rows to N verdicts,
#        (c) produce batch output BYTE-IDENTICAL to per-row. Reuses the shared scan stub from A1.
# =================================================================================================
# A seeded awk PRNG emits a random but grammar-valid 9-column TSV (single chain, so --batch is legal):
# random kind, random 40-hex token/spender, and - crucially - the full tokenid spectrum (a number, a
# held-but-unknown '?', and a none '-') plus random amount/expiration/nonce. Any fuzzed input that
# makes the two orchestration paths disagree, crash, or drop/duplicate a row is a real bug.
fuzz_tsv() {   # <seed> <nrows> -> TSV on stdout
  # Own MINSTD LCG (not awk srand/rand, which mawk does NOT reproduce across processes): integer-exact
  # (s*16807 < 2^53), so the same seed always yields the same TSV in any awk.
  awk -v seed="$1" -v n="$2" -v own="$OWNER" '
    function nr(){ gs=(gs*16807)%2147483647; return gs/2147483647; }
    BEGIN{
      gs=seed%2147483647; if(gs<=0) gs+=2147483646;
      split("erc20 nft permit2 erc777", K, " ");
      for(r=0;r<n;r++){
        k=K[int(nr()*4)+1];
        tok="0x"; sp="0x";
        for(i=0;i<40;i++){ tok=tok sprintf("%x",int(nr()*16)); sp=sp sprintf("%x",int(nr()*16)); }
        tid="-";
        if(k=="nft"){ c=int(nr()*3); if(c==0) tid=int(nr()*100000); else if(c==1) tid="?"; }
        amt=(k=="nft")?"-":int(nr()*1000000);
        xp="-"; nc="-";
        if(k=="permit2"){ xp=1000000000+int(nr()*1000000000); nc=int(nr()*1000); }
        printf "%s\tmainnet\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", k, tok, own, sp, tid, amt, xp, nc;
      }
    }'
}
run_scan_tsv() {   # <emit> <tsv> [extra args] -> stdout stream
  local emit="$1" tsv="$2"; shift 2
  PROBIX_SCAN_BIN="$WORK/scan-shared-stub.sh" PROBIX_SCAN_BATCH_BIN="$WORK/scan-shared-stub.sh" \
  PROBIX_DISCOVER_CHAIN=mainnet PROBIX_DISCOVER_TO_BLOCK=119 PROBIX_SCAN_PERMIT2="$PERMIT2" \
  bash "$HERE/scan-address.sh" --emit "$emit" --tsv "$tsv" "$@" 2>/dev/null
}
for seed in 1 7 42 100 2718 31337; do
  FZ="$WORK/fuzz.$seed.tsv"; fuzz_tsv "$seed" 13 > "$FZ"
  # (reproducibility) the same seed yields a byte-identical TSV
  if [ "$(cat "$FZ")" != "$(fuzz_tsv "$seed" 13)" ]; then
    echo "discover-selftest: FAIL (A10 fuzz seed=$seed not reproducible)" >&2; exit 1
  fi
  nrows="$(grep -c . "$FZ")"
  set +e
  PF="$(run_scan_tsv human "$FZ")";          PR=$?
  BF="$(run_scan_tsv human "$FZ" --batch)";  BR=$?
  PP="$(run_scan_tsv probix "$FZ")";         PPR=$?
  BP="$(run_scan_tsv probix "$FZ" --batch)"; BPR=$?
  RV="$(run_scan_tsv human "$FZ"; printf '::'; PROBIX_DISCOVER_TO_BLOCK=119 bash "$HERE/scan-address.sh" --revoke-plan --tsv "$FZ" 2>/dev/null)"; RVR=$?
  set -e
  pf_rows="$(printf '%s\n' "$PF" | grep -c .)"
  if [ "$PR" != 0 ] || [ "$BR" != 0 ] || [ "$PPR" != 0 ] || [ "$BPR" != 0 ] || [ "$RVR" != 0 ]; then
    echo "discover-selftest: FAIL (A10 fuzz seed=$seed panicked): rc per/batch human=$PR/$BR probix=$PPR/$BPR revoke=$RVR" >&2
    cat -A "$FZ" >&2; exit 1
  fi
  if [ "$PF" != "$BF" ] || [ "$PP" != "$BP" ]; then
    echo "discover-selftest: FAIL (A10 fuzz seed=$seed): batch output != per-row" >&2
    echo "--- per-row human ---" >&2; printf '%s\n' "$PF" | cat -A >&2
    echo "--- batch human ---"   >&2; printf '%s\n' "$BF" | cat -A >&2
    exit 1
  fi
  if [ "$pf_rows" != "$nrows" ]; then
    echo "discover-selftest: FAIL (A10 fuzz seed=$seed): parser mapped $pf_rows rows, expected $nrows" >&2
    cat -A "$FZ" >&2; exit 1
  fi
done

echo "discover-selftest: PASS"
echo "  discover: 7 live rows (erc20/5x nft/permit2); dropped dead (erc20-zero, nft-false, permit2-expired);"
echo "            ignored ERC-721-single (4-topic); deduped cross-chunk."
echo "  nft held-id: Enumerable->4310, Transfer-scan(ownerOf==owner)->777, held-but-no-hit->'?', balance0->'-', balanceOf-revert->'?'."
echo "  scan-address --plan: 7 targets mapped to frozen scan.sh env, pinned at state block 119; hint only when id resolved."
echo "  verdict map: resolved id->VULNERABLE, '-'->SAFE, '?'->UNKNOWN (battery SAFE overridden, triage kept)."
echo "  address-flow CI: --emit probix -> report.sh (7 findings, 2 vulnerable, 2 undetermined) -> sarif.sh"
echo "            (2 held-id-undetermined results, level note, NOT suppressed; '?'->UNKNOWN in slot 3)."
echo "  --tsv cache/slice: re-score a pre-discovered TSV (comments/blanks skipped) without re-discovery"
echo "            -> report 3/1/1, sarif 1 held-id-undetermined (not suppressed); default path unchanged."
echo "  error path: a rejected eth_getLogs retries (bounded) then hard-fails (rc=$FAILRC) with a free-tier hint, no silent empty."
echo "  A9 resilience: a transient (429) getLogs is retried with backoff and recovered to the full correct TSV."
echo "  A7 erc777: opt-in (PROBIX_DISCOVER_ERC777=1) surfaces a live AuthorizedOperator (revoked dropped); default empty."
echo "  A2 erc1155 held-id: TransferSingle->held id, TransferBatch->first still-held id (balanceOfBatch>0), none->'?'."
echo "  A8 snapshot/diff: --diff OLD NEW -> +added / -gone / ~changed (unchanged omitted), deterministic, pure offline."
echo "  A3 pagination: a provider result-cap rejection auto-bisects the block range down to pages; cross-page dup deduped."
echo "  A1 permit2 detail: live rows carry expiration+nonce (cols 8-9), non-permit2 '-' '-'; expired/zero candidate dropped LOUDLY on stderr."
echo "  A5 revoke-plan: --revoke-plan emits exact approve(0)/setApprovalForAll(false)/Permit2-lockdown/revokeOperator calldata (cast-verified), pure offline."
echo "  A10 property/fuzz: seeded random TSVs (full tokenid spectrum) -> 0 panics, N rows->N verdicts, batch==per-row, revoke-plan clean; reproducible per seed."
echo "  batch (--batch): 5 targets in one forge run; human TSV AND probix stream byte-identical to per-row"
echo "            (report 5/1/1 == per-row); mixed-chain TSV refused (one fork per batch)."
echo "  A6 batch parallelism: --jobs {2,3,9} split into bounded chunks, ordered merge byte-identical to serial/per-row; --jobs 0 rejected."
echo "  multi-chain: discovery on arbitrum/bsc/optimism/base/polygon yields the same 7 rows (chain in col 2);"
echo "            endpoint-var mapping proven offline per chain (arbitrum/bsc/optimism/base/polygon -> *_FORK_URL)."
exit 0
