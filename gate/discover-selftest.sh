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
  'erc20\tmainnet\t%s\t%s\t%s\t-\t1000\nnft\tmainnet\t%s\t%s\t%s\t4310\t-\nnft\tmainnet\t%s\t%s\t%s\t777\t-\nnft\tmainnet\t%s\t%s\t%s\t?\t-\nnft\tmainnet\t%s\t%s\t%s\t-\t-\nnft\tmainnet\t%s\t%s\t%s\t?\t-\npermit2\tmainnet\t%s\t%s\t%s\t-\t5000\n' \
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
if [ -n "${PROBIX_SCAN_TOKENID:-}" ]; then echo "PROBIX_VERDICT addr VULNERABLE"
else echo "PROBIX_VERDICT addr SAFE"; fi
echo "PROBIX_TRIAGE address-mode ${PROBIX_SCAN_SPENDER:-0x0} unknown-exposure impl=0x0"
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
  PROBIX_SCAN_PERMIT2="$PERMIT2" \
  bash "$HERE/discover.sh" 2>&1
)"
FAILRC=$?
set -e
if [ "$FAILRC" = "0" ] || ! printf '%s\n' "$FAILOUT" | grep -q "on-chain read failed" \
   || ! printf '%s\n' "$FAILOUT" | grep -q "Refusing to emit"; then
  echo "discover-selftest: FAIL (error path): a rejected eth_getLogs must abort non-zero with a hint, got rc=$FAILRC" >&2
  printf '%s\n' "$FAILOUT" >&2
  exit 1
fi

echo "discover-selftest: PASS"
echo "  discover: 7 live rows (erc20/5x nft/permit2); dropped dead (erc20-zero, nft-false, permit2-expired);"
echo "            ignored ERC-721-single (4-topic); deduped cross-chunk."
echo "  nft held-id: Enumerable->4310, Transfer-scan(ownerOf==owner)->777, held-but-no-hit->'?', balance0->'-', balanceOf-revert->'?'."
echo "  scan-address --plan: 7 targets mapped to frozen scan.sh env, pinned at state block 119; hint only when id resolved."
echo "  verdict map: resolved id->VULNERABLE, '-'->SAFE, '?'->UNKNOWN (battery SAFE overridden, triage kept)."
echo "  error path: a rejected eth_getLogs hard-fails (rc=$FAILRC) with a free-tier hint, no silent empty."
exit 0
