#!/usr/bin/env bash
# approval.locker / address-mode DISCOVERY - "give an address -> list its LIVE approvals".
#
# address-mode (gate/scan.sh) needs an explicit (token, owner, spender) target. This step closes
# the gap in front of it: input is a single (address, chain), output is every LIVE, non-zero
# standing approval that address still has, one per line in a fixed TSV. The orchestrator
# (gate/scan-address.sh) feeds each row to the FROZEN scan.sh as PROBIX_SCAN_* env.
#
# It enumerates, then confirms CURRENT state (a historical Approval log alone is not a live
# exposure - it may have been revoked or spent):
#   - erc20   : Approval(owner,spender,value) logs with owner=address  ->  allowance(owner,spender) > 0
#   - nft     : ApprovalForAll(owner,operator,approved) logs            ->  isApprovedForAll(owner,operator) == true
#   - permit2 : canonical Permit2 Approval/Permit logs with owner=address -> allowance(owner,token,spender)
#               with amount > 0 AND expiration in the future
#
# Verify BY BODY: events/selectors are matched by their standard topic0 / 4-byte selector, never by
# any contract name. ERC-20 Approval and ERC-721 single-token Approval share topic0
# (0x8c5be1e5...); they are told apart by indexed-topic count (ERC-20 = 3 topics, ERC-721 single
# = 4), so an NFT per-token approval is never miscounted as an ERC-20 allowance. NFT discovery is
# scoped to ApprovalForAll (the blanket-operator drain primitive); per-token approve() is out of
# discovery scope by design (narrower, not a blanket pull).
#
# For a live ApprovalForAll the `tokenid` field is resolved to a REAL held id (so the frozen battery
# drains an asset the owner actually holds, not a guessed low id): ERC721Enumerable fast-path
# (interface id 0x780e9d63 + tokenOfOwnerByIndex), else a Transfer-log + ownerOf scan, else '-' when
# balanceOf is 0 (nothing to drain) or '?' when held but undetermined. This is ENRICHMENT of an
# already-confirmed approval: a failed resolution degrades loudly to '?'/'-', it never aborts.
#
# TOOLCHAIN / ANTI-FREEZE: on-chain reads go through `cast` inside the digest-pinned Foundry image
# used by the gate; every `docker run` carries --cpus (MANDATORY), a memory cap and --rm, and runs
# sequentially (never more than one of this script's containers at a time). The RPC endpoint is read
# from <CHAIN>_FORK_URL and passed as an env var into the container, never baked into source or logs.
#
# OFFLINE REPRODUCIBILITY: this script BUILDS the enumeration; a LIVE run (real RPC) is the owner's
# step (same as the address-mode transcript). gate/discover-selftest.sh exercises the full
# parse/dedup/confirm/emit pipeline offline by setting PROBIX_DISCOVER_CAST_STUB to a canned `cast`,
# so no network or Docker is needed to prove the TSV contract.
#
# Usage (live, owner):
#   MAINNET_FORK_URL=... \
#   PROBIX_DISCOVER_ADDRESS=0x<account> \
#   PROBIX_DISCOVER_CHAIN=mainnet \
#   PROBIX_DISCOVER_FROM_BLOCK=<n> PROBIX_DISCOVER_TO_BLOCK=<n> \
#   bash gate/discover.sh            # -> TSV on stdout
#
# Output TSV (stdout, one live approval per line, TAB-separated; FIXED contract - 7 columns):
#   kind   chain   token   owner   spender   tokenid   amount
#   kind    : erc20 | nft | permit2
#   tokenid : erc20/permit2 -> '-' (unused). nft -> one of:
#               <number>  a REAL tokenId the owner still holds (so the frozen battery drains a real
#                         asset instead of guessing low ids - a high held id was missed in a live run);
#                         resolved via ERC721Enumerable tokenOfOwnerByIndex, or a Transfer-log
#                         candidate confirmed by ownerOf == owner at the state block;
#               '-'       the owner holds NONE now (balanceOf == 0): the approval is live but there is
#                         nothing to drain right now, so a downstream SAFE is honest. The standing
#                         approval is STILL emitted as a row - a future deposit would be drainable,
#                         so the latent exposure stays visible;
#               '?'       tokens are held but the exact id is undetermined (a non-Enumerable
#                         collection with no Transfer hit in the window, e.g. on a free tier) -> the
#                         orchestrator reports an explicit UNKNOWN verdict, never a (false) SAFE.
#   amount  : current live base-units (erc20 allowance / permit2 amount) or '-' (nft)
set -euo pipefail

TAB=$'\t'

# ---- standard event topics (verified by `cast keccak`, not hand-written) ----
TOPIC_ERC20_APPROVAL="0x8c5be1e5ebec7d5bd14f71427d1e84f3dd0314c0f7b2291e5b200ac8c7c3b925"   # Approval(address,address,uint256)
TOPIC_APPROVAL_FOR_ALL="0x17307eab39ab6107e8899845ad3d59bd9653f200f220920489ca2b5937696c31" # ApprovalForAll(address,address,bool)
TOPIC_PERMIT2_APPROVAL="0xda9fa7c1b00402c17d0161b249b1ab8bbec047c5a52207b9c112deffd817036b"  # Approval(address,address,address,uint160,uint48)
TOPIC_PERMIT2_PERMIT="0xc6a377bfc4eb120024a8ac08eef205be16b817020812c73223e81d1bdb9708ec"    # Permit(address,address,address,uint160,uint48,uint48)
TOPIC_ERC721_TRANSFER="0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"  # Transfer(address,address,uint256)
ERC721_ENUMERABLE_ID="0x780e9d63"                                                            # ERC-165 interface id of IERC721Enumerable

# ---- config (env) ----
ADDRESS="${PROBIX_DISCOVER_ADDRESS:?discover: set PROBIX_DISCOVER_ADDRESS (the account to enumerate)}"
CHAIN="${PROBIX_DISCOVER_CHAIN:-mainnet}"
FROM_BLOCK="${PROBIX_DISCOVER_FROM_BLOCK:?discover: set PROBIX_DISCOVER_FROM_BLOCK (window start; free-tier getLogs is chunked)}"
TO_BLOCK="${PROBIX_DISCOVER_TO_BLOCK:?discover: set PROBIX_DISCOVER_TO_BLOCK (window end / the block state is read at)}"
CHUNK="${PROBIX_DISCOVER_CHUNK:-10}"                 # free-tier getLogs span (~10 blocks/request)
PERMIT2="${PROBIX_SCAN_PERMIT2:-0x000000000022D473030F116dDEE9F6B43aC78BA3}"  # canonical Permit2
IMAGE="ghcr.io/foundry-rs/foundry@sha256:043752653d5be351c71709091b3db97c4421c907eb40ea294195e7f532aadf46"
CPUS="${PROBIX_DISCOVER_CPUS:-2}"
MEM="${PROBIX_DISCOVER_MEM:-4g}"

case "$CHAIN" in
  mainnet)  CHAINVAR=MAINNET_FORK_URL ;;
  arbitrum) CHAINVAR=ARBITRUM_FORK_URL ;;
  bsc)      CHAINVAR=BSC_FORK_URL ;;
  *) echo "discover: unknown chain '$CHAIN'" >&2; exit 2 ;;
esac

# lowercase + 0x-left-pad a 20-byte address to a 32-byte topic
addr_to_topic() {
  local a="${1#0x}"; a="$(printf '%s' "$a" | tr 'A-F' 'a-f')"
  printf '0x%064s' "$a" | tr ' ' '0'
}
# last 40 hex of a 32-byte topic -> 0x-address (lowercase)
topic_to_addr() {
  local t="${1#0x}"; printf '0x%s' "$(printf '%s' "$t" | tr 'A-F' 'a-f' | tail -c 40)"
}
# a 32-byte topic tokenId -> decimal when it fits a shell integer, else a trimmed 0x-hex literal.
# Foundry's vm.envUint (how scan.sh reads PROBIX_SCAN_TOKENID) accepts BOTH decimal and 0x-hex, so a
# small id stays human-readable and a full 256-bit id (e.g. an ENS namehash) never overflows the shell.
hex_to_tokenid() {
  local h="${1#0x}"; h="$(printf '%s' "$h" | tr 'A-F' 'a-f')"
  while [ "${#h}" -gt 1 ] && [ "${h:0:1}" = "0" ]; do h="${h:1}"; done
  if [ "${#h}" -le 15 ]; then printf '%d' "0x$h"; else printf '0x%s' "$h"; fi
}

OWNER_TOPIC="$(addr_to_topic "$ADDRESS")"

# ---- the single choke point for every on-chain read ----
# Live: `cast` in the pinned Foundry image (--cpus mandatory, --rm, sequential, env-passed RPC).
# Offline: delegated to PROBIX_DISCOVER_CAST_STUB so the pipeline is testable with no Docker/RPC.
# The stub always sees clean, provider-independent arguments (no --rpc-url, no container details).
# The endpoint is handed to cast via ETH_RPC_URL (cast reads it natively), NOT a host-expanded
# --rpc-url: that keeps the URL out of the container argv (no `ps` leak) and avoids referencing a
# container-only var in the host shell. stderr is NOT swallowed, so a provider rejection surfaces
# (callers treat a non-zero cast as a hard error, never as an empty result).
cast_rpc() {   # cast_rpc <method> <json-params...>
  if [ -n "${PROBIX_DISCOVER_CAST_STUB:-}" ]; then "$PROBIX_DISCOVER_CAST_STUB" rpc "$@"; return; fi
  local url="${!CHAINVAR:?}"
  docker run --rm --cpus="$CPUS" --memory="$MEM" --memory-swap="$MEM" --pids-limit=1024 \
    -e ETH_RPC_URL="$url" -e HOME=/tmp --entrypoint cast "$IMAGE" rpc "$@"
}
cast_call() {  # cast_call <to> <sig> <args...>   (read at TO_BLOCK)
  if [ -n "${PROBIX_DISCOVER_CAST_STUB:-}" ]; then "$PROBIX_DISCOVER_CAST_STUB" call "$@" --block "$TO_BLOCK"; return; fi
  local url="${!CHAINVAR:?}"
  docker run --rm --cpus="$CPUS" --memory="$MEM" --memory-swap="$MEM" --pids-limit=1024 \
    -e ETH_RPC_URL="$url" -e HOME=/tmp --entrypoint cast "$IMAGE" call "$@" --block "$TO_BLOCK"
}

# A non-zero on-chain read is a HARD failure, never a silent empty result. On a free-tier endpoint a
# too-wide eth_getLogs is REJECTED (not returned empty), so swallowing it would report "0 approvals"
# for an address that may well have live ones. Fail loud with a fix hint instead.
rpc_fail() {
  { echo "discover: on-chain read failed ($1).";
    echo "discover:   A free/public endpoint caps eth_getLogs to a small span; a wide window is rejected, not empty.";
    echo "discover:   Reduce PROBIX_DISCOVER_CHUNK (now $CHUNK), narrow the block window, or use an archive endpoint.";
    echo "discover:   Refusing to emit a (misleading) empty result."; } >&2
  exit 1
}

# Parse an eth_getLogs JSON result into one line per log: <address>\t<topic1>\t<topic2>\t<topic3>\t<ntopics>
# Whitespace-stripped first (no JSON string value here contains spaces), then split per log object.
parse_logs() {
  tr -d ' \n\r\t' | awk -v RS='},{' '
    {
      addr=""; n=0; t1=""; t2=""; t3="";
      if (match($0, /"address":"0x[0-9a-fA-F]+"/)) {
        s=substr($0, RSTART, RLENGTH); gsub(/"address":"|"/, "", s); addr=s;
      }
      if (match($0, /"topics":\[[^]]*\]/)) {
        ts=substr($0, RSTART, RLENGTH); gsub(/"topics":\[|\]/, "", ts); gsub(/"/, "", ts);
        n=split(ts, a, ",");
        if (n>=2) t1=a[2]; if (n>=3) t2=a[3]; if (n>=4) t3=a[4];
      }
      # TAB is IFS-whitespace in the reader, so an empty field would collapse and shift the
      # columns: fill absent topics with "-" to keep all five fields present and positional.
      if (t1=="") t1="-"; if (t2=="") t2="-"; if (t3=="") t3="-";
      if (addr!="" && n>0) printf "%s\t%s\t%s\t%s\t%d\n", addr, t1, t2, t3, n;
    }'
}

# getLogs over the window in free-tier chunks. $1=filter-body-without-range (JSON fragment),
# emits raw concatenated JSON results.
getlogs_chunked() {
  local topics_json="$1" address_json="$2" b to hexf hext
  b="$FROM_BLOCK"
  while [ "$b" -le "$TO_BLOCK" ]; do
    to=$(( b + CHUNK - 1 )); [ "$to" -gt "$TO_BLOCK" ] && to="$TO_BLOCK"
    hexf="0x$(printf '%x' "$b")"; hext="0x$(printf '%x' "$to")"
    local filter="{\"fromBlock\":\"$hexf\",\"toBlock\":\"$hext\"${address_json}${topics_json}}"
    # `set -e` is NOT inherited into the $() that consumes this, so a failed chunk would otherwise be
    # swallowed and the function would still return 0 -> an empty, misleading result. Fail explicitly.
    cast_rpc eth_getLogs "$filter" || return 1
    b=$(( to + 1 ))
  done
}

# ---- NFT held-tokenId resolution (orchestrator-layer enrichment; scan.sh stays FROZEN) ----
# For a live ApprovalForAll (blanket operator) decide the `tokenid` TSV field, so the frozen battery
# is pointed at a REAL asset instead of guessing low ids (a high held id was missed in a live run).
# Three outcomes by design, so a false-negative is never masked as SAFE (prints exactly one token):
#   <number>  a tokenId the owner still holds   (Enumerable tokenOfOwnerByIndex, or a Transfer-log
#             candidate confirmed by ownerOf == owner at the state block)
#   '-'       the owner holds NONE now          (balanceOf == 0: approval live but nothing to drain
#             right now -> a downstream SAFE is honest; the row is still emitted, so the latent risk
#             of a future deposit stays visible)
#   '?'       tokens are held (or the count could not be read) but the id is undetermined
#             (non-Enumerable with no Transfer hit in the window, e.g. a free tier) -> the
#             orchestrator overrides the verdict to UNKNOWN rather than report a (false) SAFE
# Verify BY BODY: ERC721Enumerable by its ERC-165 interface id, the Transfer scan by the standard
# Transfer topic0 and its 4-topic (indexed tokenId) shape - never by a contract name. A read that
# cannot resolve an id degrades to '?'/'-' with a loud stderr note (never a swallowed empty result);
# the approval itself is already confirmed live, so resolution never aborts discovery.
nft_tokenid_field() {   # <token> <owner>  ->  prints <number> | '-' | '?'
  local token="$1" owner bal bal_known=0 supports tid tr_rows
  owner="$(printf '%s' "$2" | tr 'A-F' 'a-f')"

  # current holdings: ERC-721 balanceOf(address). A revert (ERC-1155 / nonstandard) leaves the count
  # UNKNOWN -> never claim '-' (which would assert "nothing to drain"); stay undetermined instead.
  if bal="$(cast_call "$token" 'balanceOf(address)(uint256)' "$owner" | awk '{print $1}')"; then
    bal="${bal%%[^0-9]*}"; [ -z "$bal" ] && bal=0; bal_known=1
  else
    echo "discover:   nft tokenid: balanceOf($token) read failed (ERC-1155 or nonstandard?); holdings undetermined" >&2
  fi
  if [ "$bal_known" = 1 ] && [ "$bal" = "0" ]; then
    echo "discover:   nft tokenid: owner holds 0 of $token now; approval live but nothing to drain -> '-' (latent)" >&2
    printf '%s' '-'; return 0
  fi

  # path 1: ERC721Enumerable fast-path (pure eth_call, free-tier friendly, no getLogs). supportsInterface
  # MUST confirm 0x780e9d63 BEFORE tokenOfOwnerByIndex - a bare call on a non-Enumerable token reverts.
  if supports="$(cast_call "$token" 'supportsInterface(bytes4)(bool)' "$ERC721_ENUMERABLE_ID" | awk '{print $1}')" \
     && [ "$supports" = "true" ]; then
    if tid="$(cast_call "$token" 'tokenOfOwnerByIndex(address,uint256)(uint256)' "$owner" 0 | awk '{print $1}')"; then
      tid="${tid%%[^0-9]*}"
      if [ -n "$tid" ]; then
        echo "discover:   nft tokenid: $token held id $tid via ERC721Enumerable" >&2
        printf '%s' "$tid"; return 0
      fi
    fi
  fi

  # path 2: non-Enumerable Transfer-log scan (needs an archive window). Transfer(from,to,tokenId) is
  # 4-topic for ERC-721 (indexed tokenId; a 3-topic Transfer is ERC-20). Scope to THIS collection and
  # to=owner, then confirm the candidate is STILL held (ownerOf == owner at the state block).
  if tr_rows="$(getlogs_chunked ",\"topics\":[\"$TOPIC_ERC721_TRANSFER\",null,\"$OWNER_TOPIC\"]" ",\"address\":\"$token\"" | parse_logs)"; then
    local _a _f _to id_t ntop idtok holder idout
    while IFS="$TAB" read -r _a _f _to id_t ntop; do
      [ -z "${_a:-}" ] && continue
      [ "$ntop" = "4" ] || continue            # ERC-721 Transfer (indexed tokenId), not ERC-20
      idtok="$id_t"                            # 32-byte hex tokenId: pass straight to cast as uint256
      if holder="$(cast_call "$token" 'ownerOf(uint256)(address)' "$idtok" | awk '{print $1}')"; then
        holder="$(printf '%s' "$holder" | tr 'A-F' 'a-f')"
        if [ "$holder" = "$owner" ]; then
          idout="$(hex_to_tokenid "$idtok")"
          echo "discover:   nft tokenid: $token held id $idout via Transfer-log scan (ownerOf==owner)" >&2
          printf '%s' "$idout"; return 0
        fi
      fi
    done <<<"$tr_rows"
  else
    echo "discover:   nft tokenid: $token Transfer-log scan failed (a free/public endpoint rejects a wide getLogs window)." >&2
    echo "discover:   Use an archive endpoint + a wider window for the exact held id." >&2
  fi

  # tokens are held (or the count is unknown) but no id resolved -> UNKNOWN, never a silent SAFE.
  echo "discover:   nft tokenid: $token holdings present/undetermined, held id unresolved -> '?'" >&2
  printf '%s' '?'; return 0
}

emit=()  # collected TSV rows

echo "discover: address=$ADDRESS chain=$CHAIN window=$FROM_BLOCK..$TO_BLOCK chunk=$CHUNK" >&2

# ---------- ERC-20 ----------
# Approval(owner,spender,value): topic0, topic1=owner. Keep ONLY 3-topic logs (ERC-20), not the
# 4-topic ERC-721 single-token Approval that shares topic0.
# Pre-fetch to a variable (not a pipe into the loop) so a getLogs failure aborts in THIS shell via
# the guard, rather than dying in a subshell and leaving the loop to run on empty input.
if ! erc20_rows="$(getlogs_chunked ",\"topics\":[\"$TOPIC_ERC20_APPROVAL\",\"$OWNER_TOPIC\"]" "" | parse_logs)"; then
  rpc_fail "eth_getLogs ERC-20 Approval"
fi
while IFS="$TAB" read -r token t1 spender_t _t3 ntopics; do
  [ -z "${token:-}" ] && continue
  [ "$ntopics" = "3" ] || continue               # verify-by-body: exclude ERC-721 single Approval
  spender="$(topic_to_addr "$spender_t")"
  key="erc20|$token|$spender"
  case " ${_seen_erc20:-} " in *" $key "*) continue ;; esac
  _seen_erc20="${_seen_erc20:-} $key"
  if ! allow="$(cast_call "$token" 'allowance(address,address)(uint256)' "$ADDRESS" "$spender" | awk '{print $1}')"; then
    rpc_fail "allowance($token)"
  fi
  allow="${allow%%[^0-9]*}"; [ -z "$allow" ] && allow=0
  if [ "$allow" != "0" ]; then
    emit+=("erc20$TAB$CHAIN$TAB$token$TAB$ADDRESS$TAB$spender$TAB-$TAB$allow")
  fi
done <<<"$erc20_rows"

# ---------- NFT (ApprovalForAll) ----------
if ! nft_rows="$(getlogs_chunked ",\"topics\":[\"$TOPIC_APPROVAL_FOR_ALL\",\"$OWNER_TOPIC\"]" "" | parse_logs)"; then
  rpc_fail "eth_getLogs ApprovalForAll"
fi
while IFS="$TAB" read -r token _t1 operator_t _t3 ntopics; do
  [ -z "${token:-}" ] && continue
  operator="$(topic_to_addr "$operator_t")"
  key="nft|$token|$operator"
  case " ${_seen_nft:-} " in *" $key "*) continue ;; esac
  _seen_nft="${_seen_nft:-} $key"
  if ! approved="$(cast_call "$token" 'isApprovedForAll(address,address)(bool)' "$ADDRESS" "$operator" | awk '{print $1}')"; then
    rpc_fail "isApprovedForAll($token)"
  fi
  if [ "$approved" = "true" ]; then
    # approval is confirmed live; resolve which real tokenId (if any) the owner still holds, so the
    # frozen battery targets a held asset. Enrichment only: '-'/'?' on failure, never a hard abort.
    tokenid="$(nft_tokenid_field "$token" "$ADDRESS")"
    emit+=("nft$TAB$CHAIN$TAB$token$TAB$ADDRESS$TAB$operator$TAB$tokenid$TAB-")
  fi
done <<<"$nft_rows"

# ---------- Permit2 (AllowanceTransfer) ----------
# Approval/Permit at canonical Permit2 with owner=topic1: topic2=token, topic3=spender.
# Keep only if the CURRENT standing allowance has amount>0 and expiration in the future.
# Block timestamp decides whether a Permit2 allowance is expired; a failed read must not silently
# become 0 (which would keep every allowance as "unexpired").
if ! blk_json="$(cast_rpc eth_getBlockByNumber "\"0x$(printf '%x' "$TO_BLOCK")\"" false)"; then
  rpc_fail "eth_getBlockByNumber($TO_BLOCK)"
fi
BLOCK_TS="$(printf '%s' "$blk_json" | tr -d ' \n\r\t' | awk 'match($0,/"timestamp":"0x[0-9a-fA-F]+"/){s=substr($0,RSTART,RLENGTH);gsub(/"timestamp":"0x|"/,"",s);print s}')"
[ -n "${BLOCK_TS:-}" ] || rpc_fail "block $TO_BLOCK has no timestamp"
BLOCK_TS_DEC=$(( 16#$BLOCK_TS ))
if ! p2_rows="$(getlogs_chunked ",\"topics\":[[\"$TOPIC_PERMIT2_APPROVAL\",\"$TOPIC_PERMIT2_PERMIT\"],\"$OWNER_TOPIC\"]" ",\"address\":\"$PERMIT2\"" | parse_logs)"; then
  rpc_fail "eth_getLogs Permit2 Approval/Permit"
fi
while IFS="$TAB" read -r _permit2 _t1 token_t spender_t ntopics; do
  [ -z "${token_t:-}" ] && continue
  [ "$ntopics" = "4" ] || continue
  token="$(topic_to_addr "$token_t")"; spender="$(topic_to_addr "$spender_t")"
  key="permit2|$token|$spender"
  case " ${_seen_p2:-} " in *" $key "*) continue ;; esac
  _seen_p2="${_seen_p2:-} $key"
  if ! p2raw="$(cast_call "$PERMIT2" 'allowance(address,address,address)(uint160,uint48,uint48)' "$ADDRESS" "$token" "$spender")"; then
    rpc_fail "Permit2 allowance($token)"
  fi
  # here-string appends a trailing newline, so `read` does not return 1 at EOF under `set -e`
  read -r amount expiration _nonce <<<"$(printf '%s' "$p2raw" | tr '\n' ' ')"
  amount="${amount%%[^0-9]*}"; [ -z "$amount" ] && amount=0
  expiration="${expiration%%[^0-9]*}"; [ -z "$expiration" ] && expiration=0
  if [ "$amount" != "0" ] && [ "$expiration" -gt "$BLOCK_TS_DEC" ]; then
    emit+=("permit2$TAB$CHAIN$TAB$token$TAB$ADDRESS$TAB$spender$TAB-$TAB$amount")
  fi
done <<<"$p2_rows"

# ---- deterministic output ----
if [ "${#emit[@]}" -gt 0 ]; then
  printf '%s\n' "${emit[@]}" | LC_ALL=C sort -u
fi
echo "discover: ${#emit[@]} live approval(s) found" >&2
