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
# Output TSV (stdout, one live approval per line, TAB-separated; 9 columns - cols 1-7 are the
# original FIXED contract, byte-identical; cols 8-9 are an additive detail tail, '-' when N/A):
#   kind   chain   token   owner   spender   tokenid   amount   expiration   nonce
#   kind    : erc20 | nft | permit2 | erc777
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
#   amount  : current live base-units (erc20 allowance / permit2 amount / erc777 balance) or '-' (nft)
#   expiration : permit2 -> the standing allowance's expiry (unix seconds, always in the future for an
#                emitted row); every other kind -> '-'. An expired/zeroed permit2 grant is NOT emitted
#                (it is not a live exposure) but IS reported loudly on stderr, never silently dropped.
#   nonce   : permit2 -> the allowance nonce at the state block; every other kind -> '-'.
set -euo pipefail

TAB=$'\t'

# ---- A8: snapshot diff (PURE OFFLINE; no RPC, no Docker, no live-config env) --------------------
# Compare two discovery TSV snapshots of the SAME account taken at different times and report what
# changed, so a repeat scan shows only the delta. Deterministic, order-independent:
#   bash gate/discover.sh --diff OLD.tsv NEW.tsv      # NEW may be '-' to read from stdin
# An approval's IDENTITY is (kind, chain, token, owner, spender); its mutable fields are tokenid and
# amount (plus any trailing detail columns). Output, one per line, sorted and stable:
#   +  <row>                 appeared  (present in NEW, absent in OLD)
#   -  <row>                 gone      (present in OLD, absent in NEW: revoked / spent / expired)
#   ~  <id-cols> <old>|<new> changed   (same identity, mutable fields differ: e.g. allowance raised)
# Comment/blank lines are skipped in both inputs. This never reaches the network; it is a transform.
if [ "${1:-}" = "--diff" ]; then
  OLD_TSV="${2:?discover --diff: give OLD.tsv NEW.tsv}"
  NEW_TSV="${3:?discover --diff: give OLD.tsv NEW.tsv ('-' = stdin for NEW)}"
  [ -f "$OLD_TSV" ] || { echo "discover --diff: OLD not found: $OLD_TSV" >&2; exit 2; }
  if [ "$NEW_TSV" = "-" ]; then NEW_SRC=/dev/stdin; else
    [ -f "$NEW_TSV" ] || { echo "discover --diff: NEW not found: $NEW_TSV" >&2; exit 2; }
    NEW_SRC="$NEW_TSV"
  fi
  awk -F'\t' '
    function ident(  k){ k=$1 FS $2 FS $3 FS $4 FS $5; return k }
    function mut(){ m=""; for(i=6;i<=NF;i++) m=m (i>6?FS:"") $i; return m }
    FNR==NR {
      if ($0 ~ /^[[:space:]]*(#|$)/) next
      ko=ident(); old[ko]=$0; oldmut[ko]=mut(); next
    }
    {
      if ($0 ~ /^[[:space:]]*(#|$)/) next
      kn=ident(); new[kn]=$0; newmut[kn]=mut(); seen[kn]=1
      if (!(kn in old))            { add[kn]=$0 }
      else if (oldmut[kn]!=mut())  { chg[kn]=kn "\t" oldmut[kn] "|" mut() }
    }
    END {
      for (k in new)  if (k in add) print "+\t" add[k]
      for (k in old)  if (!(k in seen)) print "-\t" old[k]
      for (k in chg)  print "~\t" chg[k]
    }
  ' "$OLD_TSV" "$NEW_SRC" | LC_ALL=C sort
  exit 0
fi

# ---- standard event topics (verified by `cast keccak`, not hand-written) ----
TOPIC_ERC20_APPROVAL="0x8c5be1e5ebec7d5bd14f71427d1e84f3dd0314c0f7b2291e5b200ac8c7c3b925"   # Approval(address,address,uint256)
TOPIC_APPROVAL_FOR_ALL="0x17307eab39ab6107e8899845ad3d59bd9653f200f220920489ca2b5937696c31" # ApprovalForAll(address,address,bool)
TOPIC_PERMIT2_APPROVAL="0xda9fa7c1b00402c17d0161b249b1ab8bbec047c5a52207b9c112deffd817036b"  # Approval(address,address,address,uint160,uint48)
TOPIC_PERMIT2_PERMIT="0xc6a377bfc4eb120024a8ac08eef205be16b817020812c73223e81d1bdb9708ec"    # Permit(address,address,address,uint160,uint48,uint48)
TOPIC_ERC721_TRANSFER="0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"  # Transfer(address,address,uint256)
ERC721_ENUMERABLE_ID="0x780e9d63"                                                            # ERC-165 interface id of IERC721Enumerable
TOPIC_ERC777_AUTHORIZED_OPERATOR="0xf4caeb2d6ca8932a215a353d0703c326ec2d81fc68170f320eb2ab49e9df61f9"  # AuthorizedOperator(address operator,address holder)
TOPIC_ERC1155_TRANSFER_SINGLE="0xc3d58168c5ae7397731d063d5bbf3d657854427343f4c083240f7aacaa2d0f62"  # TransferSingle(op,from,to,id,value)
TOPIC_ERC1155_TRANSFER_BATCH="0x4a39dc06d4c0dbc64b70af90fd698a233a518aa5d07e595d983b8c0526c8f7fb"   # TransferBatch(op,from,to,ids[],values[])
ERC1155_INTERFACE_ID="0xd9b67a26"                                                            # ERC-165 interface id of IERC1155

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
# free-tier resilience: a rate-limited / transient getLogs is retried a BOUNDED number of times with
# linear backoff before the honest hard-fail. Retries never turn a failure into a silent empty result
# (the final give-up still exits non-zero through rpc_fail); they only absorb a transient 429 / blip.
RETRIES="${PROBIX_DISCOVER_RETRIES:-2}"              # extra attempts after the first (0 = no retry)
BACKOFF="${PROBIX_DISCOVER_BACKOFF:-2}"              # base seconds; attempt k waits k*BACKOFF (0 = none)
# ERC-777 operator discovery is OPT-IN (PROBIX_DISCOVER_ERC777=1): the default TSV is unchanged.
# ERC-777 is rare on mainnet (its transfer hooks enabled reentrancy, so most ecosystems avoided it),
# so it is off by default and enumerated only when asked; see docs/DISCOVERY.md.
ERC777="${PROBIX_DISCOVER_ERC777:-0}"

# Chain -> its fork-endpoint variable and chain id. Discovery is chain-generic: the event topics,
# the Permit2 canonical address and the state-read ABIs are identical on every EVM chain, so only the
# endpoint variable (and the per-chain log-density note in docs/DISCOVERY.md) changes between chains.
case "$CHAIN" in
  mainnet)  CHAINVAR=MAINNET_FORK_URL;  CHAIN_ID=1 ;;
  arbitrum) CHAINVAR=ARBITRUM_FORK_URL; CHAIN_ID=42161 ;;
  bsc)      CHAINVAR=BSC_FORK_URL;      CHAIN_ID=56 ;;
  optimism) CHAINVAR=OPTIMISM_FORK_URL; CHAIN_ID=10 ;;
  base)     CHAINVAR=BASE_FORK_URL;     CHAIN_ID=8453 ;;
  polygon)  CHAINVAR=POLYGON_FORK_URL;  CHAIN_ID=137 ;;
  *) echo "discover: unknown chain '$CHAIN' (mainnet | arbitrum | bsc | optimism | base | polygon)" >&2; exit 2 ;;
esac

# Live path only (no cast stub): fail early and CLEARLY if this chain's endpoint variable is unset,
# naming the exact variable - the same per-chain diagnostic gate/scan.sh gives - instead of letting a
# bare indirect expansion fail later with a cryptic '!CHAINVAR' message. The offline selftest drives
# discovery through PROBIX_DISCOVER_CAST_STUB and needs no endpoint, so this never fires there.
if [ -z "${PROBIX_DISCOVER_CAST_STUB:-}" ] && [ -z "${!CHAINVAR:-}" ]; then
  echo "discover: $CHAINVAR unset (set the fork RPC endpoint for chain '$CHAIN', chain id $CHAIN_ID)." >&2
  exit 2
fi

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
# Run an on-chain read with BOUNDED retry + linear backoff. stdout (the JSON / call result) is
# captured and re-emitted only on success; stderr flows through on every attempt, so a provider
# rejection is never swallowed. A loud per-attempt diagnostic names the label and the attempt count.
# Returns the command's own non-zero code only after every attempt failed - the caller then hard-fails
# through rpc_fail / the live-confirm guards, so a flaky endpoint never yields a silent empty result.
with_retry() {   # with_retry <label> <cmd> [args...]
  local label="$1"; shift
  local attempt=0 max=$((RETRIES + 1)) out rc wait
  while :; do
    attempt=$((attempt + 1))
    if out="$("$@")"; then printf '%s' "$out"; return 0; else rc=$?; fi
    if [ "$attempt" -ge "$max" ]; then
      echo "discover:   $label failed after $attempt attempt(s) (last rc=$rc); giving up (no silent empty)." >&2
      return "$rc"
    fi
    wait=$((attempt * BACKOFF))
    echo "discover:   $label attempt $attempt/$max failed (rc=$rc); retrying in ${wait}s (transient / free-tier rate-limit?)." >&2
    [ "$wait" -gt 0 ] && sleep "$wait"
  done
}
cast_rpc() {   # cast_rpc <method> <json-params...>
  if [ -n "${PROBIX_DISCOVER_CAST_STUB:-}" ]; then with_retry "rpc $1" "$PROBIX_DISCOVER_CAST_STUB" rpc "$@"; return; fi
  local url="${!CHAINVAR:?}"
  with_retry "rpc $1" docker run --rm --cpus="$CPUS" --memory="$MEM" --memory-swap="$MEM" --pids-limit=1024 \
    -e ETH_RPC_URL="$url" -e HOME=/tmp --entrypoint cast "$IMAGE" rpc "$@"
}
cast_call() {  # cast_call <to> <sig> <args...>   (read at TO_BLOCK)
  if [ -n "${PROBIX_DISCOVER_CAST_STUB:-}" ]; then with_retry "call $1" "$PROBIX_DISCOVER_CAST_STUB" call "$@" --block "$TO_BLOCK"; return; fi
  local url="${!CHAINVAR:?}"
  with_retry "call $1" docker run --rm --cpus="$CPUS" --memory="$MEM" --memory-swap="$MEM" --pids-limit=1024 \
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

# Like parse_logs but emits ONLY each log's `data` field (hex, 0x-stripped), one per line - used by
# the ERC-1155 held-id scan, whose tokenId lives in `data` (TransferSingle) or an ABI-encoded array
# in `data` (TransferBatch), never in an indexed topic. Empty data is skipped.
parse_logs_data() {
  tr -d ' \n\r\t' | awk -v RS='},{' '
    { if (match($0, /"data":"0x[0-9a-fA-F]*"/)) {
        s=substr($0, RSTART, RLENGTH); gsub(/"data":"0x|"/, "", s); if (length(s)>0) print s } }'
}

# Fetch one [from,to] block range, ADAPTIVELY BISECTING when the provider still rejects it after the
# A9 retries. A free tier caps eth_getLogs by result COUNT, not only by span: an address with a dense
# Approval history can exceed the cap even inside the configured CHUNK. Retrying the same wide range
# (A9) cannot help a size cap, so on a persistent failure we halve the range and fetch each half,
# recursively, down to a single block. Ranges are disjoint and fetched left-to-right, so order is
# deterministic; cross-page duplicates (an approval re-seen in another page) are collapsed by the
# per-kind dedup guards and the final `sort -u`. A single block that still fails is an honest hard
# error (cannot subdivide further) - never a silent empty result.
getlogs_range() {   # <topics_json> <address_json> <from> <to>  -> raw JSON (concatenated)
  local topics_json="$1" address_json="$2" from="$3" to="$4" hexf hext filter out mid
  hexf="0x$(printf '%x' "$from")"; hext="0x$(printf '%x' "$to")"
  filter="{\"fromBlock\":\"$hexf\",\"toBlock\":\"$hext\"${address_json}${topics_json}}"
  if out="$(cast_rpc eth_getLogs "$filter")"; then printf '%s' "$out"; return 0; fi
  if [ "$from" -lt "$to" ]; then
    mid=$(( (from + to) / 2 ))
    echo "discover:   getLogs [$from,$to] rejected; bisecting to [$from,$mid]+[$((mid + 1)),$to] (provider log cap?)." >&2
    getlogs_range "$topics_json" "$address_json" "$from" "$mid" || return 1
    getlogs_range "$topics_json" "$address_json" "$((mid + 1))" "$to" || return 1
    return 0
  fi
  echo "discover:   getLogs single block $from still rejected; cannot subdivide further." >&2
  return 1
}

# getLogs over the window in free-tier chunks of CHUNK blocks, each fetched (and auto-bisected if the
# provider's result cap is still hit) by getlogs_range. $1=topics JSON fragment, $2=address fragment;
# emits raw concatenated JSON results.
getlogs_chunked() {
  local topics_json="$1" address_json="$2" b to
  b="$FROM_BLOCK"
  while [ "$b" -le "$TO_BLOCK" ]; do
    to=$(( b + CHUNK - 1 )); [ "$to" -gt "$TO_BLOCK" ] && to="$TO_BLOCK"
    # `set -e` is NOT inherited into the $() that consumes this, so a failed chunk would otherwise be
    # swallowed and the function would still return 0 -> an empty, misleading result. Fail explicitly.
    getlogs_range "$topics_json" "$address_json" "$b" "$to" || return 1
    b=$(( to + 1 ))
  done
}

# ---- ERC-1155 held-id resolution (orchestrator-layer enrichment) ----
# An ApprovalForAll on an ERC-1155 collection is the same blanket-operator primitive as ERC-721, but
# the held id lives in log DATA, not in an indexed topic, and holdings are read with the 2-arg
# balanceOf(address,uint256). Enumerate TransferSingle / TransferBatch into the owner (scoped to this
# collection, to=owner at topic3), collect candidate ids from `data`, then CONFIRM with
# balanceOfBatch(owner-repeated, ids) that at least one is still held now. Prints the first still-held
# id (0x-hex, which vm.envUint accepts), or empty when none is confirmed (caller then degrades to '?',
# never a guessed id). Verify BY BODY: the standard TransferSingle / TransferBatch topic0 and the
# ERC-1155 ERC-165 interface id, never a contract name.
# Extract the ids of an ABI-encoded TransferBatch `data` (uint256[] ids, uint256[] values): word0 is
# the byte-offset to the ids array, whose first word is its length, followed by that many id words.
erc1155_batch_ids() {   # <data-hex-no-0x>  ->  one 0x<64hex> id per line
  local d="$1" off start len i w
  [ "${#d}" -ge 64 ] || return 0
  off=$(( 16#${d:0:64} )); start=$(( off * 2 ))
  [ "${#d}" -ge $(( start + 64 )) ] || return 0
  len=$(( 16#${d:start:64} )); i=0
  while [ "$i" -lt "$len" ]; do
    w=$(( start + 64 + i * 64 ))
    [ "${#d}" -ge $(( w + 64 )) ] || break
    printf '0x%s\n' "${d:w:64}"
    i=$(( i + 1 ))
  done
}
erc1155_held_id() {   # <token> <owner-lowercase>  ->  prints a still-held 0x-hex id, or empty
  local token="$1" owner="$2" is1155 cands="" single_data batch_data d id bals n idx
  # confirm it really is ERC-1155 before the 2-arg balance reads (a bare call on a non-1155 reverts).
  is1155="$(cast_call "$token" 'supportsInterface(bytes4)(bool)' "$ERC1155_INTERFACE_ID" 2>/dev/null | awk '{print $1}')" || return 0
  [ "$is1155" = "true" ] || return 0

  # candidate ids from TransferSingle (data = id,value) scoped to this collection, to=owner.
  if single_data="$(getlogs_chunked ",\"topics\":[\"$TOPIC_ERC1155_TRANSFER_SINGLE\",null,null,\"$OWNER_TOPIC\"]" ",\"address\":\"$token\"" | parse_logs_data)"; then
    while IFS= read -r d; do [ -n "$d" ] && [ "${#d}" -ge 64 ] && cands="$cands 0x${d:0:64}"; done <<<"$single_data"
  fi
  # candidate ids from TransferBatch (data = ABI arrays) scoped to this collection, to=owner.
  if batch_data="$(getlogs_chunked ",\"topics\":[\"$TOPIC_ERC1155_TRANSFER_BATCH\",null,null,\"$OWNER_TOPIC\"]" ",\"address\":\"$token\"" | parse_logs_data)"; then
    while IFS= read -r d; do
      [ -z "$d" ] && continue
      while IFS= read -r id; do [ -n "$id" ] && cands="$cands $id"; done <<<"$(erc1155_batch_ids "$d")"
    done <<<"$batch_data"
  fi

  # dedup candidates (stable order)
  local uniq="" c
  for c in $cands; do case " $uniq " in *" $c "*) ;; *) uniq="$uniq $c" ;; esac; done
  [ -n "${uniq// /}" ] || return 0

  # confirm current holdings in ONE balanceOfBatch(owner-repeated, ids) call; keep the first id with a
  # positive balance. cast prints a uint256[] as "[v1, v2, ...]".
  local addrs="" ids=""
  for c in $uniq; do addrs="$addrs,$owner"; ids="$ids,$c"; done
  addrs="[${addrs#,}]"; ids="[${ids#,}]"
  bals="$(cast_call "$token" 'balanceOfBatch(address[],uint256[])(uint256[])' "$addrs" "$ids" 2>/dev/null)" || return 0
  bals="$(printf '%s' "$bals" | tr -d '[] ' )"
  n=0
  for c in $uniq; do
    n=$(( n + 1 ))
    idx="$(printf '%s' "$bals" | cut -d',' -f"$n")"; idx="${idx%%[^0-9]*}"
    if [ -n "$idx" ] && [ "$idx" != "0" ]; then
      printf '%s' "$(hex_to_tokenid "$c")"; return 0
    fi
  done
  return 0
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

  # path 3: ERC-1155 collection (ApprovalForAll is shared with ERC-721). The id lives in log DATA and
  # holdings use balanceOf(address,uint256), so the ERC-721 paths above never resolve it. Confirm the
  # 1155 interface, scan TransferSingle/TransferBatch into the owner, and balanceOfBatch-confirm a
  # still-held id. Enrichment only: empty on no confirmed id -> falls through to '?'.
  local id1155
  id1155="$(erc1155_held_id "$token" "$owner")"
  if [ -n "$id1155" ]; then
    echo "discover:   nft tokenid: $token held id $id1155 via ERC-1155 TransferSingle/Batch scan (balanceOfBatch>0)" >&2
    printf '%s' "$id1155"; return 0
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
    emit+=("erc20$TAB$CHAIN$TAB$token$TAB$ADDRESS$TAB$spender$TAB-$TAB$allow$TAB-$TAB-")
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
    emit+=("nft$TAB$CHAIN$TAB$token$TAB$ADDRESS$TAB$operator$TAB$tokenid$TAB-$TAB-$TAB-")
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
  read -r amount expiration nonce <<<"$(printf '%s' "$p2raw" | tr '\n' ' ')"
  amount="${amount%%[^0-9]*}"; [ -z "$amount" ] && amount=0
  expiration="${expiration%%[^0-9]*}"; [ -z "$expiration" ] && expiration=0
  nonce="${nonce%%[^0-9]*}"; [ -z "$nonce" ] && nonce=0
  if [ "$amount" != "0" ] && [ "$expiration" -gt "$BLOCK_TS_DEC" ]; then
    # A1: carry the standing allowance's expiration (unix ts) and nonce in the trailing detail cols.
    emit+=("permit2$TAB$CHAIN$TAB$token$TAB$ADDRESS$TAB$spender$TAB-$TAB$amount$TAB$expiration$TAB$nonce")
  else
    # Honest surfacing: a Permit2 grant log existed but the CURRENT allowance is expired or zeroed, so
    # it is not a live exposure and is dropped from the TSV. Say so LOUDLY (never a silent omission).
    reason="amount=0"; [ "$amount" != "0" ] && reason="expired (expiration=$expiration <= block_ts=$BLOCK_TS_DEC)"
    echo "discover:   permit2 candidate token=$token spender=$spender dropped: $reason (not live, omitted from TSV)" >&2
  fi
done <<<"$p2_rows"

# ---------- ERC-777 (authorizeOperator) [opt-in: PROBIX_DISCOVER_ERC777=1] ----------
# AuthorizedOperator(operator indexed, holder indexed): an ERC-777 holder let an operator move its
# tokens via operatorSend/operatorBurn - a standing-operator drain primitive like setApprovalForAll,
# but for a fungible balance (no per-token id, no amount cap). Enumerate logs where holder=address
# (topic2), then confirm the operator is STILL authorized now (isOperatorFor(operator,holder)==true;
# a later RevokedOperator turns this false). The row carries the holder's current balance as the
# amount at risk; it is emitted even at balance 0 (the authorization is live - a future deposit is
# drainable), the same latent-exposure rule as a blanket NFT operator. Verify BY BODY: the standard
# AuthorizedOperator topic0 and its 3-topic (sig, operator, holder) shape, never a contract name.
if [ "$ERC777" = "1" ]; then
  if ! erc777_rows="$(getlogs_chunked ",\"topics\":[\"$TOPIC_ERC777_AUTHORIZED_OPERATOR\",null,\"$OWNER_TOPIC\"]" "" | parse_logs)"; then
    rpc_fail "eth_getLogs AuthorizedOperator"
  fi
  while IFS="$TAB" read -r token operator_t _holder_t _t3 ntopics; do
    [ -z "${token:-}" ] && continue
    [ "$ntopics" = "3" ] || continue              # AuthorizedOperator is 3-topic (sig, operator, holder)
    operator="$(topic_to_addr "$operator_t")"
    key="erc777|$token|$operator"
    case " ${_seen_777:-} " in *" $key "*) continue ;; esac
    _seen_777="${_seen_777:-} $key"
    if ! authed="$(cast_call "$token" 'isOperatorFor(address,address)(bool)' "$operator" "$ADDRESS" | awk '{print $1}')"; then
      rpc_fail "isOperatorFor($token)"
    fi
    if [ "$authed" = "true" ]; then
      if ! bal="$(cast_call "$token" 'balanceOf(address)(uint256)' "$ADDRESS" | awk '{print $1}')"; then
        rpc_fail "balanceOf($token)"
      fi
      bal="${bal%%[^0-9]*}"; [ -z "$bal" ] && bal=0
      emit+=("erc777$TAB$CHAIN$TAB$token$TAB$ADDRESS$TAB$operator$TAB-$TAB$bal$TAB-$TAB-")
    fi
  done <<<"$erc777_rows"
fi

# ---- deterministic output ----
if [ "${#emit[@]}" -gt 0 ]; then
  printf '%s\n' "${emit[@]}" | LC_ALL=C sort -u
fi
echo "discover: ${#emit[@]} live approval(s) found" >&2
