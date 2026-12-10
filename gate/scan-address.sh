#!/usr/bin/env bash
# approval.locker / address-mode ORCHESTRATOR - "give an address -> a verdict per live approval".
#
# Chains the two steps the adoption flow needs:
#   gate/discover.sh   (address, chain)         -> TSV of LIVE approvals (kind token owner spender ...)
#   gate/scan.sh       per approval (PROBIX_SCAN_*) -> VULNERABLE | SAFE  (the FROZEN battery)
#
# This file only wires them: it NEVER re-implements detection. For each discovered row it sets the
# PROBIX_SCAN_* environment and invokes the unmodified gate/scan.sh, then prints one result line per
# target. scan.sh keeps full toolchain discipline (pinned solc ELF+sha, Docker --cpus, env-passed RPC).
#
# Usage (live, owner):
#   MAINNET_FORK_URL=... PROBIX_SOLC=/path/to/solc-0.8.33 \
#   PROBIX_DISCOVER_ADDRESS=0x<account> PROBIX_DISCOVER_CHAIN=mainnet \
#   PROBIX_DISCOVER_FROM_BLOCK=<n> PROBIX_DISCOVER_TO_BLOCK=<n> \
#   bash gate/scan-address.sh [--solc PATH] [--cpus N] [--batch]
#
# Sliced / cached discovery (--tsv FILE, '-' for stdin, or PROBIX_SCAN_ADDRESS_TSV): read a TSV that
# discovery produced earlier instead of enumerating again. Run gate/discover.sh once, keep the rows you
# want (e.g. a representative slice of a large account), and feed them back here - discovery is not
# re-run and the Docker-per-row cost stays bounded to the rows you pass.
#
# Offline inspection (no RPC / solc / Docker): add --plan (or PROBIX_SCAN_ADDRESS_DRYRUN=1). It runs
# discovery (which can itself use PROBIX_DISCOVER_CAST_STUB) and prints the exact PROBIX_SCAN_* env it
# WOULD hand to scan.sh for each row, without invoking scan.sh. Used by the offline dry-run.
#
# BATCH (--batch, or PROBIX_SCAN_ADDRESS_BATCH=1): scan every discovered target in ONE forge process
# instead of one frozen gate/scan.sh container per row. The default (no --batch) is unchanged: one
# container per row. Batch launches test/address/AddressModeBatch.t.sol once over the whole TSV, with
# the SAME untuned probes, the SAME fixtureId (`address-mode-<kind>`) and the SAME pinned (chain,
# block) as the per-row path, so the per-target verdicts are byte-identical - batching changes only
# how many containers run (1 compile + 1 fork for a 43-row account, not 43). All rows must share one
# chain (a discovery run always does); a mixed-chain hand-sliced TSV is refused with a hint to use the
# per-row path. The '?' (held-id-undetermined) -> UNKNOWN override is applied per row exactly as in
# the per-row path: each target emits exactly one PROBIX_VERDICT, in input order, so the k-th verdict
# maps back to the k-th row. scan.sh stays FROZEN and untouched; batch is a separate, additive path.
#
# Output mode (--emit, default human):
#   --emit human   one human-readable TSV summary row per target on stdout (kind token spender amount
#                  verdict triage). The default; unchanged, asserted by gate/discover-selftest.sh.
#   --emit probix  the report-ingestible PROBIX_* stream on stdout (scan.sh's own protocol lines,
#                  concatenated across targets), ready to pipe into gate/report.sh | gate/sarif.sh for
#                  a full CI-grade address-mode audit (JSON + SARIF). The verdict line keeps scan.sh's
#                  grammar `PROBIX_VERDICT <id|marker> <STATUS>` with STATUS in slot 3; a '?' row (held
#                  tokenId undetermined) forces STATUS=UNKNOWN so the exposure reaches the report as
#                  held-id-undetermined (never a false SAFE). The human TSV is still written, to stderr.
#       bash gate/scan-address.sh --emit probix ... | bash gate/report.sh --json r.json | bash gate/sarif.sh --out r.sarif
set -euo pipefail

TAB=$'\t'
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
# the frozen battery to invoke per row; override only exists so the offline selftest can drive the
# orchestration (verdict mapping) without solc/Docker. It defaults to the real, unmodified scan.sh.
SCAN_BIN="${PROBIX_SCAN_BIN:-$HERE/scan.sh}"
SOLC_ARG="${PROBIX_SOLC:-}"
CPUS_ARG=""
PLAN="${PROBIX_SCAN_ADDRESS_DRYRUN:-0}"
BATCH="${PROBIX_SCAN_ADDRESS_BATCH:-0}"
REVOKE="${PROBIX_SCAN_ADDRESS_REVOKE:-0}"   # emit a revoke plan (exact calldata) and exit; no scan/Docker
JOBS="${PROBIX_SCAN_BATCH_JOBS:-1}"         # A6: run the batch in N parallel chunks (1 = single forge)
DOCKER_CEIL=3                               # container ceiling; parallel chunks never exceed it
EMIT="${PROBIX_SCAN_EMIT:-human}"   # human (default, TSV) | probix (report-ingestible PROBIX_* stream)
TSV_IN="${PROBIX_SCAN_ADDRESS_TSV:-}"  # read a pre-discovered TSV instead of running discovery now

# the digest-pinned toolchain for the batch forge run (identical pins to the frozen gate/scan.sh:
# scan.sh is single-purpose - it runs AddressModeScan - so the batch contract needs its own,
# pin-identical, invocation here rather than a change to scan.sh).
IMAGE="ghcr.io/foundry-rs/foundry@sha256:043752653d5be351c71709091b3db97c4421c907eb40ea294195e7f532aadf46"
SOLC_VERSION="0.8.33"
SOLC_SHA256="1274e5c4621ae478090c5a1f48466fd3c5f658ed9e14b15a0b213dc806215468"
# batch runner override (offline selftest only): a stub forge that reads PROBIX_SCAN_BATCH_* from the
# environment and reproduces forge -vv output (two-space-indented PROBIX_* logs). Defaults to a real
# digest-pinned forge container below.
BATCH_BIN="${PROBIX_SCAN_BATCH_BIN:-}"

while [ $# -gt 0 ]; do
  case "$1" in
    --solc) SOLC_ARG="$2"; shift 2 ;;
    --cpus) CPUS_ARG="$2"; shift 2 ;;
    --plan) PLAN=1; shift ;;
    --revoke-plan) REVOKE=1; shift ;;
    --batch) BATCH=1; shift ;;
    --jobs) JOBS="$2"; shift 2 ;;
    --emit) EMIT="$2"; shift 2 ;;
    --tsv)  TSV_IN="$2"; shift 2 ;;
    *) echo "scan-address: unknown arg '$1'" >&2; exit 2 ;;
  esac
done
case "$EMIT" in human|probix) : ;; *) echo "scan-address: --emit must be human|probix" >&2; exit 2 ;; esac

CHAIN="${PROBIX_DISCOVER_CHAIN:-mainnet}"
# The revoke plan is a pure offline transform of a cached TSV, so it needs no state block; a live
# discovery (no --tsv) still does, and discover.sh enforces its own env either way.
if [ "$REVOKE" = 1 ] && [ -n "$TSV_IN" ]; then
  BLOCK="${PROBIX_DISCOVER_TO_BLOCK:-0}"
else
  BLOCK="${PROBIX_DISCOVER_TO_BLOCK:?scan-address: set PROBIX_DISCOVER_TO_BLOCK (the pinned state block)}"
fi
PERMIT2="${PROBIX_SCAN_PERMIT2:-0x000000000022D473030F116dDEE9F6B43aC78BA3}"

# ---- A5: revoke-plan calldata (cast sig-derived selectors; ABI-encoding is trivial fixed-width) ----
# The exact transaction that REVOKES each discovered approval, so the harness does not only report an
# exposure but hands you the precise call to close it. Selectors verified with `cast sig` in the
# pinned Foundry image (never hand-written): approve=0x095ea7b3, setApprovalForAll=0xa22cb465,
# revokeOperator=0xfad8b32a, Permit2 lockdown((address,address)[])=0xcc53287f. Each argument is a
# single 32-byte word (address or a small constant), so the calldata is the selector followed by
# left-zero-padded words - matched byte-for-byte against `cast calldata` for the same inputs.
SEL_APPROVE="0x095ea7b3"; SEL_SET_APPROVAL_FOR_ALL="0xa22cb465"
SEL_REVOKE_OPERATOR="0xfad8b32a"; SEL_PERMIT2_LOCKDOWN="0xcc53287f"
_pad32() {   # <hex-or-0x> -> 64 lowercase hex chars, left zero-padded
  local h="${1#0x}"; h="$(printf '%s' "$h" | tr 'A-F' 'a-f')"; printf '%064s' "$h" | tr ' ' '0'
}
revoke_plan() {   # <tsv>  -> one `revoke<TAB>kind<TAB>to<TAB>calldata<TAB>human` line per approval
  local tsv="$1" kind chn token owner spender tokenid amount expiration nonce to data human
  printf '%s\n' "$tsv" | while IFS="$TAB" read -r kind chn token owner spender tokenid amount expiration nonce; do
    [ -z "${kind:-}" ] && continue
    case "$kind" in
      erc20)
        to="$token"; data="$SEL_APPROVE$(_pad32 "$spender")$(_pad32 0)"
        human="approve(spender=$spender, 0) on token $token" ;;
      nft)
        to="$token"; data="$SEL_SET_APPROVAL_FOR_ALL$(_pad32 "$spender")$(_pad32 0)"
        human="setApprovalForAll(operator=$spender, false) on collection $token" ;;
      permit2)
        to="$PERMIT2"; data="$SEL_PERMIT2_LOCKDOWN$(_pad32 0x20)$(_pad32 0x1)$(_pad32 "$token")$(_pad32 "$spender")"
        human="Permit2 lockdown([(token=$token, spender=$spender)]) on $PERMIT2" ;;
      erc777)
        to="$token"; data="$SEL_REVOKE_OPERATOR$(_pad32 "$spender")"
        human="revokeOperator(operator=$spender) on token $token" ;;
      *)
        echo "scan-address: revoke-plan: unknown kind '$kind' (skipped)" >&2; continue ;;
    esac
    printf 'revoke%s%s%s%s%s%s%s%s\n' "$TAB" "$kind" "$TAB" "$to" "$TAB" "$data" "$TAB" "$human"
  done
}

# ---- step 1: obtain the live-approval TSV (columns: kind chain token owner spender tokenid amount) ----
# Default: run discovery now. With --tsv FILE ('-' = stdin; env PROBIX_SCAN_ADDRESS_TSV) read a TSV
# discovered earlier instead - this lets you cache/slice discovery and re-score a subset without a
# second enumeration (e.g. scan only a handful of a large account's approvals, which also keeps the
# Docker-per-row cost bounded). The row grammar is identical either way; discovery is never re-run,
# and gate/scan.sh (the frozen battery) is untouched.
if [ -n "$TSV_IN" ]; then
  if [ "$TSV_IN" = "-" ]; then TSV="$(cat)"
  else
    [ -f "$TSV_IN" ] || { echo "scan-address: --tsv file not found: $TSV_IN" >&2; exit 2; }
    TSV="$(cat -- "$TSV_IN")"
  fi
  # a hand-sliced file may carry blank lines or '#' comments; keep only real rows.
  TSV="$(printf '%s\n' "$TSV" | grep -vE '^[[:space:]]*(#|$)' || true)"
else
  TSV="$(bash "$HERE/discover.sh")"
fi

if [ -z "$TSV" ]; then
  echo "scan-address: no live approvals discovered for the address - nothing to scan."
  exit 0
fi

# A5: with --revoke-plan, emit the exact revoke calldata for each discovered approval and STOP. This
# is a pure offline transform (no Docker, no scan.sh, no forge); it is additive and leaves the human
# TSV / probix stream untouched.
if [ "$REVOKE" = 1 ]; then
  revoke_plan "$TSV"
  exit 0
fi

# ---- shared row formatter: turn ONE target's raw scan output into the human TSV row or the
# report-ingestible probix segment. Called IDENTICALLY by the per-row path (out = one scan.sh run)
# and the batch path (out = that target's segment of the single forge run), so the two paths are
# byte-identical by construction, not by coincidence. ---------------------------------------------
emit_row() {   # emit_row <kind> <token> <spender> <amount> <tokenid> <scan_out>
  local kind="$1" token="$2" spender="$3" amount="$4" tokenid="$5" out="$6"
  local verdict triage tsv_row
  verdict="$(printf '%s\n' "$out" | grep -o 'PROBIX_VERDICT[^"]*' | head -1)"
  triage="$(printf '%s\n' "$out" | grep -o 'PROBIX_TRIAGE[^"]*' | head -1)"
  # tokenid='?': the frozen battery only sees low ids, so its SAFE here cannot be trusted (the real
  # held id is undetermined). Keep its triage (spender classification) but refuse SAFE - report
  # UNKNOWN, so a possible drain is never hidden while the 0-false-alarm property stays intact.
  if [ "$tokenid" = "?" ]; then
    verdict="PROBIX_VERDICT UNKNOWN held-id-undetermined"
  fi
  tsv_row="$(printf '%s\t%s\t%s\t%s\t%s\t%s' "$kind" "$token" "$spender" "$amount" "${verdict:-PROBIX_VERDICT ?}" "${triage:-PROBIX_TRIAGE ?}")"

  if [ "$EMIT" = "probix" ]; then
    # Report-ingestible PROBIX_* stream (gate/report.sh grammar), emitted ALONGSIDE the TSV (which
    # moves to stderr). Pass through scan.sh's own protocol lines (docker/solc chatter dropped), then
    # normalise the single closing PROBIX_VERDICT line to `PROBIX_VERDICT <id|marker> <STATUS>`:
    #   - '?' row            -> STATUS=UNKNOWN  (held id undetermined; never a trusted SAFE)
    #   - scan reached no verdict at all -> STATUS=ERROR (surfaced as scan-error, never dropped silently)
    #   - otherwise          -> keep scan.sh's own VULNERABLE|SAFE|ERROR verbatim
    # The id/marker in slot 2 is scan.sh's verdict id when present, else a kind marker (a '?' row has
    # no resolved tokenId). The 'held-id-undetermined' detail stays in the triage/human line; the
    # UNKNOWN verdict is what report.sh counts (summary.undetermined) and sarif.sh renders as the
    # held-id-undetermined rule (note, not suppressed).
    # scan.sh's lines arrive via forge -vv, which INDENTS each emitted log ("  PROBIX_...") - strip the
    # leading whitespace so the stream is clean and left-anchored (report.sh's awk ignores leading space,
    # but a left-anchored grep here must not). Quote wrapping is not used by forge for these logs.
    local stream vid status body
    stream="$(printf '%s\n' "$out" | sed -n 's/^[[:space:]]*\(PROBIX_.*\)$/\1/p' || true)"
    vid="$(printf '%s\n' "$stream" | awk '$1=="PROBIX_VERDICT"{print $2; exit}')"
    [ -n "$vid" ] || vid="address-mode-$kind"
    if [ "$tokenid" = "?" ]; then status="UNKNOWN"
    elif printf '%s\n' "$stream" | grep -q '^PROBIX_VERDICT '; then status=""
    else status="ERROR"; fi
    if [ -n "$status" ]; then
      body="$(printf '%s\n' "$stream" | grep -v '^PROBIX_VERDICT ' || true)"
      [ -n "$body" ] && printf '%s\n' "$body"
      printf 'PROBIX_VERDICT %s %s\n' "$vid" "$status"
    else
      printf '%s\n' "$stream"
    fi
    printf '%s\n' "$tsv_row" >&2
  else
    printf '%s\n' "$tsv_row"
  fi
}

# ================================ BATCH PATH (--batch) ===========================================
# Scan every target in ONE forge process. Additive: the frozen gate/scan.sh is never involved.
if [ "$BATCH" = "1" ] && [ "$PLAN" != "1" ]; then
  # read the TSV into parallel arrays (indexable, unlike the per-row stream loop).
  kinds=(); chains=(); tokens=(); owners=(); spenders=(); tokenids=(); amounts=()
  while IFS="$TAB" read -r kind chn token owner spender tokenid amount expiration nonce; do
    [ -z "${kind:-}" ] && continue
    kinds+=("$kind"); chains+=("$chn"); tokens+=("$token"); owners+=("$owner")
    spenders+=("$spender"); tokenids+=("$tokenid"); amounts+=("$amount")
  done <<<"$TSV"
  n="${#kinds[@]}"

  # one fork per batch: all rows must share one chain (a discovery run always does). A mixed-chain
  # hand-sliced TSV cannot be forked once - refuse it with a hint rather than scan against the wrong
  # chain. The batch chain is taken from the rows (falls back to PROBIX_DISCOVER_CHAIN).
  batch_chain="${chains[0]:-$CHAIN}"
  for c in "${chains[@]}"; do
    if [ "$c" != "$batch_chain" ]; then
      echo "scan-address: --batch needs a single chain per run (rows mix '$batch_chain' and '$c')." >&2
      echo "scan-address:   A discovery run is always one chain; a hand-sliced mixed-chain TSV must use the per-row path (drop --batch)." >&2
      exit 2
    fi
  done

  # ---- resolve the toolchain ONCE (not per chunk): the docker path needs a verified pinned solc,
  # ---- the chain's fork-URL variable, and the per-container cpu/mem budget. The stub path skips it.
  CPUS="${CPUS_ARG:-2}"
  if [ -z "$BATCH_BIN" ]; then
    [ -n "$SOLC_ARG" ] || { echo "scan-address: --batch needs a pinned solc. Pass --solc PATH or set PROBIX_SOLC (official solc $SOLC_VERSION, sha256 $SOLC_SHA256)." >&2; exit 2; }
    SOLC_REAL="$(readlink -f "$SOLC_ARG")"
    [ -f "$SOLC_REAL" ] || { echo "scan-address: solc not found at $SOLC_ARG" >&2; exit 2; }
    case "$(head -c 4 "$SOLC_REAL" | od -An -tx1 | tr -d ' \n')" in
      7f454c46) : ;;  # ELF magic - never a #!python / solc-select shim (fork-bomb risk)
      *) echo "scan-address: $SOLC_REAL is not an ELF binary (a wrapper/shim is forbidden - fork-bomb risk)." >&2; exit 2 ;;
    esac
    got="$(sha256sum "$SOLC_REAL" | cut -d' ' -f1)"
    [ "$got" = "$SOLC_SHA256" ] || { echo "scan-address: solc sha256 mismatch: $got != pinned $SOLC_VERSION $SOLC_SHA256" >&2; exit 2; }
    echo "== solc pinned: $SOLC_VERSION sha256 $SOLC_SHA256 (ELF ok) ==" >&2
    case "$batch_chain" in
      mainnet)  CHAINVAR=MAINNET_FORK_URL ;;
      arbitrum) CHAINVAR=ARBITRUM_FORK_URL ;;
      bsc)      CHAINVAR=BSC_FORK_URL ;;
      *) echo "scan-address: unknown chain '$batch_chain'" >&2; exit 2 ;;
    esac
    [ -n "${!CHAINVAR:-}" ] || { echo "scan-address: $CHAINVAR unset (set the fork RPC endpoint for $batch_chain)." >&2; exit 2; }
  fi

  # Run ONE forge batch over the given GLOBAL target indices ("$@") and emit that chunk's clean
  # PROBIX_* stream (forge -vv indentation stripped), the targets in the order given. The batch env is
  # reindexed 0..m-1 for the AddressModeBatch contract, so a chunk is just a smaller batch - its output
  # for target j is byte-identical to the same target's slot in a single full-batch run. Each container
  # carries --cpus, a bounded --memory/--pids-limit, and --rm (anti-freeze: no orphaned engine).
  batch_run_clean() {   # <global-index...>  -> clean PROBIX_* stream on stdout
    local idxs=("$@") m="$#" env=() j=0 gi out ENVARGS=() pair
    env=( "PROBIX_SCAN_BATCH_N=$m" "PROBIX_SCAN_BATCH_CHAIN=$batch_chain" \
          "PROBIX_SCAN_BLOCK=$BLOCK" "PROBIX_SCAN_PERMIT2=$PERMIT2" )
    [ -n "${PROBIX_PRICE_USD_1E8:-}" ]  && env+=("PROBIX_PRICE_USD_1E8=$PROBIX_PRICE_USD_1E8")
    [ -n "${PROBIX_TOKEN_DECIMALS:-}" ] && env+=("PROBIX_TOKEN_DECIMALS=$PROBIX_TOKEN_DECIMALS")
    for gi in "${idxs[@]}"; do
      env+=( "PROBIX_SCAN_BATCH_${j}_KIND=${kinds[$gi]}" "PROBIX_SCAN_BATCH_${j}_TOKEN=${tokens[$gi]}" \
             "PROBIX_SCAN_BATCH_${j}_OWNER=${owners[$gi]}" "PROBIX_SCAN_BATCH_${j}_SPENDER=${spenders[$gi]}" )
      # a resolved numeric/hex id becomes the probe hint; '-' (holds nothing) and '?' (held id
      # undetermined) carry NO hint, exactly as the per-row path passes PROBIX_SCAN_TOKENID.
      case "${tokenids[$gi]}" in '-'|'?') : ;; *) env+=("PROBIX_SCAN_BATCH_${j}_TOKENID=${tokenids[$gi]}") ;; esac
      j=$((j + 1))
    done
    if [ -n "$BATCH_BIN" ]; then
      out="$(env "${env[@]}" bash "$BATCH_BIN" 2>&1 || true)"
    else
      for pair in "${env[@]}"; do ENVARGS+=(-e "$pair"); done
      ENVARGS+=(-e "$CHAINVAR")
      out="$(docker run --rm \
        --cpus="$CPUS_EACH" --memory="$MEM" --memory-swap="$MEM" --pids-limit=1024 \
        "${ENVARGS[@]}" -e HOME=/tmp \
        -v "$ROOT":/src:ro -v "$SOLC_REAL":/opt/solc/solc:ro \
        --entrypoint sh "$IMAGE" \
        -c 'cp -r /src /tmp/work && cd /tmp/work && /opt/solc/solc --version >/dev/null && forge test --offline --use /opt/solc/solc --match-path "test/address/AddressModeBatch.t.sol" --match-contract AddressModeBatchTest -vv' 2>&1 || true)"
    fi
    printf '%s\n' "$out" | sed -n 's/^[[:space:]]*\(PROBIX_.*\)$/\1/p' || true
  }

  # ---- A6: serial (one forge, default) OR parallel chunks, bounded by the container ceiling. The
  # ---- parallel merge concatenates each chunk's clean stream IN CHUNK ORDER, so the combined stream
  # ---- is byte-identical to a single full-batch run; segmentation below then maps verdict k -> row k.
  case "$JOBS" in ''|*[!0-9]*) echo "scan-address: --jobs must be a positive integer" >&2; exit 2 ;; esac
  [ "$JOBS" -ge 1 ] || { echo "scan-address: --jobs must be >= 1" >&2; exit 2; }
  jobs="$JOBS"; [ "$jobs" -gt "$n" ] && jobs="$n"; [ "$jobs" -gt "$DOCKER_CEIL" ] && jobs="$DOCKER_CEIL"
  if [ "$jobs" -le 1 ]; then
    MEM="4g"; CPUS_EACH="$CPUS"
    echo "== scan-address batch: $n target(s), one forge run on chain $batch_chain at block $BLOCK (cpus=$CPUS_EACH mem=$MEM) ==" >&2
    all_idx=(); i=0; while [ "$i" -lt "$n" ]; do all_idx+=("$i"); i=$((i + 1)); done
    clean="$(batch_run_clean "${all_idx[@]}")"
  else
    # share BOTH bounded budgets across concurrent containers so the aggregate never exceeds the
    # single-run budget (anti-freeze: jobs x per-container <= whole). Memory: the 6g aggregate ceiling
    # split jobs ways, never below 1g each. CPU: the caller's --cpus ($CPUS, default 2) is the WHOLE
    # budget, split jobs ways, never below 1 each (mirrors the memory floor; awk handles a fractional
    # --cpus). So jobs x CPUS_EACH <= CPUS whenever the floor does not bind, same as serial on cpu.
    mem_gb=$(( 6 / jobs )); [ "$mem_gb" -lt 1 ] && mem_gb=1; MEM="${mem_gb}g"
    # LC_ALL=C forces a '.' decimal separator (a locale ',' would make docker reject --cpus).
    CPUS_EACH="$(LC_ALL=C awk -v c="$CPUS" -v j="$jobs" 'BEGIN{v=c/j; if(v<1)v=1; printf "%.3g", v}')"
    echo "== scan-address batch: $n target(s) in $jobs parallel chunk(s) on chain $batch_chain at block $BLOCK (<=$DOCKER_CEIL containers, cpus=$CPUS_EACH mem=$MEM each; cpu budget $CPUS split $jobs ways) ==" >&2
    CHUNK_DIR="$(mktemp -d)"
    trap 'rm -rf "$CHUNK_DIR"' EXIT
    base=$(( n / jobs )); rem=$(( n % jobs )); start=0; c=0
    while [ "$c" -lt "$jobs" ]; do
      sz="$base"; [ "$c" -lt "$rem" ] && sz=$(( base + 1 ))
      cidx=(); i=0; while [ "$i" -lt "$sz" ]; do cidx+=("$(( start + i ))"); i=$((i + 1)); done
      # run this chunk's forge batch in the background, its clean stream to an order-named file.
      ( batch_run_clean "${cidx[@]}" > "$CHUNK_DIR/chunk.$(printf '%04d' "$c")" ) &
      start=$(( start + sz )); c=$((c + 1))
    done
    wait
    # deterministic merge: concatenate chunk streams strictly in chunk index order (0,1,2,...).
    clean="$(cat "$CHUNK_DIR"/chunk.* 2>/dev/null || true)"
    rm -rf "$CHUNK_DIR"; trap - EXIT
  fi

  # segment the stream the SAME way gate/report.sh does: every PROBIX_* line since the previous
  # PROBIX_VERDICT belongs to the finding that verdict closes. Each target emits exactly one verdict,
  # in input order, so segment k is target k. A target the forge run never reached (e.g. an early
  # revert aborted the rest) leaves its segment empty -> emit_row sees no verdict -> ERROR, exactly
  # as a per-row scan that produced no verdict.
  seg=""; k=0
  flush_seg() {
    [ "$k" -lt "$n" ] || { echo "scan-address: batch produced more verdicts than targets ($((k+1)) > $n) - output desynced." >&2; exit 1; }
    emit_row "${kinds[$k]}" "${tokens[$k]}" "${spenders[$k]}" "${amounts[$k]}" "${tokenids[$k]}" "$seg"
    k=$((k+1)); seg=""
  }
  while IFS= read -r line; do
    [ -z "$line" ] && continue
    if [ -z "$seg" ]; then seg="$line"; else seg="$seg"$'\n'"$line"; fi
    case "$line" in
      "PROBIX_VERDICT "*) flush_seg ;;
    esac
  done <<<"$clean"
  # any residual lines without a closing verdict belong to the next unscanned target.
  [ -n "$seg" ] && [ "$k" -lt "$n" ] && flush_seg
  # targets with no output at all (run aborted before reaching them): emit an ERROR row each.
  while [ "$k" -lt "$n" ]; do
    emit_row "${kinds[$k]}" "${tokens[$k]}" "${spenders[$k]}" "${amounts[$k]}" "${tokenids[$k]}" ""
    k=$((k+1))
  done
  exit 0
fi

# ================================ PER-ROW PATH (default) =========================================
n=0
printf '%s\n' "$TSV" | while IFS="$TAB" read -r kind chn token owner spender tokenid amount expiration nonce; do
  [ -z "${kind:-}" ] && continue
  n=$((n+1))
  # per-row scan environment (the fixed TSV columns -> scan.sh's env contract)
  env_pairs=(
    "PROBIX_SCAN_KIND=$kind"
    "PROBIX_SCAN_CHAIN=$chn"
    "PROBIX_SCAN_BLOCK=$BLOCK"
    "PROBIX_SCAN_TOKEN=$token"
    "PROBIX_SCAN_OWNER=$owner"
    "PROBIX_SCAN_SPENDER=$spender"
    "PROBIX_SCAN_PERMIT2=$PERMIT2"
  )
  # A resolved numeric/hex id becomes the probe hint. '-' (owner holds nothing) and '?' (held id
  # undetermined) carry NO hint; '?' additionally forces an explicit UNKNOWN verdict after the scan.
  case "$tokenid" in
    '-'|'?') : ;;
    *) env_pairs+=("PROBIX_SCAN_TOKENID=$tokenid") ;;
  esac

  if [ "$PLAN" = "1" ]; then
    echo "# target $n: $kind $token owner=$owner spender=$spender amount=$amount tokenid=$tokenid"
    printf '  %s\n' "${env_pairs[@]}"
    [ "$tokenid" = "?" ] && echo "  # held id undetermined -> live verdict overridden to 'UNKNOWN held-id-undetermined'"
    echo "  -> bash gate/scan.sh${SOLC_ARG:+ --solc $SOLC_ARG}${CPUS_ARG:+ --cpus $CPUS_ARG}"
    continue
  fi

  echo "== scan-address target $n: $kind $token spender=$spender ==" >&2
  out="$(env "${env_pairs[@]}" bash "$SCAN_BIN" ${SOLC_ARG:+--solc "$SOLC_ARG"} ${CPUS_ARG:+--cpus "$CPUS_ARG"} 2>&1 || true)"
  emit_row "$kind" "$token" "$spender" "$amount" "$tokenid" "$out"
done
