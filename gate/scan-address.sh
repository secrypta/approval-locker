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
#   bash gate/scan-address.sh [--solc PATH] [--cpus N]
#
# Offline inspection (no RPC / solc / Docker): add --plan (or PROBIX_SCAN_ADDRESS_DRYRUN=1). It runs
# discovery (which can itself use PROBIX_DISCOVER_CAST_STUB) and prints the exact PROBIX_SCAN_* env it
# WOULD hand to scan.sh for each row, without invoking scan.sh. Used by the offline dry-run.
set -euo pipefail

TAB=$'\t'
HERE="$(cd "$(dirname "$0")" && pwd)"
# the frozen battery to invoke per row; override only exists so the offline selftest can drive the
# orchestration (verdict mapping) without solc/Docker. It defaults to the real, unmodified scan.sh.
SCAN_BIN="${PROBIX_SCAN_BIN:-$HERE/scan.sh}"
SOLC_ARG="${PROBIX_SOLC:-}"
CPUS_ARG=""
PLAN="${PROBIX_SCAN_ADDRESS_DRYRUN:-0}"

while [ $# -gt 0 ]; do
  case "$1" in
    --solc) SOLC_ARG="$2"; shift 2 ;;
    --cpus) CPUS_ARG="$2"; shift 2 ;;
    --plan) PLAN=1; shift ;;
    *) echo "scan-address: unknown arg '$1'" >&2; exit 2 ;;
  esac
done

CHAIN="${PROBIX_DISCOVER_CHAIN:-mainnet}"
BLOCK="${PROBIX_DISCOVER_TO_BLOCK:?scan-address: set PROBIX_DISCOVER_TO_BLOCK (the pinned state block)}"
PERMIT2="${PROBIX_SCAN_PERMIT2:-0x000000000022D473030F116dDEE9F6B43aC78BA3}"

# ---- step 1: discover live approvals (TSV) ----
TSV="$(bash "$HERE/discover.sh")"

if [ -z "$TSV" ]; then
  echo "scan-address: no live approvals discovered for the address - nothing to scan."
  exit 0
fi

n=0
printf '%s\n' "$TSV" | while IFS="$TAB" read -r kind chn token owner spender tokenid amount; do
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
  verdict="$(printf '%s\n' "$out" | grep -o 'PROBIX_VERDICT[^"]*' | head -1)"
  triage="$(printf '%s\n' "$out" | grep -o 'PROBIX_TRIAGE[^"]*' | head -1)"
  # tokenid='?': the frozen battery only sees low ids, so its SAFE here cannot be trusted (the real
  # held id is undetermined). Keep its triage (spender classification) but refuse SAFE - report
  # UNKNOWN, so a possible drain is never hidden while the 0-false-alarm property stays intact.
  if [ "$tokenid" = "?" ]; then
    verdict="PROBIX_VERDICT UNKNOWN held-id-undetermined"
  fi
  printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$kind" "$token" "$spender" "$amount" "${verdict:-PROBIX_VERDICT ?}" "${triage:-PROBIX_TRIAGE ?}"
done
