#!/usr/bin/env bash
# approval.locker / address-mode runner — "one command -> a real on-chain target -> verdict". Built on probix.
#
# Points the EXISTING loss-oracle battery at a target read from the environment (not a
# compile-time fixture), on a pinned fork block. Same toolchain discipline as the gate:
#   - the pinned official solc 0.8.33 is checked (real ELF + sha256) BEFORE anything compiles;
#   - forge runs inside the digest-pinned Foundry image with --cpus (anti-freeze, MANDATORY),
#     a memory cap and a pids cap; the fork RPC is passed as an env var, never baked into source.
#
# Usage:
#   PROBIX_SCAN_KIND=erc20 PROBIX_SCAN_CHAIN=mainnet PROBIX_SCAN_BLOCK=<n> \
#   PROBIX_SCAN_TOKEN=0x.. PROBIX_SCAN_OWNER=0x.. PROBIX_SCAN_SPENDER=0x.. \
#   bash gate/scan.sh --solc /path/to/solc-0.8.33 [--cpus 2]
# RPC endpoint: export your own archive endpoint as MAINNET_FORK_URL (or ARBITRUM_FORK_URL /
# BSC_FORK_URL) in the environment before running. Verdict: grep the PROBIX_VERDICT line.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
IMAGE="ghcr.io/foundry-rs/foundry@sha256:043752653d5be351c71709091b3db97c4421c907eb40ea294195e7f532aadf46"
SOLC_VERSION="0.8.33"
SOLC_SHA256="1274e5c4621ae478090c5a1f48466fd3c5f658ed9e14b15a0b213dc806215468"
SOLC="${PROBIX_SOLC:-${SOLC_BIN:-}}"
CPUS=2
MEM="4g"

while [ $# -gt 0 ]; do
  case "$1" in
    --solc) SOLC="$2"; shift 2 ;;
    --cpus) CPUS="$2"; shift 2 ;;
    --mem)  MEM="$2"; shift 2 ;;
    *) echo "scan: unknown arg '$1'" >&2; exit 2 ;;
  esac
done

# --- pinned solc: real ELF + sha256 BEFORE anything compiles (never an svm/#!python shim) ---
[ -n "$SOLC" ] || { echo "scan: no pinned solc. Pass --solc PATH or set PROBIX_SOLC to the official solc $SOLC_VERSION binary (sha256 $SOLC_SHA256)." >&2; exit 2; }
SOLC_REAL="$(readlink -f "$SOLC")"
[ -f "$SOLC_REAL" ] || { echo "scan: solc not found at $SOLC" >&2; exit 2; }
case "$(head -c 4 "$SOLC_REAL" | od -An -tx1 | tr -d ' \n')" in
  7f454c46) : ;;  # ELF magic
  *) echo "scan: $SOLC_REAL is not an ELF binary (a wrapper/shim is forbidden - fork-bomb risk)." >&2; exit 2 ;;
esac
got="$(sha256sum "$SOLC_REAL" | cut -d' ' -f1)"
[ "$got" = "$SOLC_SHA256" ] || { echo "scan: solc sha256 mismatch: $got != pinned $SOLC_VERSION $SOLC_SHA256" >&2; exit 2; }
echo "== solc pinned: $SOLC_VERSION sha256 $SOLC_SHA256 (ELF ok) ==" >&2

# --- target env (passed into the container) ---
: "${PROBIX_SCAN_KIND:=erc20}"
: "${PROBIX_SCAN_CHAIN:=mainnet}"
: "${PROBIX_SCAN_BLOCK:?scan: set PROBIX_SCAN_BLOCK (the fork block to pin)}"
SCAN_VARS=(PROBIX_SCAN_KIND PROBIX_SCAN_CHAIN PROBIX_SCAN_BLOCK PROBIX_SCAN_TOKEN PROBIX_SCAN_OWNER PROBIX_SCAN_SPENDER PROBIX_SCAN_TOKENID PROBIX_SCAN_PERMIT2 PROBIX_PRICE_USD_1E8 PROBIX_TOKEN_DECIMALS)
ENVARGS=()
for v in "${SCAN_VARS[@]}"; do [ -n "${!v:-}" ] && ENVARGS+=(-e "$v"); done
# the fork endpoint for the scanned chain (only the one we need)
case "$PROBIX_SCAN_CHAIN" in
  mainnet)  CHAINVAR=MAINNET_FORK_URL ;;
  arbitrum) CHAINVAR=ARBITRUM_FORK_URL ;;
  bsc)      CHAINVAR=BSC_FORK_URL ;;
  *) echo "scan: unknown chain '$PROBIX_SCAN_CHAIN'" >&2; exit 2 ;;
esac
[ -n "${!CHAINVAR:-}" ] || { echo "scan: $CHAINVAR unset (set the fork RPC endpoint for $PROBIX_SCAN_CHAIN)." >&2; exit 2; }
ENVARGS+=(-e "$CHAINVAR")

echo "== approval.locker scan: forge test --match-contract AddressModeScanTest -vv (Docker $IMAGE, cpus=$CPUS mem=$MEM, network bridge: $PROBIX_SCAN_CHAIN) ==" >&2
docker run --rm \
  --cpus="$CPUS" --memory="$MEM" --memory-swap="$MEM" --pids-limit=1024 \
  "${ENVARGS[@]}" \
  -e HOME=/tmp \
  -v "$ROOT":/src:ro \
  -v "$SOLC_REAL":/opt/solc/solc:ro \
  --entrypoint sh \
  "$IMAGE" \
  -c 'cp -r /src /tmp/work && cd /tmp/work && /opt/solc/solc --version >/dev/null && forge test --offline --use /opt/solc/solc --match-path "test/address/AddressModeScan.t.sol" --match-contract AddressModeScanTest -vv'
