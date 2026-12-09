#!/usr/bin/env bash
#
# gate/price-hook.sh - OPTIONAL $-at-risk price layer for the END-USER scan path (lane B).
#
# DETERMINISM BOUNDARY (read this first)
#   The reproducible core - gate/report.sh and the offline gate - NEVER contacts a price API.
#   scan.sh computes a USD estimate ONLY from an explicitly supplied price (PROBIX_PRICE_USD_1E8
#   + PROBIX_TOKEN_DECIMALS); with no price those vars are absent and usd1e8 is simply omitted.
#   This helper is how an end user turns a price into exactly those two env vars BEFORE running
#   scan.sh. It lives OUTSIDE the deterministic core on purpose: pricing a token is a moving,
#   off-chain fact, and baking a live feed into the gate would make the gate non-reproducible.
#
# OUTPUT
#   Prints two shell assignments to stdout, ready to `eval`:
#       PROBIX_PRICE_USD_1E8=<integer>   # USD per WHOLE token * 1e8
#       PROBIX_TOKEN_DECIMALS=<integer>  # the ERC-20 token's decimals()
#   Example (deterministic, you supply the price):
#       eval "$(bash gate/price-hook.sh --price-usd 2345.67 --decimals 18)"
#       PROBIX_SCAN_* ... bash gate/scan.sh --solc ...
#
# LIVE MODE (opt-in, NON-deterministic, network - never used by the gate)
#   With --live you supply your OWN endpoint template and a jq extractor; nothing is hardcoded and
#   no vendor is assumed. The fetched number is treated as USD-per-whole-token and converted the
#   same way. A generic client name is sent; no wallet/owner/user data is ever put in the request.
#       bash gate/price-hook.sh --live \
#            --api-url 'https://your.endpoint/price?contract={TOKEN}' \
#            --jq '.price_usd' --token 0x<addr> --decimals 18
#
set -euo pipefail

PRICE_USD=""     # decimal string, USD per whole token (deterministic input)
DECIMALS=""
LIVE=0
API_URL=""       # must contain {TOKEN} if --token is used
JQ_FILTER=""
TOKEN=""
UA="approval-locker-price-hook/1 (+offline-tool)"   # generic; carries no user identity

usage() { grep -E '^#' "$0" | sed -E 's/^# ?//'; }

while [ $# -gt 0 ]; do
  case "$1" in
    --price-usd) PRICE_USD="$2"; shift 2 ;;
    --decimals)  DECIMALS="$2"; shift 2 ;;
    --live)      LIVE=1; shift ;;
    --api-url)   API_URL="$2"; shift 2 ;;
    --jq)        JQ_FILTER="$2"; shift 2 ;;
    --token)     TOKEN="$2"; shift 2 ;;
    --user-agent) UA="$2"; shift 2 ;;
    -h|--help)   usage; exit 0 ;;
    *) echo "price-hook: unknown arg '$1'" >&2; exit 2 ;;
  esac
done

[ -n "$DECIMALS" ] || { echo "price-hook: --decimals is required." >&2; exit 2; }
printf '%s' "$DECIMALS" | grep -qE '^[0-9]+$' || { echo "price-hook: --decimals must be a non-negative integer." >&2; exit 2; }

# Exact decimal -> *1e8 integer, no float rounding: pad/truncate the fractional part to 8 digits
# and combine with integer arithmetic (values stay well within int64 for any realistic USD price).
to_1e8() {
  local p="$1" neg="" intp frac
  case "$p" in -*) neg="-"; p="${p#-}";; esac
  printf '%s' "$p" | grep -qE '^[0-9]+(\.[0-9]+)?$' || { echo "price-hook: --price-usd must be a non-negative decimal." >&2; exit 2; }
  if printf '%s' "$p" | grep -q '\.'; then intp="${p%%.*}"; frac="${p#*.}"; else intp="$p"; frac=""; fi
  frac="${frac}00000000"; frac="${frac:0:8}"   # zero-pad / truncate to exactly 8 digits
  intp="${intp:-0}"
  printf '%s%d\n' "$neg" "$(( 10#$intp * 100000000 + 10#$frac ))"
}

if [ "$LIVE" -eq 1 ]; then
  [ -n "$API_URL" ] || { echo "price-hook: --live needs --api-url (no endpoint is hardcoded)." >&2; exit 2; }
  [ -n "$JQ_FILTER" ] || { echo "price-hook: --live needs --jq <extractor> (e.g. '.price_usd')." >&2; exit 2; }
  command -v curl >/dev/null 2>&1 || { echo "price-hook: --live needs curl." >&2; exit 2; }
  url="$API_URL"
  if [ -n "$TOKEN" ]; then url="${API_URL//\{TOKEN\}/$TOKEN}"; fi
  # NON-deterministic network fetch - intentionally never reached by the gate/report core.
  body="$(curl -sS --max-time 20 -A "$UA" "$url")" || { echo "price-hook: live fetch failed." >&2; exit 1; }
  PRICE_USD="$(printf '%s' "$body" | jq -r "$JQ_FILTER")" || { echo "price-hook: jq extractor failed." >&2; exit 1; }
  [ -n "$PRICE_USD" ] && [ "$PRICE_USD" != "null" ] || { echo "price-hook: extractor returned no price." >&2; exit 1; }
fi

[ -n "$PRICE_USD" ] || { echo "price-hook: supply --price-usd, or use --live with --api-url/--jq." >&2; exit 2; }

PRICE_1E8="$(to_1e8 "$PRICE_USD")"
printf 'PROBIX_PRICE_USD_1E8=%s\n' "$PRICE_1E8"
printf 'PROBIX_TOKEN_DECIMALS=%s\n' "$DECIMALS"
