#!/usr/bin/env bash
#
# gate/price-hook.sh - OPTIONAL $-at-risk price layer for the END-USER scan path (report layer).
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
# PRICE SOURCES (first match wins; the first two are deterministic)
#   --price-usd <decimal>           an explicit price (fully deterministic)
#   --prices-file <tsv> --token 0x  look the token up in a committed TSV "token<TAB>price_usd"
#                                   (case-insensitive address, '#' comments ok) - deterministic,
#                                   offline, reproducible: the way to price many tokens from a fixture
#   --live ...                      fetch (opt-in, NON-deterministic, network; see below)
#   --null-if-missing               when no price resolves, print NOTHING and exit 0 (usd stays null
#                                   in the report) instead of failing - the honest "no price" path
#
# LIVE MODE (opt-in, NON-deterministic, network - never used by the gate)
#   With --live you supply your OWN endpoint template and a jq extractor; nothing is hardcoded and
#   no vendor is assumed. The fetched number is treated as USD-per-whole-token and converted the
#   same way. A generic client name is sent; no wallet/owner/user data is ever put in the request.
#       bash gate/price-hook.sh --live \
#            --api-url 'https://your.endpoint/price?contract={TOKEN}' \
#            --jq '.price_usd' --token 0x<addr> --decimals 18
#   Optional stale-guard (wall-clock, live only): refuse a quote older than --max-staleness seconds,
#   reading its unix timestamp with --ts-jq (e.g. --max-staleness 3600 --ts-jq '.updated_at').
#
set -euo pipefail

PRICE_USD=""     # decimal string, USD per whole token (deterministic input)
DECIMALS=""
LIVE=0
API_URL=""       # must contain {TOKEN} if --token is used
JQ_FILTER=""
TOKEN=""
PRICES_FILE=""   # deterministic offline source: TSV "token<TAB>price_usd" (# comments ok)
NULL_IF_MISSING=0 # when no price resolves: emit nothing + a note, exit 0 (usd stays null) instead of error
MAX_STALENESS="" # --live only: refuse a price older than N seconds (needs --ts-jq)
TS_JQ=""         # --live only: jq extractor for a unix timestamp in the response
UA="approval-locker-price-hook/1 (+offline-tool)"   # generic; carries no user identity

usage() { grep -E '^#' "$0" | sed -E 's/^# ?//'; }
die2() { echo "price-hook: $1" >&2; exit 2; }   # usage error
# "no price could be resolved": honest null path when --null-if-missing, else a hard error.
no_price() {
  if [ "$NULL_IF_MISSING" -eq 1 ]; then
    echo "price-hook: no price resolved ($1); emitting nothing, usd stays null." >&2; exit 0
  fi
  echo "price-hook: no price resolved ($1)." >&2; exit 1
}

while [ $# -gt 0 ]; do
  case "$1" in
    --price-usd)  PRICE_USD="$2"; shift 2 ;;
    --decimals)   DECIMALS="$2"; shift 2 ;;
    --prices-file) PRICES_FILE="$2"; shift 2 ;;
    --null-if-missing) NULL_IF_MISSING=1; shift ;;
    --live)       LIVE=1; shift ;;
    --api-url)    API_URL="$2"; shift 2 ;;
    --jq)         JQ_FILTER="$2"; shift 2 ;;
    --token)      TOKEN="$2"; shift 2 ;;
    --max-staleness) MAX_STALENESS="$2"; shift 2 ;;
    --ts-jq)      TS_JQ="$2"; shift 2 ;;
    --user-agent) UA="$2"; shift 2 ;;
    -h|--help)    usage; exit 0 ;;
    *) die2 "unknown arg '$1'" ;;
  esac
done

[ -n "$DECIMALS" ] || die2 "--decimals is required."
printf '%s' "$DECIMALS" | grep -qE '^[0-9]+$' || die2 "--decimals must be a non-negative integer."

# Exact decimal -> *1e8 integer, no float rounding: pad/truncate the fractional part to 8 digits
# and combine with integer arithmetic. Prices are non-negative; an implausibly long integer part is
# rejected so bash's 64-bit arithmetic can never silently overflow (no division happens here, so
# there is no divide-by-zero to guard - decimals is passed through, not used as a divisor).
to_1e8() {
  local p="$1" intp frac
  printf '%s' "$p" | grep -qE '^[0-9]+(\.[0-9]+)?$' || die2 "price must be a non-negative decimal (got '$p')."
  if printf '%s' "$p" | grep -q '\.'; then intp="${p%%.*}"; frac="${p#*.}"; else intp="$p"; frac=""; fi
  intp="${intp:-0}"; intp="$(printf '%s' "$intp" | sed -E 's/^0+([0-9])/\1/')"  # strip leading zeros
  [ "${#intp}" -le 12 ] || die2 "price integer part too large (>1e12/token is implausible): '$p'."
  frac="${frac}00000000"; frac="${frac:0:8}"   # zero-pad / truncate to exactly 8 digits
  printf '%d\n' "$(( 10#$intp * 100000000 + 10#$frac ))"
}

# Deterministic offline price source: look a token up in a committed TSV (token<TAB>price_usd).
# Match is case-insensitive on the address; first match wins (file order = deterministic). A miss
# returns empty (handled as no_price). Blank lines and '#' comments are ignored.
lookup_prices_file() {
  [ -f "$PRICES_FILE" ] || die2 "--prices-file not found: '$PRICES_FILE'."
  [ -n "$TOKEN" ]       || die2 "--prices-file needs --token to look up."
  awk -F'\t' -v tok="$(printf '%s' "$TOKEN" | tr 'A-Z' 'a-z')" '
    { line=$0; sub(/^[ \t]+/,"",line); if(line ~ /^#/ || line=="") next }
    (NF>=2) { k=$1; gsub(/[ \t]/,"",k); k=tolower(k);
              if(k==tok){ v=$2; gsub(/^[ \t]+|[ \t]+$/,"",v); print v; exit } }
  ' "$PRICES_FILE"
}

# --- resolve the price from exactly one source (deterministic first) ---------------------------
SRC=""
if [ -n "$PRICE_USD" ]; then
  SRC="explicit"
elif [ -n "$PRICES_FILE" ]; then
  SRC="file"; PRICE_USD="$(lookup_prices_file)"
  [ -n "$PRICE_USD" ] || no_price "token not in --prices-file"
elif [ "$LIVE" -eq 1 ]; then
  SRC="live"
  [ -n "$API_URL" ]   || die2 "--live needs --api-url (no endpoint is hardcoded)."
  [ -n "$JQ_FILTER" ] || die2 "--live needs --jq <extractor> (e.g. '.price_usd')."
  case "$API_URL" in *'{TOKEN}'*) [ -n "$TOKEN" ] || die2 "--api-url has {TOKEN} but --token is missing." ;; esac
  command -v curl >/dev/null 2>&1 || die2 "--live needs curl."
  url="$API_URL"; if [ -n "$TOKEN" ]; then url="${API_URL//\{TOKEN\}/$TOKEN}"; fi
  # NON-deterministic network fetch - intentionally never reached by the gate/report core.
  body="$(curl -sS --max-time 20 -A "$UA" "$url")" || no_price "live fetch failed"
  # optional stale-guard (opt-in, wall-clock, live only): refuse a quote older than --max-staleness.
  if [ -n "$MAX_STALENESS" ]; then
    printf '%s' "$MAX_STALENESS" | grep -qE '^[0-9]+$' || die2 "--max-staleness must be seconds (integer)."
    [ -n "$TS_JQ" ] || die2 "--max-staleness needs --ts-jq <unix-ts extractor>."
    ts="$(printf '%s' "$body" | jq -r "$TS_JQ" 2>/dev/null)" || no_price "timestamp extractor failed"
    printf '%s' "$ts" | grep -qE '^[0-9]+$' || no_price "response has no usable unix timestamp"
    now="$(date -u +%s)"; age=$(( now - ts ))
    [ "$age" -le "$MAX_STALENESS" ] || no_price "price is stale (${age}s > ${MAX_STALENESS}s)"
  fi
  PRICE_USD="$(printf '%s' "$body" | jq -r "$JQ_FILTER" 2>/dev/null)" || no_price "jq extractor failed"
  { [ -n "$PRICE_USD" ] && [ "$PRICE_USD" != "null" ]; } || no_price "extractor returned no price"
else
  die2 "supply --price-usd, or --prices-file + --token, or --live with --api-url/--jq."
fi

PRICE_1E8="$(to_1e8 "$PRICE_USD")"
printf 'PROBIX_PRICE_USD_1E8=%s\n' "$PRICE_1E8"
printf 'PROBIX_TOKEN_DECIMALS=%s\n' "$DECIMALS"
