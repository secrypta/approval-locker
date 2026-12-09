#!/usr/bin/env bash
#
# gate/report.sh - approval.locker / address-mode REPORT builder (lane B, pure bash).
#
# WHAT IT DOES
#   gate/scan.sh points the loss-oracle battery at ONE real on-chain (token, owner, spender)
#   target and prints a handful of grep-stable `PROBIX_*` lines (its frozen output contract).
#   This builder reads that stream - one target, or many scans concatenated - and aggregates it
#   into a structured, machine-readable JSON report (schema below, OWNED by lane B; lane C's
#   SARIF converter consumes this JSON) plus a human-readable summary.
#
#   It is a pure transformer: it never compiles, forks, or reaches the network. Run it on the
#   captured output of `make scan` / gate/scan.sh:
#       gate/scan.sh --solc ... | bash gate/report.sh --address 0x<owner> --json report.json
#   or feed it one or more files:
#       bash gate/report.sh scan1.log scan2.log --format both
#
# INPUT CONTRACT (frozen; emitted by gate/scan.sh via src/.../AddressModeScan.t.sol):
#   PROBIX_TRIAGE  address-mode <spender> <class> impl=<slot>
#       <class> in: legitimate | known-malicious | mutable-risk | unknown-exposure
#   PROBIX_CONTEXT address-mode kind=<kind>: <educational class text>        (ignored for ref)
#   PROBIX_CONTEXT address-mode spender=<spender>: <specific incident text>  (-> incident.ref)
#   PROBIX_AT_RISK address-mode kind=<kind> token=<token> amount=<baseUnits> [usd1e8=<n>]
#   PROBIX_ENV     <id> <chain-id> <block-number>
#   PROBIX_PROBE   <id> <probe-id> DRAINED|SILENT|ERROR
#   PROBIX_VERDICT <id> VULNERABLE|SAFE|ERROR [<probe-id>]
#   (PROBIX_SKIP ... lines - no fork configured - yield no finding.)
#
#   A finding is delimited by its PROBIX_VERDICT line: every PROBIX_* line since the previous
#   verdict (TRIAGE, CONTEXT, AT_RISK, ENV) belongs to the finding that the verdict closes. This
#   mirrors scan.sh's emission order (triage/context/at-risk first, then the battery's env/probe/
#   verdict), so concatenating N scans gives N findings with no per-scan delimiter needed.
#
# $-AT-RISK / PRICE BOUNDARY (deterministic core):
#   base_units is always reported (min(allowance,balance) for fungibles, token count for NFTs).
#   usd1e8 is surfaced ONLY when scan.sh already emitted it (i.e. a price was explicitly supplied
#   via PROBIX_PRICE_USD_1E8 + PROBIX_TOKEN_DECIMALS). This builder NEVER fetches a live price and
#   NEVER invents a rate - that keeps the report byte-reproducible. The optional live-price layer
#   is gate/price-hook.sh, an end-user helper that runs BEFORE scan.sh; see docs/REPORT.md.
#
set -euo pipefail

TOOL="approval.locker"
VERSION="${PROBIX_REPORT_VERSION:-0.1.0-dev}"
ADDR=""          # audited owner (not in the frozen stream; supply it or leave null)
CHAIN=""         # override chain name; else derived from PROBIX_ENV chain-id
BLOCK=""         # override block; else from PROBIX_ENV
DECIMALS=""      # optional metadata: the scanned token's decimals (PROBIX_TOKEN_DECIMALS)
JSON_OUT=""      # file for JSON (default: stdout)
FORMAT="both"    # both | json | human
GENERATED="${PROBIX_REPORT_NOW:-}"   # override timestamp (determinism in the self-test)

usage() { grep -E '^#' "$0" | sed -E 's/^# ?//'; }

FILES=()
while [ $# -gt 0 ]; do
  case "$1" in
    --address)  ADDR="$2"; shift 2 ;;
    --chain)    CHAIN="$2"; shift 2 ;;
    --block)    BLOCK="$2"; shift 2 ;;
    --decimals) DECIMALS="$2"; shift 2 ;;
    --json)     JSON_OUT="$2"; shift 2 ;;
    --format)   FORMAT="$2"; shift 2 ;;
    --version)  VERSION="$2"; shift 2 ;;
    --generated) GENERATED="$2"; shift 2 ;;
    -h|--help)  usage; exit 0 ;;
    --) shift; while [ $# -gt 0 ]; do FILES+=("$1"); shift; done ;;
    -*) echo "report: unknown arg '$1'" >&2; exit 2 ;;
    *)  FILES+=("$1"); shift ;;
  esac
done

case "$FORMAT" in both|json|human) : ;; *) echo "report: --format must be both|json|human" >&2; exit 2 ;; esac
[ -n "$ADDR" ]  || ADDR="${PROBIX_SCAN_OWNER:-${PROBIX_REPORT_ADDRESS:-}}"
[ -n "$CHAIN" ] || CHAIN="${PROBIX_SCAN_CHAIN:-}"
[ -n "$DECIMALS" ] || DECIMALS="${PROBIX_TOKEN_DECIMALS:-}"
[ -n "$GENERATED" ] || GENERATED="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
if [ -n "$DECIMALS" ] && ! printf '%s' "$DECIMALS" | grep -qE '^[0-9]+$'; then
  echo "report: --decimals must be a non-negative integer" >&2; exit 2
fi

# --- read the whole input stream (stdin or the given files) ------------------------------------
INPUT="$(if [ ${#FILES[@]} -gt 0 ]; then cat "${FILES[@]}"; else cat; fi)"

# --- segment into one TSV record per finding (bounded by each PROBIX_VERDICT) ------------------
# TSV columns: id  kind  token  spender  triage  verdict  base_units  usd1e8  incident_ref  chainid  block
# All columns are control-char-free (addresses, digits, verdict words, a single-line incident
# string); jq does the JSON string-escaping downstream, so this stays injection-safe.
TSV="$(printf '%s\n' "$INPUT" | awk '
  function reset(){ kind=""; tok=""; amt=""; usd=""; spender=""; tri=""; inc=""; envchain=""; envblock="" }
  BEGIN{ reset(); OFS="\t" }
  {
    if ($1=="PROBIX_ENV")          { envchain=$3; envblock=$4 }
    else if ($1=="PROBIX_TRIAGE")  { spender=$3; tri=$4 }
    else if ($1=="PROBIX_AT_RISK") {
      for (i=1;i<=NF;i++) { n=index($i,"="); if(n>0){ key=substr($i,1,n-1); val=substr($i,n+1);
        if(key=="kind")   kind=val;
        else if(key=="token")  tok=val;
        else if(key=="amount") amt=val;
        else if(key=="usd1e8") usd=val } }
    }
    else if ($1=="PROBIX_CONTEXT" && $3 ~ /^spender=/) {
      p=index($0,": "); if(p>0) inc=substr($0,p+2)
    }
    else if ($1=="PROBIX_VERDICT") {
      id=$2; verdict=$3
      print id, kind, tok, spender, tri, verdict, amt, usd, inc, envchain, envblock
      reset()
    }
  }
')"

# --- assemble JSON with jq (owns all escaping; big integers kept as strings) --------------------
JSON="$(printf '%s\n' "$TSV" | jq -R -s \
  --arg tool "$TOOL" --arg version "$VERSION" --arg generated "$GENERATED" \
  --arg addr "$ADDR" --arg chainOverride "$CHAIN" --arg blockOverride "$BLOCK" \
  --arg decimals "$DECIMALS" '
  def nz($s): if ($s|length)>0 then $s else null end;
  def chainName($id):
    if   $id=="1"     then "mainnet"
    elif $id=="42161" then "arbitrum"
    elif $id=="56"    then "bsc"
    elif ($id|length)>0 then "chainid:" + $id
    else null end;
  def classOf($kind):
    if   $kind=="erc20"   then "erc20-allowance"
    elif $kind=="nft"     then "nft-operator"
    elif $kind=="permit2" then "permit2-signature"
    else ("approval:" + ($kind // "unknown")) end;

  ( split("\n") | map(select(length>0)) | map(split("\t")) ) as $rows
  | ( $rows | map({
        id: .[0],
        kind: nz(.[1]),
        token: nz(.[2]),
        spender: nz(.[3]),
        tokenid: null,
        verdict: .[5],
        triage: nz(.[4]),
        at_risk: {
          base_units: nz(.[6]),
          decimals: (if ($decimals|length)>0 then ($decimals|tonumber) else null end),
          usd1e8: nz(.[7])
        },
        incident: { class: classOf(.[1]), ref: nz(.[8]) },
        _chainid: nz(.[9]),
        _block: nz(.[10])
    }) ) as $f
  | ( $f | map(._chainid) | map(select(.!=null)) | .[0] ) as $firstChain
  | ( $f | map(._block)   | map(select(.!=null)) | .[0] ) as $firstBlock
  | {
      tool: $tool,
      version: $version,
      address: nz($addr),
      chain: (if ($chainOverride|length)>0 then $chainOverride else chainName($firstChain // "") end),
      block: (if ($blockOverride|length)>0 then ($blockOverride|tonumber)
              elif $firstBlock!=null then ($firstBlock|tonumber) else null end),
      generated: $generated,
      findings: ($f | map(del(._chainid,._block))),
      summary: {
        total:           ($f|length),
        vulnerable:      ($f|map(select(.verdict=="VULNERABLE"))|length),
        known_malicious: ($f|map(select(.triage=="known-malicious"))|length),
        mutable_risk:    ($f|map(select(.triage=="mutable-risk"))|length),
        undetermined:    ($f|map(select(.verdict=="UNKNOWN"))|length)
      }
    }
')"

# jq already guarantees validity, but assert once more so a broken pipe never ships bad JSON.
printf '%s' "$JSON" | jq empty 2>/dev/null || { echo "report: internal error - produced invalid JSON" >&2; exit 1; }

# --- human-readable summary --------------------------------------------------------------------
render_human() {
  printf '%s\n' "$JSON" | jq -r '
    def dash: "----------------------------------------------------------------------";
    "approval.locker report  (" + .tool + " " + .version + ")",
    "  address : " + (.address // "(not supplied)"),
    "  chain   : " + (.chain // "(unknown)") + (if .block then "  block " + (.block|tostring) else "" end),
    "  at      : " + .generated,
    dash,
    ( if (.findings|length)==0 then "  (no findings - stream had no PROBIX_VERDICT lines)"
      else ( .findings[] |
        "  [" + .verdict + "] " + (.kind // "?") + "  spender " + (.spender // "?"),
        "        token    : " + (.token // "?") + (if .tokenid then " #" + (.tokenid|tostring) else "" end),
        "        triage   : " + (.triage // "?"),
        "        at-risk  : " + (.at_risk.base_units // "?") + " base-units"
            + (if .at_risk.usd1e8 then "  (~$" + ((.at_risk.usd1e8|tonumber)/100000000|floor|tostring) + ")" else "" end),
        "        incident : " + .incident.class + (if .incident.ref then " - " + .incident.ref else "" end)
      ) end ),
    dash,
    "  total " + (.summary.total|tostring)
      + " | vulnerable " + (.summary.vulnerable|tostring)
      + " | known-malicious " + (.summary.known_malicious|tostring)
      + " | mutable-risk " + (.summary.mutable_risk|tostring)
  '
}

# --- emit --------------------------------------------------------------------------------------
emit_json() { if [ -n "$JSON_OUT" ]; then printf '%s\n' "$JSON" > "$JSON_OUT"; else printf '%s\n' "$JSON"; fi; }

case "$FORMAT" in
  json)  emit_json ;;
  human) render_human ;;
  both)
    emit_json
    # when JSON went to stdout, keep stdout pure JSON and send the human block to stderr;
    # when JSON went to a file, the human block is the stdout deliverable.
    if [ -n "$JSON_OUT" ]; then render_human; else render_human >&2; fi
    ;;
esac
