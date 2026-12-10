#!/usr/bin/env bash
#
# gate/report.sh - approval.locker / address-mode REPORT builder (report layer, pure bash).
#
# WHAT IT DOES
#   gate/scan.sh points the loss-oracle battery at ONE real on-chain (token, owner, spender)
#   target and prints a handful of grep-stable `PROBIX_*` lines (its frozen output contract).
#   This builder reads that stream - one target, or many scans concatenated - and aggregates it
#   into a structured, machine-readable JSON report (schema below, OWNED by report layer; SARIF layer's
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
SCHEMA_URI="${PROBIX_REPORT_SCHEMA_URI:-https://raw.githubusercontent.com/secrypta/approval-locker/main/gate/vendor/report-schema/report.schema.json}"
FAIL_ON=""       # "" (default, always rc0) | vulnerable | unknown | any  (CI exit-code policy)
DIFF_OLD=""      # with DIFF_NEW: diff mode (two report.json -> new/closed/changed approvals)
DIFF_NEW=""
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
    --fail-on)  FAIL_ON="$2"; shift 2 ;;
    --diff)     DIFF_OLD="$2"; DIFF_NEW="$3"; shift 3 ;;
    --version)  VERSION="$2"; shift 2 ;;
    --schema-uri) SCHEMA_URI="$2"; shift 2 ;;
    --generated) GENERATED="$2"; shift 2 ;;
    -h|--help)  usage; exit 0 ;;
    --) shift; while [ $# -gt 0 ]; do FILES+=("$1"); shift; done ;;
    -*) echo "report: unknown arg '$1'" >&2; exit 2 ;;
    *)  FILES+=("$1"); shift ;;
  esac
done

case "$FORMAT" in both|json|human|md|csv) : ;; *) echo "report: --format must be both|json|human|md|csv" >&2; exit 2 ;; esac
case "$FAIL_ON" in ""|vulnerable|unknown|any) : ;; *) echo "report: --fail-on must be vulnerable|unknown|any" >&2; exit 2 ;; esac

# --- diff mode (B4): two report.json -> what changed between two scans of the same owner ---------
# A pure offline transform over two already-built reports. Findings are keyed by the approval they
# describe (kind|token|spender|tokenid), so re-scanning the same owner later tells you which
# approvals are NEW, which are CLOSED (revoked/consumed), and which CHANGED verdict/triage/at-risk.
# Deterministic: key lists are sorted; nothing reads the clock or the network.
if [ -n "$DIFF_OLD" ] || [ -n "$DIFF_NEW" ]; then
  [ -n "$DIFF_OLD" ] && [ -n "$DIFF_NEW" ] || { echo "report: --diff needs OLD and NEW report files" >&2; exit 2; }
  for fdiff in "$DIFF_OLD" "$DIFF_NEW"; do
    [ -f "$fdiff" ] || { echo "report: --diff file not found: $fdiff" >&2; exit 2; }
    jq empty "$fdiff" 2>/dev/null || { echo "report: --diff file is not valid JSON: $fdiff" >&2; exit 2; }
  done
  DIFF_JSON="$(jq -n --slurpfile old "$DIFF_OLD" --slurpfile new "$DIFF_NEW" --arg tool "$TOOL" --arg generated "$GENERATED" '
    def key(f): [f.kind, f.token, f.spender, (f.tokenid|tostring)] | join("|");
    def sig(f): { verdict:f.verdict, triage:f.triage, base:f.at_risk.base_units, usd:f.at_risk.usd1e8 };
    def slim(f): { key:key(f), kind:f.kind, token:f.token, spender:f.spender, tokenid:f.tokenid,
                   verdict:f.verdict, triage:f.triage, at_risk:f.at_risk };
    ($old[0].findings // []) as $o | ($new[0].findings // []) as $n
    | ($o | map({ (key(.)): . }) | add // {}) as $om
    | ($n | map({ (key(.)): . }) | add // {}) as $nm
    | ($om|keys) as $ok | ($nm|keys) as $nk
    | ($nk - $ok | sort) as $added
    | ($ok - $nk | sort) as $removed
    | ($ok - ($ok - $nk) | sort) as $common
    | {
        tool: $tool, mode: "diff", generated: $generated,
        old: { generated: $old[0].generated, block: $old[0].block, total: ($o|length) },
        new: { generated: $new[0].generated, block: $new[0].block, total: ($n|length) },
        delta: {
          new:     [ $added[]   as $k | slim($nm[$k]) ],
          closed:  [ $removed[] as $k | slim($om[$k]) ],
          changed: [ $common[]  as $k | select(sig($om[$k]) != sig($nm[$k]))
                     | { key:$k, kind:$nm[$k].kind, token:$nm[$k].token, spender:$nm[$k].spender,
                         tokenid:$nm[$k].tokenid, from:sig($om[$k]), to:sig($nm[$k]) } ],
          unchanged: ( [ $common[] as $k | select(sig($om[$k]) == sig($nm[$k])) ] | length )
        }
      }
    | .delta += { summary: { new:(.delta.new|length), closed:(.delta.closed|length),
                             changed:(.delta.changed|length), unchanged:.delta.unchanged } }
  ')" || { echo "report: diff failed" >&2; exit 1; }
  printf '%s' "$DIFF_JSON" | jq empty 2>/dev/null || { echo "report: diff produced invalid JSON" >&2; exit 1; }
  if [ -n "$JSON_OUT" ]; then printf '%s\n' "$DIFF_JSON" > "$JSON_OUT"; else printf '%s\n' "$DIFF_JSON"; fi
  if [ "$FORMAT" = human ] || { [ "$FORMAT" = both ] && [ -n "$JSON_OUT" ]; }; then
    printf '%s\n' "$DIFF_JSON" | jq -r '
      "approval.locker diff  (" + .old.generated + "  ->  " + .new.generated + ")",
      "  new       : " + (.delta.summary.new|tostring),
      "  closed    : " + (.delta.summary.closed|tostring),
      "  changed   : " + (.delta.summary.changed|tostring),
      "  unchanged : " + (.delta.summary.unchanged|tostring)'
  fi
  exit 0
fi
[ -n "$ADDR" ]  || ADDR="${PROBIX_SCAN_OWNER:-${PROBIX_REPORT_ADDRESS:-}}"
[ -n "$CHAIN" ] || CHAIN="${PROBIX_SCAN_CHAIN:-}"
[ -n "$DECIMALS" ] || DECIMALS="${PROBIX_TOKEN_DECIMALS:-}"
[ -n "$GENERATED" ] || GENERATED="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
if [ -n "$DECIMALS" ] && ! printf '%s' "$DECIMALS" | grep -qE '^[0-9]+$'; then
  echo "report: --decimals must be a non-negative integer" >&2; exit 2
fi

# --- read the whole input stream (stdin or the given files) ------------------------------------
# Normalize line endings first: the real battery emits every PROBIX_* line through `forge -vv`,
# and a captured log (or a CRLF editor) can leave a trailing \r on each line. Unstripped, that \r
# rides along on the verdict word ("SAFE\r") and silently breaks the summary counts. tr the whole
# stream once so the parser only ever sees LF-terminated, control-char-free records.
INPUT="$(if [ ${#FILES[@]} -gt 0 ]; then cat "${FILES[@]}"; else cat; fi | tr -d '\r')"

# --- segment into one TSV record per finding (bounded by each PROBIX_VERDICT) ------------------
# TSV columns: id  kind  token  spender  triage  verdict  base_units  usd1e8  incident_ref  chainid  block
# All columns are control-char-free (addresses, digits, verdict words, a single-line incident
# string); jq does the JSON string-escaping downstream, so this stays injection-safe.
#
# Awk uses the default field splitter, so any leading indentation (forge -vv prints every emitted
# log line indented) and any run of blanks between fields is absorbed - $1 is the tag regardless.
# Numeric fields (block, chain-id, amount, usd1e8) are sanitized to digits-or-empty HERE so a
# garbage stream can never hand a non-numeric token to a downstream `tonumber`; and a PROBIX_VERDICT
# that is missing its id/verdict words (NF<3) is dropped rather than emitted as an empty finding.
TSV="$(printf '%s\n' "$INPUT" | awk '
  function reset(){ kind=""; tok=""; amt=""; usd=""; spender=""; tri=""; inc=""; envchain=""; envblock="" }
  function isnum(s){ return (s ~ /^[0-9]+$/) }
  BEGIN{ reset(); OFS="\t" }
  {
    if ($1=="PROBIX_ENV")          { envchain=(isnum($3)?$3:""); envblock=(isnum($4)?$4:"") }
    else if ($1=="PROBIX_TRIAGE")  { spender=$3; tri=$4 }
    else if ($1=="PROBIX_AT_RISK") {
      for (i=1;i<=NF;i++) { n=index($i,"="); if(n>0){ key=substr($i,1,n-1); val=substr($i,n+1);
        if(key=="kind")   kind=val;
        else if(key=="token")  tok=val;
        else if(key=="amount") amt=(isnum(val)?val:"");
        else if(key=="usd1e8") usd=(isnum(val)?val:"") } }
    }
    else if ($1=="PROBIX_CONTEXT" && $3 ~ /^spender=/) {
      p=index($0,": "); if(p>0) inc=substr($0,p+2)
    }
    else if ($1=="PROBIX_VERDICT" && NF>=3) {
      id=$2; verdict=$3
      print id, kind, tok, spender, tri, verdict, amt, usd, inc, envchain, envblock
      reset()
    }
  }
')"

# --- at-risk in USD: EXACT big-integer sums (grand total + per-spender) -------------------------
# usd1e8 is USD*1e8, and a real exposure (BadgerDAO was ~$120M) overflows a double's exact-integer
# range (2^53 ~ $90M in usd1e8), so jq's number arithmetic would silently round the dollar total.
# We sum the usd1e8 column digit-by-digit in awk instead (string math, no float), which is exact and
# deterministic. Only values the scan actually emitted are summed; nothing is invented. One pass
# emits the grand total and a per-spender subtotal (for the by_spender aggregate); the honest
# priced/unpriced split - and the null-when-nothing-priced rule - is decided in jq, where the counts
# are exact, so a spender subtotal of "0" here becomes null there when that spender has no price.
USD_AGG="$(printf '%s\n' "$TSV" | awk -F'\t' '
  function addstr(x,y,  i,lx,ly,n,cx,cy,s,c,r){
    c=0; r=""; lx=length(x); ly=length(y); n=(lx>ly?lx:ly);
    for(i=0;i<n;i++){ cx=(i<lx)?substr(x,lx-i,1)+0:0; cy=(i<ly)?substr(y,ly-i,1)+0:0;
      s=cx+cy+c; c=int(s/10); r=(s%10) r }
    if(c>0) r=c r; sub(/^0+/,"",r); if(r=="") r="0"; return r }
  BEGIN{ grand="0" }
  {
    if(NF>=8 && $8 ~ /^[0-9]+$/){ grand=addstr(grand,$8);
      if($4!=""){ sp[$4]=addstr((sp[$4]==""?"0":sp[$4]),$8) } }
    else if($4!="" && !($4 in sp)){ sp[$4]="0" }
  }
  END{ print "TOTAL\t" grand; for(k in sp) print "SPENDER\t" k "\t" sp[k] }
')"
USD_TOTAL="$(printf '%s\n' "$USD_AGG" | awk -F'\t' '$1=="TOTAL"{print $2}')"
# spender -> exact usd1e8 subtotal, as a JSON object jq can look up (addresses are hex, escape-safe)
SPENDER_USD_JSON="$(printf '%s\n' "$USD_AGG" | awk -F'\t' '$1=="SPENDER"{print $2"\t"$3}' \
  | jq -R -s 'split("\n")|map(select(length>0))|map(split("\t"))|map({(.[0]):.[1]})|add // {}')"

# --- assemble JSON with jq (owns all escaping; big integers kept as strings) --------------------
JSON="$(printf '%s\n' "$TSV" | jq -R -s \
  --arg tool "$TOOL" --arg version "$VERSION" --arg generated "$GENERATED" \
  --arg addr "$ADDR" --arg chainOverride "$CHAIN" --arg blockOverride "$BLOCK" \
  --arg decimals "$DECIMALS" --arg usdTotal "$USD_TOTAL" --argjson spenderUsd "$SPENDER_USD_JSON" \
  --arg schemaUri "$SCHEMA_URI" '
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
    elif ($kind|length)>0 then ("approval:" + $kind)
    else "approval:unknown" end;
  # severity tier (lower = more severe): a drainable VULNERABLE first, then an UNKNOWN (real but
  # undetermined), then an ERROR (could not assess - not a clean pass), then SAFE / anything else.
  def sevtier($v):
    if   $v=="VULNERABLE" then 0
    elif $v=="UNKNOWN"    then 1
    elif $v=="ERROR"      then 2
    else 3 end;
  # at-risk value as a sortable number: USD (usd1e8) when a price was supplied, else token base
  # units. Big uint256 base_units lose precision as a double, but this is only a secondary sort key
  # and the id tie-break keeps the order total and deterministic.
  def usdnum: (.at_risk.usd1e8 // "" | tonumber? // 0);
  def basenum: (.at_risk.base_units // "" | tonumber? // 0);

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
  # Severity-rank: sort by tier, then at-risk value desc, with id asc as the deterministic
  # tie-break; then stamp a 1-based rank (1 = most severe). Field is additive; order is defined.
  | ( $f | sort_by([ sevtier(.verdict), (usdnum * -1), (basenum * -1), (.id // "") ]) ) as $sorted
  | ( $sorted | to_entries | map(.value + { rank: (.key + 1) }) ) as $ranked
  | {
      "$schema": $schemaUri,
      tool: $tool,
      version: $version,
      address: nz($addr),
      chain: (if ($chainOverride|length)>0 then $chainOverride else chainName($firstChain // "") end),
      block: (if ($blockOverride|length)>0 then ($blockOverride|tonumber? // null)
              elif $firstBlock!=null then ($firstBlock|tonumber? // null) else null end),
      generated: $generated,
      findings: ($ranked | map(del(._chainid,._block))),
      # by_spender (additive): one drainer approved across N tokens, aggregated. Does NOT duplicate
      # findings - it is a roll-up keyed by spender, with an exact (big-int) usd subtotal per drainer
      # and the most-severe rank it holds. Findings with no spender are excluded (no drainer to roll
      # up to). Ordered most-severe drainer first, spender as the deterministic tie-break.
      by_spender: ( $ranked
        | map(select(.spender != null))
        | group_by(.spender)
        | map( (.[0].spender) as $sp
               | (map(select(.at_risk.usd1e8!=null))|length) as $p
               | { spender: $sp,
                   findings: length,
                   vulnerable: (map(select(.verdict=="VULNERABLE"))|length),
                   tokens: (map(.token)|map(select(.!=null))|unique|length),
                   worst_rank: (map(.rank)|min),
                   at_risk_usd1e8: (if $p>0 then ($spenderUsd[$sp] // null) else null end),
                   priced: $p, unpriced: (length - $p) } )
        | sort_by([.worst_rank, .spender]) ),
      summary: ( ($f|map(select(.at_risk.usd1e8!=null))|length) as $priced | {
        total:           ($f|length),
        vulnerable:      ($f|map(select(.verdict=="VULNERABLE"))|length),
        known_malicious: ($f|map(select(.triage=="known-malicious"))|length),
        mutable_risk:    ($f|map(select(.triage=="mutable-risk"))|length),
        undetermined:    ($f|map(select(.verdict=="UNKNOWN"))|length),
        at_risk_usd1e8_total:    (if $priced>0 then $usdTotal else null end),  # STRING (uint-safe), null if no price
        at_risk_usd1e8_priced:   $priced,                                      # findings with a usd1e8 figure
        at_risk_usd1e8_unpriced: (($f|length) - $priced)                       # findings with no price supplied
      } )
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

# --- markdown (PR-comment) ---------------------------------------------------------------------
# A compact table for a pull-request comment: severity-ranked rows + a one-line summary. Table
# cells escape '|' and newlines so a free-text incident string can never break the table layout.
render_md() {
  printf '%s\n' "$JSON" | jq -r '
    def mdc(s): (if s==null then "?" else (s|tostring) end | gsub("[|]";"\\|") | gsub("[\n\r]";" "));
    def usdtag(a): (if a.usd1e8 then "  (~$\((a.usd1e8|tonumber)/100000000|floor))" else "" end);
    "## approval.locker report",
    "",
    "**owner** `\(.address // "(not supplied)")` · **chain** \(.chain // "(unknown)")"
      + (if .block then " · block \(.block)" else "" end) + " · generated \(.generated)",
    "",
    ("**\(.summary.total) findings** - \(.summary.vulnerable) vulnerable, \(.summary.undetermined) undetermined, \(.summary.mutable_risk) mutable-risk"
      + (if .summary.at_risk_usd1e8_total then " · at-risk ~$\((.summary.at_risk_usd1e8_total|tonumber)/100000000|floor) (\(.summary.at_risk_usd1e8_priced) priced, \(.summary.at_risk_usd1e8_unpriced) unpriced)" else "" end)),
    "",
    ( if (.findings|length)==0 then "_No findings: the scan stream had no verdict lines._"
      else (
        "| # | verdict | triage | kind | token | spender | at-risk | incident |",
        "|---|---------|--------|------|-------|---------|---------|----------|",
        ( .findings[] |
          "| \(.rank) | \(.verdict // "?") | \(mdc(.triage)) | \(mdc(.kind)) | `\(.token // "?")` | `\(.spender // "?")` | \(mdc(.at_risk.base_units))\(usdtag(.at_risk)) | \(mdc(.incident.class))\(if .incident.ref then ": \(mdc(.incident.ref))" else "" end) |" )
      ) end )
  '
}

# --- csv (audit / spreadsheet) -----------------------------------------------------------------
# One row per finding, fixed deterministic columns. jq's @csv does RFC-4180 quoting (fields with a
# comma/quote/newline are quoted and inner quotes doubled), so an incident string is always safe;
# null fields become empty. base_units/usd1e8 stay quoted strings so a uint256 is not mangled by a
# spreadsheet's number parsing.
render_csv() {
  printf '%s\n' "$JSON" | jq -r '
    ["rank","verdict","triage","kind","token","spender","tokenid","base_units","usd1e8","incident_class","incident_ref"],
    ( .findings[] | [ .rank, .verdict, .triage, .kind, .token, .spender, .tokenid,
                      .at_risk.base_units, .at_risk.usd1e8, .incident.class, .incident.ref ] )
    | @csv'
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
  md)
    # md/csv are the stdout deliverable; a --json FILE, if given, still gets the JSON alongside.
    if [ -n "$JSON_OUT" ]; then printf '%s\n' "$JSON" > "$JSON_OUT"; fi
    render_md
    ;;
  csv)
    if [ -n "$JSON_OUT" ]; then printf '%s\n' "$JSON" > "$JSON_OUT"; fi
    render_csv
    ;;
esac

# --- CI exit-code policy (B8) ------------------------------------------------------------------
# The report is ALWAYS written first (above), so a CI step still gets the artifact; --fail-on then
# sets a non-zero exit (3) so a pipeline can gate on it. Default (no flag) keeps the historic rc0.
#   vulnerable -> trip if any finding is VULNERABLE
#   unknown    -> trip if any finding is UNKNOWN (undetermined; not a clean pass)
#   any        -> trip if any finding is not SAFE (VULNERABLE / UNKNOWN / ERROR / other)
if [ -n "$FAIL_ON" ]; then
  trip="$(printf '%s' "$JSON" | jq -r --arg mode "$FAIL_ON" '
    if   $mode=="vulnerable" then any(.findings[].verdict; . == "VULNERABLE")
    elif $mode=="unknown"    then any(.findings[].verdict; . == "UNKNOWN")
    elif $mode=="any"        then any(.findings[].verdict; . != "SAFE")
    else false end')"
  [ "$trip" = "true" ] && exit 3
fi
exit 0
