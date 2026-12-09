#!/usr/bin/env bash
# approval.locker / address-mode -> SARIF 2.1.0 converter.
#
# Reads ONE address-mode JSON report (the schema owned by gate/report.sh) and emits a SARIF 2.1.0
# log on stdout, ready for GitHub code scanning (actions/upload-sarif). Pure transform: it does NOT
# re-run the battery and invents nothing - every result mirrors a measured finding verbatim.
#
#   Input  (gate/report.sh): {tool,address,chain,block,generated,
#                             findings:[{kind,token,spender,tokenid,verdict,triage,
#                                        at_risk:{base_units,decimals,usd1e8},
#                                        incident:{class,ref}}],
#                             summary:{total,vulnerable,known_malicious,mutable_risk}}
#   Output (SARIF 2.1.0):     one run, one result per finding, rule per triage class.
#
# Level mapping (honest - a SAFE verdict is never alarmed, a legitimate spender is suppressed):
#   verdict != VULNERABLE                 -> none   (scanned, no standing drainable exposure)
#   VULNERABLE + triage known-malicious   -> error  (documented drainer)
#   VULNERABLE + triage mutable-risk      -> warning(code behind the approval can change)
#   VULNERABLE + triage unknown-exposure  -> note   (real exposure, spender unclassified)
#   VULNERABLE + triage legitimate        -> none + SARIF suppression (allowlisted, expected UX)
#
# Usage:
#   bash gate/sarif.sh --in report.json --out results.sarif
#   bash gate/report.sh ... | bash gate/sarif.sh > results.sarif
# Options:
#   --in FILE     read the JSON report from FILE (default: stdin)
#   --out FILE    write SARIF to FILE (default: stdout)
#   --src URI     repo-relative artifactLocation uri the results point at
#                 (default: approval-locker/scan-targets.tsv - the manifest that lists the targets)
#   --version V   tool.driver.version string (default: unknown)
#   --info-uri U  tool.driver.informationUri (default: https://github.com/secrypta/approval-locker)
set -euo pipefail

IN=""; OUT=""; SRC="approval-locker/scan-targets.tsv"; VERSION="unknown"
INFO_URI="https://github.com/secrypta/approval-locker"
while [ $# -gt 0 ]; do
  case "$1" in
    --in)       IN="$2"; shift 2 ;;
    --out)      OUT="$2"; shift 2 ;;
    --src)      SRC="$2"; shift 2 ;;
    --version)  VERSION="$2"; shift 2 ;;
    --info-uri) INFO_URI="$2"; shift 2 ;;
    -h|--help)  sed -n '2,40p' "$0"; exit 0 ;;
    *) echo "sarif: unknown arg '$1'" >&2; exit 2 ;;
  esac
done
command -v jq >/dev/null || { echo "sarif: jq is required" >&2; exit 2; }

read_json() { if [ -n "$IN" ]; then cat -- "$IN"; else cat; fi; }

# --- the jq transform. Rules are a fixed catalogue; each result references one by id + index. ---
SARIF="$(read_json | jq \
  --arg src "$SRC" --arg version "$VERSION" --arg info "$INFO_URI" '

# fixed rule catalogue (order fixes the ruleIndex). security-severity drives GitHub severity.
def rules:
  [ { key:"known-malicious", level:"error",   sev:"9.5",
      short:"Drainable standing approval to a documented drainer",
      full:"The scanned owner holds a standing approval a documented drainer address can pull. A standing allowance/operator approval to a party that can call transferFrom is a drain primitive of that party choosing." },
    { key:"mutable-risk",    level:"warning", sev:"6.0",
      short:"Drainable standing approval to an upgradeable spender",
      full:"The approved spender runs behind an upgradeable (EIP-1967) proxy, so the code behind the approval can change after you approved it. The exposure is drainable now and its behaviour is mutable." },
    { key:"unknown-exposure",level:"note",    sev:"4.0",
      short:"Drainable standing approval to an unclassified spender",
      full:"A drainable standing approval exists to a spender this kit does not classify (not on the small allowlist/blocklist seeds). A real exposure the kit does not vouch for - review it; it is not called malicious." },
    { key:"legitimate",      level:"none",    sev:"0.0",
      short:"Standing approval to an allowlisted canonical spender",
      full:"The spender is on the canonical-infrastructure allowlist (e.g. Permit2, Seaport, Uniswap routers). A standing approval here is the normal, expected UX; reported and suppressed, not alarmed." },
    { key:"safe",            level:"none",    sev:"0.0",
      short:"No standing drainable approval (SAFE)",
      full:"Address-mode read the owner real standing authorization to the named spender and nothing moved: zero / consumed / expired. No drainable exposure." },
    { key:"scan-error",      level:"note",    sev:"0.0",
      short:"Address-mode scan could not assess this target",
      full:"The battery could not reach a verdict for this target (the probe reverted, the battery was empty, or a balance could not be read). This is NOT a clean SAFE - the exposure is simply unknown; re-run or investigate the target." },
    { key:"held-id-undetermined", level:"note", sev:"4.0",
      short:"Live operator approval; held tokenId undetermined",
      full:"A live ApprovalForAll exists and the owner holds token(s), but address-mode could not resolve a specific held tokenId to exercise the drain (a non-enumerable ERC-721 without an archive RPC, or ERC-1155). This is NOT a clean SAFE - the exposure may be real; supply an archive RPC or an explicit tokenId to confirm." } ];

def ruleindex($k): (rules | map(.key) | index($k)) // (rules|length-1);
def classkey(f):
  if   (f.verdict // "") == "VULNERABLE" then (f.triage // "unknown-exposure")
  elif (f.verdict // "") == "ERROR"      then "scan-error"
  elif (f.verdict // "") == "UNKNOWN"    then "held-id-undetermined"
  else "safe" end;
def levelof($k): (rules[ruleindex($k)].level);

def msg(f):
  ( "\(f.verdict // "?") - \(f.kind // "approval") standing approval"
    + " | token=\(f.token // "?")"
    + (if (f.tokenid != null) then " tokenid=\(f.tokenid)" else "" end)
    + " spender=\(f.spender // "?")"
    + (if (f.at_risk != null and f.at_risk.base_units != null)
        then " | at-risk=\(f.at_risk.base_units) base units (decimals \(f.at_risk.decimals // "?"))"
             + (if (f.at_risk.usd1e8 != null) then " ~usd1e8=\(f.at_risk.usd1e8)" else "" end)
        else "" end)
    + (if (f.incident != null) then " | incident class \(f.incident.class // "?"): \(f.incident.ref // "?")" else "" end)
    + (if   (f.verdict // "") == "VULNERABLE"
        then " | triage=\(f.triage // "unknown-exposure"). Capability (a standing approval the spender can pull), not an assertion the spender is malicious."
        elif (f.verdict // "") == "ERROR"
        then " | the scan could not assess this target (probe error); treat as unknown, not safe."
        elif (f.verdict // "") == "UNKNOWN"
        then " | a held tokenId could not be resolved (non-enumerable / no archive RPC); exposure is undetermined, not safe."
        else " | nothing moved on the forked block." end) );

{
  "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
  "version": "2.1.0",
  "runs": [ {
    "tool": { "driver": {
      "name": "approval.locker",
      "informationUri": $info,
      "version": $version,
      "rules": [ rules[] | {
        "id": ("approval-locker/" + .key),
        "name": .key,
        "shortDescription": { "text": .short },
        "fullDescription": { "text": .full },
        "helpUri": ($info + "/blob/main/docs/ADDRESS-MODE.md"),
        "defaultConfiguration": { "level": .level },
        "properties": { "tags": ["security"], "security-severity": .sev }
      } ]
    } },
    "columnKind": "utf16CodeUnits",
    "automationDetails": { "id": ("approval-locker/" + (.chain // "scan") + "/") },
    "properties": {
      "address": (.address // null), "chain": (.chain // null),
      "block": (.block // null), "generated": (.generated // null),
      "summary": (.summary // null)
    },
    "results": [ (.findings // [])[] as $f | {
      "ruleId": ("approval-locker/" + classkey($f)),
      "ruleIndex": ruleindex(classkey($f)),
      "level": levelof(classkey($f)),
      "message": { "text": msg($f) },
      "locations": [ {
        "physicalLocation": {
          "artifactLocation": { "uri": $src },
          "region": { "startLine": 1 }
        },
        "logicalLocations": [ {
          "fullyQualifiedName": ((.chain // "chain") + ":" + ($f.token // "?") + ":spender:" + ($f.spender // "?")),
          "kind": "member"
        } ]
      } ],
      "partialFingerprints": {
        "approvalLocker/v1": ((.chain // "?") + "|" + ($f.kind // "?") + "|" + ($f.token // "?") + "|" + ($f.spender // "?") + "|" + (($f.tokenid // "null")|tostring))
      },
      "properties": {
        "id": ($f.id // null),
        "verdict": ($f.verdict // null), "triage": ($f.triage // null),
        "kind": ($f.kind // null), "at_risk": ($f.at_risk // null),
        "incident": ($f.incident // null)
      }
    }
    # suppress legitimate findings with a justification (reported, not alarmed)
    + ( if classkey($f) == "legitimate"
        then { "suppressions": [ { "kind": "external",
                 "justification": "spender is on the canonical-infrastructure allowlist; a standing approval here is expected UX" } ] }
        else {} end )
    ]
  } ]
}
')"

if [ -n "$OUT" ]; then printf '%s\n' "$SARIF" > "$OUT"; else printf '%s\n' "$SARIF"; fi
