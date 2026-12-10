#!/usr/bin/env bash
# approval.locker / address-mode -> SARIF 2.1.0 converter.
#
# Reads one or more address-mode JSON reports (the schema owned by gate/report.sh) and emits a SARIF
# 2.1.0 log on stdout, ready for GitHub code scanning (actions/upload-sarif). Pure transform: it does
# NOT re-run the battery and invents nothing - every result mirrors a measured finding verbatim.
#
#   Input  (gate/report.sh): {tool,address,chain,block,generated,
#                             findings:[{kind,token,spender,tokenid,verdict,triage,
#                                        at_risk:{base_units,decimals,usd1e8},
#                                        incident:{class,ref}}],
#                             summary:{total,vulnerable,known_malicious,mutable_risk}}
#            chain: one of mainnet | arbitrum | bsc | optimism | base | polygon.
#            Multi-chain: pass several reports (repeat --in, or a JSON array on stdin) - one SARIF
#            run per report, keyed by chain name in automationDetails.id.
#   Output (SARIF 2.1.0):     one run per report (per chain), one result per finding, rule per class.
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
#   bash gate/sarif.sh --in mainnet.json --in arbitrum.json --out results.sarif   # multi-run
#   bash gate/report.sh ... | bash gate/sarif.sh > results.sarif
# Options:
#   --in FILE     read a JSON report from FILE; repeatable, one SARIF run per file (default: stdin,
#                 which may be a single report object or a JSON array of reports)
#   --out FILE    write SARIF to FILE (default: stdout)
#   --src URI     repo-relative artifactLocation uri the results point at
#                 (default: approval-locker/scan-targets.tsv - the manifest that lists the targets)
#   --version V   tool.driver.version string (default: unknown)
#   --info-uri U  tool.driver.informationUri (default: https://github.com/secrypta/approval-locker)
set -euo pipefail

OUT=""; SRC="approval-locker/scan-targets.tsv"; VERSION="unknown"
INFO_URI="https://github.com/secrypta/approval-locker"
INS=()
while [ $# -gt 0 ]; do
  case "$1" in
    --in)       INS+=("$2"); shift 2 ;;
    --out)      OUT="$2"; shift 2 ;;
    --src)      SRC="$2"; shift 2 ;;
    --version)  VERSION="$2"; shift 2 ;;
    --info-uri) INFO_URI="$2"; shift 2 ;;
    -h|--help)  sed -n '2,40p' "$0"; exit 0 ;;
    *) echo "sarif: unknown arg '$1'" >&2; exit 2 ;;
  esac
done
command -v jq >/dev/null || { echo "sarif: jq is required" >&2; exit 2; }

# Collect the report(s) into an array, one element per SARIF run. A report may be a single object
# (one chain, the gate/report.sh contract) or an array of per-chain objects. Several --in files (one
# per chain), or one array on stdin, all normalise to the same flat array -> one run per chain. The
# chain name (report .chain: mainnet | arbitrum | bsc | optimism | base | polygon) keys the run.
read_reports() {
  if [ "${#INS[@]}" -gt 0 ]; then cat -- "${INS[@]}"; else cat; fi
}
REPORTS="$(read_reports | jq -s 'map(if type=="array" then .[] else . end)')"
[ -n "$REPORTS" ] || { echo "sarif: no JSON report on --in/stdin" >&2; exit 2; }

# --- the jq transform. Rules are a fixed catalogue; each result references one by id + index. ---
SARIF="$(jq -n --argjson reports "$REPORTS" \
  --arg src "$SRC" --arg version "$VERSION" --arg info "$INFO_URI" '

# Shared "how to revoke" block, reused in the help of every rule that flags a live exposure.
# Revoking is per approval kind (the result message names the kind), so all three are listed.
def revoke:
  "\n\n**How to revoke a standing approval**\n"
  + "- ERC-20 allowance: call `approve(spender, 0)` on the token (or a revoke UI such as revoke.cash).\n"
  + "- ERC-721 / ERC-1155 operator: call `setApprovalForAll(operator, false)` on the collection.\n"
  + "- Permit2: call `approve(token, spender, 0, 0)` on Permit2, or `lockdown([...])` to revoke in bulk.";

# fixed rule catalogue (order fixes the ruleIndex). security-severity drives the GitHub code-scanning
# bucket: >=9.0 critical, 7.0-8.9 high, 4.0-6.9 medium, 0.1-3.9 low, 0.0 none. The scores track the
# honest level mapping (see docs/CI.md "Severity scale"): a documented drainer is critical, an
# upgradeable spender is medium, an unclassified / undetermined exposure is low, and nothing that is
# not drainable now carries any score. `help` is the markdown GitHub renders on the alert.
def rules:
  [ { key:"known-malicious", level:"error",   sev:"9.5",
      short:"Drainable standing approval to a documented drainer",
      full:"The scanned owner holds a standing approval a documented drainer address can pull. A standing allowance/operator approval to a party that can call transferFrom is a drain primitive of that party choosing.",
      help:("This standing approval can be pulled by an address this kit flags as a **documented drainer** (on the triage blocklist, each entry sourced from a public post-mortem). It is drainable from the scanned block, so treat it as an active drain risk and revoke it now." + revoke) },
    { key:"mutable-risk",    level:"warning", sev:"6.0",
      short:"Drainable standing approval to an upgradeable spender",
      full:"The approved spender runs behind an upgradeable (EIP-1967) proxy, so the code behind the approval can change after you approved it. The exposure is drainable now and its behaviour is mutable.",
      help:("The approved spender sits behind an **upgradeable (EIP-1967) proxy**: the code that can pull this approval may be changed by its admin after you approved it. The exposure is drainable now and its behaviour is mutable. Revoke it unless you intend to trust future upgrades of this contract." + revoke) },
    { key:"unknown-exposure",level:"note",    sev:"3.9",
      short:"Drainable standing approval to an unclassified spender",
      full:"A drainable standing approval exists to a spender this kit does not classify (not on the small allowlist/blocklist seeds). A real exposure the kit does not vouch for - review it; it is not called malicious.",
      help:("A drainable standing approval exists to a spender this kit does **not** classify (it is on neither the small allowlist nor the blocklist seeds). This is a real exposure the kit does not vouch for - it is **not** called malicious. Review the spender and revoke if you do not recognise it." + revoke) },
    { key:"legitimate",      level:"none",    sev:"0.0",
      short:"Standing approval to an allowlisted canonical spender",
      full:"The spender is on the canonical-infrastructure allowlist (e.g. Permit2, Seaport, Uniswap routers). A standing approval here is the normal, expected UX; reported and suppressed, not alarmed.",
      help:("The spender is on the **canonical-infrastructure allowlist** (e.g. Permit2, Seaport, Uniswap routers). A standing approval here is the normal, expected UX, so it is reported and **suppressed**, not alarmed. No action is needed unless you did not intend this approval - revoke steps below if so." + revoke) },
    { key:"safe",            level:"none",    sev:"0.0",
      short:"No standing drainable approval (SAFE)",
      full:"Address-mode read the owner real standing authorization to the named spender and nothing moved: zero / consumed / expired. No drainable exposure.",
      help:"Address-mode read the owner standing authorization to the named spender and nothing moved on the forked block: the allowance is zero, consumed, or expired. There is no drainable exposure here, so no action is needed." },
    { key:"scan-error",      level:"note",    sev:"0.0",
      short:"Address-mode scan could not assess this target",
      full:"The battery could not reach a verdict for this target (the probe reverted, the battery was empty, or a balance could not be read). This is NOT a clean SAFE - the exposure is simply unknown; re-run or investigate the target.",
      help:"The battery could not reach a verdict for this target (the probe reverted, the battery was empty, or a balance could not be read). This is **not** a clean SAFE: the exposure is simply unknown. Re-run with an archive RPC, or investigate the target, before treating it as safe." },
    { key:"held-id-undetermined", level:"note", sev:"3.9",
      short:"Live operator approval; held tokenId undetermined",
      full:"A live ApprovalForAll exists and the owner holds token(s), but address-mode could not resolve a specific held tokenId to exercise the drain (a non-enumerable ERC-721 without an archive RPC, or ERC-1155). This is NOT a clean SAFE - the exposure may be real; supply an archive RPC or an explicit tokenId to confirm.",
      help:("A live `ApprovalForAll` exists and the owner holds token(s), but address-mode could not resolve a specific held tokenId to exercise the drain (a non-enumerable ERC-721 without an archive RPC, or an ERC-1155). This is **not** a clean SAFE: the exposure may be real. Supply an archive RPC or an explicit tokenId to confirm, then revoke if it drains." + revoke) } ];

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

# One SARIF run per report (per chain). Each run is self-contained: its own driver + rule catalogue,
# and an automationDetails.id keyed on the chain NAME, so multi-chain discovery stays grouped per
# chain in code scanning (stable and human-readable, not the numeric chain id).
def buildrun($r):
  {
    "tool": { "driver": {
      "name": "approval.locker",
      "informationUri": $info,
      "version": $version,
      "rules": [ rules[] | {
        "id": ("approval-locker/" + .key),
        "name": .key,
        "shortDescription": { "text": .short },
        "fullDescription": { "text": .full },
        "help": { "text": .help, "markdown": .help },
        "helpUri": ($info + "/blob/main/docs/CI.md"),
        "defaultConfiguration": { "level": .level },
        "properties": { "tags": ["security", "approval-drain"], "security-severity": .sev }
      } ]
    } },
    "columnKind": "utf16CodeUnits",
    "automationDetails": { "id": ("approval-locker/" + ($r.chain // "scan") + "/") },
    "properties": {
      "address": ($r.address // null), "chain": ($r.chain // null),
      "block": ($r.block // null), "generated": ($r.generated // null),
      "summary": ($r.summary // null)
    },
    "results": [ ($r.findings // [])[] as $f | {
      "ruleId": ("approval-locker/" + classkey($f)),
      "ruleIndex": ruleindex(classkey($f)),
      "level": levelof(classkey($f)),
      "message": { "text": msg($f) },
      # The physical anchor is the targets manifest (the file that DECLARES this approval), never a
      # contract source line - so code scanning does not attribute the finding to unrelated code.
      # The token and the spender are carried as logical locations, which is what code scanning uses
      # to group the finding across runs.
      "locations": [ {
        "physicalLocation": {
          "artifactLocation": { "uri": $src },
          "region": { "startLine": 1 }
        },
        "logicalLocations": [
          { "name": ($f.token // "?"),
            "fullyQualifiedName": (($r.chain // "chain") + ":token:" + ($f.token // "?")),
            "kind": "member" },
          { "name": ($f.spender // "?"),
            "fullyQualifiedName": (($r.chain // "chain") + ":spender:" + ($f.spender // "?")),
            "kind": "member" }
        ]
      } ],
      "partialFingerprints": {
        "approvalLocker/v1": (($r.chain // "?") + "|" + ($f.kind // "?") + "|" + ($f.token // "?") + "|" + ($f.spender // "?") + "|" + (($f.tokenid // "null")|tostring))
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
  };

{
  "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
  "version": "2.1.0",
  "runs": [ $reports[] | buildrun(.) ]
}
')"

if [ -n "$OUT" ]; then printf '%s\n' "$SARIF" > "$OUT"; else printf '%s\n' "$SARIF"; fi
