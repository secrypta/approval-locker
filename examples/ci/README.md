# approval.locker in your CI

Three independent templates, use any combination:

| template | what it does | copy to |
|---|---|---|
| `approval-locker.yml` + `manifest.example.tsv` | **CI self-test (BYO-fixture)**: runs the battery against *your own* token / spender / collection in a Foundry test on every push/PR; fails the build if your flow leaves a drainable standing allowance behind. Offline, no RPC. | `.github/workflows/approval-locker.yml`, `approval-locker/manifest.tsv` |
| `approval-locker-scan.yml` + `scan-targets.example.tsv` | **Address-mode audit**: points the battery at *real on-chain* `(token, owner, spender)` targets on a forked block and reports verdict + triage + incident-context + value-at-risk (e.g. a weekly treasury approval audit). Needs an archive RPC endpoint as a secret. | `.github/workflows/approval-locker-scan.yml`, `approval-locker/scan-targets.tsv` |
| `approval-locker-sarif.yml` + `scan-targets.example.tsv` | **Address-mode -> code scanning**: the same address-mode audit, emitted as SARIF 2.1.0 so findings land in **Security -> Code scanning** (one result per target, honest triage-based severity, allowlisted spenders suppressed), with a configurable `fail-policy`. Needs an archive RPC secret and `security-events: write`. Full guide: [`../../docs/CI.md`](../../docs/CI.md). | `.github/workflows/approval-locker-sarif.yml`, `approval-locker/scan-targets.tsv` |

Both address-mode templates set the repo secret `MAINNET_FORK_URL` to your archive endpoint and list
targets in `scan-targets.tsv` (`scan-targets.example.tsv`). `approval-locker-scan.yml` surfaces a job
summary; `approval-locker-sarif.yml` uploads SARIF to code scanning - see [`../../docs/CI.md`](../../docs/CI.md).
Address-mode semantics and the honest boundary (what triage cuts, why ERC-2612 is off-chain):
[`../../docs/ADDRESS-MODE.md`](../../docs/ADDRESS-MODE.md). The CI self-test setup follows.

## CI self-test (BYO-fixture)

Runs approval.locker against **your** token / spender / collection integration on every push and
pull request, and fails the build if an adversarial spender can pull a standing allowance your flow
leaves behind.

| file | copy to |
|---|---|
| `approval-locker.yml` | `.github/workflows/approval-locker.yml` |
| `manifest.example.tsv` | `approval-locker/manifest.tsv` |

## 1. Install

```
forge install secrypta/approval-locker        # -> lib/approval-locker
forge install foundry-rs/forge-std           # if you do not have it yet
```

`foundry.toml` (the product's modules import under `approval-locker/`; the vendored probix engine core
under `probix/`, "built on probix"):

```toml
[profile.default]
evm_version = "cancun"        # ordinary ERC-20 / permit / NFT-approval; needs solc >= 0.8.24
via_ir = true                 # only if you exercise the canonical Permit2 reference
remappings = [
  "forge-std/=lib/forge-std/src/",
  "probix/=lib/approval-locker/src/core/",     # the vendored probix engine (ProbixBase, IProbe)
  "approval-locker/=lib/approval-locker/src/"      # approval.locker's approval batteries
]
```

## 2. Write an approval.locker test

One test per subject. It ends with exactly one battery call; that call is the only thing that can
produce a verdict (you cannot hand-set one). Example for an ERC-20 spender flow:

```solidity
import {ProbixBase} from "probix/ProbixBase.sol";
import {IProbe} from "probix/IProbe.sol";
import {AllowancePullProbe, UnboundedApproveProbe, FullAccountPullProbe}
    from "approval-locker/approvals/AllowanceProbes.sol";
import {MyToken} from "../src/MyToken.sol";

contract MyTokenProbix is ProbixBase {
    function test_probix() public {
        MyToken token = new MyToken();
        address holder = makeAddr("holder");
        token.mint(holder, 1_000e18);

        // ... run YOUR product's spender flow here: it should approve EXACTLY what it needs and
        //     consume it, so no standing allowance to an arbitrary party survives ...

        // the A1 battery: arbitrary spenders try to pull whatever standing allowance is left.
        IProbe[] memory ps = new IProbe[](3);
        ps[0] = new AllowancePullProbe(address(token));
        ps[1] = new UnboundedApproveProbe(address(token));
        ps[2] = new FullAccountPullProbe(address(token));
        runBatteryWatched("my-token-spender", holder, ps, address(token));
    }
}
```

`runBatteryWatched(id, subject, probes, asset)` watches the subject's balance of `asset` around
every probe, so each outcome carries the balances it was decided on. Signature grants
(`approval-locker/signatures/…`) and NFT operator approvals (`approval-locker/nft/NftApprovalBattery.sol`)
work the same way: pick the battery for the class you integrate.

## 3. List the subject

`approval-locker/manifest.tsv` (tab-separated) has one row per test id with `kind = safe`: you
expect every probe to stay silent. See `manifest.example.tsv`.

## 4. What fails the job

The workflow runs `lib/approval-locker/gate/run-gate.sh --manifest approval-locker/manifest.tsv`:

| result | exit | why |
|---|---|---|
| every listed subject `SAFE` | 0 | pass |
| a subject `VULNERABLE` | 1 | a probe pulled value; the gate prints `FP FAIL` against your `safe` label and the JSON names the probe |
| a subject `ERROR` | 1 | a probe reverted, the battery was empty, or a balance could not be read |
| a listed subject emits no verdict / an unlisted verdict id | 1 | manifest and tests disagree |
| a failing forge test | 1 | any `[FAIL]` in the suite |
| bad solc / docker / compile error | 2 | environment |

A row may carry a `known_gap` with a reason to keep a documented issue from blocking merges while
it is fixed; it is still reported, and the gate fails once the issue is fixed until the marker is
removed. The gate also rejects a test that writes its own verdict.

## 5. Pinned toolchain

- Foundry image by content digest (`PROBIX_IMAGE`); a moving tag is not reproducible.
- The official solc release (`SOLC_FILE`, `SOLC_SHA256` from
  `binaries.soliditylang.org/linux-amd64/list.json`), checked before use and again by the gate
  (ELF + sha256). forge runs `--offline --use <solc>` in a container with `--network none` and a
  `--cpus` cap; no compiler is downloaded at test time, and the offline gate never needs an RPC
  endpoint.

Change the image digest and the solc file + sha only together, from their official sources.

## 6. The report

`approval-locker-report.json` is uploaded as a build artifact and a short table goes to the job
summary. The schema (toolchain, per-subject verdict, per-probe outcome and balances) is described
in `lib/approval-locker/gate/README.md` ("--json").
