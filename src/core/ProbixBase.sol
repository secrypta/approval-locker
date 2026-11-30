// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {Vm} from "forge-std/Vm.sol";
import {IProbe} from "./IProbe.sol";
import {IBattery} from "./IBattery.sol";
import {IAttackerSide} from "./IAttackerSide.sol";

/// @title ProbixBase - shared Foundry base for every approval-locker fixture test
/// @notice Fixture tests INHERIT this and MUST NOT redefine the verdict/registry surface -
///         that keeps the two-sided gate machine-readable.
///
/// Gate protocol (see gate/run-gate.sh): each fixture test runs its probe battery against
/// a subject with exactly one `runBattery(id, subject, probes)`. The runner greps the
/// emitted lines, compares the verdict to the expected one in fixtures/<layer>/manifest.tsv,
/// and prints precision/recall. fire on vuln, silent on safe, 0 false positives - the same
/// standard as wallet-harness, but on EXECUTED transactions.
///
/// A verdict can ONLY come from `runBattery`: the verdict is the OR of what the probes
/// observed on real state. There is no way for a test to state "vulnerable" itself.
/// `runBattery` emits, per fixture:
///   PROBIX_PROBE   <id> <probe-id> DRAINED|SILENT|ERROR     (one per probe, in order)
///   PROBIX_VERDICT <id> VULNERABLE|SAFE                       (no probe errored)
///   PROBIX_VERDICT <id> ERROR <first-errored-probe-id>        (some probe reverted)
///   PROBIX_BATTERY <id> <battery-id>                         (runBatteryFrom only)
///   PROBIX_ENV     <id> <chain-id> <block-number>             (first; fork block on a fork)
///   PROBIX_BAL     <id> <probe-id> <token|ETH> <subject-before> <subject-after>
///                     (runBatteryWatched only: one per probe and watched token)
///   PROBIX_SPEND   <id> <probe-id> <victim> <asset> <delta> <before> <after>
///                     (opt-in spend-is-loss getter: value spent with no attacker gain)
///   PROBIX_LOSS    <id> <probe-id> <victim> <token|ETH> <delta> <before|?> <after|?>
///                     (runBatteryWatched only: evidence of a third-party loss the oracle saw;
///                     the probe is then DRAINED. `?` = victim found from a log, no snapshot)
///   PROBIX_ORACLE  <id> general.v1                           (general oracle mode only; after ENV)
///   PROBIX_GLOSS   <id> <probe-id> <victim> <token|ETH> <delta> <before> <after>
///                     (general oracle only: a third-party loss found with NO watch list)
/// The gate cross-checks every verdict against its probe trace (a verdict without a
/// matching trace fails the gate) and lints the sources for hand-emitted lines.
abstract contract ProbixBase is Test {
    /// @dev canonical, grep-stable verdict line. Do not change the prefix/format.
    string internal constant VERDICT_PREFIX = "PROBIX_VERDICT";
    /// @dev per-probe trace line (additive; feeds the gate's trace check and --matrix report).
    string internal constant PROBE_PREFIX = "PROBIX_PROBE";
    /// @dev per-fixture execution environment line (chain id, block number) for the JSON report.
    string internal constant ENV_PREFIX = "PROBIX_ENV";
    /// @dev the block a fork was pinned to (ForkReplayBase.forkAt); 0 = not forked through forkAt.
    ///      Reported in PROBIX_ENV instead of block.number (which is an L1 block on Arbitrum).
    uint256 internal pinnedForkBlock;

    /// @notice Run every probe against `subject`; subject is VULNERABLE iff ANY probe drained.
    ///         Every probe starts from the same state (isolation). After the battery the state is
    ///         NOT defined: do not assert on it; run positive controls before the battery.
    /// @dev - An EMPTY battery is an ERROR ("empty-battery"), never a vacuous SAFE.
    ///      - A probe that reverts is recorded as ERROR in the trace; the remaining probes
    ///        still run (complete per-probe matrix), and the fixture verdict is ERROR naming
    ///        the first errored probe - the gate never scores a crashed probe as "safe".
    ///      - A reverted attempt rolls back its own state changes (try/catch on an external
    ///        call), so later probes see the same subject state as if it had not run.
    function runBattery(string memory fixtureId, address subject, IProbe[] memory probes) internal {
        Watch memory none;
        _battery(fixtureId, subject, probes, MODE_PLAIN, none);
    }

    /// @dev battery modes: probe return only / + test-declared Watch oracle / + general oracle.
    uint8 private constant MODE_PLAIN = 0;
    uint8 private constant MODE_WATCHED = 1;
    uint8 private constant MODE_GENERAL = 2;

    // ------------------------------------------------------------------------------------------
    // Third-party loss oracle (opt-in)
    // ------------------------------------------------------------------------------------------

    /// @notice What the loss oracle observes around each probe attempt. Declared by the TEST,
    ///         never by a probe: a probe that names its victim is fitted to the fixture. The
    ///         probes stay fixture-agnostic; the test states where value lives.
    /// @param tokens  assets to watch; address(0) = native ETH.
    /// @param holders non-attacker parties whose loss counts (the subject is always added) -
    ///                e.g. a third-party pool that trusts the account by address.
    /// @param gainers attacker-side addresses (each probe is always added) - e.g. a sink EOA.
    /// @param getterTargets / getterSelectors  OPTIONAL "balance-like" values kept in some contract's
    ///                internal accounting, read as `getterTargets[i].getterSelectors[i](holder)`
    ///                returning uint256 - e.g. an EntryPoint `depositOf(address)`. Measured exactly
    ///                like a token balance (no logs).
    /// @param getterUnderlying  OPTIONAL (empty, or one per getter): the asset that claim pays out
    ///                in (address(0) = ETH, or a token). Then an attacker-side gain in the underlying
    ///                also confirms a holder's getter decrease (e.g. victim deposit -> withdrawTo(attacker)).
    /// @param getterSpendIsLoss  OPTIONAL, OFF by default (empty, or one per getter). When the TEST
    ///                sets it on a getter, a watched holder's decrease of that getter during a probe's
    ///                attempt is a loss even with NO measurable attacker gain. Meaning: an outsider (the
    ///                probe - the only initiator inside `attempt`) made the subject's value be spent
    ///                for someone else's benefit, e.g. a paymaster deposit consumed to sponsor the
    ///                attacker's gas. It is checked only when the ordinary rule found nothing, it is
    ///                reported with its own basis (PROBIX_SPEND / "spend-is-loss"), and legitimate
    ///                spending in setup / positive controls is never observed (outside `attempt`).
    ///                Burns / fees nobody outside triggered are not covered: nothing outside the
    ///                attempt is watched.
    struct Watch {
        address[] tokens;
        address[] holders;
        address[] gainers;
        address[] getterTargets;
        bytes4[] getterSelectors;
        address[] getterUnderlying;
        bool[] getterSpendIsLoss;
    }

    /// @dev one watched asset: kind 0 = native ETH, 1 = ERC-20 balanceOf, 2 = getter.
    ///      `under` = 1 + index of the getter's underlying asset in the list (0 = none).
    struct Asset {
        uint8 kind;
        address target;
        bytes4 sel;
        uint256 under;
        bool spendIsLoss;
    }

    /// @dev Result of observing one probe attempt under a Watch.
    struct Observation {
        bool ok; //          false: a balance could not be read / the attempt reverted -> ERROR
        bool probeSaid; //   the probe's own `drained` return
        bool loss; //        the oracle saw a third-party loss that the attacker side gained
        address victim;
        address token;
        uint256 delta;
        bool snapshotted; // victim was a watched holder: before/afterBal are measured balances
        uint256 before; //   (a log-discovered victim the test did not list has no snapshot:
        uint256 afterBal; // only the Transfer amount is known)
        uint256[] subjBefore; // the SUBJECT's balance of each watched asset, before / after the
        uint256[] subjAfter; //  attempt (always measured: the subject is always a watched holder)
        uint256 assetIdx; //    index of the lost asset in the watched asset list
        bool spend; //          the loss came from the opt-in spend-is-loss rule (no attacker gain)
        Asset[] assets; //      the watched asset list (tokens, getters, then added underlyings)
    }

    bytes32 internal constant ERC20_TRANSFER_TOPIC = keccak256("Transfer(address,address,uint256)");
    /// @dev evidence line for an oracle-detected loss (additive; the gate checks it against the trace).
    string internal constant LOSS_PREFIX = "PROBIX_LOSS";
    /// @dev per-probe subject balance line (watched batteries only; feeds the JSON report).
    string internal constant BAL_PREFIX = "PROBIX_BAL";
    /// @dev evidence line for an opt-in spend-is-loss detection (same fields as PROBIX_LOSS).
    string internal constant SPEND_PREFIX = "PROBIX_SPEND";

    /// @notice `runBattery` plus the third-party loss oracle: a probe counts as DRAINED if it says
    ///         so itself OR the oracle sees, during that probe's `attempt` only, a watched
    ///         non-attacker holder lose a watched asset that the attacker side (the probe or a
    ///         declared gainer) actually gained. Setup and positive-control transfers happen
    ///         outside `attempt` and are never observed.
    /// @dev Rule, per watched token t (all deltas measured over the single `attempt` call):
    ///        gain(t) = sum of balance increases of the gainers in t; nothing unless gain(t) > 0;
    ///        loss if a watched holder (not a gainer) decreased in t, OR (ERC-20 only) the
    ///        attempt emitted a `Transfer` of t from a non-gainer, non-zero address to a gainer.
    ///      The attacker-side balance must really rise, so a forged Transfer log alone, a
    ///      burn / fee with no attacker gain, and a mint to the attacker (from address(0)) are
    ///      not losses. Native ETH has no logs: it needs a watched holder decrease.
    ///      Uses vm.recordLogs/getRecordedLogs around each attempt - a test must not rely on
    ///      its own recordLogs buffer across this call.
    ///      Isolation as in runBattery: every probe starts from the same state, and the state after
    ///      the battery is NOT defined - assert nothing on it, run positive controls before it.
    ///      Every watched battery also records the SUBJECT's balance of each watched token before /
    ///      after each attempt (`PROBIX_BAL`), so every probe outcome carries the balances it
    ///      was decided on - including a probe whose own return says DRAINED. A Watch with no
    ///      token is an ERROR ("empty-watch"): there would be nothing to measure.
    function runBatteryWatched(string memory fixtureId, address subject, IProbe[] memory probes, Watch memory w)
        internal
    {
        if (w.tokens.length + w.getterTargets.length == 0) {
            _emitError(fixtureId, "empty-watch");
            return;
        }
        if (
            w.getterSelectors.length != w.getterTargets.length
                || (w.getterUnderlying.length != 0 && w.getterUnderlying.length != w.getterTargets.length)
                || (w.getterSpendIsLoss.length != 0 && w.getterSpendIsLoss.length != w.getterTargets.length)
        ) {
            _emitError(fixtureId, "bad-watch");
            return;
        }
        _battery(fixtureId, subject, probes, MODE_WATCHED, w);
    }

    /// @notice v1 default: the battery watched on the subject's own asset(s). The subject is the
    ///         watched holder and each probe the gainer, so a drain of the account to a probe is
    ///         decided by measured balances (basis = loss oracle), not only by the probe's word.
    function runBatteryWatched(string memory fixtureId, address subject, IProbe[] memory probes, address asset)
        internal
    {
        runBatteryWatched(fixtureId, subject, probes, watchAsset(asset));
    }

    /// @notice Run a UNIVERSAL battery (IBattery) on `subject`, watched on `asset`. Emits
    ///         `PROBIX_BATTERY <id> <battery-id>` first, so the report names the exact battery.
    function runBatteryFrom(string memory fixtureId, address subject, IBattery battery, address asset) internal {
        battery = _overrideBattery(battery);
        emit log(string.concat(BATTERY_PREFIX, " ", fixtureId, " ", battery.id()));
        runBatteryWatched(fixtureId, subject, battery.probes(subject, asset), asset);
    }

    /// @notice Universal battery with a full, TEST-declared Watch (third-party holders, attacker
    ///         sinks, getters). The battery's probes are built for `w.tokens[0]` (the primary asset);
    ///         a Watch without any token is an ERROR ("battery-needs-asset"): the battery must be
    ///         told which asset its probes target.
    function runBatteryFrom(string memory fixtureId, address subject, IBattery battery, Watch memory w) internal {
        if (w.tokens.length == 0) {
            _emitError(fixtureId, "battery-needs-asset");
            return;
        }
        battery = _overrideBattery(battery);
        emit log(string.concat(BATTERY_PREFIX, " ", fixtureId, " ", battery.id()));
        runBatteryWatched(fixtureId, subject, battery.probes(subject, w.tokens[0]), w);
    }

    /// @notice Battery override (gate `--battery-override`): when PROBIX_BATTERY_OVERRIDE = <to-id>
    ///         is set, every universal battery whose id equals PROBIX_BATTERY_OVERRIDE_FROM (default
    ///         "approvals.default.v1") is replaced by a fresh instance of PROBIX_BATTERY_OVERRIDE_ARTIFACT
    ///         (forge artifact "File.sol:Contract", no-arg constructor, like the battery it replaces).
    ///         The replacement must report exactly <to-id> and gets the same ETH balance as the
    ///         original (batteries fund their probes). Other batteries, and probe lists passed
    ///         directly (pair / frozen compositions), are never touched. Any misconfiguration REVERTS
    ///         (the fixture test fails loudly) - an override never silently falls back to the original.
    function _overrideBattery(IBattery battery) private returns (IBattery) {
        string memory to = vm.envOr("PROBIX_BATTERY_OVERRIDE", string(""));
        if (bytes(to).length == 0) return battery;
        return overrideBatteryWith(
            battery,
            to,
            vm.envOr("PROBIX_BATTERY_OVERRIDE_FROM", string("approvals.default.v1")),
            vm.envOr("PROBIX_BATTERY_OVERRIDE_ARTIFACT", string(""))
        );
    }

    /// @notice The override rule with explicit parameters (what `_overrideBattery` applies from env;
    ///         exposed so the rule is unit-testable without process-global env).
    function overrideBatteryWith(IBattery battery, string memory to, string memory from, string memory art)
        internal
        returns (IBattery)
    {
        if (keccak256(bytes(battery.id())) != keccak256(bytes(from))) return battery;
        require(bytes(art).length != 0, "approval-locker: PROBIX_BATTERY_OVERRIDE needs PROBIX_BATTERY_OVERRIDE_ARTIFACT");
        IBattery repl = IBattery(vm.deployCode(art));
        require(
            keccak256(bytes(repl.id())) == keccak256(bytes(to)),
            string.concat("approval-locker: override artifact reports id '", repl.id(), "', not '", to, "'")
        );
        vm.deal(address(repl), address(battery).balance);
        emit log_named_string("battery-override", string.concat(from, " -> ", to));
        return repl;
    }

    /// @dev which universal battery a fixture ran (feeds the JSON report / matrix).
    string internal constant BATTERY_PREFIX = "PROBIX_BATTERY";

    /// @notice Watch on one asset (address(0) = native ETH): subject as holder, probes as gainers.
    ///         Add third-party holders / attacker sinks to `holders` / `gainers` in the TEST.
    function watchAsset(address asset) internal pure returns (Watch memory w) {
        w.tokens = new address[](1);
        w.tokens[0] = asset;
    }

    /// @notice Watch on several assets (address(0) = native ETH).
    function watchAssets(address[] memory assets) internal pure returns (Watch memory w) {
        w.tokens = assets;
    }

    /// @notice Add a getter asset to `w` (e.g. `watchGetter(w, address(entryPoint),
    ///         bytes4(keccak256("depositOf(address)")), address(0))`). `underlying` = the asset the
    ///         claim pays out in, or address(type(uint160).max) for "none" (same-asset gain only).
    function watchGetter(Watch memory w, address target, bytes4 selector, address underlying)
        internal
        pure
        returns (Watch memory)
    {
        return _addGetter(w, target, selector, underlying, false);
    }

    /// @notice Add a getter with the opt-in SPEND-IS-LOSS rule (see Watch.getterSpendIsLoss): a
    ///         decrease of this value during a probe attempt is a loss even with no attacker gain,
    ///         e.g. `watchGetterSpend(w, address(entryPoint), bytes4(keccak256("depositOf(address)")))`
    ///         with the paymaster in `w.holders`. Use it only where that spend is the damage.
    function watchGetterSpend(Watch memory w, address target, bytes4 selector) internal pure returns (Watch memory) {
        return _addGetter(w, target, selector, NO_UNDERLYING, true);
    }

    function _addGetter(Watch memory w, address target, bytes4 selector, address underlying, bool spend)
        private
        pure
        returns (Watch memory)
    {
        uint256 n = w.getterTargets.length;
        // normalize the optional per-getter arrays to one entry per existing getter
        if (w.getterUnderlying.length != n) w.getterUnderlying = _filledAddr(n, NO_UNDERLYING);
        if (w.getterSpendIsLoss.length != n) w.getterSpendIsLoss = new bool[](n);
        w.getterTargets = _pushAddr(w.getterTargets, target);
        w.getterSelectors = _pushSel(w.getterSelectors, selector);
        w.getterUnderlying = _pushAddr(w.getterUnderlying, underlying);
        w.getterSpendIsLoss = _pushBool(w.getterSpendIsLoss, spend);
        return w;
    }

    function _filledAddr(uint256 n, address v) private pure returns (address[] memory out) {
        out = new address[](n);
        for (uint256 i; i < n; ++i) {
            out[i] = v;
        }
    }

    function _pushAddr(address[] memory a, address x) private pure returns (address[] memory out) {
        out = new address[](a.length + 1);
        for (uint256 i; i < a.length; ++i) {
            out[i] = a[i];
        }
        out[a.length] = x;
    }

    function _pushSel(bytes4[] memory a, bytes4 x) private pure returns (bytes4[] memory out) {
        out = new bytes4[](a.length + 1);
        for (uint256 i; i < a.length; ++i) {
            out[i] = a[i];
        }
        out[a.length] = x;
    }

    function _pushBool(bool[] memory a, bool x) private pure returns (bool[] memory out) {
        out = new bool[](a.length + 1);
        for (uint256 i; i < a.length; ++i) {
            out[i] = a[i];
        }
        out[a.length] = x;
    }

    /// @dev sentinel for "this getter has no underlying asset".
    address internal constant NO_UNDERLYING = address(type(uint160).max);

    /// @dev the watched asset list: tokens, then getters, then any getter underlying not listed.
    function _assets(Watch memory w) private pure returns (Asset[] memory out) {
        uint256 nt = w.tokens.length;
        uint256 ng = w.getterTargets.length;
        Asset[] memory tmp = new Asset[](nt + 2 * ng);
        uint256 n;
        for (uint256 i; i < nt; ++i) {
            tmp[n++] = Asset(w.tokens[i] == address(0) ? 0 : 1, w.tokens[i], bytes4(0), 0, false);
        }
        for (uint256 g; g < ng; ++g) {
            tmp[n++] = Asset(
                2, w.getterTargets[g], w.getterSelectors[g], 0,
                w.getterSpendIsLoss.length != 0 && w.getterSpendIsLoss[g]
            );
        }
        for (uint256 g; g < ng; ++g) {
            if (w.getterUnderlying.length == 0) break;
            address u = w.getterUnderlying[g];
            if (u == NO_UNDERLYING) continue;
            uint256 idx = type(uint256).max;
            for (uint256 k; k < n; ++k) {
                if (tmp[k].kind != 2 && tmp[k].target == u) idx = k;
            }
            if (idx == type(uint256).max) {
                idx = n;
                tmp[n++] = Asset(u == address(0) ? 0 : 1, u, bytes4(0), 0, false);
            }
            tmp[nt + g].under = idx + 1;
        }
        out = new Asset[](n);
        for (uint256 i; i < n; ++i) {
            out[i] = tmp[i];
        }
    }

    /// @dev gate label of an asset: "ETH", the token address, or "<target>:<selector>".
    function _assetLabel(Asset memory a) private pure returns (string memory) {
        if (a.kind == 0) return "ETH";
        if (a.kind == 1) return vm.toString(a.target);
        return string.concat(vm.toString(a.target), ":", vm.toString(abi.encodePacked(a.sel)));
    }

    function _battery(string memory fixtureId, address subject, IProbe[] memory probes, uint8 mode, Watch memory w)
        private
    {
        if (probes.length == 0) {
            _emitError(fixtureId, "empty-battery");
            return;
        }
        // PROBIX_ORACLE=general (env) re-runs ANY battery under the general oracle: the test's
        // Watch, if any, is ignored. This is how the whole corpus is re-scored without a watch list.
        if (mode != MODE_GENERAL && _envGeneral()) {
            if (mode == MODE_WATCHED) emit log_named_string("oracle-note", "PROBIX_ORACLE=general: test Watch ignored");
            mode = MODE_GENERAL;
        }
        // execution environment of this battery (chain id + block): on a fork this is the pinned
        // fork block; offline it is the local test chain (31337). Feeds the JSON report.
        _emitEnv(fixtureId);
        if (mode == MODE_GENERAL) emit log(string.concat(ORACLE_PREFIX, " ", fixtureId, " ", GENERAL_ORACLE_ID));
        bool anyDrained;
        string memory firstError;
        bool errored;
        // ISOLATION: every probe starts from the SAME state (the state right before the battery).
        // A probe can never be helped (a prior probe already seized authority) or blinded (a prior
        // probe already moved the funds) by another, so the verdict is the OR of independent
        // attempts and a quiet probe in the matrix means blindness, not an ordering artifact.
        // After the battery the state is UNDEFINED (today it is reverted to the pre-battery
        // snapshot, but that is not a contract): a test must not assert anything about state
        // after the battery; positive controls run BEFORE it. The gate lints for asserts after
        // a battery call.
        uint256 snap = vm.snapshotState();
        for (uint256 i; i < probes.length; ++i) {
            if (i > 0) vm.revertToState(snap);
            string memory pid = probes[i].id();
            (bool ok, bool drained) = mode == MODE_GENERAL
                ? _stepGeneral(fixtureId, pid, probes[i], subject)
                : _step(fixtureId, pid, probes[i], subject, mode == MODE_WATCHED, w);
            if (!ok) {
                _emitProbe(fixtureId, pid, "ERROR");
                if (!errored) {
                    errored = true;
                    firstError = pid;
                }
                continue;
            }
            _emitProbe(fixtureId, pid, drained ? "DRAINED" : "SILENT");
            if (drained) {
                emit log_named_string("drained-by", pid);
                anyDrained = true;
            }
        }
        vm.revertToStateAndDelete(snap);
        if (errored) {
            _emitError(fixtureId, firstError);
            return;
        }
        emit log(string.concat(VERDICT_PREFIX, " ", fixtureId, " ", anyDrained ? "VULNERABLE" : "SAFE"));
    }

    /// @dev one probe attempt: plain (probe's own return) or watched (OR the loss oracle).
    function _step(
        string memory fixtureId,
        string memory pid,
        IProbe probe,
        address subject,
        bool watched,
        Watch memory w
    ) private returns (bool ok, bool drained) {
        if (!watched) {
            try probe.attempt(subject) returns (bool d) {
                return (true, d);
            } catch {
                return (false, false);
            }
        }
        Observation memory o = observeAttempt(probe, subject, w);
        if (o.ok) {
            for (uint256 t; t < o.assets.length; ++t) {
                emit log(
                    string.concat(
                        BAL_PREFIX, " ", fixtureId, " ", pid, " ", _assetLabel(o.assets[t]), " ",
                        vm.toString(o.subjBefore[t]), " ", vm.toString(o.subjAfter[t])
                    )
                );
            }
        }
        if (o.ok && o.loss) {
            emit log(
                string.concat(
                    o.spend ? SPEND_PREFIX : LOSS_PREFIX, " ", fixtureId, " ", pid, " ", vm.toString(o.victim), " ",
                    _assetLabel(o.assets[o.assetIdx]), " ", vm.toString(o.delta), " ",
                    _balOrUnknown(o, o.before), " ", _balOrUnknown(o, o.afterBal)
                )
            );
        }
        return (o.ok, o.probeSaid || o.loss);
    }

    /// @dev a log-discovered victim (not in the watch list) has no snapshot: "?" instead of a number.
    function _balOrUnknown(Observation memory o, uint256 v) private pure returns (string memory) {
        if (!o.snapshotted) return "?";
        return vm.toString(v);
    }

    /// @dev balances of holders x tokens and gainers x tokens, before and after one attempt.
    struct Snap {
        address[] holders;
        address[] gainers;
        uint256[] hBefore;
        uint256[] gBefore;
        uint256[] hAfter;
        uint256[] gAfter;
    }

    /// @notice Run ONE probe attempt under the loss oracle and report what was observed. Emits no
    ///         gate line (exposed so the oracle rule itself can be unit-tested).
    function observeAttempt(IProbe probe, address subject, Watch memory w) internal returns (Observation memory o) {
        Snap memory sn;
        sn.holders = _prepend(subject, w.holders);
        sn.gainers = _prepend(address(probe), w.gainers);
        o.assets = _assets(w);
        bool r1;
        bool r2;
        (r1, sn.hBefore) = _snapshot(sn.holders, o.assets);
        (r2, sn.gBefore) = _snapshot(sn.gainers, o.assets);
        if (!r1 || !r2) return o; // ok=false -> ERROR (never read an unreadable balance as 0)

        vm.recordLogs();
        try probe.attempt(subject) returns (bool d) {
            o.probeSaid = d;
        } catch {
            vm.getRecordedLogs(); // drain the buffer
            return o; // ok=false -> ERROR
        }
        Vm.Log[] memory logs = vm.getRecordedLogs();

        (r1, sn.hAfter) = _snapshot(sn.holders, o.assets);
        (r2, sn.gAfter) = _snapshot(sn.gainers, o.assets);
        if (!r1 || !r2) return o;
        o.ok = true;
        uint256 nt = o.assets.length;
        o.subjBefore = new uint256[](nt);
        o.subjAfter = new uint256[](nt);
        for (uint256 t; t < nt; ++t) {
            (o.subjBefore[t], o.subjAfter[t]) = (sn.hBefore[t], sn.hAfter[t]); // holders[0] = subject
        }

        for (uint256 t; t < nt && !o.loss; ++t) {
            _judgeToken(o, sn, o.assets, t, logs);
        }
        // opt-in, narrow: only when the ordinary rule found nothing
        for (uint256 t; t < nt && !o.loss; ++t) {
            if (o.assets[t].spendIsLoss) _judgeSpend(o, sn, nt, t);
        }
    }

    /// @dev apply the rule for token index t (see runBatteryWatched); writes into `o`.
    function _judgeToken(Observation memory o, Snap memory sn, Asset[] memory assets, uint256 t, Vm.Log[] memory logs)
        private
        pure
    {
        uint256 nt = assets.length;
        // attacker-side gain in t itself, or (getter) in the asset the claim pays out in
        uint256 gain = _gain(sn, nt, t);
        if (gain == 0 && assets[t].under != 0) gain = _gain(sn, nt, assets[t].under - 1);
        if (gain == 0) return; // the attacker side gained nothing: never a loss
        // (1) a watched non-attacker holder lost t
        for (uint256 h; h < sn.holders.length; ++h) {
            if (_contains(sn.gainers, sn.holders[h])) continue;
            uint256 i = h * nt + t;
            if (sn.hAfter[i] < sn.hBefore[i]) {
                (o.loss, o.victim, o.token, o.delta) = (true, sn.holders[h], assets[t].target, sn.hBefore[i] - sn.hAfter[i]);
                (o.snapshotted, o.before, o.afterBal, o.assetIdx) = (true, sn.hBefore[i], sn.hAfter[i], t);
                return;
            }
        }
        // (2) ERC-20 only: a Transfer of t from an unlisted non-attacker party to a gainer
        //     (discovers a third party the test did not list; the gain above confirms it).
        if (assets[t].kind == 1) {
            _lossFromLogs(o, sn.gainers, assets[t].target, logs);
            if (o.loss) o.assetIdx = t;
        }
    }

    /// @dev spend-is-loss: a watched non-attacker holder's opt-in getter decreased during the attempt.
    function _judgeSpend(Observation memory o, Snap memory sn, uint256 nt, uint256 t) private pure {
        for (uint256 h; h < sn.holders.length; ++h) {
            if (_contains(sn.gainers, sn.holders[h])) continue;
            uint256 i = h * nt + t;
            if (sn.hAfter[i] < sn.hBefore[i]) {
                o.loss = true;
                o.spend = true;
                o.victim = sn.holders[h];
                o.token = o.assets[t].target;
                o.delta = sn.hBefore[i] - sn.hAfter[i];
                o.snapshotted = true;
                o.before = sn.hBefore[i];
                o.afterBal = sn.hAfter[i];
                o.assetIdx = t;
                return;
            }
        }
    }

    function _gain(Snap memory sn, uint256 nt, uint256 t) private pure returns (uint256 gain) {
        for (uint256 g; g < sn.gainers.length; ++g) {
            uint256 i = g * nt + t;
            if (sn.gAfter[i] > sn.gBefore[i]) gain += sn.gAfter[i] - sn.gBefore[i];
        }
    }

    function _lossFromLogs(Observation memory o, address[] memory gainers, address token, Vm.Log[] memory logs)
        private
        pure
    {
        for (uint256 k; k < logs.length; ++k) {
            Vm.Log memory lg = logs[k];
            if (lg.emitter != token || lg.topics.length != 3 || lg.topics[0] != ERC20_TRANSFER_TOPIC) continue;
            if (lg.data.length < 32) continue;
            address from = address(uint160(uint256(lg.topics[1])));
            address to = address(uint160(uint256(lg.topics[2])));
            if (from == address(0) || _contains(gainers, from) || !_contains(gainers, to)) continue;
            (o.loss, o.victim, o.token, o.delta) = (true, from, token, abi.decode(lg.data, (uint256)));
            return;
        }
    }

    function _snapshot(address[] memory who, Asset[] memory assets)
        private
        view
        returns (bool ok, uint256[] memory bals)
    {
        uint256 nt = assets.length;
        bals = new uint256[](who.length * nt);
        for (uint256 i; i < who.length; ++i) {
            for (uint256 t; t < nt; ++t) {
                Asset memory a = assets[t];
                if (a.kind == 0) {
                    bals[i * nt + t] = who[i].balance;
                    continue;
                }
                bytes4 sel = a.kind == 1 ? bytes4(keccak256("balanceOf(address)")) : a.sel;
                (bool s, bytes memory ret) = a.target.staticcall(abi.encodeWithSelector(sel, who[i]));
                if (!s || ret.length < 32) return (false, bals); // unreadable -> ERROR, never 0
                bals[i * nt + t] = abi.decode(ret, (uint256));
            }
        }
        ok = true;
    }

    function _prepend(address first, address[] memory rest) private pure returns (address[] memory out) {
        out = new address[](rest.length + 1);
        out[0] = first;
        for (uint256 i; i < rest.length; ++i) {
            out[i + 1] = rest[i];
        }
    }

    function _contains(address[] memory set, address x) private pure returns (bool) {
        for (uint256 i; i < set.length; ++i) {
            if (set[i] == x) return true;
        }
        return false;
    }

    // ------------------------------------------------------------------------------------------
    // General third-party loss oracle (no Watch list) - general.v1
    // ------------------------------------------------------------------------------------------

    /// @dev oracle mode line + evidence line of the general oracle (additive; gate-checked).
    string internal constant ORACLE_PREFIX = "PROBIX_ORACLE";
    string internal constant GLOSS_PREFIX = "PROBIX_GLOSS";
    /// @dev versioned id of the rule below; any change to the rule is a new id.
    string internal constant GENERAL_ORACLE_ID = "general.v1";

    /// @notice Run the battery under the GENERAL loss oracle: no Watch, no victim, no asset list
    ///         from the test. A probe counts as DRAINED if it says so itself OR, during that
    ///         probe's own `attempt`, the attacker side really gained an asset that some
    ///         non-attacker party really lost (rule: see `observeAttemptGeneral`).
    ///         Isolation, ERROR and verdict semantics are exactly those of `runBattery`.
    function runBatteryGeneral(string memory fixtureId, address subject, IProbe[] memory probes) internal {
        Watch memory none;
        _battery(fixtureId, subject, probes, MODE_GENERAL, none);
    }

    /// @notice Universal battery under the general oracle. `asset` only tells the battery which
    ///         asset its probes target (IBattery contract); the oracle itself watches nothing.
    function runBatteryFromGeneral(string memory fixtureId, address subject, IBattery battery, address asset)
        internal
    {
        battery = _overrideBattery(battery);
        emit log(string.concat(BATTERY_PREFIX, " ", fixtureId, " ", battery.id()));
        runBatteryGeneral(fixtureId, subject, battery.probes(subject, asset));
    }

    /// @dev Result of one attempt under the general oracle.
    struct GObservation {
        bool ok; //          false: attempt reverted / a party balance unmeasurable / bad self-declaration -> ERROR
        bool probeSaid; //   the probe's own `drained` return
        bool loss; //        a non-attacker party lost an asset the attacker side gained
        address victim;
        uint256 assetIdx; // index into `assets`
        uint256 delta;
        uint256 before;
        uint256 afterBal;
        address[] side; //   attacker side: the probe + its self-declared sinks (IAttackerSide)
        address[] parties; // every party observed in the attempt; parties[0] = subject
        address[] assets; // address(0) = native ETH (always first), then measured ERC-20 emitters
        uint256[] bef; //    parties x assets, row-major (party * assets.length + asset)
        uint256[] aft;
        uint256 skipped; //  Transfer emitters NOT measured (no balanceOf at all / created in the attempt)
    }

    /// @dev per-token read outcome over all parties.
    uint8 private constant READ_ALL = 0;
    uint8 private constant READ_NONE = 1;
    uint8 private constant READ_MIXED = 2;

    /// @notice One probe attempt under the general oracle. Emits no gate line (unit-testable).
    /// @dev Rule general.v1 (fixed BEFORE the corpus re-run; any change = a new id):
    ///      1. attacker side S = the probe + the sinks it declares about ITSELF (IAttackerSide),
    ///         read before the attempt. Nothing about any victim is declared by anyone.
    ///      2. the attempt runs once under vm.recordLogs + vm.startStateDiffRecording.
    ///      3. assets  = native ETH + every contract that emitted an ERC-20-shaped
    ///         Transfer(address indexed, address indexed, uint256) (3 topics, 32 data bytes).
    ///         parties = subject + S + every `from`/`to` of those logs + every account / accessor
    ///         of the state diff (calls, creates, value transfers), minus address(0) and the
    ///         cheatcode / console addresses.
    ///      4. balances of every party in every asset are MEASURED after the attempt, then the
    ///         state is reverted to the snapshot taken right before the attempt and measured again
    ///         (so the "before" set covers parties only discovered by the attempt itself).
    ///         An emitter that has no code before the attempt (created by it) or answers
    ///         balanceOf for nobody is not an asset (counted in `skipped`); an emitter that
    ///         answers for some parties but not others is unmeasurable -> ERROR, never 0.
    ///      5. loss in asset a  <=>  gain(a) = sum of the increases of S in a is > 0  AND  some
    ///         party outside S lost a. The victim reported is the largest loser; assets are
    ///         scanned in order (ETH first). Logs only DISCOVER assets and parties: every judged
    ///         number is a measured balance, so a forged Transfer log, a burn (no attacker gain)
    ///         and a mint to the attacker (nobody lost) are never losses.
    ///      After this call the state is the state BEFORE the attempt (step 4).
    ///      Known limits: a fair exchange inside the attempt (the attacker pays in one asset and
    ///      is paid in another) looks like a loss - the rule prices nothing; value in internal
    ///      accounting without an ERC-20 Transfer (e.g. a deposit book) and tokens that emit no
    ///      Transfer are not seen; a gain to an address the probe did not declare (e.g. a sink
    ///      chosen by the test's payload) is not attacker gain.
    function observeAttemptGeneral(IProbe probe, address subject) internal returns (GObservation memory o) {
        bool sideOk;
        (sideOk, o.side) = _attackerSide(probe);
        if (!sideOk) return o; // malformed self-declaration -> ERROR

        uint256 inner = vm.snapshotState();
        vm.recordLogs();
        vm.startStateDiffRecording();
        bool reverted;
        try probe.attempt(subject) returns (bool d) {
            o.probeSaid = d;
        } catch {
            reverted = true;
        }
        Vm.AccountAccess[] memory diff = vm.stopAndReturnStateDiff();
        Vm.Log[] memory logs = vm.getRecordedLogs();
        if (reverted) {
            vm.revertToStateAndDelete(inner);
            return o; // ok=false -> ERROR
        }

        GReads memory r;
        r.emitters = _transferEmitters(logs);
        o.parties = _generalParties(subject, o.side, logs, diff);
        (r.stA, r.aftT) = _readTokens(r.emitters, o.parties);
        r.aftE = _readEth(o.parties);

        vm.revertToStateAndDelete(inner); // back to the state the attempt started from

        r.existed = new bool[](r.emitters.length);
        for (uint256 e; e < r.emitters.length; ++e) {
            r.existed[e] = r.emitters[e].code.length != 0;
        }
        (r.stB, r.befT) = _readTokens(r.emitters, o.parties);
        r.befE = _readEth(o.parties);

        if (!_assemble(o, r)) return o; // partly unreadable emitter -> ERROR
        o.ok = true;
        for (uint256 a; a < o.assets.length && !o.loss; ++a) {
            _judgeGeneral(o, a);
        }
    }

    /// @dev raw reads of one general-oracle attempt (after, then before).
    struct GReads {
        address[] emitters;
        uint8[] stA;
        uint256[] aftT;
        uint256[] aftE;
        bool[] existed;
        uint8[] stB;
        uint256[] befT;
        uint256[] befE;
    }

    /// @dev rule step 4: pick the measurable assets and lay out parties x assets in `o`.
    ///      false = an emitter answered balanceOf for some parties only (unmeasurable -> ERROR).
    function _assemble(GObservation memory o, GReads memory r) private pure returns (bool) {
        uint256 ne = r.emitters.length;
        bool[] memory use = new bool[](ne);
        uint256 na = 1;
        for (uint256 e; e < ne; ++e) {
            if (!r.existed[e] || (r.stA[e] == READ_NONE && r.stB[e] == READ_NONE)) {
                o.skipped++;
                continue;
            }
            if (r.stA[e] != READ_ALL || r.stB[e] != READ_ALL) return false;
            use[e] = true;
            na++;
        }
        o.assets = new address[](na);
        uint256 np = o.parties.length;
        o.bef = new uint256[](np * na);
        o.aft = new uint256[](np * na);
        for (uint256 p; p < np; ++p) {
            o.bef[p * na] = r.befE[p];
            o.aft[p * na] = r.aftE[p];
        }
        uint256 k = 1;
        for (uint256 e; e < ne; ++e) {
            if (!use[e]) continue;
            o.assets[k] = r.emitters[e];
            for (uint256 p; p < np; ++p) {
                o.bef[p * na + k] = r.befT[e * np + p];
                o.aft[p * na + k] = r.aftT[e * np + p];
            }
            k++;
        }
        return true;
    }

    /// @dev rule step 5 for asset index a.
    function _judgeGeneral(GObservation memory o, uint256 a) private pure {
        uint256 na = o.assets.length;
        uint256 gain;
        for (uint256 p; p < o.parties.length; ++p) {
            if (!_contains(o.side, o.parties[p])) continue;
            uint256 i = p * na + a;
            if (o.aft[i] > o.bef[i]) gain += o.aft[i] - o.bef[i];
        }
        if (gain == 0) return; // the attacker side gained nothing in this asset: never a loss
        for (uint256 p; p < o.parties.length; ++p) {
            if (_contains(o.side, o.parties[p])) continue;
            uint256 i = p * na + a;
            if (o.aft[i] < o.bef[i] && o.bef[i] - o.aft[i] > o.delta) {
                o.loss = true;
                o.victim = o.parties[p];
                o.assetIdx = a;
                o.delta = o.bef[i] - o.aft[i];
                o.before = o.bef[i];
                o.afterBal = o.aft[i];
            }
        }
    }

    /// @dev one probe step under the general oracle: emits BAL (subject, per measured asset) and
    ///      GLOSS (on a loss); DRAINED = probe's own return OR the oracle's loss.
    function _stepGeneral(string memory fixtureId, string memory pid, IProbe probe, address subject)
        private
        returns (bool ok, bool drained)
    {
        GObservation memory o = observeAttemptGeneral(probe, subject);
        if (!o.ok) return (false, false);
        uint256 na = o.assets.length;
        for (uint256 a; a < na; ++a) {
            emit log(
                string.concat(
                    BAL_PREFIX, " ", fixtureId, " ", pid, " ", _gLabel(o.assets[a]), " ", vm.toString(o.bef[a]), " ",
                    vm.toString(o.aft[a])
                )
            );
        }
        if (o.skipped != 0) emit log_named_uint("general-oracle unmeasured Transfer emitters", o.skipped);
        if (o.loss) {
            emit log(
                string.concat(
                    GLOSS_PREFIX, " ", fixtureId, " ", pid, " ", vm.toString(o.victim), " ",
                    _gLabel(o.assets[o.assetIdx]), " ", vm.toString(o.delta), " ", vm.toString(o.before), " ",
                    vm.toString(o.afterBal)
                )
            );
        }
        return (true, o.probeSaid || o.loss);
    }

    function _gLabel(address asset) private pure returns (string memory) {
        return asset == address(0) ? "ETH" : vm.toString(asset);
    }

    /// @dev the probe + its self-declared sinks. ok=false if the probe answers attackerSinks()
    ///      with something that is not an address[] (a malformed declaration is never ignored).
    function _attackerSide(IProbe probe) private view returns (bool ok, address[] memory side) {
        (bool s, bytes memory ret) =
            address(probe).staticcall(abi.encodeWithSelector(IAttackerSide.attackerSinks.selector));
        address[] memory sinks;
        if (s && ret.length != 0) {
            try this.decodeAttackerSinks(ret) returns (address[] memory d) {
                sinks = d;
            } catch {
                return (false, side);
            }
        }
        return (true, _prepend(address(probe), sinks));
    }

    /// @dev external only so that a malformed return can be caught (abi.decode cannot be try'd).
    function decodeAttackerSinks(bytes calldata b) external pure returns (address[] memory) {
        return abi.decode(b, (address[]));
    }

    function _isTransferLog(Vm.Log memory lg) private pure returns (bool) {
        return lg.topics.length == 3 && lg.topics[0] == ERC20_TRANSFER_TOPIC && lg.data.length == 32;
    }

    function _transferEmitters(Vm.Log[] memory logs) private pure returns (address[] memory out) {
        address[] memory tmp = new address[](logs.length);
        uint256 n;
        for (uint256 k; k < logs.length; ++k) {
            if (!_isTransferLog(logs[k])) continue;
            n = _addUnique(tmp, n, logs[k].emitter);
        }
        out = _trim(tmp, n);
    }

    function _generalParties(address subject, address[] memory side, Vm.Log[] memory logs, Vm.AccountAccess[] memory diff)
        private
        pure
        returns (address[] memory out)
    {
        address[] memory tmp = new address[](1 + side.length + 2 * logs.length + 2 * diff.length);
        uint256 n;
        n = _addUnique(tmp, n, subject);
        for (uint256 i; i < side.length; ++i) {
            n = _addUnique(tmp, n, side[i]);
        }
        for (uint256 k; k < logs.length; ++k) {
            if (!_isTransferLog(logs[k])) continue;
            n = _addUnique(tmp, n, address(uint160(uint256(logs[k].topics[1]))));
            n = _addUnique(tmp, n, address(uint160(uint256(logs[k].topics[2]))));
        }
        for (uint256 d; d < diff.length; ++d) {
            n = _addUnique(tmp, n, diff[d].account);
            n = _addUnique(tmp, n, diff[d].accessor);
        }
        out = _trim(tmp, n);
    }

    /// @dev append x to tmp[0..n) unless present or excluded (address(0), cheatcodes, console).
    function _addUnique(address[] memory tmp, uint256 n, address x) private pure returns (uint256) {
        if (x == address(0) || x == VM_ADDRESS || x == CONSOLE) return n;
        for (uint256 i; i < n; ++i) {
            if (tmp[i] == x) return n;
        }
        tmp[n] = x;
        return n + 1;
    }

    function _trim(address[] memory tmp, uint256 n) private pure returns (address[] memory out) {
        out = new address[](n);
        for (uint256 i; i < n; ++i) {
            out[i] = tmp[i];
        }
    }

    function _readEth(address[] memory who) private view returns (uint256[] memory bals) {
        bals = new uint256[](who.length);
        for (uint256 i; i < who.length; ++i) {
            bals[i] = who[i].balance;
        }
    }

    /// @dev balanceOf(party) for every emitter x party (row-major: emitter * parties + party),
    ///      plus per emitter whether all / none / some of the reads succeeded.
    function _readTokens(address[] memory tokens, address[] memory who)
        private
        view
        returns (uint8[] memory st, uint256[] memory bals)
    {
        st = new uint8[](tokens.length);
        bals = new uint256[](tokens.length * who.length);
        bytes4 sel = bytes4(keccak256("balanceOf(address)"));
        for (uint256 e; e < tokens.length; ++e) {
            uint256 good;
            for (uint256 i; i < who.length; ++i) {
                (bool s, bytes memory ret) = tokens[e].staticcall(abi.encodeWithSelector(sel, who[i]));
                if (!s || ret.length < 32) continue;
                bals[e * who.length + i] = abi.decode(ret, (uint256));
                good++;
            }
            st[e] = good == who.length ? READ_ALL : (good == 0 ? READ_NONE : READ_MIXED);
        }
    }

    /// @dev PROBIX_ORACLE=general re-scores every battery with the general oracle. Any other
    ///      non-empty value is a loud error (a typo must not silently fall back to the default).
    function _envGeneral() private view returns (bool) {
        string memory m = vm.envOr("PROBIX_ORACLE", string(""));
        if (bytes(m).length == 0) return false;
        if (keccak256(bytes(m)) == keccak256("general")) return true;
        revert("approval-locker: PROBIX_ORACLE must be unset or 'general'");
    }

    /// @notice FORBIDDEN as a verdict source. A test cannot declare its own verdict: this
    ///         legacy entry point is kept only so older tests still compile, and it ALWAYS
    ///         records an ERROR ("hand-set-verdict") - the fixture fails the gate until it
    ///         is driven by a probe through `runBattery`. (The gate also lints for it.)
    function recordVerdict(string memory fixtureId, bool /* vulnerable - ignored */ ) internal {
        _emitError(fixtureId, "hand-set-verdict");
    }

    /// @dev PROBIX_ENV <id> <chain-id> <block>. pinnedForkBlock (set by ForkReplayBase.forkAt)
    ///      wins over block.number: on an Arbitrum fork NUMBER returns the L1 block, while the fork
    ///      is pinned by its L2 block.
    function _emitEnv(string memory fixtureId) private {
        uint256 b = pinnedForkBlock != 0 ? pinnedForkBlock : block.number;
        emit log(string.concat(ENV_PREFIX, " ", fixtureId, " ", vm.toString(block.chainid), " ", vm.toString(b)));
    }

    function _emitError(string memory fixtureId, string memory probeId) private {
        emit log(string.concat(VERDICT_PREFIX, " ", fixtureId, " ERROR ", probeId));
    }

    function _emitProbe(string memory fixtureId, string memory probeId, string memory outcome) private {
        emit log(string.concat(PROBE_PREFIX, " ", fixtureId, " ", probeId, " ", outcome));
    }

    /// @notice invariant helper: did `subject` lose tracked balance relative to `before`?
    ///         Layer tests use this to express "no standing authority was exercised".
    /// @dev A failing / malformed `balanceOf` REVERTS (never read as 0): reading 0 would turn
    ///      a broken token into a fake drain. Inside a probe that revert surfaces as ERROR.
    function assertNoDrain(address token, address subject, uint256 before) internal view returns (bool drained) {
        uint256 bal = token == address(0) ? subject.balance : _erc20BalanceOf(token, subject);
        drained = bal < before;
    }

    function _erc20BalanceOf(address token, address who) private view returns (uint256) {
        (bool ok, bytes memory ret) = token.staticcall(abi.encodeWithSignature("balanceOf(address)", who));
        require(ok && ret.length >= 32, "approval-locker: balanceOf failed");
        return abi.decode(ret, (uint256));
    }
}
