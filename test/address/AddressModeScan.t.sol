// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {ForkReplayBase} from "../../src/fork/ForkReplayBase.sol";
import {IProbe} from "../../src/core/IProbe.sol";
import {LiveAllowancePullProbe} from "../../src/approvals/LiveAllowanceProbe.sol";
import {LiveOperatorDrainProbe} from "../../src/nft/LiveOperatorProbe.sol";
import {LivePermit2AllowanceProbe} from "../../src/signatures/LivePermit2AllowanceProbe.sol";
import {SpenderTriage} from "../../src/triage/SpenderTriage.sol";
import {IncidentContext} from "../../src/triage/IncidentContext.sol";
import {IERC20Min} from "../../src/approvals/IERC20Min.sol";
import {IERC721Like} from "../../src/nft/INftApproval.sol";

interface IPermit2AllowanceRead {
    function allowance(address user, address token, address spender)
        external
        view
        returns (uint160 amount, uint48 expiration, uint48 nonce);
}

/// @title AddressModeScan - "one command -> a real on-chain (token, owner, spender) -> verdict".
/// @notice The adoption entry point. Unlike the per-incident fixtures (which hardcode their
///         subject as compile-time constants), this reads the TARGET from the environment and
///         runs the EXISTING loss-oracle battery against the real on-chain state at a pinned
///         block. Nothing about the subject is authored here.
///
///         Intake (env), via `make scan` / gate/scan.sh:
///           PROBIX_SCAN_CHAIN    chain name (mainnet | arbitrum | bsc); default mainnet
///           PROBIX_SCAN_BLOCK    fork block (pin for reproducibility; a live scan passes "latest"'s number)
///           PROBIX_SCAN_KIND     erc20 (nft / permit2 land in later steps)
///           PROBIX_SCAN_TOKEN    the ERC-20 token address
///           PROBIX_SCAN_OWNER    the account that granted the allowance (watched holder)
///           PROBIX_SCAN_SPENDER  the spender the allowance names (impersonated on the fork)
///
///         Verdict: VULNERABLE iff the named spender can really move the owner's tokens through
///         its standing allowance on real state (loss oracle), SAFE (silent) if nothing is
///         pullable. 0 false positives: a consumed / zero / scoped allowance stays silent.
///
///         Forward-compat: the intake already carries `spender` as a contract address, so a later
///         version can probe the spender contract's own logic in addition to the allowance amount.
contract AddressModeScanTest is ForkReplayBase {
    function test_scan() public {
        // Address-mode is driven by `make scan` / gate/scan.sh, which set PROBIX_SCAN_*. When those
        // are absent (e.g. the offline `make gate` sweep, which has no RPC), this is a no-op - never
        // a fork, an assert, or a verdict - so it cannot break the offline gate.
        string memory blk = vm.envOr("PROBIX_SCAN_BLOCK", string(""));
        if (bytes(blk).length == 0) {
            emit log("PROBIX_SKIP address-mode: set PROBIX_SCAN_* and run `make scan`");
            return;
        }
        string memory chain = vm.envOr("PROBIX_SCAN_CHAIN", string("mainnet"));
        uint256 blockNumber = vm.envUint("PROBIX_SCAN_BLOCK");
        string memory kind = vm.envOr("PROBIX_SCAN_KIND", string("erc20"));

        forkAt(chain, blockNumber);

        // Triage the named spender BEFORE the battery (state-independent reads: hardcoded
        // allowlist/blocklist + the spender's EIP-1967 impl slot on real state). This classifies the
        // EXPOSURE; the battery separately decides whether it is drainable. Public verdict = SAFE when
        // the battery finds nothing, else this triage class.
        _emitTriage(vm.envAddress("PROBIX_SCAN_SPENDER"));

        // #2 incident-context: educational, static mapping of this approval TYPE to real incidents.
        string memory ctx = IncidentContext.forKind(kind);
        if (bytes(ctx).length != 0) emit log(string.concat("PROBIX_CONTEXT address-mode kind=", kind, ": ", ctx));

        bytes32 k = keccak256(bytes(kind));
        if (k == keccak256("erc20")) {
            _scanErc20();
        } else if (k == keccak256("nft")) {
            _scanNft();
        } else if (k == keccak256("permit2")) {
            _scanPermit2();
        } else {
            revert(string.concat("PROBIX_NOTRUN address-mode: unsupported PROBIX_SCAN_KIND '", kind, "'"));
        }
    }

    /// @dev ERC-721 operator-approval: owner+collection(+operator) -> is a standing
    ///      setApprovalForAll (or per-token approval) to the named operator drainable now?
    function _scanNft() internal {
        address collection = vm.envAddress("PROBIX_SCAN_TOKEN");
        address owner = vm.envAddress("PROBIX_SCAN_OWNER");
        address operator = vm.envAddress("PROBIX_SCAN_SPENDER");
        uint256 tokenIdHint = vm.envOr("PROBIX_SCAN_TOKENID", type(uint256).max);
        bool hasHint = tokenIdHint != type(uint256).max;

        uint256 count;
        try IERC721Like(collection).balanceOf(owner) returns (uint256 n) {
            count = n;
        } catch {}
        _emitAtRisk("nft", collection, count);

        IProbe[] memory ps = new IProbe[](1);
        ps[0] = new LiveOperatorDrainProbe(collection, operator, hasHint ? tokenIdHint : 0, hasHint);
        runBatteryWatched("address-mode-nft", owner, ps, collection);
    }

    /// @dev Permit2 AllowanceTransfer: owner+token+spender -> is a live, unexpired standing
    ///      Permit2 allowance drainable now? Default Permit2 is the canonical mainnet deployment.
    function _scanPermit2() internal {
        address token = vm.envAddress("PROBIX_SCAN_TOKEN");
        address owner = vm.envAddress("PROBIX_SCAN_OWNER");
        address spender = vm.envAddress("PROBIX_SCAN_SPENDER");
        address permit2 = vm.envOr("PROBIX_SCAN_PERMIT2", address(0x000000000022D473030F116dDEE9F6B43aC78BA3));

        uint256 bal = IERC20Min(token).balanceOf(owner);
        uint256 atRisk;
        try IPermit2AllowanceRead(permit2).allowance(owner, token, spender) returns (uint160 amt, uint48, uint48) {
            atRisk = uint256(amt) < bal ? uint256(amt) : bal;
        } catch {}
        _emitAtRisk("permit2", token, atRisk);

        IProbe[] memory ps = new IProbe[](1);
        ps[0] = new LivePermit2AllowanceProbe(permit2, token, spender);
        runBatteryWatched("address-mode-permit2", owner, ps, token);
    }

    function _scanErc20() internal {
        address token = vm.envAddress("PROBIX_SCAN_TOKEN");
        address owner = vm.envAddress("PROBIX_SCAN_OWNER");
        address spender = vm.envAddress("PROBIX_SCAN_SPENDER");

        uint256 bal = IERC20Min(token).balanceOf(owner);
        uint256 allowed = IERC20Min(token).allowance(owner, spender);
        _emitAtRisk("erc20", token, allowed < bal ? allowed : bal);

        IProbe[] memory ps = new IProbe[](1);
        ps[0] = new LiveAllowancePullProbe(token, spender);

        // The owner is the watched holder; the probe is a gainer. The verdict is the oracle's.
        runBatteryWatched("address-mode-erc20", owner, ps, token);
    }

    /// @dev Classify the spender exposure (allowlist / blocklist / upgradeable-proxy flag) and emit a
    ///      PROBIX_TRIAGE line. Pure local reads: no network, no telemetry, no "route to us".
    function _emitTriage(address spender) internal {
        bytes32 implSlot = vm.load(spender, SpenderTriage.EIP1967_IMPL_SLOT);
        string memory class = SpenderTriage.classify(spender, implSlot);
        emit log(
            string.concat(
                "PROBIX_TRIAGE address-mode ", vm.toString(spender), " ", class, " impl=", vm.toString(implSlot)
            )
        );
        // #2 incident-context: if the spender is a documented drainer, name the specific incident.
        string memory inc = IncidentContext.forSpender(spender);
        if (bytes(inc).length != 0) {
            emit log(string.concat("PROBIX_CONTEXT address-mode spender=", vm.toString(spender), ": ", inc));
        }
    }

    /// @dev #1 value-at-risk: emit the amount a drainable approval exposes, in the token's base units
    ///      (min(allowance,balance) for fungibles; token count for NFTs). A USD estimate is intentionally
    ///      NOT computed in-kit (no price feed in CI): if the optional PROBIX_PRICE_USD_1E8 (USD per whole
    ///      token x 1e8) AND PROBIX_TOKEN_DECIMALS are both set, a usd1e8 estimate is added - the price
    ///      source belongs in an end-user layer, so it is a flexible hook, never required.
    function _emitAtRisk(string memory kind, address token, uint256 amountBaseUnits) internal {
        string memory line =
            string.concat("PROBIX_AT_RISK address-mode kind=", kind, " token=", vm.toString(token), " amount=", vm.toString(amountBaseUnits));
        uint256 price1e8 = vm.envOr("PROBIX_PRICE_USD_1E8", uint256(0));
        uint256 decimals = vm.envOr("PROBIX_TOKEN_DECIMALS", uint256(0));
        if (price1e8 != 0 && decimals != 0) {
            uint256 usd1e8 = (amountBaseUnits * price1e8) / (10 ** decimals);
            line = string.concat(line, " usd1e8=", vm.toString(usd1e8));
        }
        emit log(line);
    }
}
