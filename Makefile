.PHONY: help forge-std build test gate replay scan scan-address discover report sarif address-selftest secrets-selftest gate-selftest fmt
help:
	@echo "approval.locker - make targets:"
	@echo "  make forge-std      clone the pinned forge-std dependency into lib/"
	@echo "  make build          forge build   (host; pinned solc via PROBIX_SOLC)"
	@echo "  make test           forge test -vv (host; pinned solc via PROBIX_SOLC)"
	@echo "  make gate           two-sided gate -> precision/recall (release gate, offline)"
	@echo "  make replay         fork-replay gate: test/fork*/ + fixtures/fork*/ (needs MAINNET_FORK_URL"
	@echo "                      and/or ARBITRUM_FORK_URL, or <VAR>_FILE; rows of a chain without endpoint = NOT RUN)"
	@echo "  make replay CHAIN=mainnet    only the rows of one chain (mainnet | arbitrum)"
	@echo "  make scan           address-mode: point the battery at a real on-chain target."
	@echo "                      PROBIX_SCAN_KIND=erc20|nft|permit2 PROBIX_SCAN_BLOCK=<n> PROBIX_SCAN_TOKEN=0x.."
	@echo "                      PROBIX_SCAN_OWNER=0x.. PROBIX_SCAN_SPENDER=0x.. (+MAINNET_FORK_URL, PROBIX_SOLC) make scan"
	@echo "  make discover       address-mode DISCOVERY: one (address, chain) -> every LIVE non-zero approval (TSV)."
	@echo "                      PROBIX_DISCOVER_ADDRESS=0x.. PROBIX_DISCOVER_CHAIN=mainnet"
	@echo "                      PROBIX_DISCOVER_FROM_BLOCK=<n> PROBIX_DISCOVER_TO_BLOCK=<n> (+<CHAIN>_FORK_URL)"
	@echo "  make scan-address   DISCOVERY -> per-approval verdict: chains gate/discover.sh into the frozen gate/scan.sh"
	@echo "  make report ARGS=.. aggregate scan output -> JSON + human report (pure transform, offline). e.g."
	@echo "                      make scan ... | make report ARGS='--address 0x.. --json report.json'"
	@echo "  make sarif ARGS=..  report JSON -> SARIF 2.1.0 for GitHub code scanning (pure transform, offline)"
	@echo "  make address-selftest  offline self-test of discovery + report + sarif + CI guards (no Docker/forge/network)"
	@echo "                      SARIF schema conformance runs when python 'jsonschema' is importable"
	@echo "                      (pip install -r requirements-dev.txt, or set SARIF_VALIDATE_PYTHON); else loud SKIP"
	@echo "  make secrets-selftest  static guard: the action never leaks the fork RPC into argv/logs"
	@echo "  make gate-selftest  gate runner self-test (no Docker/forge/network)"
	@echo "  make fmt            forge fmt"

# pinned to match the probix line / wallet-harness; source lib, not a toolchain binary
forge-std:
	@test -f lib/forge-std/src/Test.sol \
	  || git clone --depth 1 --branch v1.9.4 https://github.com/foundry-rs/forge-std lib/forge-std

# Host forge gets the same toolchain check as the gate: PROBIX_SOLC (or SOLC_BIN) must be
# the official solc 0.8.33 ELF (sha256-pinned in gate/run-gate.sh); never an svm download.
build: forge-std
	@solc="$$(bash gate/run-gate.sh --check-solc)" && forge build --offline --use "$$solc"

test: forge-std
	@solc="$$(bash gate/run-gate.sh --check-solc)" && forge test --offline --use "$$solc" -vv

gate:
	bash gate/run-gate.sh

replay:
	bash gate/run-gate.sh --replay $(if $(CHAIN),--chain $(CHAIN))

# address-mode: one command -> a real on-chain (token/collection, owner, spender) -> verdict.
# Target is read from PROBIX_SCAN_* in the environment; the fork RPC from <CHAIN>_FORK_URL.
scan:
	bash gate/scan.sh $(if $(PROBIX_SOLC),--solc $(PROBIX_SOLC)) $(if $(CPUS),--cpus $(CPUS))

# address-mode DISCOVERY: one (address, chain) -> every LIVE non-zero standing approval (fixed TSV).
# Reads the chain via <CHAIN>_FORK_URL; verify-by-body (standard topic0/selector), never re-implements
# detection. The orchestrator feeds each discovered row to the frozen gate/scan.sh.
discover:
	bash gate/discover.sh

scan-address:
	bash gate/scan-address.sh $(if $(PROBIX_SOLC),--solc $(PROBIX_SOLC)) $(if $(CPUS),--cpus $(CPUS))

# report / sarif: pure offline transforms of captured scan output (no compile/fork/network).
report:
	bash gate/report.sh $(ARGS)

sarif:
	bash gate/sarif.sh $(ARGS)

# offline self-test of the whole adoption chain: discovery + report + SARIF + CI guards
# (no Docker/forge/network). sarif-selftest validates against the vendored SARIF 2.1.0 schema when
# python 'jsonschema' is importable (else it SKIPs loudly, never a silent pass); secrets-selftest
# statically proves the composite action never splices the fork RPC into argv or echoes a secret.
address-selftest:
	bash gate/discover-selftest.sh
	bash gate/report-selftest.sh
	bash gate/sarif-selftest.sh
	bash action/secrets-selftest.sh

# static guard for the SARIF-upload action: the fork RPC is masked before use and only exported,
# never spliced into a command line or echoed (offline; no network / GitHub calls).
secrets-selftest:
	bash action/secrets-selftest.sh

gate-selftest:
	bash gate/selftest.sh

fmt:
	forge fmt
