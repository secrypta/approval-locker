.PHONY: help forge-std build test gate replay scan gate-selftest fmt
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

gate-selftest:
	bash gate/selftest.sh

fmt:
	forge fmt
