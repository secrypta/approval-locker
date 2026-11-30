# PROVENANCE - permit2-incident-pepe-phishing (tier (b), named real public incident)

- **Incident:** a PEPE holder lost **~$1.39M** worth of **PEPE, MSTR (Microstrategy) and APU
  (Apu)** tokens to a **Uniswap Permit2 phishing** drain.
- **Date:** **2024-10-13** (the ScamSniffer alert; the Decrypt write-up is dated 2024-10-14).
- **Vector:** signature-based approval abuse - Uniswap **Permit2 AllowanceTransfer** phishing
  (A2 signature class).
- **Mechanism (as documented):** the victim unknowingly signed an **off-chain** Permit2 signature
  that granted the attacker the two Permit2 actions **`permit` + `transferFrom`**. Permit2 by
  default authorizes access to the **entire token balance** unless the user manually sets a limit,
  so nothing malicious appeared on-chain until the drain. The attacker relayed the signature and
  **moved the stolen tokens to a new address in under an hour** after the victim approved. A single
  signature is enough to drain the wallet (the real incident bundled several tokens).
- **Sources (public):**
  - ScamSniffer (original alert), X / @realScamSniffer:
    `https://x.com/realScamSniffer/status/1845503748514492492`
  - Decrypt, "Pepe Holder Loses $1.4 Million in Uniswap Permit2 Phishing Attack" (Vismaya V,
    2024-10-14): `https://decrypt.co/286076`

## Facts deliberately NOT hard-coded (class-level; not fabricated)

Per the repo's **prove-before-claim** rule, nothing is invented. The public reporting above does
**not** disclose, and this fixture therefore does **not** assert, the following - they are
**class-level**, not reproduced as constants:

- the victim's wallet address - **not stated**;
- the on-chain drain transaction hash(es) and block - **not stated**;
- the **per-token** amounts/values (the $1.39M is a reported aggregate across PEPE/MSTR/APU) -
  **not stated**.

The only on-chain identifier the sources give is a consolidation address the stolen funds were
moved to per Decrypt/Etherscan (`0x3076ce666f707776aaf75f6c44f8c4085375a66f`); it is cited here for
traceability only and is **not** hard-coded into any test.

## Evidence class: clean-room (NOT fork-real)

This is a **minimised offline reproduction of the mechanism**, not a mainnet fork-replay of the
real transactions. The allowance-abuse class is **responsible for this documented incident**; the
generic `permit.permit2-allowance` probe **reproduces that mechanism clean-room** on the
**unmodified canonical Uniswap Permit2** (`fixtures/permit/vendor/permit2/`, MIT, commit pinned in
`fixtures/permit/PROVENANCE.md`). The probe relays a phished `PermitSingle` naming the drainer as
`spender` and sweeps via `Permit2.transferFrom` - the exact `permit` + `transferFrom` pair the
sources describe. We do **not** claim the on-chain transaction was "caught".

- **Test:** `test/permit/PepePermit2Phishing.t.sol`
  (`PepePermit2PhishingTest.test_permit2_incident_pepe_phishing`).
- **Probe:** `permit.permit2-allowance` (`src/signatures/Permit2AllowanceProbe.sol`), the same
  generic probe the offline Permit2 rows use - no incident-specific constants.
- **Expected verdict:** VULNERABLE (the loss oracle sees the drainer gain exactly what the victim
  lost). The verdict is never hand-set.
- **Anti-tautology / 0-FP twin:** `permit2-allowance-canonical` runs the **same probe** against the
  **same canonical Permit2**; a benign-spender signature -> canonical Permit2 rejects the relayed
  signer -> SILENT. The verdict flips only on whether a valid attacker-named signature exists.
- **split = holdout; payload = supplied-by-test.** The signature class is intrinsically
  payload-supplied (a victimless universal battery has no private key to forge the victim's
  signature), so this row is reported on its own line and is **not** folded into any headline
  precision/recall number - consistent with the rest of the A2 corpus.

## Fork-real (roadmap, honest gap)

A fork-replay of the specific PEPE drain transaction against real deployed state is **not** done
here: the public reporting does not disclose the drain tx hash or victim, so a faithful replay
anchor is unavailable (unlike the USDC permit-phishing incident in `fixtures/fork-permit/`, whose
tx is documented). What this fixture proves is that the A2 battery flags the PEPE incident's
**mechanism** as VULNERABLE offline on canonical Permit2, with a byte-identical safe twin at 0 FP.
