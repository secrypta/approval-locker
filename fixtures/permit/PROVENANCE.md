# A2 signature-class fixtures - provenance

Track A2 covers **signature-based approval abuse**: the victim *signs* an off-chain
authorization (ERC-2612 `permit`, Permit2, DAI-style `permit`) that a third party relays
on-chain and uses to pull the victim's tokens. Unlike a standing on-chain `approve`, the
authorizing artifact is a signature the attacker captures (phishing), so every fixture is
driven as a `pair:` / `supplied-by-test` probe: **the test plays the phished victim**, signs
with a fixture key, and hands the probe exactly what a drainer exfiltrates - the token, the
signed `value`/`deadline`, and `(v,r,s)`. A victimless universal battery cannot model this
class: it has no private key to sign with. The verdict is never hand-set; the loss oracle
(`ProbixBase.runBatteryWatched`) decides VULNERABLE only from measured balance deltas (the
subject lost tokens the probe gained).

**Anti-tautology.** The vulnerable and safe rows run the *same* probe against the *same*
canonical implementation; only the real-world precondition differs (does a valid signature
naming the attacker exist?). See the `variant_of` column: `oz-erc2612-canonical` is the safe
twin of `oz-erc2612-phished` on byte-identical OpenZeppelin code.

## Probes

- `permit.erc2612-relay` (`src/signatures/Erc2612RelayProbe.sol`) - relays a captured ERC-2612
  `permit(owner, spender=self, value, deadline, v, r, s)` and then `transferFrom(owner, self,
  value)`.
- `permit.permit2-allowance` (`src/signatures/Permit2AllowanceProbe.sol`) - relays a captured
  Permit2 `PermitSingle` naming the drainer, then `Permit2.transferFrom` (AllowanceTransfer).
- `permit.permit2-signature` (`src/signatures/Permit2SignatureProbe.sol`) - relays a captured
  Permit2 `PermitTransferFrom` and pulls straight to the drainer in one `permitTransferFrom`
  call (SignatureTransfer). The signed message binds the spender to the relayer (this probe).
- `permit.dai-relay` (`src/signatures/DaiPermitRelayProbe.sol`) - relays a captured DAI-style
  `permit` (allowed-bool, no signed value → unlimited allowance) then `transferFrom`.

Every probe never reverts on a blocked attempt (returns `drained=false`), so a canonical
implementation that rejects the signature yields SAFE with zero false positives.

## Fixtures

| id | kind | evidence | what it proves |
|----|------|----------|----------------|
| `toy-erc2612-phished` | vuln | toy | a valid victim-signed permit naming the drainer drains (mechanism smoke) |
| `toy-erc2612-nosig` | safe | toy | a correct permit rejects a signature not naming the relayer → silent |
| `toy-erc2612-brokenpermit` | vuln | toy | a permit with the signer check removed drains from a garbage signature (token-bug axis) |
| `oz-erc2612-phished` | vuln | vendored | the phishing drain on **unmodified OZ v5.1.0 ERC20Permit** |
| `oz-erc2612-canonical` | safe | vendored | the same OZ code, no attacker-named signature → silent (**(c) real-safe, 0 FP**) |
| `oz-erc2612-expired` | safe | vendored | the same OZ code enforces the signed `deadline` → expired signature reverts → silent |
| `permit2-allowance-phished` | vuln | vendored | a phished Permit2 `PermitSingle` naming the drainer drains (AllowanceTransfer) on **canonical Uniswap Permit2** |
| `permit2-allowance-canonical` | safe | vendored | same Permit2, signature names a benign spender → relayed signer rejected → silent (**(c) real-safe, 0 FP**) |
| `permit2-signature-phished` | vuln | vendored | a phished Permit2 `PermitTransferFrom` pulls straight to the drainer (SignatureTransfer) |
| `permit2-signature-canonical` | safe | vendored | same Permit2, benign-spender signature → spender bound to the caller, rejected → silent |
| `permit2-signature-expired` | safe | vendored | same Permit2 enforces the signed `deadline` → expired → silent |
| `toy-dai-phished` | vuln | toy | a valid DAI-style permit naming the drainer (allowed=true) grants unlimited allowance → drain |
| `toy-dai-nosig` | safe | toy | a correct DAI permit rejects a signature not naming the relayer → silent |
| `oz-erc2612-nonce-reuse` | safe | vendored | OZ bumps the nonce → a stale (already-consumed-nonce) signature is rejected → silent |
| `oz-erc2612-cross-domain` | safe | vendored | OZ binds the signature to its own domain separator → a signature for another token's domain is rejected → silent |
| `permit2-allowance-expired` | safe | vendored | canonical Permit2 enforces the AllowanceTransfer `sigDeadline` → expired → silent |
| `permit2-signature-nonce-reuse` | safe | vendored | canonical Permit2 flips the unordered nonce bit → a stale SignatureTransfer signature reverts InvalidNonce → silent |
| `toy-dai-expired` | safe | toy | a correct DAI permit enforces `expiry` → expired → silent |
| `toy-dai-wrong-nonce` | safe | toy | a correct DAI permit rejects a non-current nonce → silent |
| `solady-erc2612-phished` | vuln | vendored | the phishing drain on **unmodified Solady v0.1.22 ERC20** (third independent real canon, assembly `ecrecover` path) |
| `solady-erc2612-canonical` | safe | vendored | the same Solady code, no attacker-named signature → signer check rejects the relayer → silent (**(c) real-safe, 0 FP, third canon**) |
| `solady-erc2612-expired` | safe | vendored | the same Solady code reverts `PermitExpired()` on an expired signed deadline → silent |
| `solady-erc2612-cross-domain` | safe | vendored | Solady binds its domain separator to `verifyingContract = address(this)` → a signature for another Solady deployment's domain is rejected → silent (domain-separator mismatch on the new canon) |
| `oz-erc2612-malleability` | safe | vendored | the EIP-2 malleable twin (`s' = n − s`, `v` flipped) of a valid attacker-named signature → canonical OZ `ECDSA.recover` rejects the high-`s` half (`ECDSAInvalidSignatureS`) → silent (signature-malleability guard) |
| `permit2-incident-pepe-phishing` | incident | clean-room | **named real incident** - clean-room offline reproduction of the 2024-10-13 PEPE holder Permit2-phishing drain (~$1.39M PEPE/MSTR/APU; ScamSniffer + Decrypt) on **unmodified canonical Permit2**; a phished AllowanceTransfer `permit`+`transferFrom` naming the drainer → VULNERABLE. Same probe + same Permit2 as `permit2-allowance-canonical` (its 0-FP safe twin). NOT a fork-replay, not "caught on-chain" - see `PEPE-PERMIT2-PROVENANCE.md` |

Together the safe rows exercise each real enforcement property a correct permit relies on -
signer check, deadline / expiry, nonce (replay), EIP-712 domain (cross-contract replay) and
EIP-2 signature malleability (low-`s`) - across ERC-2612 (now on three independent canons:
OpenZeppelin, Solady and the toy), both Permit2 paths and DAI, all silent (0 FP). These are
distinct properties, not variants of one incident. The malleability guard is attributed only
to the canon that actually asserts it (OpenZeppelin's `ECDSA.recover`); Solady's raw-`ecrecover`
`permit` does not reject high-`s`, and the corpus does not claim it does.

## Vendored canonical implementation (the (c) real-safe baseline)

- **OpenZeppelin Contracts v5.1.0** - `fixtures/permit/vendor/oz/`, license MIT
  (`fixtures/permit/vendor/oz/LICENSE`).
  - Upstream: `https://github.com/OpenZeppelin/openzeppelin-contracts`, tag `v5.1.0`,
    commit `69c8def5f222ff96f2b5beff05dfba996368aa79`.
  - Vendored **verbatim**: the full local-import closure of
    `token/ERC20/extensions/ERC20Permit.sol` + `token/ERC20/ERC20.sol` (19 files). No source
    byte was changed; pragma is upstream `^0.8.20` and compiles under the kit's pinned
    `solc 0.8.33`.
  - Used by `OzPermitToken` in `test/permit/Erc2612Permit.t.sol` (name + `mint` only; all
    permit logic is OZ).

- **Solady v0.1.22 `ERC20`** - `fixtures/permit/vendor/solady/`, license MIT
  (`fixtures/permit/vendor/solady/LICENSE.txt`). A **third independent** ERC-2612 canon, code
  distinct from OpenZeppelin and Permit2 (hand-written assembly `ecrecover` + EIP-712 domain).
  - Upstream: `https://github.com/Vectorized/solady`, tag `v0.1.22`,
    commit `65e87c72a5ee4a6708946b25611ec5f980ceba70`.
  - Vendored **verbatim**: `src/tokens/ERC20.sol` (1 self-contained file, no imports),
    `sha256 = 0b96ce470f2ab3facccaa56c7aa9dd244dffb967ac9331f0747b5ad1c68f203d`. No source byte
    was changed; pragma is upstream `^0.8.4` and compiles under the kit's pinned `solc 0.8.33`.
    Enforcement properties and the documented malleability difference: see
    `fixtures/permit/vendor/solady/PROVENANCE.md`.
  - Used by `SoladyPermitToken` in `test/permit/SoladyPermit.t.sol` (name/symbol + `mint` only;
    all permit logic is Solady).

- **Uniswap Permit2** - `fixtures/permit/vendor/permit2/`, license MIT
  (`fixtures/permit/vendor/permit2/LICENSE`).
  - Upstream: `https://github.com/Uniswap/permit2`, commit
    `cc56ad0f3439c502c246fc5cfcc3db92bb8b7219`.
  - Vendored: the local-import closure of `src/Permit2.sol` (12 files: AllowanceTransfer,
    SignatureTransfer, EIP712, PermitHash, SignatureVerification, Allowance, the interfaces,
    PermitErrors).
  - **Two documented, logic-preserving adaptations** (nothing in the signature / nonce /
    deadline / domain / allowance logic changed):
    1. the exact pragma `pragma solidity 0.8.17;` was relaxed to `pragma solidity ^0.8.17;`
       so the source compiles under the kit's pinned `solc 0.8.33`;
    2. the two `solmate` imports (`ERC20`, `SafeTransferLib`) were repointed to an **MIT shim**
       (`fixtures/permit/vendor/permit2/mit-shim/`) because solmate is **AGPL-3.0** and cannot be
       vendored into a permissive kit. The shim provides exactly the surface the Permit2 contract
       uses (`ERC20(token).safeTransferFrom(...)`) with solmate-matching semantics. The
       security-relevant Permit2 code under test is otherwise byte-for-byte canonical.
  - Canonical Permit2 is written for the solc IR pipeline; the kit's gate must compile it with
    `via_ir = true` (Uniswap's own build does too). Validated: `forge build --via-ir` with the
    pinned `solc 0.8.33` succeeds; without via-IR solc raises `Stack too deep` in the
    SignatureTransfer witness overload.
  - Used by `test/permit/Permit2.t.sol` (deploys `Permit2` unchanged; a plain toy ERC-20 is the
    moved asset, approved to Permit2 as a real Permit2 user would).

### Named on-chain deployments (how the vendored canons bind to real bytecode)

The offline rows above vendor the canonical **source** and recompile it locally, so their
bytecode is *not* byte-identical to any on-chain deployment (compiler version, settings and
metadata differ). The binding of these canons to specific named deployments, verified against
their **real runtime bytecode** (`extcodehash`), therefore lives in the RPC-gated fork layer -
the only place real bytecode is available offline without fabricating a hash:

- **Uniswap Permit2**, immutable deployment `0x000000000022D473030F116dDEE9F6B43aC78BA3` (same
  address across chains; named by block explorers and the OP-Stack preinstalls spec). Its real
  runtime `extcodehash` is pinned in `test/fork/` against the `PERMIT2_CODEHASH` constant, filled
  from the observed on-chain value on the first replay run - no unverified hash is hard-coded.
  See `fixtures/fork-permit/PROVENANCE.md` (`fork-safe-permit2-canonical`).
- **Circle USDC `FiatTokenV2_2`** ERC-2612 permit, proxy
  `0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48`, exercised against real bytecode in the same fork
  layer (`fork-safe-usdc-canonical`).

An additional *offline* codehash constant (the deployed bytecode pulled from a block explorer
and `keccak256`'d locally) could be added without RPC, but is deliberately **not** invented
here: the real-bytecode anchor is the fork-layer `extcodehash`, and no hash is recorded unless
it was computed from bytecode actually retrieved.

## Toy vehicles (fast (a) smoke only)

- `fixtures/permit/toy/ToyPermitTokens.sol` - authored in this repo (MIT), never for
  deployment. `ToyPermitToken` is a correct minimal ERC-2612 (deadline + nonce + EIP-712
  domain + `ecrecover` signer check); `BrokenPermitToken` is identical except the signer
  check is removed (the isolated defect); `ToyDaiPermitToken` is a correct minimal DAI-style
  permit (allowed-bool / nonce). The DAI real-safe canonical is not vendored because MakerDAO's
  Dai is AGPL-3.0; the DAI rows are therefore `toy` evidence only.

## Incident grounding & prove-before-claim (roadmap)

The permit-phishing class is the engine of the mass wallet-drainer campaigns (Inferno / Pink /
Angel Drainer families and similar), where victims are tricked into signing ERC-2612 /
Permit2 authorizations that the drainer relays. The fixtures above reproduce that **mechanism**
on real canonical code offline.

One of those offline rows is tied to a **named, documented incident**:
`permit2-incident-pepe-phishing` is a clean-room reproduction of the **2024-10-13 PEPE holder
Permit2-phishing drain** (~$1.39M in PEPE/MSTR/APU; sources ScamSniffer + Decrypt) on the
unmodified canonical Permit2 - the allowance-abuse class is responsible for that incident and the
generic probe reproduces its `permit`+`transferFrom` mechanism offline. It is **not** a fork-replay
(the public reporting discloses no drain tx hash or victim to anchor one) and makes **no** claim of
an on-chain catch; the per-token amounts, victim and tx are left class-level, not fabricated. See
`fixtures/permit/PEPE-PERMIT2-PROVENANCE.md`.

A fork-replay of a **specific** documented drainer transaction, and named canonical safe
implementations run against their **real deployed bytecode**, live in the RPC-gated fork layer:
`fixtures/fork-permit/` + `test/fork/` (see `fixtures/fork-permit/PROVENANCE.md`). It replays the
real 2026-03-16 USDC permit-phishing incident (~$1.77M; DarkNavy post-mortem) with an impact-proof
that the real signature drains, and an honest `known_gap` FN for the fixture-agnostic probe
(which has no key to forge the victim's signature - the signature-class boundary). Per
prove-before-claim no specific on-chain incident is claimed as "caught"; the offline set proves
the mechanism, the fork layer proves the ground truth and the 0-FP on real bytecode.
