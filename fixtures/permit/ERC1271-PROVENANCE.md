# A2 signature class - EIP-1271 smart-wallet approval-abuse sub-vector (provenance)

Fixtures: `fixtures/permit/erc1271/Erc1271Wallets.sol`
Probe: `src/signatures/Erc1271RelayProbe.sol` (`permit.erc1271-relay`)
Test: `test/permit/Erc1271SmartWallet.t.sol` (`Erc1271SmartWalletTest`)

## The sub-vector

The A2 class is "a victim is tricked into authorizing a token movement by signing". The ERC-2612
and Permit2 EOA rows cover victims whose authorization is an ECDSA signature the verifier recovers
with `ecrecover`. This sub-vector covers the other half of the class: the victim is a
**smart-contract wallet** (account abstraction, Safe-style multisig, ERC-4337 account). There is no
key to recover - the verifier asks the wallet itself via **EIP-1271**
`isValidSignature(bytes32 hash, bytes signature) -> bytes4` and proceeds only if the wallet returns
the magic value `0x1626ba7e`. Whether an "approval signature" authorizes anything is therefore
entirely the wallet's own decision, and a wallet that decides wrongly is drainable.

On-chain flow routed through: the **canonical, already-vendored Uniswap Permit2** SignatureTransfer
path. When the `owner` of `permitTransferFrom` has code, Permit2's
`SignatureVerification.verify` takes the contract branch and calls
`IERC1271(owner).isValidSignature(digest, signature)`
(`fixtures/permit/vendor/permit2/src/libraries/SignatureVerification.sol`, lines 42-45). A single
relayed call pulls the wallet's tokens straight to the drainer the moment the wallet rubber-stamps
the drainer-named permit. No bespoke verifier is invented: this is the real flow that sends an
approval through a contract wallet's 1271 check.

## Standard-of-evidence

This is a **class-level mechanism demonstration**, clean-room, fully OFFLINE (no RPC / no fork).
No incident transaction hash, address, or amount is claimed or fabricated. The EIP-1271
blind-accept failure is a documented anti-pattern, not a single named event; the fixtures reproduce
the *mechanism* on real canonical signature-verification code.

- **Reference:** EIP-1271, "Standard Signature Validation Method for Contracts"
  (`https://eips.ethereum.org/EIPS/eip-1271`). The magic return value is
  `0x1626ba7e = bytes4(keccak256("isValidSignature(bytes32,bytes)"))`.
- **Blind-accept anti-pattern:** an EIP-1271 `isValidSignature` that returns the magic value
  without actually checking the signature against an authorized signer accepts *any* relayed
  approval. This is the recurring smart-wallet signature-validation failure the safe canon guards
  against (a verifier that binds the signature to a specific owner key).

## Fixtures and expected verdicts

| id | kind | wallet | expected | why |
|---|---|---|---|---|
| `erc1271-blind-phished` | vuln | `BlindErc1271Wallet` | VULNERABLE | `isValidSignature` returns the magic value for any hash/signature -> Permit2 relay pulls the tokens to the drainer; the loss oracle measures the balance move. |
| `erc1271-minimal-canonical` | safe | `MinimalErc1271Wallet` | SAFE | the minimal CORRECT verifier: the SAME attacker artifact recovers a non-owner signer -> `0xffffffff` -> Permit2 reverts `InvalidContractSignature` -> nothing moves. `variant_of erc1271-blind-phished`. A non-vacuous positive control in the test first shows this wallet DOES accept a genuine owner signature. |
| `erc1271-minimal-expired` | safe | `MinimalErc1271Wallet` | SAFE | a genuine owner signature naming the drainer but an expired deadline -> Permit2 enforces the deadline before the 1271 check -> `SignatureExpired` -> silent. |
| `erc1271-blind-expired` | safe | `BlindErc1271Wallet` | SAFE | the vulnerable verifier, but an expired deadline -> Permit2 reverts before ever asking the wallet -> silent. The harness flags a blind wallet only when the relay actually succeeds, never unconditionally (0-FP evidence). |

## Why the safe canon is REAL safe code, not a tweaked toy

`MinimalErc1271Wallet` is the minimal correct EIP-1271 verifier, and its security-relevant work -
recovering the signer and rejecting malleable (high-`s`) / malformed signatures - is delegated to
**unmodified vendored OpenZeppelin v5.1.0 `ECDSA`**, not hand-rolled:

- Vendored: `fixtures/permit/vendor/oz/contracts/utils/cryptography/ECDSA.sol`, license MIT.
- Upstream: `https://github.com/OpenZeppelin/openzeppelin-contracts`, tag `v5.1.0`,
  commit `69c8def5f222ff96f2b5beff05dfba996368aa79`.
- `sha256(ECDSA.sol) = 0964ddd02f4a7a8cf9ba130e3aeead588ca3d425d5bc13cc4221358c69108ed0`
  (the vendored copy as compiled here).

The wallet returns the magic value only for `ECDSA.tryRecover(hash, sig) == owner` with no recover
error. The difference between the safe and vulnerable fixtures is exactly the real-world property -
binding the signature to an authorized signer vs rubber-stamping everything - so the two-sided
gate rests on verifier behaviour, not on a toggled toy. Both wallets are ordinary token holders
that approve Permit2 as a real smart wallet onboarding Permit2 would.

## Boundary (§BOUNDARY)

Entirely offline: vendored Permit2 + vendored OZ ECDSA + two clean-room wallet shells, compiled and
run under the pinned `solc 0.8.33` in Docker. No live contract is touched, no RPC endpoint is used,
and no incident data is hard-coded. License of all vendored code is permissive (MIT).
