# PROVENANCE - vendored Solady ERC20

- **Project:** Solady (Vectorized)
- **Version / tag:** v0.0.287
- **License:** MIT (see `LICENSE` in this directory)
- **Upstream:** https://github.com/Vectorized/solady/tree/v0.0.287
- **Fetched verbatim** (no edits) from
  `raw.githubusercontent.com/Vectorized/solady/v0.0.287/src/tokens/ERC20.sol`.

## Why vendored

The named-safe (tier c) corpus needs more than one real, audited `approve`/`allowance`/
`transferFrom` implementation so that a 0-false-positive result is not an artifact of a single
vendor's code. Solady's ERC20 is a widely deployed, gas-optimised allowance implementation
(storage-packed allowances, and the same "unlimited approval is not decreased" optimisation real
tokens ship). `fixtures/erc20/SoladyTestToken.sol` extends it unmodified, adding only
`name`/`symbol`/`mint`; the allowance machinery under test is canonical Solady.

MIT is permissive, so vendoring the source is allowed under the repo's licensing policy
(MIT/BSD/Apache only; no copyleft vendoring).
