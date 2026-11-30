# PROVENANCE - vendored OpenZeppelin Contracts (ERC20 closure)

- **Project:** OpenZeppelin Contracts
- **Version / tag:** v5.1.0
- **License:** MIT (see `LICENSE` in this directory)
- **Upstream:** https://github.com/OpenZeppelin/openzeppelin-contracts/tree/v5.1.0
- **Fetched verbatim** (no edits) from `raw.githubusercontent.com/OpenZeppelin/openzeppelin-contracts/v5.1.0/contracts/...`:
  - `token/ERC20/ERC20.sol`
  - `token/ERC20/IERC20.sol`
  - `token/ERC20/extensions/IERC20Metadata.sol`
  - `interfaces/draft-IERC6093.sol`
  - `utils/Context.sol`

## Why vendored

The real-safe (tier c) fixture `erc20-safe-oz-canonical` must run against a **real, audited** ERC-20
`approve`/`allowance`/`transferFrom` implementation, not a hand-tweaked toy, so that the A1 battery
staying silent is a genuine 0-false-positive result. `fixtures/erc20/OzTestToken.sol` extends this
vendored ERC20 unmodified and only adds a test `mint`; the allowance machinery under test is
canonical OpenZeppelin.

MIT is permissive, so vendoring the source is allowed under the repo's licensing policy
(MIT/BSD/Apache only; no copyleft vendoring).
