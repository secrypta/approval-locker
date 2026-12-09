# Discovery: from an address to its live approvals

Address-mode (`docs/ADDRESS-MODE.md`) answers one question about one explicit target: *is this
account's standing approval to this spender drainable right now?* It needs `PROBIX_SCAN_TOKEN`,
`OWNER` and `SPENDER` up front. Discovery is the step in front of it: give it **one address and a
chain**, and it enumerates every **live, non-zero** standing approval that address still holds, so a
user does not have to already know which token or spender to look at.

```
discovery (gate/discover.sh)        scan (gate/scan.sh, frozen battery)
   (address, chain)   --TSV rows-->   per approval: PROBIX_SCAN_*  -->  VULNERABLE | SAFE
```

`gate/scan-address.sh` wires the two together: discover, then run the unmodified battery once per
discovered row.

## What counts as a *live* approval

A historical `Approval` log is **not** proof of a current exposure. It may have been revoked, spent,
or expired. Discovery enumerates candidates from logs, then confirms each against **current on-chain
state** at the pinned block; only live, non-zero approvals are emitted.

| kind | enumerated from (logs) | kept only if (current state) |
|---|---|---|
| `erc20` | `Approval(owner,spender,value)` with `owner`=address | `allowance(owner,spender) > 0` |
| `nft` | `ApprovalForAll(owner,operator,approved)` with `owner`=address | `isApprovedForAll(owner,operator) == true` |
| `permit2` | canonical Permit2 `Approval` / `Permit` with `owner`=address | `allowance(owner,token,spender)`: `amount > 0` and `expiration` in the future |

## Output contract (TSV, consumed by `scan-address.sh` or any orchestrator)

One live approval per line, TAB-separated, fixed columns:

```
kind    chain   token   owner   spender tokenid amount
```

- `kind` is one of `erc20`, `nft`, `permit2`
- `tokenid`:
  - `erc20` / `permit2`: `-` (unused)
  - `nft`: a **held `tokenId`** when one can be resolved (so the battery drains an asset the owner
    actually holds, not a guessed low id), or `-` when the owner holds none now, or `?` when tokens
    are held but the exact id is undetermined. See *NFT held-token resolution* below.
- `amount` is current live base units (`erc20` allowance, `permit2` amount), or `-` for `nft`

`token`, `owner` and `spender` map directly onto `scan.sh`'s `PROBIX_SCAN_{TOKEN,OWNER,SPENDER}`;
a numeric `nft` `tokenid` maps onto `PROBIX_SCAN_TOKENID`.

## NFT held-token resolution

A blanket `ApprovalForAll` lets the operator move **any** token in the collection, but the frozen
battery still needs one concrete `tokenId` to attempt a transfer. Guessing low ids misses a high
held id (a live run held `BAYC #4310`, far outside a low-id probe). Discovery resolves the
`tokenid` field so the battery targets a token the owner actually holds, with three outcomes so a
false negative is never hidden behind a reassuring `SAFE`:

| `tokenid` | meaning | how resolved | downstream verdict |
|---|---|---|---|
| `<number>` | the owner still holds this id | ERC721Enumerable `tokenOfOwnerByIndex(owner,0)` (interface id `0x780e9d63`), or a `Transfer` log into the owner confirmed by `ownerOf(id) == owner` at the state block | battery runs on the held id -> `VULNERABLE`/`SAFE` |
| `-` | the owner holds **none** now (`balanceOf == 0`) | current-state read | `SAFE` is honest: nothing to drain right now |
| `?` | tokens are held (or the count can't be read, e.g. ERC-1155) but the exact id is undetermined | non-Enumerable with no `Transfer` hit in the window (e.g. a free tier) | orchestrator reports **`UNKNOWN held-id-undetermined`**, not `SAFE` |

The Enumerable fast-path is a pure `eth_call` (free-tier friendly, no `getLogs`); `supportsInterface`
**must** confirm `0x780e9d63` before `tokenOfOwnerByIndex`, since a bare call on a non-Enumerable
token reverts. The `Transfer`-log fallback needs an archive-sized window (it shares the free-tier
`getLogs` cap). Resolution is **enrichment of an already-confirmed approval**: a read that cannot
resolve an id degrades to `?`/`-` with a loud note on stderr. It never silently empties a result,
and it never aborts discovery.

**Latent exposure (`balanceOf == 0`).** A `SAFE` here means *nothing to drain right now*, **not** that
the approval was revoked. The standing `ApprovalForAll` is **still emitted as a row** because it
remains live: a future deposit into that account would be drainable by the operator with no further
action from the owner. The latent risk stays visible in the output; only the current drainable
balance is zero.

## Verify by body, not by name

Events are matched by their standard `topic0` (confirmed with `cast keccak`, not hand-written), never
by any contract name:

- `Approval(address,address,uint256)`: `0x8c5be1e5ebec7d5bd14f71427d1e84f3dd0314c0f7b2291e5b200ac8c7c3b925`
- `ApprovalForAll(address,address,bool)`: `0x17307eab39ab6107e8899845ad3d59bd9653f200f220920489ca2b5937696c31`
- Permit2 `Approval(address,address,address,uint160,uint48)`: `0xda9fa7c1b00402c17d0161b249b1ab8bbec047c5a52207b9c112deffd817036b`
- Permit2 `Permit(address,address,address,uint160,uint48,uint48)`: `0xc6a377bfc4eb120024a8ac08eef205be16b817020812c73223e81d1bdb9708ec`
- `Transfer(address,address,uint256)` (NFT held-id scan): `0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef`
- `IERC721Enumerable` ERC-165 interface id (Enumerable fast-path): `0x780e9d63`

The `Transfer` topic is shared by ERC-20 and ERC-721; the NFT held-id scan keeps only **4-topic**
logs (ERC-721's indexed `tokenId`), the same indexed-count discipline used for `Approval` above.

**ERC-20 and ERC-721 single-token `Approval` share the same `topic0`.** They are told apart by
indexed topic count: ERC-20 `Approval` has **3** topics (sig, owner, spender) with the value in
`data`; ERC-721 single-token `Approval(owner,approved,tokenId)` has **4** (all indexed). Discovery
keeps only 3-topic logs for the `erc20` kind, so an NFT per-token approval is never miscounted as an
allowance.

## Boundaries (honest)

- **NFT scope is `ApprovalForAll` only.** The blanket-operator approval is the full drain primitive.
  ERC-721 per-token `approve(to,tokenId)` is a narrower, per-asset grant and is **out of discovery
  scope** by design, not a blanket pull. (It is still detectable with address-mode `nft` plus
  `PROBIX_SCAN_TOKENID` if a user knows the token id.)
- **ERC-2612 `permit`** is an off-chain signature with no on-chain state until submitted, so it is
  outside discovery entirely (same boundary as address-mode; see `docs/ADDRESS-MODE.md`).
- Discovery reports **capability**, not intent. A live approval to canonical infra (Permit2, a
  marketplace conduit) is a normal, expected UX; `scan.sh`'s triage layer classifies the spender.
  Discovery lists the exposure; it does not call it malicious.

## Free-tier RPC: chunked `eth_getLogs`

Public and free RPC tiers cap `eth_getLogs` to a small block span (about 10 blocks per request).
Discovery walks the window from `PROBIX_DISCOVER_FROM_BLOCK` to `PROBIX_DISCOVER_TO_BLOCK` in
`PROBIX_DISCOVER_CHUNK`-sized steps (default 10) and merges and de-duplicates the results, so the same
`(token, spender)` seen across chunks is emitted once. Enumerating an address's *entire* history this
way over millions of blocks is impractical on a free tier; discovery is meant for a **bounded window**
(for example a recent range, or a range around a suspected grant). For full history, point it at an
archive endpoint or indexer that allows wide ranges, or widen `PROBIX_DISCOVER_CHUNK`. State reads
(`allowance`, `isApprovedForAll`) are taken at `PROBIX_DISCOVER_TO_BLOCK`, which is also the block the
downstream scan pins.

## Toolchain / anti-freeze

On-chain reads go through `cast` inside the **digest-pinned** Foundry image the gate already uses.
Every `docker run` carries `--cpus` (mandatory), a memory cap, `--pids-limit` and `--rm`, and runs
**sequentially**, never more than one of discovery's containers at a time. The RPC endpoint is read
from `<CHAIN>_FORK_URL` and passed as an env var into the container; it is never written to source,
logs, or commits.

## Reproducibility: build offline, run live

This repo **builds** discovery and proves it offline; a **live** run against a real RPC is the owner's
step (as with the address-mode transcript). `gate/discover-selftest.sh` drives the whole
parse, dedup, live-confirm and emit pipeline with no network and no Docker by pointing
`PROBIX_DISCOVER_CAST_STUB` at a canned `cast`, on a fixed set of logs and state reads. It asserts the
exact TSV and the orchestrator's `--plan` mapping, covering the tricky paths: a revoked ERC-20
allowance dropped, an ERC-721 single-token `Approval` not miscounted, an `ApprovalForAll` since turned
off dropped, an expired Permit2 allowance dropped, and a `(token, spender)` de-duplicated across
chunks. It also covers NFT held-id resolution end to end: Enumerable `tokenOfOwnerByIndex`, the
`Transfer`-log + `ownerOf` fallback, `balanceOf == 0` giving `-`, and held-but-undetermined or a
reverting `balanceOf` giving `?`. It checks the verdict mapping too (a resolved id uses the
battery's verdict, `-` gives `SAFE`, `?` gives `UNKNOWN`), with the battery stubbed so no solc or
Docker is needed.

```
bash gate/discover-selftest.sh          # offline dry-run; prints PASS
```

Live, for the owner:

```
MAINNET_FORK_URL=<archive-rpc> PROBIX_SOLC=<path-to-solc-0.8.33> \
PROBIX_DISCOVER_ADDRESS=0x<account> PROBIX_DISCOVER_CHAIN=mainnet \
PROBIX_DISCOVER_FROM_BLOCK=<n> PROBIX_DISCOVER_TO_BLOCK=<n> \
bash gate/scan-address.sh            # one VULNERABLE|SAFE line per live approval
```
