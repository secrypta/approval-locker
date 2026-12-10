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
| `erc777` *(opt-in)* | `AuthorizedOperator(operator,holder)` with `holder`=address | `isOperatorFor(operator,holder) == true` |

**ERC-777 is opt-in** (`PROBIX_DISCOVER_ERC777=1`); the default TSV is unchanged. An ERC-777
`authorizeOperator` lets an operator move the holder's balance through `operatorSend` / `operatorBurn`,
a standing-operator drain primitive like a blanket NFT operator but over a fungible balance (no
per-token id, no amount cap). The `amount` column carries the holder's current balance at risk, and
the row is emitted even at balance 0 (the authorization is live; a future deposit is drainable), the
same latent-exposure rule as a blanket NFT operator. It is off by default because ERC-777 is rare on
mainnet: its transfer hooks enabled reentrancy, so most of the ecosystem avoided it. **Boundary:** a
discovered `erc777` row is scanned live only once the frozen battery (`gate/scan.sh`) gains an
ERC-777 operator probe; today the battery reports an unsupported kind for it, the same
discovery-ahead-of-battery split as the extra chains above.

## Output contract (TSV, consumed by `scan-address.sh` or any orchestrator)

One live approval per line, TAB-separated. Columns 1-7 are the original fixed contract (byte for
byte); columns 8-9 are an additive detail tail that is `-` when it does not apply, so a 7-column
reader still parses every row correctly:

```
kind    chain   token   owner   spender tokenid amount  expiration      nonce
```

- `kind` is one of `erc20`, `nft`, `permit2`, `erc777`
- `tokenid`:
  - `erc20` / `permit2`: `-` (unused)
  - `nft`: a **held `tokenId`** when one can be resolved (so the battery drains an asset the owner
    actually holds, not a guessed low id), or `-` when the owner holds none now, or `?` when tokens
    are held but the exact id is undetermined. See *NFT held-token resolution* below.
- `amount` is current live base units (`erc20` allowance, `permit2` amount, `erc777` balance), or `-`
  for `nft`
- `expiration` (col 8): for `permit2`, the standing allowance's expiry as a unix timestamp - always in
  the future for an emitted row; `-` for every other kind. A Permit2 grant whose current allowance is
  **expired or zeroed** is not a live exposure, so it is omitted from the TSV, but it is reported
  **loudly on stderr** (token, spender, reason) - a drop is never silent.
- `nonce` (col 9): for `permit2`, the allowance nonce at the state block; `-` for every other kind.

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

**ERC-1155 collections** share the `ApprovalForAll` primitive with ERC-721, but the held id lives in
log **data**, not an indexed topic, and holdings are read with the 2-arg `balanceOf(address,uint256)`.
When the ERC-721 paths do not resolve (the 1-arg `balanceOf` reverts on a real 1155), discovery
confirms the ERC-1155 interface id (`0xd9b67a26`), scans `TransferSingle` / `TransferBatch` into the
owner for candidate ids, and confirms a still-held one with a single
`balanceOfBatch(owner-repeated, ids)` call. Only a confirmed id is used; if none is still held the
field stays `?` (never a guessed id). As with ERC-721, the frozen battery is ERC-721-shaped, so
draining a resolved 1155 id live needs a 1155 operator probe in the battery (tracked separately).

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
`(token, spender)` seen across chunks is emitted once.

A free tier can also cap by result **count**, not only by span: a `(token, owner)` with a dense
approval history can exceed the cap even inside one `PROBIX_DISCOVER_CHUNK` step. Retrying the same
range cannot fix a size cap, so when a chunk is still rejected after the retry budget (see
*Resilience*), discovery **bisects** it - halving the block range and fetching each half, recursively,
down to a single block. The halves are disjoint and fetched left to right, so row order stays
deterministic and cross-page duplicates collapse through the same de-duplication. A single block that
is still rejected is an honest hard error (nothing left to subdivide), never a silent empty result.

Enumerating an address's *entire* history this
way over millions of blocks is impractical on a free tier; discovery is meant for a **bounded window**
(for example a recent range, or a range around a suspected grant). For full history, point it at an
archive endpoint or indexer that allows wide ranges, or widen `PROBIX_DISCOVER_CHUNK`. State reads
(`allowance`, `isApprovedForAll`) are taken at `PROBIX_DISCOVER_TO_BLOCK`, which is also the block the
downstream scan pins.

## Batch: scan many targets in one forge process

The default orchestration runs one frozen `gate/scan.sh` container per discovered row: a 43-approval
account means 43 forge compiles and 43 forks. `--batch` collapses that into a single forge run:

```
bash gate/scan-address.sh --batch ...        # one compile, one fork, N verdicts
```

It drives `test/address/AddressModeBatch.t.sol` once over the whole TSV. Each target is built with
the *same* untuned probe, the *same* `fixtureId` (`address-mode-<kind>`) and the *same* pinned
`(chain, block)` as the per-row path, and the battery isolates every target (snapshot before the
battery, revert after), so each target starts from the same pristine fork state a single-target run
would see. The per-target verdicts are therefore **byte-identical** to the per-row path; batching
changes only how many containers run. `gate/scan.sh` stays frozen and is never involved.

The `?` (held-id-undetermined) to `UNKNOWN` override is applied per row exactly as before: each
target emits exactly one `PROBIX_VERDICT`, in input order, so the k-th verdict maps back to the k-th
row. All rows in a batch must share one chain (a discovery run always does); a hand-sliced
mixed-chain TSV is refused with a hint to use the per-row path, so a target is never scanned against
the wrong chain. `gate/discover-selftest.sh` proves the batch output (both the human TSV and the
report-ingestible probix stream) is byte-identical to the per-row output, using a stub forge that
reproduces `forge -vv` log indentation.

### Parallel chunks: `--jobs N`

A large account can split the batch across a few forge runs at once:

```
bash gate/scan-address.sh --batch --jobs 3 [args]   # up to 3 forks concurrently
```

`--jobs N` partitions the targets into `N` contiguous chunks and runs each chunk's batch in parallel,
then merges the chunks' streams **strictly in chunk order** - so the combined verdict stream is
byte-identical to a single serial batch (and therefore to the per-row path); only wall-clock changes.
Concurrency is capped at the container ceiling (3), and `N` above that, or above the target count,
collapses to a valid run. Each container keeps `--rm`, an explicit `--cpus`, a bounded `--pids-limit`,
and a `--memory` share sized so the concurrent containers stay within the 6g aggregate budget (never
below 1g each); `--cpus` is per container, so size it for the host when fanning out. The default is
`--jobs 1` (one forge), so batching behaviour is unchanged unless you ask for parallelism.

## Multi-chain: mainnet, arbitrum, bsc

Discovery is chain-generic. The event topics, the canonical Permit2 address
(`0x000000000022D473030F116dDEE9F6B43aC78BA3`, the same deployment on every listed chain) and the
state-read ABIs do not change between chains; only the fork endpoint variable does:

| chain | `PROBIX_DISCOVER_CHAIN` | endpoint variable | chain id |
|---|---|---|---|
| Ethereum | `mainnet` | `MAINNET_FORK_URL` | 1 |
| Arbitrum One | `arbitrum` | `ARBITRUM_FORK_URL` | 42161 |
| BNB Smart Chain | `bsc` | `BSC_FORK_URL` | 56 |
| OP Mainnet | `optimism` | `OPTIMISM_FORK_URL` | 10 |
| Base | `base` | `BASE_FORK_URL` | 8453 |
| Polygon PoS | `polygon` | `POLYGON_FORK_URL` | 137 |

Permit2 is the same canonical deployment (`0x000000000022D473030F116dDEE9F6B43aC78BA3`) on every one
of these chains, so the Permit2 enumeration needs no per-chain address. The chain is carried in
column 2 of every TSV row and flows into the downstream scan's `PROBIX_SCAN_CHAIN`. If the selected
chain's endpoint variable is unset, discovery fails early naming that exact variable (not a cryptic
indirect-expansion error), the same per-chain diagnostic `gate/scan.sh` gives.

**Boundary (honest).** Discovery enumerates on any chain in the table above. Driving a live *scan* of
a discovered row (the frozen battery in `gate/scan.sh`, via `src/fork/ForkReplayBase.sol`) is a
separate step whose own chain map currently covers `mainnet` / `arbitrum` / `bsc`; a discovered OP /
Base / Polygon row is enumerated here but is scanned only once that frozen battery's chain map is
extended. The split is deliberate: discovery is pure reads and extends cheaply per chain, while the
battery is byte-frozen and extended under its own review.

**Per-chain window density (honest).** `PROBIX_DISCOVER_CHUNK` is a *block* span, and block times
differ sharply by chain: about 12s on mainnet, about 3s on BSC, about 2s on OP Mainnet / Base /
Polygon, and about 0.25s on Arbitrum. The default 10-block chunk is roughly 2 minutes of mainnet
history but only a couple of seconds of Arbitrum history, so covering a given amount of *time* on a
faster chain needs a proportionally wider block window (or an archive endpoint that allows larger
`eth_getLogs` spans). Pin `PROBIX_DISCOVER_TO_BLOCK` to the selected chain's own block height, never
mainnet's.

## Snapshot diff: what changed since the last scan

Discovery is meant to be re-run. To see only the delta between two scans of the same account, save
each run's TSV and diff them (pure offline, no RPC):

```
bash gate/discover.sh [discovery env] > approvals.today.tsv
bash gate/discover.sh --diff approvals.yesterday.tsv approvals.today.tsv   # NEW may be '-' for stdin
```

An approval's identity is `(kind, chain, token, owner, spender)`; its mutable fields are `tokenid`
and `amount` (plus any trailing detail columns). The diff is deterministic and order-independent:

- `+` a row present in NEW but not OLD (a new standing approval appeared)
- `-` a row present in OLD but not NEW (revoked, spent, or expired since)
- `~` the same approval with changed mutable fields, shown as `old|new` (e.g. an allowance raised, or
  a held id that moved)

Unchanged approvals are omitted, so a quiet account produces empty output. Comment and blank lines in
either input are ignored. This is a transform over two files; it never reaches the network.

## Revoke plan: the exact call that closes each exposure

Discovery reports exposures; `--revoke-plan` turns each one into the precise transaction that revokes
it, so the harness hands you the fix alongside the finding. It is a pure offline transform of the
discovered (or cached) TSV - no Docker, no scan, additive, and it leaves the human TSV and the
`probix` stream untouched:

```
bash gate/scan-address.sh --revoke-plan --tsv approvals.tsv
```

One `revoke` line per approval, TAB-separated: `revoke  kind  to  calldata  human`. The `to` is the
contract to send the call to and `calldata` is the exact ABI-encoded data:

| kind | revoke call | sent to |
| --- | --- | --- |
| `erc20` | `approve(spender, 0)` | the token |
| `nft` | `setApprovalForAll(operator, false)` | the collection |
| `permit2` | `lockdown([(token, spender)])` | the canonical Permit2 |
| `erc777` | `revokeOperator(operator)` | the token |

The four selectors are derived with `cast sig` in the pinned Foundry image, never hand-written, and
each encoded call is checked byte for byte against `cast calldata` for the same inputs.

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
Docker is needed. It also proves the **batch** path (`--batch`): five targets scanned in one forge
run give a human TSV and a probix stream byte-identical to the per-row path, a mixed-chain TSV is
refused, and discovery on **arbitrum** and **bsc** yields the same rows with the chain carried in
column 2 (and the right endpoint variable per chain).

```
bash gate/discover-selftest.sh          # offline dry-run; prints PASS
```

Live, for the owner:

```
MAINNET_FORK_URL=<archive-rpc> PROBIX_SOLC=<path-to-solc-0.8.33> \
PROBIX_DISCOVER_ADDRESS=0x<account> PROBIX_DISCOVER_CHAIN=mainnet \
PROBIX_DISCOVER_FROM_BLOCK=<n> PROBIX_DISCOVER_TO_BLOCK=<n> \
bash gate/scan-address.sh            # one VULNERABLE|SAFE|UNKNOWN line per live approval (human TSV)
```

Add `--batch` to scan every discovered approval in a single forge run (one compile, one fork) with
byte-identical verdicts; see *Batch* above. For arbitrum or bsc, set `PROBIX_DISCOVER_CHAIN` and the
matching `ARBITRUM_FORK_URL` / `BSC_FORK_URL`; see *Multi-chain* above.

For a CI-grade audit, add `--emit probix`: `scan-address.sh` then emits the report-ingestible
`PROBIX_*` stream on stdout (the human TSV moves to stderr), ready to pipe into `gate/report.sh`
(JSON, counting `summary.undetermined`) and `gate/sarif.sh` (the `held-id-undetermined` note rule).
See [`docs/CI.md`](CI.md) for the full chain.
