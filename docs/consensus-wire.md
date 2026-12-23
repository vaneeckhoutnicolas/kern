# Consensus on the wire

This document specifies how the three-phase BFT consensus (`kern/bft.py`)
travels over the peer-to-peer network (`kern/network.py`) and how the node
(`kern/node.py`) drives it. It is the normative reference for any second
client implementation (see `docs/go-port-breakpoints.md`).

Status: implemented in v1.1-rc Phase A hardening, with the lock and
valid round of Phase E (E1). Every block accepted by a live node,
self-baked, gossiped, or synced, is validated with `require_quorum=True`:
a cryptographically verified endorsement quorum of strictly more than 2/3
of validator stake, at the block's `cert_round`.

> **Safety status (Phase E).** Before E1, a verified quorum was not enough: under message delay alone, with every validator honest, round 0 could finalize block B on one node while round 1 finalized block C on the others. E1 adds the Tendermint lock and valid round ([consensus-locking.md](consensus-locking.md)), described in the section "Phase E: lock, valid round, signed proposals" below. It is validated on the network simulator (`tests/test_phase_e_consensus_harness.py`: no fork in any scenario, including one quarter of the stake byzantine) and on four real node processes on one machine (`tests/test_phase_e_multiprocess.py`). It has not yet run on several machines with independent operators, and has not been audited. No public testnet should start before both.

## Message kinds

Each peer connection is a length-prefixed (4-byte big-endian) JSON
message stream. Seven kinds exist:

| Kind          | Payload                          | Purpose                              |
|---------------|----------------------------------|--------------------------------------|
| `hello`       | `{"level": N}`                   | Sent by both sides on connect        |
| `proposal`    | `{"block", "proposal", "proof"}` | Candidate block, its signed PROPOSE message, and for a re-proposal the certificate that justifies it |
| `consensus`   | `{"msg": {...}}`                 | Signed PREENDORSE / ENDORSE          |
| `block`       | `{"block": {...}}`               | Finalized block carrying its quorum  |
| `transaction` | `{"tx": {...}}`                  | Mempool gossip                       |
| `get_blocks`  | `{"from": A, "to": B}`           | Catch-up sync request                |
| `blocks`      | `{"blocks": [{...}, ...]}`       | Catch-up sync response               |

Hardening caps at this layer: 16 MiB per message, 128 concurrent
connections, 512 blocks and 8 MiB per sync reply. Malformed frames close the
connection; a handler error on one message is logged and does not kill
the connection.

A frame is measured before it is decoded: one whose JSON nests arrays
and objects more than 64 deep is malformed, whatever it holds
(`kern/nesting.py`). A transaction nests 32 deep at most, itself
included, and `Transaction` refuses a deeper one. Every frame built
around an admitted transaction is therefore read by every node: a
`transaction` frame adds one level, a `block` or a `proposal` three,
a `blocks` reply four.

All inner payloads are decoded by the strict typed `from_dict`
constructors (`Transaction`, `BlockHeader`, `Block`, `ConsensusMessage`,
`QuorumCertificate`),
which raise field-specific `ValueError`s on any type or bounds violation.
The network layer never interprets payloads itself.

## Proposals travel as full blocks

Proposals are broadcast on the `proposal` channel as an envelope:

```
{"block":    {... the full block, endorsements empty ...},
 "proposal": PROPOSE {level, round, block_hash, valid_round, validator, validator_pubkey, signature},
 "proof":    null, or a PREENDORSE certificate for block_hash at valid_round}
```

A validator only calls `BftEngine.on_proposal`, which may emit its
pre-endorsement, after these checks, in this order (`Node._on_proposal_msg`):

1. Everything decodes strictly; the block is for the next level; the
   PROPOSE message is for the same level and the block's hash.
2. The round is inside the engine window; the PROPOSE signature is valid
   and its signer is `select_proposer(parent_hash, validators, round)`.
3. `valid_round = -1` (a new payload): `header.payload_round == round`.
   `valid_round >= 0` (a payload proposed again):
   `header.payload_round <= valid_round < round`, and `proof` is a
   PREENDORSE certificate for this block at `(level, valid_round)` that
   verifies against the validator set.
4. Full validation of the block with
   `validate_and_apply(..., require_quorum=False)`: header signature,
   parent linkage, header proposer equal to
   `select_proposer(parent_hash, validators, payload_round)`, txs root,
   fee rules and state root.

The first signed PROPOSE seen for a (level, round), once its signature
and its proposer are checked (step 2), occupies that (level, round)
before step 3, and only it can go through step 4. The node remembers it
whether or not it passes steps 3 and 4. One exception: a proof that does
not verify is not signed by the proposer and a relay may have damaged it,
so the same signed PROPOSE arriving later with a valid proof still goes
on. Two PROPOSE messages are the same when what they sign is the same;
the bytes of the two signatures are not compared, since one statement
can be signed more than once. Any other signed PROPOSE for the same (level, round), for a
different block or for the same block with another valid round, is
never validated, kept or voted on, even when the first one was invalid:
the two signed PROPOSE messages are recorded as proposal equivocation
evidence, and both proposals are relayed once. A node that receives the
two through the relay keeps the first one it sees, valid or not, and
behaves the same way. A block that
fails step 4 is not validated again. Only a block that passed step 4
reaches the engine as a proposal it may vote on.

Bare PROPOSE messages on the `consensus` channel are dropped: no
validator ever pre-endorses a hash whose block it has not executed. Valid
proposals are re-gossiped, so a proposer that sends two different blocks
for one round to two halves of the network is seen by everyone.

![What a validator does with a proposal, in order](figures/proposal-checks.svg)

*Figure 1 (`docs/figures/proposal-checks.svg`, original). Six checks before a vote is possible. The first signed PROPOSE occupies the round; any other signed PROPOSE for that round is kept as evidence and never voted on.*

## commits vs endorsements

A finalized block carries two signature lists, both made of
`"<kn1 address>:<base58 signature>"` entries in the ENDORSE message
schema, both verified by `bft.verify_commits` and counted together for
the quorum:

- `commits` — endorse-schema signatures known to the proposer **at
  proposal time**: the proposer's own self-endorsement, signed for the
  payload round. Phase E: the proposer signs it only when it holds more
  than two thirds of the consensus stake on its own (single-validator
  operation); with several validators `commits` is empty, because an
  endorsement signed before any pre-endorsement certificate would bypass
  the lock rules. Phase B: reward accounting does not read `commits` at
  all (see below).
- `endorsements` — the endorsement quorum certificate gathered **on the
  wire after** the header was signed, for the round `cert_round` (a body
  field, not hashed, never below `payload_round`). Excluded from the header hash and
  from reward accounting: including them in either would be circular,
  because endorsers sign the block hash, which covers the state root,
  which would then depend on the endorsement set. Entries are sorted for
  a deterministic encoding. Two honest nodes may store different (but
  overlapping) valid quorum sets for the same block; the block identity
  is the header hash, which is unaffected.

Verification (`chain.validate_and_apply` with `require_quorum=True`):
every entry is reconstructed as an ENDORSE `ConsensusMessage` over
`(level, round, block_hash)`, where `round` is `cert_round` for
`endorsements` and `payload_round` for `commits`, with the validator's
registered public key and its signature verified. Any malformed or forged
entry is a hard rejection. Duplicate addresses count once. The verified
stake must satisfy `stake * 3 > total_stake * 2`. The two lists are
counted together only when `cert_round == payload_round`; otherwise
`commits` must still verify, and `endorsements` alone must hold the
quorum, since a certificate is made of endorsements of one round.

Solo mode: a single validator holds 100% of stake, so its self-commit
alone satisfies the strict quorum — one schema, one verifier. The node
still routes that self-commit through its engine and signing journal
before showing the block (`BftEngine.adopt_self_commit`).

Known limitation, deliberate: the proposer is the sole rewarded endorser.
Phase B (audit 2, point 4) made this explicit in `_apply_block_rewards`:
it used to derive the endorser set from the addresses in `commits`
without verifying their signatures (signatures are checked only by the
quorum step, after the state root comparison), so a relay could add an
entry and change the reward split. Wire endorsers are quorum evidence
and do not earn endorsement rewards in this version. Moving endorsement rewards to
parent-block accounting (rewarding at level N+1 the endorsers of level
N, the standard resolution) is a consensus rule change tracked for a
future protocol version.

## Node flow

Proposer (its turn per `select_proposer(parent_hash, validators, round)`,
cadence `block_time`):

0. Before signing anything over a block, write it to
   `signing_journal.blocks.jsonl` and sync it (below, "Signing journal").
1. If the engine has a valid round for this level (it saw a
   pre-endorsement certificate for block X at `valid_round`) and the node
   holds X, propose X again with that `valid_round` and the certificate
   as `proof`. Otherwise build a new payload from the mempool
   (`propose_block` with `payload_round = round`; the mempool read is
   non-destructive).
2. Sign the PROPOSE message through the engine (`make_proposal`, which
   writes the signing journal first; a refusal skips the proposal).
3. Store the block in the pending map, broadcast the envelope.
4. Self-deliver to its own engine: `on_proposal` may emit its
   PREENDORSE, which loops through `_ingest_consensus` exactly like a
   wire message.

Every validator, on a valid proposal or consensus message:

1. A vote received from a peer is taken only if the engine can use it
   (`BftEngine.wants`): a PREENDORSE or an ENDORSE of a validator of the
   set, for a level and a round inside the window, that is the first
   vote of that validator for that kind, level and round, or the first
   one that conflicts with it. Only then is its signature checked. Any
   other vote is dropped unchecked: a copy of a vote already held, a
   vote signed by a key that is not a validator, a vote for a level or
   a round out of reach. For a valid proposal: keep its block on disk
   before the engine may sign, then count the endorsements its
   `commits` carry as ENDORSE votes of the payload round (the
   self-commit of a proposer holding the quorum alone).
2. Feed `BftEngine.on_message`; broadcast and self-ingest any outbound
   messages it returns.
3. Relay the vote taken in step 1 to every peer, once, for mesh
   propagation. A vote the engine did not want is never relayed, so a
   message that no validator signed goes no further than the node that
   received it.
4. Try to finalize: if `find_endorse_qc(level, hash)` returns an
   endorsement certificate at any round for a pending block, set
   `endorsements` from it and `cert_round` to its round, then
   `chain.append(block, require_quorum=True)`, persist, purge included
   transactions from the mempool, prune engine state, broadcast the
   finalized block.

Followers (no validator key) skip the engine entirely and accept only
finalized blocks, which carry their quorum with them.

## Rounds and timeouts

Every level starts at round 0 (Phase E). Round `r` lasts
`round_timeout(base, r) = base + r * base / 2`, with
`base = max(2 s, 4 × block_time)`. The node moves to a later round when
the round times out, when validators holding more than one third of the
stake have already voted in a later round (`round_to_skip_to`), or when
it accepts a valid proposal for a later round within the engine window
(8 rounds). Rounds never move backwards inside a level. Nothing about the
next level is derived from the round at which a block was finalized.
Equivocation (two conflicting signed votes of the same kind at the same
level and round) is slashable evidence (`SlashingEvidence`); two
different PROPOSE messages from one proposer for one (level, round) are
kept as `ProposalEquivocation` evidence, not slashable yet.

![One level of consensus, from proposal to final block](figures/consensus-level.svg)

*Figure 2 (`docs/figures/consensus-level.svg`, original). Each level starts at round 0. More than two thirds of the stake of pre-endorsements form a certificate and lock the validators; more than two thirds of endorsements finalize the block. Without a certificate the round times out, the next round lasts longer, and its proposer offers the locked block again with its proof.*

## Catch-up sync

Both sides of a new connection send `hello` with their head level. A node
that learns of a higher peer level — from `hello`, or from a gossiped
finalized block more than one level ahead — requests the missing range
with `get_blocks` (rate-limited to one request per 2 s). A reply is one
frame: it holds the blocks from the first level asked for, as many as fit
in 8 MiB, half of the largest frame, and 512 at most (`sync_reply`). Its
first block always travels, whatever it weighs. Blocks are applied strictly
in order through the same `require_quorum=True` path as gossiped blocks.
While a reply brings the node forward, it asks the same peer for what
follows, up to the level that peer announced in its `hello`; a reply that
brings nothing ends the exchange. Until this bound a reply was limited in
blocks only: 512 blocks of more than 32 kB each made a frame that the node
behind dropped, closing the connection, and it could not catch up.
Deduplication sets are
advisory only; correctness never depends on them (stale blocks are
rejected by level, duplicate transactions by the mempool key, repeated
consensus messages are idempotent in the engine).

## Persistence

State snapshots are periodic, not per-block: `Storage.maybe_save_state`
writes every `snapshot_interval` blocks (default 16) and the node writes
a final exact snapshot on clean shutdown. On startup, `load_chain` loads
the latest snapshot and deterministically replays the stored blocks
above it. This bounds the per-block persistence cost; state-root
computation itself remains O(state) per block.

A snapshot and its level are written by one request, which SQLite
commits whole: a node that stops while it writes keeps the snapshot it
had, or has the new one. `init` writes the state, then the genesis
block: a stored block is what says that a data directory is
initialised, and a process that stops between the two writes leaves a
directory that `init` takes again. With the state, `init` notes its
state root. With each block it stores, the node notes the level and
the hash of that block as the head of its stored chain: one request
writes the block and the note. Before either, `init` writes a format
number in the header of the database file, outside its tables. The
number is 1: a database of that format holds three notes, the level of
its snapshot, the state root of its first state and the head of its
stored chain.

On startup `load_chain` checks what is stored before the node runs on
it. The format number comes before anything else, and before the node
writes anything: a data directory that has another number, or none,
was written by a node of another version, or was restored from an
export that does not keep the number. The node reads nothing more of
it, and leaves its database as it is. Then the stored
blocks, as a chain of headers: every level from 0 to the head is
there, stored under its own level and its own hash, and
from level 1 on the header carries a signature that holds, names the
stored block of the level before as its parent, and has the
transactions root of the transactions stored with it. A database that
holds blocks and no state is refused. So is a database that lacks one
of its three notes: it has lost that note, and the node does not take
it for a database that an older node wrote. A note or a snapshot that
cannot be read is refused as well: a text that is not JSON, a value of
another type, a state whose root cannot be computed. Each row is
measured before it is decoded, as a frame is, so a row nested without
end is refused too: a note and a stored block nest 64 deep at most, a
snapshot 256. Then the snapshot: the level it
is taken for is not above the head of the stored chain, and, above
level 0, the snapshot has the state root of the header of the block of
that level. A node that was stopped cleanly wrote its snapshot at its
head and has nothing to replay: this is the check its snapshot gets.
Then every block it replays, checked as a received block is, with the
quorum that endorsed it: the state it leaves has the state root of its
header. A snapshot of level 0 is the state `init` wrote: it has the
state root that `init` noted with it, and the first block replayed
above it checks it as well. Above level 0 that note is not compared
with anything: the snapshot is compared with the header of its block.
Last, the head: the last stored block is
the block the node noted as its head, by its level and its hash. A
stored chain that lost its last blocks is refused. What a restart does
not check: a block it does not replay is not applied again. The
signatures of its transactions, the turn of its proposer and the
quorum that endorsed it were checked when the node took the block, and
are not checked again. The snapshot is the state a node starts from,
and the node trusts it: of the blocks at its level and under it, a
restart checks the chain of headers, and nothing of what made them
valid. These checks hold a database that was damaged, or restored in
part. They do not hold a data directory that was rewritten whole. The
notes are in that directory: a state of level 0 that was rewritten
together with the state root `init` noted starts a node that holds no
block above level 0, and is refused by the first block replayed above
it. A
data directory that an earlier version of the node wrote is not
migrated: that version runs it, or it is initialised again with `init`
and synchronised from its peers. When the stored blocks,
the snapshot or a replayed block fail their check, the node does not
start: it is synchronised again from its peers, or its data directory
is restored from a copy. `start` and `init` say such a refusal on one
line, after `error:`, and end with the code 1; so they do of a database
file that SQLite refuses to open, to read or to write.

A data directory holds one running node. `start` and `init` hold the
directory through a file in it, `kern.lock`, for as long as they run: a
second `start` or `init` on that directory is refused at once, on one
line, and leaves the directory as it is. The file holds nothing, and
stays: SQLite locks it for the process, and the system frees the lock
when the process ends, however it ends. The lock holds a directory, not
a key: nothing stops the key of a validator that is started from two
directories. Before it runs, `start` also writes once in the database,
a note that it writes again as it is: a database file the node may read
and may not write opens and loads, and is refused there. A node that
can no longer store a block it finalised stops: it says why on one
line, after `error:`, ends with the code 1, and writes no last
snapshot. What SQLite refused is the block itself, a snapshot, or what
the block takes out of the mempool, so the chain the node holds may be
ahead of the stored one, and a restart takes the chain from what is
stored. From the moment a node stops, because it is asked to or by
itself, it takes nothing more from its peers, neither a block, a
proposal, a vote nor a transaction, it proposes nothing, it sends no
vote it had signed, and its engine signs nothing: what it signed before
is in its signing journal, where a restart finds it. A node stops once,
to the end: `start` returns once the node has closed its network, its
RPC and its database, whoever stops it, and a second request to stop
waits for the first. A node that is asked to stop writes a last
snapshot, the state at its head. When SQLite refuses that snapshot, the
node closes its database all the same, says so on one line, after
`error:`, and ends with the code 1: every block it finalised is stored,
and a restart replays those above the snapshot it has. A stop that is
itself cut short, by a second cancellation of `start` for instance, may
leave the node without its last snapshot. Like the rows of
the database, the two files of the signing journal are measured line by
line before they are decoded: a line of the journal nested deeper than
a frame may be makes the journal unreadable, which a validator moves
aside as it does of any unreadable journal, and such a line of the
block file is skipped.

## Test coverage

`tests/test_phase_e_locking.py` pins the Phase E rules below, and
`tests/test_phase_e_consensus_harness.py` and
`tests/test_phase_e_multiprocess.py` check safety and liveness on the
simulator and on real node processes.
`tests/test_consensus_wire.py` pins this contract: solo strict quorum,
forged-commit hard rejection, non-validator rejection, 3-validator
engine round trip to an accepted QC, 2-of-3 equal-stake insufficiency,
duplicate-entry dedup, network consensus relay + catch-up sync over
localhost sockets, and snapshot + replay state equality.
`tests/test_snapshot_restart.py` pins the nine rules of persistence: a
node stopped while it writes a snapshot restarts on the state of its
chain, a restart refuses stored blocks that are not one chain of
headers, it refuses a snapshot above level 0 that is not the state of
its level, it refuses a replayed block that no node would take from a
peer, it refuses a stored chain whose last block is not the head the
node noted, it refuses a state of level 0 that is not the one `init`
wrote, it refuses a data directory that a node of another version
wrote, before anything is written in it, it refuses a database that
lost one of its three notes, and it refuses a note or a snapshot that
is not what the node writes.
`tests/test_start_refusals.py` pins what `init` and `start` say when
they do not start a node: a refusal of the data directory, of a
database file that SQLite refuses, of a key file or of a genesis file
is one line after `error:` and the code 1, from inside the process and
from outside it, and an error that is not a refusal keeps its trace.
`tests/test_data_directory.py` pins that a data directory holds one
running node, in one process and between two node processes, that
`start` refuses a database it cannot write, that a node which can no
longer store a block stops on one line with the code 1 and without a
last snapshot, and that the signing journal and the stored rows are
measured before they are decoded.
`tests/test_node_stop.py` pins that a node which stops, asked to or by
itself, takes nothing more from its peers, proposes nothing and signs
nothing, the validator that could not store a block included; that
`start` returns once the node is closed, when a signal stops it with a
peer connected and when `start` is cancelled; that a second stop does
nothing more; and that a last snapshot which SQLite refuses closes the
database, on one line with the code 1.


## Phase C: certificate binding, equivocation slashing, one validator set

These rules close the three consensus findings of the November 2026
external review. They are consensus rules; kern-go must port them
(see [go-port-breakpoints.md](go-port-breakpoints.md) §8).

**Certificates are bound to the proposed block.** A validator's first
vote per (kind, level, round) is stored with its block hash. A quorum is
weighed only over votes whose hash equals the round's proposed block, the
certificate contains only those votes, and it is stored only after
`QuorumCertificate.verify` succeeds against the validator set. Until a
valid certificate exists, every new vote or the late arrival of the
proposal re-evaluates the round. A vote for another block can therefore
neither poison a certificate nor freeze a round.

**Equivocation is visible and punishable.** A second, conflicting vote
of a validator reaches the engine and is relayed, once: every node then
holds the two votes. Further votes of that validator for the same kind,
level and round add nothing and are dropped. The engine turns the pair into
`SlashingEvidence` once per offence; the validator's node files a
`SLASH_CONSENSUS_EQUIVOCATION` transaction carrying both signed votes.
The chain accepts it when both votes decode strictly, are signed with the
offender's registered key, share kind (PREENDORSE or ENDORSE), level and
round, differ in block hash, are not from a future level, and the
offence (validator, kind, level, round) was not slashed before. The slash
is the same as for governance equivocation: 30% of own stake, 10% of that
to the reporter, the rest burned, delegators slashed proportionally. The
offender's consensus weight drops in the same block.

**One validator set.** `Chain.validators` is no longer the list given at
start-up. It is `consensus_validator_set(state)`: the snapshot
`state["consensus_set"]` of effective stake, written at genesis and
refreshed at the end of every block whose level is a multiple of
`epoch_blocks` (default 120, genesis override). Proposer selection, BFT
vote weights, quorum verification and block validation all read it from
the parent state, so every node uses the same set for the same height.


## Phase E: lock, valid round, signed proposals

These rules close the fork described in
[consensus-locking.md](consensus-locking.md) section 1. They are
consensus rules; kern-go must port them (see
[go-port-breakpoints.md](go-port-breakpoints.md) §11).

**Block identity.** The header field `round` is replaced by
`payload_round`, the round at which the payload was first proposed; the
header proposer is the proposer of that round, and the chain checks it.
A payload proposed again in a later round keeps its hash. The round of
the certificate that finalized it is the body field `cert_round`. Two
honest nodes may store different `cert_round` values for the same block.

**Engine state per level.** `locked_round` and `locked_hash` (the block
this validator last endorsed), `valid_round` and `valid_hash` (the most
recent pre-endorsement certificate it has seen, never above its current
round).

**Voting rules.**

1. A validator signs votes only for its current round. Votes for other
   rounds are recorded and count toward certificates and evidence.
2. It pre-endorses the proposal X of the current round if it is not
   locked, or is locked on X, or the proposal carries
   `valid_round > locked_round` with a proof for X at `valid_round`
   (the proof that came with the proposal, or a certificate the engine
   saw itself).
3. On a pre-endorsement certificate for X in the current round, with the
   proposal for X seen, it endorses X and locks on (round, X). Once per
   round.
4. The proposer of a round proposes the valid block again when there is
   one; otherwise a new payload.
5. An endorsement certificate for X at any round finalizes X.

**Signing journal.** Before any signature (PROPOSE, PREENDORSE, ENDORSE,
the solo self-commit), the node appends a record to
`<data-dir>/signing_journal.jsonl` and syncs it to disk. A record holds
the format version `v` (2), `chain_id`, `kind`, `level`, `round`,
`block_hash`, `signed_valid_round` (the valid_round a PROPOSE signs, -1
for votes), the lock and valid state after the step, and `valid_qc`, the
pre-endorsement certificate of the valid round when the engine holds it. Before the first signature over a block, the block
itself is appended to `<data-dir>/signing_journal.blocks.jsonl` and
synced, so that a lock never names a block the node could lose. At start,
the node restores the lock, the valid round with its certificate (checked
against the validator set before use), the round of the level in progress
and the kept blocks of that level (validated again); if it is
locked on its own block and holds the quorum alone, its self-commit is
counted again and the block is finalized. It refuses to sign any (kind,
level, round) already recorded for another block or, for PROPOSE, with
another valid_round. A journal that
cannot be read, is in an older format, is for another chain, or holds a
malformed record is moved aside. A
journal that holds no record does not say what
its validator signed: it is treated as a missing one. A
final line cut by a crash is ignored, because the signature it announced
was never produced; in the block file, a cut final line is removed and
every append starts on a fresh line.

A journal that does not say what its validator signed does not let it
sign, at genesis as above it: a missing journal, one that holds
nothing, and one that was moved aside because it could not be read. The
validator then signs nothing at any level, builds no block, and follows
the chain, until its operator says from which level it signs:
`--sign-from-level`, at a start. That level is written in the journal,
in a line of its own, `{"v", "chain_id", "kind": "signs_from",
"level"}`, synced like a record: the validator does not sign below it.
It counts when it is above the head of the node, and it only raises what
the journal says. Compaction keeps the line. A node of before this line
reads a journal that holds one as unreadable. Such a validator used to
sit out the level in progress and to sign again once others had
finalized it. A node cannot tell, without its journal, a database that
is where it was from one that went back, and above a database that went
back lie levels its validator had signed at. A validator that joins a
chain past genesis has no journal either, and is told in the same way.

That holds at genesis as well. A validator without a journal was taken
there for a new one, and signed: a data directory made again from
genesis, for a key that had signed, built another block at level 1. A
new database does not say that a key is new. The validators of a new
chain are told when their data directory is made:
`init --sign-from-level 1` writes that level in the journal, in the
same line, and `start` is then given nothing. A data directory made by
`init` alone holds a validator that waits for its operator. `init`
gives a level only to a data directory that holds no signing journal:
one that holds a journal, whole, empty or moved aside, may have held a
validator that signed, and `init` refuses the option and leaves the
directory not initialised. At genesis too, a journal that cannot be
read is moved aside, and its validator waits.

When a validator enters a level, at start and after each block, it
restores from the journal the lock, the round and the kept blocks of
that level. A validator whose database went back, after a power cut that
took its last writes or because an older copy was put back, so finalizes
again the blocks its journal holds, and signs no other block at their
levels. The certificate of a level is checked against the validators of
that level, those of the state after the block below it: a block that
ends an epoch changes them, and the level it opens is weighed with the
new ones.

Every 64 levels the node moves what it wrote into its database file,
syncs it, and then compacts the journal: the records below the highest
finalized level the validator signed at are removed, and those of that
level stay, so a journal that has signed once is never empty. While the
database is not wholly on disk, the journal is not compacted. A
validator whose database is below the lowest level of its journal does
not sign up to the level before it, builds no block there, and resumes
once those levels are finalized by others.

The name of a file is an entry of its directory, which syncing the file
does not sync. Where a directory can be opened to be synced, the node
syncs the directory of the journal before the first signature that
follows a start or the creation of one of its two files, and each time a
file replaces another, at a compaction: no signature is made while the
file of its record could be missing after a power cut, or be the file of
before a compaction. On Windows the two files alone are synced.

![The signing journal: write, sync, then sign](figures/signing-journal.svg)

*Figure 3 (`docs/figures/signing-journal.svg`, original). Every signature is recorded on disk before it exists, so a restarted validator restores its lock and refuses to sign anything that conflicts with what it already signed. A journal that cannot be trusted makes it fail closed.*

**Limits.** No nil votes yet: a round that cannot gather a certificate
ends by timeout, which costs time, not safety. Proposal equivocation is
detected and kept, not slashed. A proposer that restarts after signing a
PROPOSE but without the block body cannot propose again in that round
(the journal refuses a second block); the next round's proposer takes
over.

