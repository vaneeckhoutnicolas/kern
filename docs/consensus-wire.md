# Consensus on the wire

This document says what a node does with the messages of its peers: how
the three-phase BFT consensus (`kern/bft.py`) travels over the
peer-to-peer network (`kern/network.py`), how the node (`kern/node.py`)
drives it, and what it keeps on its disk.

The formats and the rules are not here: section 9 of
[api-stability.md](api-stability.md) is their reference, frames, votes,
certificates, headers and the moment of a block. Where this page and
that section differ, the section holds. What this page adds is conduct:
a second client can do some of it otherwise, and the text says where two
clients have to do the same to understand each other.

Every block a live node accepts, its own, gossiped or synced, is a final
block: the block, and a certificate of endorsements signed by validators
that hold strictly more than two thirds of the weight. No path of the
node takes a block without it.

> **Safety status (Phase E).** A verified quorum is not enough by itself: under message delay alone, with every validator honest, two rounds of one level could each gather one. The Tendermint lock and valid round ([consensus-locking.md](consensus-locking.md)), described in the section "Phase E: lock, valid round, signed proposals" below, close that. They are validated on the network simulator (`tests/test_phase_e_consensus_harness.py`: no fork in any scenario, including one quarter of the stake byzantine) and on four real node processes on one machine (`tests/test_phase_e_multiprocess.py`). They have not yet run on several machines with independent operators, and have not been audited. No public testnet should start before both.

## Message kinds

Each peer connection carries frames: four bytes that give a length, most
significant byte first, then the canonical JSON of one of seven objects
(section 9.8 of [api-stability.md](api-stability.md)):

| Kind          | Members                          | Purpose                              |
|---------------|----------------------------------|--------------------------------------|
| `hello`       | `network_id`, `level`            | The first frame of both sides: the network, and the level of the head |
| `proposal`    | `block`, `proposal`, `proof`     | Candidate block, its signed PROPOSE message, and for a block proposed again the certificate that justifies it |
| `consensus`   | `msg`                            | Signed pre-endorsement or endorsement |
| `block`       | `block`, `certificate`           | Final block: the block and its certificate |
| `transaction` | `tx`                             | Mempool gossip                       |
| `get_blocks`  | `from`, `to`                     | Request for final blocks             |
| `blocks`      | `blocks`                         | Final blocks, the answer to a request |

**Before `hello`, nothing.** Two nodes of two networks part at this
frame. A frame of another kind that comes before the `hello` of its peer
closes the connection: `get_blocks` names no network, and a node that
answered it first would serve its blocks to another network. `hello`
carries no version of the protocol. A frame with one member more is
refused by its schema, so another version cannot be announced there: it
would have to be, under the frames, before the first `hello`.

**What a text is read by.** The four bytes come first: when they announce
more than 16,777,216 bytes, the connection is closed. Then the frame is
measured before it is decoded: one whose JSON nests arrays and objects
more than 64 deep closes the connection, and so does one that is not
canonical JSON. A frame that is not of its schema is refused alone, and
the connection stays. A transaction nests 32 deep at most, itself
included, so every frame built around an admitted transaction is read by
every node: a `transaction` frame adds one level, a `proposal` or a
`block` frame three, a `blocks` frame five. A frame longer than a mebibyte is read in a
thread of its own, so that the consensus goes on meanwhile.

**A peer that costs too much is left.** These bounds are the choices of
this node (`kern/network.py`), and another client may take others:

- 128 connections in all, and 8 incoming ones from one host;
- 16 refused frames on a connection: one more closes it. A frame counts
  as refused when it is not of its schema, when it is an answer that
  answers nothing, or when a signature it brings does not hold (of a
  proposal, that of its PROPOSE message alone; a transaction is counted
  apart, below);
- a queue of what waits to be written to each peer, of one frame of the
  largest size and a mebibyte more, and four times that for the whole
  node: a connection whose queue would hold more is closed, and when the
  node as a whole would hold more, the connection that holds the most;
- in that queue, an answer to `get_blocks` that waits takes next to no
  place: its blocks are read from the disk as they are written, up to
  262,144 bytes of them at once, or one that is longer, and count then.
  The rest is for what the node relays. The answers that wait on one
  connection are as long together as one such queue at most;
- 10 seconds for a peer to say `hello`, and, once a frame has begun, 10
  seconds for each 262,144 bytes of it, or for what is left of it. A
  connection that said `hello` may stay silent between two frames;
- 10 seconds for a peer to take what is written to it.

When one of these times ends, the node looks once more 1 second later: a
node that judges a block reads and writes nothing meanwhile, and what it
waited for may be there.

**A peer that catches up is not left for its own queue.** From the moment a
peer asks for blocks until its queue has been empty once, what finds no place
there is not sent to it, and its connection is kept. The bound of the whole
node still holds: when many such peers read slowly at once, the connection
that holds the most is closed. Such a peer is behind:
it reads an answer more slowly than the node relays, or reads nothing while
it applies one, and it asks again for the blocks it lacks. The votes and
the transactions left out do not come back by this connection. A peer that
asked for nothing, and whose queue is full, is closed.

**What a validator that has declared signs costs its peers nothing.** From
the level after the block that includes the declaration of a validator, to
the block that includes its withdrawal, no hybrid signature of it counts
(section 9.14 of [api-stability.md](api-stability.md)). A node that has not
that block yet takes its votes and its transactions, and relays them in good
faith. A node that has it drops them before it verifies any signature, and
counts none against the connection. A proposal of such a validator is
counted, unless its block carries the withdrawal: the peers of a node judge
a proposal of the level on the same state as the node does.

**A transaction whose signature does not hold closes nothing.** The key
of an account is that of a level: a node that has not applied the block of
a rotation, and a peer that has, disagree on what the new key signs, and
on what the old one signed. Both are honest, and a node that catches up
meets it for every account that rotated its key above its head. So these
transactions are counted apart. A connection that brings more than 16 of
them within 60 seconds keeps its place, and the node looks at none of its
transactions for 60 seconds, not even to decode them; it takes the blocks,
the proposals and the votes of that connection meanwhile. Then the count
starts again: a peer that sends false transactions without end has about
17 signatures a minute verified for it on a connection.

No frame a node sends waits for its peer: neither its consensus nor its
reading of the other connections depends on how fast one peer reads. An
address the node left for its refused frames, its queue or its slowness
to read is not connected again for 60 seconds. One it left for a `hello`
or for the end of a frame that did not come may connect again at once.

## Proposals travel as full blocks

A `proposal` frame holds the whole block, the PROPOSE message its
proposer signed, and, for a block proposed again, `proof`: the
certificate of pre-endorsements that justifies it. A validator only
gives a proposal to its engine, which may emit its pre-endorsement,
after these checks, in this order (`Node._take_proposal`):

1. The frame is of its schema, which ties the message to its block and
   the proof to its valid round. The block is for the next level, at a
   round inside the window of the engine, 8 rounds on each side.
2. The PROPOSE message holds on the state before the block: its signer is
   the validator that the draw names for its round, and its signature is
   that of the key of its level. While a declaration of that validator
   stands, its signature counts only when the block carries its
   withdrawal: the node reads that once the signature verifies.
3. The first signed PROPOSE of the round occupies it (below).
4. For a block proposed again, `proof` verifies: a certificate of
   pre-endorsements for that block, at the valid round, on the state
   before the block.
5. The block itself: its header and its proposer, its moment, what it
   does to the state, the signatures of its transactions and its state
   root. A block already judged is not judged again.

A frame that is refused by its schema occupies no round: nothing of it is
kept. The first signed PROPOSE that passes the first two checks occupies
its round before the third is over, whether or not it passes those that
follow, and only that message can go further. Two PROPOSE messages are
the same when what they sign is the same: the bytes of their signatures
are not compared, since one statement can be signed more than once. Any
other signed PROPOSE for the same round, for a different block or for the
same block with another valid round, is never validated, kept or voted
on, even when the first one was invalid. The two are recorded as evidence
of a proposal equivocation, and both proposals are relayed once: a node
that receives the two through the relay keeps the first one it sees, and
behaves the same way.

Two parts of a frame are not signed by its proposer, and a relay may have
damaged them: the proof, and the signature of the header, which is not
under the hash of the block. A copy that brings a false one is refused,
and the same proposal with the true one is judged when it comes.

A block whose judgment ends in an error that is no rule of the chain, a
lack of memory for instance, is neither taken nor held invalid. The node
says so once to its operator, and judges it again when a copy comes after
the base duration of a round.

A bare PROPOSE message has no frame: no validator ever pre-endorses a hash
whose block it has not executed. Valid proposals are gossiped again, so
that a proposer that sends two different blocks for one round to two
halves of the network is seen by everyone.

![What a validator does with a proposal, in order](figures/proposal-checks.svg)

*Figure 1 (`docs/figures/proposal-checks.svg`, original). Six checks before a vote is possible. A frame that is not of its schema occupies no round. The first signed PROPOSE of the proposer occupies it; any other signed PROPOSE for that round is kept as evidence and never voted on.*

## The moment of a block

Section 9.7 of [api-stability.md](api-stability.md) gives three rules. The
first makes a block invalid; the two others are read on the clock of the
node, in whole seconds. This is what the node does around them.

**The proposer waits, then dates.** A proposer builds a new block once its
clock has reached the earliest moment the first rule allows, the date of
the parent plus `min_block_seconds`, and dates it with its clock. It never
dates a block ahead of its own clock. The timer of the rounds runs
meanwhile: after a parent dated ahead of the clocks, rounds can pass
before any proposal.

**A block dated ahead waits.** A block dated more than 10 seconds ahead of
the clock is not invalid. The node keeps one final block of the next
level, and the first proposal of each round of its window, and judges
each again, once, when its clock has reached its date. While a final
block waits, the node does not go on asking for blocks: those after it
could not be taken.

**A first proposal dated behind gets no vote.** A validator reads the date
of a new block when it is in the round of its proposal. When it is more
than `behind_seconds` behind its clock, the validator keeps the block,
judges it and relays it, and does not vote for it. It takes the block all
the same if others make it final. A block proposed again with its proof is
not read this way.

**A final block is never too old.** A node applies a final block whatever
its date is behind the clock: a node that catches up applies blocks of an
hour ago. When it was following the chain and the date of a block is late
by more than its rounds explain, it says so in its log
([running-a-node.md](running-a-node.md)).

**At a start.** A node whose head is dated more than 10 seconds ahead of
its clock does not start, and says to set the clock right.

## The certificate of a block

A final block is a block and one certificate, of the kind `endorse`, for
its level and its hash, at one round (section 9.7). The certificate is
gathered after the header is signed, and is neither in the block nor
under its hash. Two honest nodes may store different certificates for the
same block: the block has the same hash.

The certificate is verified whole on the state before the block
(section 9.6): every signer is a validator of the level, together they
hold strictly more than two thirds of the weight, and every signature
verifies with the key of its validator at that level. What the node keeps
and serves is the smallest certificate: the signatures of the largest
weights, until they hold the quorum.

A single validator holds all the weight. Its own endorsement makes the
certificate, through the same engine and the same signing journal, in the
tick that proposes the block.

The endorsers of a block earn nothing for it: the proposer receives the
reward, and shares it with those who delegate to it (section 9.17). A
block does not say who signed the block before it.

## Node flow

Proposer, at its turn for the round, at the earliest `block_time` seconds
after the last block was applied:

1. Take the block of the valid round of the engine for this level, or else
   the block of its lock: the first of the two that the node holds with its
   certificate of pre-endorsements, and propose it again, with the round of
   that certificate as `valid_round` and the certificate as `proof`.
   Otherwise build a new block from the mempool, one transaction at a time:
   what no block will charge is dropped, what does not fit waits.
2. Write the block to `signing_journal.blocks.jsonl` and sync it (below,
   "Signing journal").
3. Sign the PROPOSE message through the engine, which writes the signing
   journal first; a refusal skips the proposal.
4. Broadcast the proposal, then give it to its own engine, which may emit
   a pre-endorsement: it goes the way of a vote from the wire.

Every validator, on a valid proposal or a vote:

1. A vote received from a peer is taken only if the engine can use it
   (`BftEngine.wants`): a vote of a validator of the set, a signature of
   which counts for that block (below), for a level and
   a round inside the window, that is the first vote of that validator
   for that kind, level and round, or another one while the node keeps no
   more than one, or, when neither is for the round's proposal, the one
   that is: it takes the place of the second. A vote is for the proposal
   when it is for its block and, if it is a pre-endorsement, signs its
   valid round. When the two votes it keeps are for one block, the first
   one for another block, at the level in progress, is checked and relayed
   too, as evidence, and is not kept, unless it is the one for the
   proposal; if the proposal it is for comes after it, it is taken once
   more, and kept. While the node holds a round, it takes no other vote
   twice. Only then is the signature of a vote checked, and any other vote
   is dropped unchecked. A node keeps two votes of a validator at most for
   one kind, level and round. A vote for a round beyond the window goes
   another way ("Rounds and timeouts").
2. Give the vote to the engine; broadcast the votes it returns, and give
   them to it as well.
3. Relay the vote taken in step 1 to every peer, once. A vote the engine
   did not want, or whose signature does not hold, is never relayed. When
   the node holds two votes of a validator and has judged the proposal of
   the round, it sends the one for the block of that proposal once more,
   after the proposal: a peer that kept two others before it knew the
   proposal takes that one now.
4. Try to finalize: an endorsement certificate at any round for a block
   the node holds makes a final block, which the chain judges and
   appends. The node stores it, removes its transactions from the
   mempool, and broadcasts it.

**A vote of a level the node has not reached** is verified with the key
the node knows for its validator. If it does not verify, it is forgotten,
and not marked as seen: another peer can bring it again. When the node
reaches that level, what it kept is verified once more with the key of the
level, since a rotation may have changed it, or a declaration of the
validator may have its signatures count no more. Until then it takes two votes
of a validator for one kind and round of that level, and no third one. If
those two are for two blocks and verify with the key of the level, the node
reports them once that level is in progress, and not before: a report of a
level after the one of its block fails.

**A validator that rotates its key** is given both signing files at a start,
and signs at each level with the key that the registry names for that
level. A node that holds only the new one signs nothing until the block of
the rotation is final.

**A validator that has declared** signs nothing that counts from the level
after the block that includes its declaration, until a block includes its
withdrawal, and its weight still counts in the total: the others need more
than two thirds without it. No node takes a vote of it, puts one in a
certificate, or counts it for a quorum, whatever the order in which the
votes come. Its own node says so on one line, proposes no block, casts no
vote, files no report and writes nothing in its journal. One block of these
levels is apart, the one that carries the withdrawal (section 9.6): a node
that holds it, judged, counts the votes of that validator for it, and the
node of that validator casts them. A vote for that block that comes before
the block is dropped. From the level after it the validator signs as before,
which its node says on one line too. The signatures of the withdrawals and
of the declarations that blocks carry are verified once: a node keeps the
last 96 that held (`kern/emergency.py`). No node of this version puts such an
object in the blocks it builds.

Followers (no validator key) have no engine. They relay valid proposals,
transactions and final blocks, and take only final blocks. They take no
vote and relay none: votes travel between the nodes that hold a validator
key.

## Rounds and timeouts

Every level starts at round 0. Round `r` lasts
`round_timeout(base, r) = base + r * base / 2`, with
`base = max(2 s, 4 × block_time)`. The node moves to a later round when
the round times out, or when validators holding more than one third of
the stake, each counted once with its weight, have already voted in a
later round: to the highest round that they reached or passed
(`round_to_skip_to`), beyond the window of 8 rounds too (next paragraph).
A valid proposal for a later round is
kept as the first of its round and judged, and moves no validator: it is
voted for once the validator reaches that round. A node without an engine
follows the valid proposals it accepts within the window of 8 rounds, to
keep relaying them. Rounds never move backwards inside a level. Nothing
about the next level is derived from the round at which a block was
finalized. Equivocation (two conflicting signed votes of the same kind at
the same level and round) is slashable evidence (`SlashingEvidence`); two
different PROPOSE messages from one proposer for one round are kept as
`ProposalEquivocation` evidence, and no rule slashes them.

**A vote for a round beyond the window**, of the level in progress, tells
the node where its validator is, and nothing else: the node keeps the
round, the highest for each validator, and no vote. It looks at one of
each validator in the base duration of a round, checks its signature, and
relays it once. A round above the one that the timeouts reach since the
date of the block before, and 8 more, is not looked at, nor is one that is
not above the round kept. A false signature there is counted against the
connection, as that of any vote of the level.

![One level of consensus, from proposal to final block](figures/consensus-level.svg)

*Figure 2 (`docs/figures/consensus-level.svg`, original). Each level starts at round 0. More than two thirds of the stake of pre-endorsements form a certificate and lock the validators; more than two thirds of endorsements finalize the block. Without a certificate the round times out, the next round lasts longer, and its proposer offers the locked block again with its proof.*

## Catch-up sync

Both sides of a new connection send `hello` with the level of their head.
A node that learns of a higher level, from a `hello` or from a final block
more than one level ahead, asks for the missing range with `get_blocks`.
Section 9.8 of [api-stability.md](api-stability.md) gives the rules of
the exchange; this is how the node plays them:

- One request waits on a connection at most, for as long as the connection
  stands: a peer that never answers holds its connection and no other.
- A final block from ahead makes it ask the peer that relayed it, which
  holds what comes before, for the first block it lacks, and for the rest
  once that peer gave it: no other peer can take its place. Of the peers that
  relay one block, each sends the first block, and the first of them to send
  it is asked for the rest. When that rest takes longer than a block, other
  peers relay the next ones and are asked for it too: on a slow link, the same
  blocks may come from several peers. It makes it ask one peer for the whole
  range too, at most once in 2 seconds, in turn: among
  those on whose connection no request waits, the one that was asked, or
  that connected, the longest ago. A peer that connects again gains no turn
  by it.
- An answer holds the final blocks from the first level asked for, in
  order, as many as fit in one frame.
- While an answer brings blocks, the node asks the same peer for what
  follows, up to the level it wanted. An empty answer ends the exchange.
- The node applies the blocks of an answer one after the other, and between
  two of them reads and writes for its other peers.
- The blocks of an answer are relayed to nobody. When the exchange ends,
  by its last level, by an empty answer or with its connection, the node
  sends its peers the last of them, and it alone, if it is its head: a
  peer that is behind learns so where the node stands, and asks in its
  turn, on a chain that has stopped too.
- A `blocks` frame that answers no request is refused, and the request
  still waits.

Blocks are applied strictly in order, and each is judged as a gossiped
block is, with its certificate. Deduplication sets are advisory only;
correctness never depends on them (stale blocks are rejected by level,
duplicate transactions by the mempool key, repeated consensus messages
are idempotent in the engine).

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
number is 2: a database of that format holds the genesis at level 0 and
final blocks above it, and three notes, the level of its snapshot, the
state root of its first state and the head of its stored chain.

On startup `load_chain` checks what is stored before the node runs on
it. The format number comes before anything else, and before the node
writes anything: a data directory that has another number, or none,
was written by a node of another version, or was restored from an
export that does not keep the number. The node reads nothing more of
it, and leaves its database as it is. Then the stored
blocks, as a chain of headers: every level from 0 to the head is
there, stored under its own level and its own hash, and
from level 1 on it is a final block of its schema, whose two roots are
those of the transactions stored with it, and names the
stored block of the level before as its parent. A database that
holds blocks and no state is refused. So is a database that lacks one
of its three notes: it has lost that note, and the node does not take
it for a database that an older node wrote. A note or a snapshot that
cannot be read is refused as well: a text that is not JSON, a value of
another type, a snapshot that is not a state of its schema. Each row is
measured before it is decoded, as a frame is, so a row nested without
end is refused too: a note, a stored block and a snapshot nest 64 deep
at most. Then the snapshot: the level it
is taken for is not above the head of the stored chain, and the
snapshot has the state root of the header of the block of that level.
A node that was stopped cleanly wrote its snapshot at its
head and has nothing to replay: its head is read against the clock, and
the signature of its header and those of its certificate are verified
with the keys the snapshot holds.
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
valid, the signatures of the head of a node stopped cleanly excepted.
These checks hold a database that was damaged, or restored in
part. They do not hold a data directory that was rewritten whole. The
notes are in that directory: a genesis, its state and its notes that were
rewritten together are a directory of another chain. A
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
`tests/test_consensus_wire.py` pins the certificate of a block and the
exchange between nodes: the quorum of a lone validator, a forged
signature and a signer that is no validator refused, three validators
that reach a certificate, two of three equal weights that do not, the
relay of votes and the catch-up over localhost sockets, and a snapshot
with its replay that give the same state.
`tests/test_peer_frames.py`, `tests/test_peer_costs.py` and
`tests/test_sync_reply_bytes.py` pin what a frame is refused for, what a
costly peer is left for, and what an answer holds;
`tests/test_a_node_that_catches_up_keeps_its_peers.py`, what a node and
the peers that serve it do while it catches up;
`tests/test_waiting_room.py` and
`tests/test_a_first_proposal_dated_behind_the_clock.py`, what a node does
around the moment of a block; and
`tests/test_rotation_of_a_running_validator.py`, a validator that changes
its key.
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

These rules hold in every client.

**Certificates are bound to the proposed block.** A vote is stored with
its block hash, two at most per validator and (kind, level, round). A
quorum is weighed only over votes whose hash equals the round's proposed
block, one of each validator, and that sign its valid round when they are
pre-endorsements; the certificate contains only those votes, and it is
stored only after
`QuorumCertificate.verify` succeeds on the state before the block. Until a
valid certificate exists, every new vote or the late arrival of the
proposal re-evaluates the round. A vote for another block can therefore
neither poison a certificate nor freeze a round.

**Equivocation is visible and punishable.** A second, conflicting vote
of a validator reaches the engine and is relayed, once: every node then
holds the two votes, and each counts for its own block. Further votes of
that validator for the same kind, level and round are dropped, but the one
for the proposal when neither of the two is. Two pre-endorsements of one
block under two valid rounds are kept in the same way, and are no
equivocation. The engine turns the first pair for two blocks into
`SlashingEvidence` once per offence; the validator's node files a
`slash_consensus_equivocation` transaction carrying both signed votes,
once the next block would take it. A report that fails is paid all the same:
before it files one, the node asks the rule of the block what it would do of
it on the state of its head, after its own reports that wait
(`reported_next`, in `kern/transition.py`). What can still hold later waits in the
engine, within a bound for each validator: for want of a place among
the slashes that wait, or, while the block of its level is not final,
because a slash would take nothing or the two votes do not count yet. The
rest is forgotten.
Its operation slashes when both votes are of one validator, of one kind,
of one level and of one round, for two blocks, are signed with the key
that validator had at their level, are not from a future level nor older
than the time an offence can be reported, and the offence was not slashed
before (sections 9.5 and 9.17 of [api-stability.md](api-stability.md)).
It takes 30 parts in 100 of the stake of the offender, a tenth of which
goes to the reporter and the rest is burned, and 30 parts in 100 of what
was delegated to it at that level, burned. It takes them, and the
consensus weight of the offender drops, at the first multiple of
`weight_period_blocks` that comes `backup_key_delay_blocks` levels after
the report, or more.

**One validator set.** The validators of a level and their weights are
`consensus_set`, a table of the state: the effective stake of each,
written at genesis, and taken again in every block whose level is a
multiple of `weight_period_blocks`: a delegation, its end and a slash move
it there and nowhere else. BFT vote weights, quorum verification and block validation
all read it from the parent state. Proposer selection reads `draw_weights`
from the same state, the weights the epoch opened with. So every node uses
the same set for the same height.


## Phase E: lock, valid round, signed proposals

These rules close the fork described in
[consensus-locking.md](consensus-locking.md) section 1. They hold in every
client.

**Block identity.** The header field `payload_round` is the round at which
the block was first proposed; the header proposer is the proposer of that
round, and the chain checks it. A block proposed again in a later round
keeps its hash. The round of the certificate that finalized it is in the
certificate. Two honest nodes may store certificates of two rounds for the
same block.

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
   saw itself). If it endorsed another block at an earlier round of the
   level, it does so only when that `valid_round` is above that round too,
   be it locked on X since. Its pre-endorsement signs the `valid_round` of
   the proposal, and counts for that proposal alone.
3. On a pre-endorsement certificate for X in the current round, with the
   proposal for X seen, it endorses X and locks on (round, X). Once per
   round.
4. The proposer of a round proposes again the block of its valid round,
   or else the block of its lock: the first that it holds with its
   certificate, of a round below that one. Otherwise it proposes a new
   payload.
5. An endorsement certificate for X at any round finalizes X.

**Signing journal.** Before any signature (PROPOSE, PREENDORSE,
ENDORSE), the node appends a record to
`<data-dir>/signing_journal.jsonl` and syncs it to disk. A record holds
the format version `v` (3), `network_id`, `kind`, `level`, `round`,
`block_hash`, `signed_valid_round` (the valid_round a PROPOSE or a
PREENDORSE signs, -1 for a new block and for an ENDORSE), the lock and valid state after the step, and `valid_qc`, the
pre-endorsement certificate of the valid round when the engine holds it. Before the first signature over a block, the block
itself is appended to `<data-dir>/signing_journal.blocks.jsonl` and
synced, so that a lock never names a block the node could lose. At start,
the node restores the lock and the valid round, each with its certificate
(that of the lock is in the record of the endorsement that took it; both are
checked against the validators of the level before use), every endorsement of the level (rule 2), the round of the level in progress
and the kept blocks of that level (validated again). A validator that
is locked on its own block and holds the quorum alone proposes that block
again with its proof, and finalizes it. It refuses to sign any (kind,
level, round) already recorded for another block or, for PROPOSE and
PREENDORSE, with another valid_round. A journal that
cannot be read, is in another format, is for another network, or holds a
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
in a line of its own, `{"v", "network_id", "kind": "signs_from",
"level"}`, synced like a record: the validator does not sign below it.
It counts when it is above the head of the node, and it only raises what
the journal says. Compaction keeps the line. A node cannot tell, without
its journal, a database that is where it was from one that went back, and
above a database that went back lie levels its validator had signed at. A
validator that joins a chain past genesis has no journal either, and is
told in the same way.

That holds at genesis as well. A new database does not say that a key is
new: a data directory made again from genesis, for a key that has signed,
could build another block at level 1. The validators of a new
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
that level, those of the state after the block below it: the block of a
boundary, a multiple of `weight_period_blocks`, changes them, and the
level after it is weighed with the new ones.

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

**Limits.** No nil votes: a round that cannot gather a certificate
ends by timeout, which costs time, not safety. Proposal equivocation is
detected and kept, not slashed. A proposer that restarts after signing a
PROPOSE but without the block body cannot propose again in that round
(the journal refuses a second block); the next round's proposer takes
over.

