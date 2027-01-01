# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""The objects of an emergency as executable text, for the vectors of the profile.

Not a test file and not the node. docs/api-stability.md, sections 9.24 to
9.33, gives the objects an emergency signs and carries, and the note of
the profile the keys, the contexts and the text forms they use. This file
builds, from those tables and without kern.emergency, the member
`emergency` of tests/vectors/kern/profile.json, which
tests/profile_reference.py writes:

- the text forms of the keys and signatures of an emergency;
- signatures of a backup key, of an emergency key of scheme 2 and of an
  emergency key of scheme 3, in the contexts of an emergency;
- signatures drawn from a fixed seed, valid and changed by one byte;
- the objects of a small network of four validators: declarations, a
  withdrawal, a pair, messages of the instance, a first emergency block,
  its certificate, an evidence, with what each signs, the roots, the hash
  and the short fingerprint of the block;
- the header, a proposal, a vote and the certificate of a block of an
  emergency after the first, and the hash of that block; two votes of
  such a block and their evidence; transactions that a key of an
  emergency signs, with their witness leaves and the root of those;
- forms that are refused, and objects judged on a state, each with the
  rule a node names and where: each case is made by changing one thing of
  an accepted object, and says which rule that change breaks.

It is written with the standard library, the functions of
tests/profile_reference.py and, for FIPS 205, the module kern/slhdsa.py:
every signature here is made in the deterministic variant of the
standard, so that the file is rebuilt to the byte. kern.emergency and the
Go program must reach every value and every verdict it holds.
"""

from __future__ import annotations

import base64
import copy
import hashlib

import profile_reference as ref

NETWORK = bytes(range(0xA0, 0xC0))
OTHER = bytes(range(0xC0, 0xE0))
SEED = bytes(range(32))                                  # the seed of the first derivation of the profile
HASH_SIGNATURE_BYTES = {2: 16_224, 3: 35_664}
PURPOSES = {"declaration": "kern.emergency", "withdrawal": "kern.withdraw", "propose": "kern.propose",
            "preendorse": "kern.preendorse", "endorse": "kern.endorse", "header": "kern.header"}
MESSAGE = b'{"kind":"example","text":"a statement of an emergency"}'
P_LEVEL = 20
TOP = 2**63 - 1                                          # the highest level there is
MIN_BLOCK_SECONDS = 1
WINDOW = 12                                              # how long a fault can be shown, once the network has left
# The rules of the exit that a vote for it names: their number, and the root of a tree without a leaf, until the texts
# it is the root of are fixed (section 9.37).
EXIT_RULES = 1
EXIT_FINGERPRINT = ref.merkle_root(NETWORK, []).hex()
BACKUP_KEY_DELAY_BLOCKS = 4                              # a wait that a rotation can end around P


# ---------------------------------------------------------------------------
# Keys, texts and signatures of FIPS 205
# ---------------------------------------------------------------------------

def text(prefix: str, data: bytes) -> str:
    """The text form: the prefix and the bytes in base64url. 48, 16,224
    and 35,664 bytes are multiples of three: nothing to leave out."""
    assert len(data) % 3 == 0
    return prefix + base64.urlsafe_b64encode(data).decode("ascii")


_KEYS: dict[tuple[bytes, int], tuple[str, bytes, bytes]] = {}


def key_pair(seed: bytes, scheme: int) -> tuple[str, bytes, bytes]:
    """The parameter set, the secret key and the public key of the key of
    FIPS 205 that a seed gives on the network under a scheme number: 1
    for the backup key, 2 and 3 for the keys of an emergency."""
    from kern import slhdsa

    if (seed, scheme) not in _KEYS:
        if scheme == 1:
            name, components = ref.BACKUP_PARAMETER_SET, ref.BACKUP_COMPONENTS
        else:
            name, components = ref.EMERGENCY[scheme]
        _KEYS[seed, scheme] = (name, *slhdsa.keygen(name, *(ref.derive(seed, NETWORK, c, scheme)
                                                            for c in components)))
    return _KEYS[seed, scheme]


def public_key(seed: bytes, scheme: int) -> bytes:
    return key_pair(seed, scheme)[2]


def pure(message: bytes, context: bytes) -> bytes:
    """What the internal functions of FIPS 205 sign in the pure mode."""
    return b"\x00" + bytes([len(context)]) + context + message


def sign_with_context(seed: bytes, scheme: int, message: bytes, context: bytes) -> bytes:
    from kern import slhdsa

    name, secret, _ = key_pair(seed, scheme)
    return slhdsa.sign_internal(name, pure(message, context), secret, None)


def sign(seed: bytes, scheme: int, message: bytes, purpose: str) -> bytes:
    """The signature, in the deterministic variant, of the key of a seed
    under a scheme, in the context of a purpose on the network."""
    return sign_with_context(seed, scheme, message, ref.signing_context(purpose, NETWORK))


# ---------------------------------------------------------------------------
# The network of the objects: four validators, each with a backup seed of its own
# ---------------------------------------------------------------------------

def hybrid_seed(number: int) -> bytes:
    return hashlib.sha256(b"kern tests: the seed of validator %d" % number).digest()


def backup_seed(number: int) -> bytes:
    """The backup seed of a validator: not the seed of its hybrid key."""
    return hashlib.sha256(b"kern tests: the backup seed of validator %d" % number).digest()


def digest(tag: str) -> str:
    return hashlib.sha3_384(tag.encode()).hexdigest()


def anchor(level: int = P_LEVEL, round_: int = 0, tag: str = "a") -> dict:
    return {"level": level, "round": round_, "block_hash": digest(f"kern tests: block {tag} of level {level}")}


def without(value: dict, *names: str) -> dict:
    return {name: item for name, item in value.items() if name not in names}


def block_hash(header: dict) -> str:
    """The hash of a block, of either form of header: its fields without
    the signature, as canonical JSON, under `kern.block`."""
    return ref.H("kern.block", NETWORK, ref.canonical_json(without(header, "signature"))).hex()


def root(objects: list) -> str:
    """A root of section 4.4 over the canonical JSON of each object."""
    return ref.merkle_root(NETWORK, [ref.canonical_json(item) for item in objects]).hex()


def fingerprint(header: dict) -> str:
    """The first 20 bytes of the hash, in base32, lower case, eight groups of four."""
    written = base64.b32encode(bytes.fromhex(block_hash(header))[:20]).decode("ascii").lower()
    return " ".join(written[i:i + 4] for i in range(0, 32, 4))


WITNESS_FIELDS = ("signature", "public_key", "backup_key", "second_signature", "backup_signature")


def witness_leaf(tx: dict) -> str:
    """The witness leaf of a transaction of an emergency: its identifier,
    one byte of flags, the two keys of its sender when it carries them,
    and its signature of FIPS 205. Bit 0 says that the keys are carried,
    bit 1 that a second signature follows the first, bit 2 that they are
    of SLH-DSA-SHAKE-192s, bit 3 of SLH-DSA-SHAKE-192f, bit 4 that the
    signature of a new backup key, of SLH-DSA-SHAKE-192s, comes last, and
    bit 5 that the public key carried is one of FIPS 205."""
    identifier = ref.H("kern.tx", NETWORK, ref.canonical_json(without(tx, *WITNESS_FIELDS)))
    prefix = tx["signature"][:6]
    flags = {"ksig2.": 4, "ksig3.": 8}[prefix]
    carried = b""
    if "public_key" in tx:
        flags |= {"kpk1.": 1, "kpk2.": 33}[tx["public_key"][:5]]
        carried = (base64.urlsafe_b64decode(tx["public_key"][5:] + "=" * (-len(tx["public_key"][5:]) % 4))
                   + base64.urlsafe_b64decode(tx["backup_key"][5:]))
    signatures = [tx["signature"]]
    if "second_signature" in tx:                             # of the new key of a rotation, of the same scheme
        flags |= 2
        signatures.append(tx["second_signature"])
    raw = [base64.urlsafe_b64decode(signature[6:]) for signature in signatures if signature[:6] == prefix]
    assert [len(one) for one in raw] == [{"ksig2.": 16_224, "ksig3.": 35_664}[prefix]] * len(signatures)
    if "backup_signature" in tx:
        flags |= 16
        raw.append(base64.urlsafe_b64decode(tx["backup_signature"][6:]))
    return ref.H("kern.witness", NETWORK, identifier + bytes([flags]) + carried + b"".join(raw)).hex()


class World:
    """The validators of the network, their keys and their addresses."""

    def __init__(self) -> None:
        self.hybrid = [ref._composite_keys(hybrid_seed(n), NETWORK)[2] for n in range(4)]
        self.backup = [public_key(backup_seed(n), 1) for n in range(4)]
        self.address = [ref.account_address(NETWORK, self.hybrid[n], self.backup[n]) for n in range(4)]

    def state(self) -> dict:
        """What the rules of a state read of the state after P: its level,
        its validators in the order of the genesis, their entries in the
        key registry, three of its constants, the history of its regimes and
        the status of its schemes."""
        return {
            "level": P_LEVEL,
            "validators": [{"address": self.address[n], "stake": 1_000_000} for n in range(4)],
            "keys": {self.address[n]: [{"from": 0, "public_key": ref.key_text(self.hybrid[n]),
                                        "backup_key": ref.backup_key_text(self.backup[n])}] for n in range(4)},
            "constants": {"backup_key_delay_blocks": BACKUP_KEY_DELAY_BLOCKS, "min_block_seconds": MIN_BLOCK_SECONDS,
                          "report_window_blocks": WINDOW},
            "regimes": [{"regime": "normal", "level": 0, "crisis": 0}],
            "schemes": [{"scheme": 1, "status": "active"}, {"scheme": 2, "status": "emergency_only"},
                        {"scheme": 3, "status": "emergency_only"}],
        }

    def number(self, address: str) -> int:
        return self.address.index(address)

    def declaration(self, number: int, sequence: int = 0, tag: str = "a", seed: int | None = None,
                    named: int | None = None) -> dict:
        """The declaration of a validator, by the backup seed `seed`, its
        own by default: the emergency key it names, that of this seed or of
        the seed `named`, and its signature."""
        seed = number if seed is None else seed
        unsigned = {"kind": "declaration", "validator": self.address[number], "crisis": 1, "sequence": sequence,
                    "anchor": anchor(tag=tag),
                    "emergency_key": text("kpk3.", public_key(backup_seed(seed if named is None else named), 3))}
        signature = sign(backup_seed(seed), 1, ref.canonical_json(unsigned), PURPOSES["declaration"])
        return {**unsigned, "signature": text("ksig2.", signature)}

    def message(self, kind: str, number: int, round_: int, block: str, signer: int | None = None,
                **more: object) -> dict:
        unsigned = {"kind": kind, "crisis": 1, "round": round_, "block_hash": block,
                    "validator": self.address[number], **more}
        signer = number if signer is None else signer
        signature = sign(backup_seed(signer), 3, ref.canonical_json(unsigned), PURPOSES[kind])
        return {**unsigned, "signature": text("ksig3.", signature)}

    def exit_vote(self, number: int, signer: int | None = None, purpose: str = "kern.exit", **fields: object) -> dict:
        """The vote of a validator for the exit from the emergency (section
        9.37), signed by its emergency key of scheme 3, or by that of the
        validator `signer`."""
        unsigned = {"kind": "exit_vote", "validator": self.address[number], "crisis": 1, "exit_rules": EXIT_RULES,
                    "fingerprint": EXIT_FINGERPRINT, **fields}
        signature = sign(backup_seed(number if signer is None else signer), 3, ref.canonical_json(unsigned), purpose)
        return {**unsigned, "signature": text("ksig3.", signature)}

    def exit_declaration(self, number: int, named: int | None = None, signer: int | None = None,
                         purpose: str = "kern.emergency") -> dict:
        """The declaration of a validator after the exit (section 9.38): it
        names the emergency key of its backup seed, or of the seed `named`,
        and its backup key signs it, or that of the validator `signer`."""
        unsigned = {"kind": "late_declaration", "validator": self.address[number],
                    "emergency_key": text("kpk3.", public_key(backup_seed(number if named is None else named), 3))}
        signature = sign(backup_seed(number if signer is None else signer), 1, ref.canonical_json(unsigned), purpose)
        return {**unsigned, "signature": text("ksig2.", signature)}

    def parent(self) -> dict:
        """The header of P, the ten fields its hash covers."""
        return self.header_body(P_LEVEL, "parent")

    def header_body(self, level: int, tag: str) -> dict:
        return {"version": 1, "level": level, "payload_round": 0, "timestamp": 1_794_000_000 + 5 * level,
                "parent_hash": digest(f"kern tests: {tag} {level - 1}"),
                "state_root": digest(f"kern tests: the state of {tag} {level}"),
                "txs_root": digest("kern tests: no transaction"), "witness_root": digest("kern tests: no witness"),
                "draw_salt": "5a" * 16, "proposer": self.address[level % 4]}

    def first_header(self, declarations: list, headers: list, round_: int, signer: int | None = None,
                     **fields: object) -> dict:
        state = self.state()
        proposer = state["validators"][(1 - 1 + round_) % 4]["address"]
        header = {
            "version": 1, "profile": 8, "network_id": NETWORK.hex(), "crisis": 1,
            "previous_checkpoint": CHECKPOINT, "level": P_LEVEL + 1, "payload_round": round_,
            "timestamp": self.parent()["timestamp"] + MIN_BLOCK_SECONDS, "parent_hash": block_hash(self.parent()),
            "state_root": digest("kern tests: the state the departure gives"),
            "declarations_root": root(declarations), "headers_root": root(headers),
            "weights": {"levels": [P_LEVEL], "root": digest("kern tests: the weight sets")}, "proposer": proposer,
            **fields,
        }
        signer = self.number(proposer) if signer is None else signer
        signature = sign(backup_seed(signer), 3, ref.canonical_json(header), PURPOSES["header"])
        return {**header, "signature": text("ksig3.", signature)}

    def block_message(self, kind: str, number: int, level: int, round_: int, block: str, **more: object) -> dict:
        """A message of a block of an emergency after the first: the
        members of a message of section 9.6, signed by the emergency key of
        scheme 3 of validator `number` in the context of its kind."""
        unsigned = {"kind": kind, "level": level, "round": round_, "block_hash": block,
                    "validator": self.address[number], **more}
        signature = sign(backup_seed(number), 3, ref.canonical_json(unsigned), PURPOSES[kind])
        return {**unsigned, "signature": text("ksig3.", signature)}

    def block_header(self, level: int, parent_hash: str, proposer: int, **fields: object) -> dict:
        """The header of a block of an emergency after the first: the
        members of a header of section 9.7, signed by the emergency key of
        scheme 3 of its proposer in `kern.header`."""
        header = {**self.header_body(level, "later"), "parent_hash": parent_hash, "proposer": self.address[proposer],
                  **fields}
        signature = sign(backup_seed(proposer), 3, ref.canonical_json(header), PURPOSES["header"])
        return {**header, "signature": text("ksig3.", signature)}


CHECKPOINT = "0" * 96                                    # no checkpoint before the first crisis (section 9.31)


def record(**members: object) -> dict:
    """What the state after P retains of the emergency: the first crisis,
    with the members given."""
    value = {"crisis": 1, "checkpoint": CHECKPOINT, "declarations": {}, "withdrawals": {}, "backup_keys": {},
             "silenced": [], "punished": [], "exit_votes": {}}
    assert set(members) <= {*value, "exit_level"}
    return {**value, **members}


def line(level: int, backup_key: str, role: str) -> dict:
    """A line of the table of backup keys of a record."""
    return {"level": level, "backup_key": backup_key, "role": role}


def table(members: dict) -> dict:
    """The table of backup keys that the declarations and the withdrawals
    of a record write (section 9.31): one line for each key that signed,
    at the level of the block that took what it signed first, and one for
    each key that a withdrawal names."""
    lines: dict[str, list] = {}
    for holder, entries in members.get("declarations", {}).items():
        lines.setdefault(holder, []).extend(line(entry["level"], entry["backup_key"], "signed") for entry in entries)
    for holder, entries in members.get("withdrawals", {}).items():
        kept = lines.setdefault(holder, [])
        for entry in entries:
            if entry["backup_key"] not in [one["backup_key"] for one in kept if one["role"] == "signed"]:
                kept.append(line(entry["level"], entry["backup_key"], "signed"))
            kept.append(line(entry["level"], entry["new_backup_key"], "named"))
    return {holder: sorted(kept, key=lambda one: (one["level"], one["role"] == "named"))
            for holder, kept in lines.items()}


# ---------------------------------------------------------------------------
# The vectors
# ---------------------------------------------------------------------------

def _text_forms() -> dict:
    """One text per value, for the four forms of an emergency: two keys
    and one signature of each kind are written, and spellings of the first
    of each kind are refused."""
    kinds = {"account_emergency_key": ("kpk2.", 48, 2), "validator_emergency_key": ("kpk3.", 48, 2),
             "account_signature": ("ksig2.", HASH_SIGNATURE_BYTES[2], 1),
             "validator_signature": ("ksig3.", HASH_SIGNATURE_BYTES[3], 1)}
    others = {"kpk2.": "kpk3.", "kpk3.": "kpk2.", "ksig2.": "ksig3.", "ksig3.": "ksig2."}
    hybrid = {"kpk2.": "kpk1.", "kpk3.": "kpk1.", "ksig2.": "ksig1.", "ksig3.": "ksig1."}
    accepted, refused = [], []
    for kind, (prefix, size, count) in kinds.items():
        for factor, offset in ((7, 3), (11, 5))[:count]:
            accepted.append({"kind": kind, "factor": factor, "offset": offset, "bytes": size,
                             "text": text(prefix, ref.pattern(factor, offset, size))})
        written = accepted[-count]["text"]
        body = written[len(prefix):]
        cases = [("the prefix of the other scheme", others[prefix] + body), ("one character short", written[:-1])]
        if size == 48:                                  # the short texts: every other spelling as well
            cases += [("padding added", written + "=="), ("a space at the end", written + " "),
                      ("a space in place of a character", prefix + body[:30] + " " + body[31:]),
                      ("one character long", written + "A"),
                      ("the alphabet of standard base64", prefix + body.replace("-", "+").replace("_", "/")),
                      ("the prefix of scheme 1", hybrid[prefix] + body), ("the prefix of a backup key", "kbk1." + body),
                      ("the text of three bytes less", text(prefix, ref.pattern(7, 3, size - 3))),
                      ("the prefix alone", prefix), ("an empty text", "")]
        for why, spelling in cases:
            assert spelling != written
            refused.append({"kind": kind, "why": why, "text": spelling})
    return {"accepted": accepted, "refused": refused}


def _signatures() -> list[dict]:
    """Signatures over MESSAGE by the keys of the seed of the first
    derivation, in the purposes that the objects do not sign in: the
    backup key in `kern.rescue`, the key of scheme 2 in `kern.tx`, the key
    of scheme 3 in `kern.tx` and `kern.batch`. The objects sign in the
    others."""
    return [
        {"key": "backup", "public_key": ref.backup_key_text(public_key(SEED, 1)), "purpose": "kern.rescue",
         "signature": text("ksig2.", sign(SEED, 1, MESSAGE, "kern.rescue"))},
        {"key": "account", "public_key": text("kpk2.", public_key(SEED, 2)), "purpose": "kern.tx",
         "signature": text("ksig2.", sign(SEED, 2, MESSAGE, "kern.tx"))},
    ] + [{"key": "validator", "public_key": text("kpk3.", public_key(SEED, 3)), "purpose": purpose,
          "signature": text("ksig3.", sign(SEED, 3, MESSAGE, purpose))} for purpose in ("kern.tx", "kern.batch")]


def _drawn(counter: int, size: int) -> bytes:
    return hashlib.shake_256(b"kern tests: drawn %d" % counter).digest(size)


def _random() -> dict:
    """Signatures of the key of scheme 3 of the seed of the first
    derivation, over messages and contexts drawn from a fixed seed, and
    the changes of one byte that each must be refused with."""
    signatures, changed = [], []
    for i in range(4):
        message = _drawn(2 * i, 1 + i * 37 % 200)
        context = _drawn(2 * i + 1, 1 + i * 23 % 64)
        signatures.append({"message": message.hex(), "context": context.hex(),
                           "signature": text("ksig3.", sign_with_context(SEED, 3, message, context))})
        for what, at in (("randomizer", i), ("fors", 24 + 97 * (i + 1)), ("hypertree", HASH_SIGNATURE_BYTES[3] - 1 - i),
                         ("message", 0), ("context", 0), ("key", 0)):
            changed.append({"of": i, "what": what, "byte": at})
    # A context of 256 bytes, one more than FIPS 205 allows: the signature is made over that context followed by
    # the message, with no context, which is what the pure mode would sign were the length of a context not bound.
    long = _drawn(9, 256)
    long_context = {"context": long.hex(), "message": MESSAGE.hex(),
                    "signature": text("ksig3.", sign_with_context(SEED, 3, long + MESSAGE, b""))}
    return {"public_key": text("kpk3.", public_key(SEED, 3)), "other_key": text("kpk3.", public_key(SEED, 2)),
            "signatures": signatures, "changed": changed, "long_context": long_context}


def resolve(value: object, objects: dict) -> object:
    """A value of the vectors with each text "@name" replaced by the object
    of that name, itself resolved."""
    if isinstance(value, str) and value.startswith("@"):
        return resolve(objects[value[1:]]["object"], objects)
    if isinstance(value, list):
        return [resolve(item, objects) for item in value]
    if isinstance(value, dict):
        return {name: resolve(item, objects) for name, item in value.items()}
    return value


def build() -> dict:
    """The member `emergency` of the vectors of the profile."""
    world = World()
    state, parent = world.state(), world.parent()
    a = world.address
    declarations = {n: world.declaration(n) for n in range(3)}
    twin = world.declaration(0, tag="b")
    d = sorted(range(3), key=lambda n: a[n])                     # D, in the order of the addresses
    copied, copier = (n for n in d if n != 1)                    # validator 1 proposes the first block
    new_backup_key = ref.backup_key_text(public_key(backup_seed(9), 1))
    unsigned = {"kind": "withdrawal", "validator": a[1], "crisis": 1, "sequence": 0, "new_backup_key": new_backup_key}
    withdrawal = {**unsigned, "declaration": "@declaration 1",
                  "signature": text("ksig3.", sign(backup_seed(1), 3, ref.canonical_json(unsigned),
                                                   PURPOSES["withdrawal"]))}
    # The withdrawal of validator 2, which names the backup key of seed 7.
    of_2 = {**unsigned, "validator": a[2], "new_backup_key": ref.backup_key_text(public_key(backup_seed(7), 1))}
    withdrawal_2 = {**of_2, "declaration": "@declaration 2",
                    "signature": text("ksig3.", sign(backup_seed(2), 3, ref.canonical_json(of_2),
                                                     PURPOSES["withdrawal"]))}
    in_order = sorted([("declaration 0", declarations[0]), ("second declaration 0", twin)],
                      key=lambda named: ref.canonical_json(without(named[1], "signature")))
    pair = {"kind": "declaration_pair", "backup_key": ref.backup_key_text(world.backup[0]),
            "first": "@" + in_order[0][0], "second": "@" + in_order[1][0]}
    # The first emergency block of round 1, which validator 1 proposes, its certificate, and messages for it.
    headers = sorted([world.header_body(P_LEVEL + 1, "h"), world.header_body(P_LEVEL + 1, "k"),
                      world.header_body(P_LEVEL + 2, "h")], key=lambda body: (body["level"], block_hash(body)))
    signed_d = [declarations[n] for n in d]
    header = world.first_header(signed_d, headers, 1)
    # Validator 1 after the withdrawal: the declaration of sequence 1, by the new backup key, of seed 9.
    renewed = world.declaration(1, sequence=1, seed=9)
    renewed_d = [renewed if n == 1 else declarations[n] for n in d]
    # Validator 0 after a withdrawal at level 12 that names the backup key of seed 8: its second emergency key.
    second_key = ref.backup_key_text(public_key(backup_seed(8), 1))
    second_of_0 = world.declaration(0, sequence=1, seed=8)

    def withdrawn(number: int, sequence: int, signer: int, new: int) -> dict:
        """The withdrawal of a declaration that the backup seed `signer`
        signed: it names the backup key of the seed `new`. Its declaration
        is left to be joined."""
        body = {"kind": "withdrawal", "validator": a[number], "crisis": 1, "sequence": sequence,
                "new_backup_key": ref.backup_key_text(public_key(backup_seed(new), 1))}
        return {**body, "signature": text("ksig3.", sign(backup_seed(signer), 3, ref.canonical_json(body),
                                                         PURPOSES["withdrawal"]))}

    # The entries of D that join a withdrawal: validator 1, whose first withdrawal no block has included, or whose
    # second one, of the declaration by the key of seed 9, names the key of seed 7.
    second_withdrawal = {**withdrawn(1, 1, 9, 7), "declaration": "@renewed declaration 1"}
    third = world.declaration(1, sequence=2, seed=7)
    joined_d = [{**renewed, "withdrawal": {**withdrawal, "declaration": declarations[1]}} if n == 1
                else declarations[n] for n in d]
    hashed = block_hash(header)
    votes = [world.message("endorse", n, 1, hashed) for n in range(3)]
    certificate = {"kind": "endorse", "crisis": 1, "round": 1, "block_hash": hashed,
                   "signatures": {vote["validator"]: vote["signature"] for vote in votes}}
    # The block of level P + 2, on the first block, which validator 2 proposes, and its messages.
    later = world.block_header(P_LEVEL + 2, hashed, 2)
    later_hash = block_hash(later)
    later_votes = [world.block_message("endorse", n, P_LEVEL + 2, 0, later_hash) for n in range(3)]
    later_certificate = {"kind": "endorse", "level": P_LEVEL + 2, "round": 0, "block_hash": later_hash,
                         "signatures": {vote["validator"]: vote["signature"] for vote in later_votes}}
    # The pre endorsements of these two blocks proposed again, a round later: they sign the valid round of the proposal.
    again = {"kind": "preendorse", "crisis": 1, "round": 2, "block_hash": hashed, "valid_round": 1}
    locking = [world.message("preendorse", n, 2, hashed, valid_round=1) for n in range(3)]
    lock = {**again, "signatures": {vote["validator"]: vote["signature"] for vote in locking}}
    later_again = {"kind": "preendorse", "level": P_LEVEL + 2, "round": 1, "block_hash": later_hash, "valid_round": 0}
    later_locking = [world.block_message("preendorse", n, P_LEVEL + 2, 1, later_hash, valid_round=0) for n in range(3)]
    later_lock = {**later_again, "signatures": {vote["validator"]: vote["signature"] for vote in later_locking}}
    # Transactions of an emergency: a transfer of validator 0 signed by its key of scheme 3, a transfer of the
    # account of the seed of the first derivation signed by its key of scheme 2, and the same carrying its keys.
    account_keys = (ref._composite_keys(SEED, NETWORK)[2], public_key(SEED, 1))
    account = ref.account_address(NETWORK, *account_keys)
    by_a_validator = {"kind": "transfer", "sender": a[0], "nonce": 4, "fee": 0, "gas_limit": 0,
                      "chain_id": "kern-devnet", "recipient": a[3], "amount": 5}
    by_a_validator["signature"] = text("ksig3.", sign(backup_seed(0), 3, ref.canonical_json(by_a_validator),
                                                      "kern.tx"))
    by_an_account = {**by_a_validator, "sender": account, "nonce": 0}
    del by_an_account["signature"]
    by_an_account["signature"] = text("ksig2.", sign(SEED, 2, ref.canonical_json(by_an_account), "kern.tx"))
    carrying = {**by_an_account, "public_key": ref.key_text(account_keys[0]),
                "backup_key": ref.backup_key_text(account_keys[1])}
    witnessed = [("a transfer of a validator, signed by its emergency key of scheme 3: flags 8", by_a_validator,
                  declarations[0]["emergency_key"]),
                 ("a transfer of an account, signed by its emergency key of scheme 2: flags 4", by_an_account,
                  text("kpk2.", public_key(SEED, 2))),
                 ("the same, carrying the two keys of its sender: flags 5", carrying,
                  text("kpk2.", public_key(SEED, 2)))]
    # A rotation of validator 0 to the emergency key of seed 9, which signs it too, and the rescue of the account by
    # its backup key, which names the emergency key of scheme 2 of the same seed.
    turned = {**without(by_a_validator, "signature", "recipient", "amount"), "kind": "rotate_key", "params": {
        "new_public_key": text("kpk3.", public_key(backup_seed(9), 3)), "new_backup_key": new_backup_key}}
    turned = {**turned, "signature": text("ksig3.", sign(backup_seed(0), 3, ref.canonical_json(turned), "kern.tx")),
              "second_signature": text("ksig3.", sign(backup_seed(9), 3, ref.canonical_json(turned), "kern.rotate")),
              "backup_signature": text("ksig2.", sign(backup_seed(9), 1, ref.canonical_json(turned), "kern.possess"))}
    # The first transaction of an address whose first pair is of scheme 2, that of the seed 6.
    opening = {**without(by_a_validator, "signature"), "nonce": 0, "sender": ref.account_address(
        NETWORK, public_key(backup_seed(6), 2), public_key(backup_seed(6), 1), 2)}
    opening = {**opening, "signature": text("ksig2.", sign(backup_seed(6), 2, ref.canonical_json(opening), "kern.tx")),
               "public_key": text("kpk2.", public_key(backup_seed(6), 2)),
               "backup_key": ref.backup_key_text(public_key(backup_seed(6), 1))}
    rescue = {"kind": "rescue_key", "sender": account, "nonce": 0, "fee": 0, "gas_limit": 0,
              "chain_id": "kern-devnet", "params": {"emergency_key": text("kpk2.", public_key(SEED, 2))}}
    rescue["signature"] = text("ksig2.", sign(SEED, 1, ref.canonical_json(rescue), "kern.rescue"))
    witnessed += [("a rotation of a validator between two emergency keys of scheme 3, which both sign, as its new "
                   "backup key does: flags 26", turned, declarations[0]["emergency_key"]),
                  ("the rescue of an account, signed by its backup key: flags 4", rescue,
                   ref.backup_key_text(account_keys[1])),
                  ("the first transaction of an address whose first pair is of scheme 2: flags 37", opening,
                   opening["public_key"])]
    # A block of the level after, on that later block, with these transactions and an evidence.
    carried = [by_a_validator, by_an_account, rescue]
    x_later, y_later = sorted((digest("kern tests: later candidate x"), digest("kern tests: later candidate y")))
    x, y = sorted((digest("kern tests: candidate x"), digest("kern tests: candidate y")))
    entries = [
        ("declaration 0", "declaration", declarations[0], "kern.emergency", ref.backup_key_text(world.backup[0])),
        ("declaration 1", "declaration", declarations[1], "kern.emergency", ref.backup_key_text(world.backup[1])),
        ("declaration 2", "declaration", declarations[2], "kern.emergency", ref.backup_key_text(world.backup[2])),
        ("second declaration 0", "declaration", twin, "kern.emergency", ref.backup_key_text(world.backup[0])),
        ("withdrawal", "withdrawal", withdrawal, "kern.withdraw", declarations[1]["emergency_key"]),
        ("withdrawal of validator 2", "withdrawal", withdrawal_2, "kern.withdraw", declarations[2]["emergency_key"]),
        ("pair", "declaration pair", pair, None, None),
        ("proposal", "instance propose message", world.message("propose", 1, 1, hashed), "kern.propose",
         declarations[1]["emergency_key"]),
        ("pre endorsement", "instance vote", world.message("preendorse", 2, 1, hashed), "kern.preendorse",
         declarations[2]["emergency_key"]),
        ("first block", "first emergency block",
         {"header": header, "declarations": [f"@declaration {n}" for n in d], "headers": headers},
         "kern.header", declarations[1]["emergency_key"]),
        ("certificate", "instance certificate", certificate, None, None),
        ("final first block", "final first emergency block", {"block": "@first block", "certificate": "@certificate"},
         None, None),
        ("vote for x", "instance vote", world.message("endorse", 0, 1, x), "kern.endorse",
         declarations[0]["emergency_key"]),
        ("vote for y", "instance vote", world.message("endorse", 0, 1, y), "kern.endorse",
         declarations[0]["emergency_key"]),
        ("evidence", "emergency evidence", {"kind": "emergency_evidence", "vote_a": "@vote for x",
                                            "vote_b": "@vote for y"}, None, None),
        ("record", "emergency record", record(
            declarations={a[0]: [{"level": 12, "backup_key": ref.backup_key_text(world.backup[0]),
                                  "declaration": "@declaration 0"}]},
            backup_keys={a[0]: [line(12, ref.backup_key_text(world.backup[0]), "signed")]}), None, None),
        # Objects that a case below puts in place of another.
        ("vote of round 2 for y", "instance vote", world.message("endorse", 0, 2, y), "kern.endorse",
         declarations[0]["emergency_key"]),
        ("proposal of round 0", "instance propose message", world.message("propose", 1, 0, hashed), "kern.propose",
         declarations[1]["emergency_key"]),
        ("vote of validator 3", "instance vote", world.message("endorse", 3, 1, hashed), "kern.endorse",
         text("kpk3.", public_key(backup_seed(3), 3))),
        ("vote signed by another key", "instance vote", world.message("endorse", 1, 1, hashed, signer=2), None, None),
        ("header dated with its parent", "first emergency header",
         world.first_header(signed_d, headers, 1, timestamp=parent["timestamp"]), "kern.header",
         declarations[1]["emergency_key"]),
        ("header of round 3", "first emergency header", world.first_header(signed_d, headers, 3, signer=0), None,
         None),
        ("renewed declaration 1", "declaration", renewed, "kern.emergency", new_backup_key),
        ("declaration 0 of sequence 1", "declaration", second_of_0, "kern.emergency", second_key),
        ("declaration 1 of sequence 64", "declaration", world.declaration(1, sequence=64, seed=9), "kern.emergency",
         new_backup_key),
        ("declaration that names the key of another validator", "declaration", world.declaration(copier, named=copied),
         "kern.emergency", ref.backup_key_text(world.backup[copier])),
        ("vote for y by the key of sequence 1", "instance vote", world.message("endorse", 0, 1, y, signer=8),
         "kern.endorse", second_of_0["emergency_key"]),
        ("evidence of two keys", "emergency evidence", {"kind": "emergency_evidence", "vote_a": "@vote for x",
                                                        "vote_b": "@vote for y by the key of sequence 1"}, None, None),
        ("first block with a renewed declaration", "first emergency block",
         {"header": world.first_header(renewed_d, headers, 1, signer=9),
          "declarations": ["@renewed declaration 1" if n == 1 else f"@declaration {n}" for n in d],
          "headers": headers}, "kern.header", renewed["emergency_key"]),
        ("second withdrawal of validator 1", "withdrawal", second_withdrawal, "kern.withdraw",
         renewed["emergency_key"]),
        ("declaration 1 of sequence 2", "declaration", third, "kern.emergency",
         ref.backup_key_text(public_key(backup_seed(7), 1))),
        ("first block with a joined withdrawal", "first emergency block",
         {"header": world.first_header(joined_d, headers, 0),
          "declarations": [{**renewed, "withdrawal": "@withdrawal"} if n == 1 else f"@declaration {n}" for n in d],
          "headers": headers}, "kern.header", declarations[0]["emergency_key"]),
        # A block of an emergency after the first: its header, a proposal, a vote and the certificate.
        ("emergency header", "emergency header", later, "kern.header", declarations[2]["emergency_key"]),
        ("emergency proposal", "emergency propose message",
         world.block_message("propose", 2, P_LEVEL + 2, 0, later_hash), "kern.propose",
         declarations[2]["emergency_key"]),
        ("emergency pre endorsement", "emergency vote", world.block_message("preendorse", 0, P_LEVEL + 2, 0,
                                                                            later_hash), "kern.preendorse",
         declarations[0]["emergency_key"]),
        ("emergency certificate", "emergency certificate", later_certificate, None, None),
        # The votes and the certificates of the two blocks proposed again: each signs a valid round.
        ("pre endorsement of a block proposed again", "instance vote", locking[0], "kern.preendorse",
         declarations[0]["emergency_key"]),
        ("certificate of a block proposed again", "instance certificate", lock, None, None),
        ("emergency pre endorsement of a block proposed again", "emergency vote", later_locking[0], "kern.preendorse",
         declarations[0]["emergency_key"]),
        ("emergency certificate of a block proposed again", "emergency certificate", later_lock, None, None),
        # Two votes of validator 0 for two blocks of one level and one round, and their evidence.
        ("emergency vote for x", "emergency vote", world.block_message("endorse", 0, P_LEVEL + 2, 0, x_later),
         "kern.endorse", declarations[0]["emergency_key"]),
        ("emergency vote for y", "emergency vote", world.block_message("endorse", 0, P_LEVEL + 2, 0, y_later),
         "kern.endorse", declarations[0]["emergency_key"]),
        ("emergency vote of the next level for y", "emergency vote",
         world.block_message("endorse", 0, P_LEVEL + 3, 0, y_later), "kern.endorse", declarations[0]["emergency_key"]),
        ("evidence of two emergency votes", "emergency evidence",
         {"kind": "emergency_evidence", "vote_a": "@emergency vote for x", "vote_b": "@emergency vote for y"}, None,
         None),
        # Transactions that a key of an emergency signs, and a block that carries them.
        ("transfer of a validator", "emergency transaction", by_a_validator, "kern.tx",
         declarations[0]["emergency_key"]),
        ("transfer of an account", "emergency transaction", by_an_account, "kern.tx",
         text("kpk2.", public_key(SEED, 2))),
        ("rotation of a validator", "emergency transaction", turned, "kern.tx", declarations[0]["emergency_key"]),
        ("rescue of an account", "emergency transaction", rescue, "kern.rescue",
         ref.backup_key_text(account_keys[1])),
        ("vote for the exit", "exit vote", world.exit_vote(0), "kern.exit", declarations[0]["emergency_key"]),
    ]
    two_votes = {"kind": "emergency_evidence", **{f"vote_{place}": next(
        value for name, _, value, _, _ in entries if name == f"emergency vote for {block}")
        for place, block in (("a", "x"), ("b", "y"))}}
    entries.append(("emergency block", "emergency block", {
        "header": world.block_header(
            P_LEVEL + 3, later_hash, 1, emergency_root=root([declarations[2], two_votes]),
            txs_root=ref.merkle_root(NETWORK, [ref.H("kern.tx", NETWORK, ref.canonical_json(without(
                tx, *WITNESS_FIELDS))) for tx in carried]).hex(),
            witness_root=ref.merkle_root(NETWORK, [bytes.fromhex(witness_leaf(tx)) for tx in carried]).hex()),
        "transactions": ["@transfer of a validator", "@transfer of an account", "@rescue of an account"],
        "emergency": ["@declaration 2", "@evidence of two emergency votes"]}, None, None))
    # A late declaration with the withdrawal that names its key: the root covers the two.
    entries.append(("emergency block with a joined declaration", "emergency block", {
        "header": world.block_header(
            P_LEVEL + 3, later_hash, 1, emergency_root=root([joined_d[d.index(1)]]),
            txs_root=ref.merkle_root(NETWORK, []).hex(), witness_root=ref.merkle_root(NETWORK, []).hex()),
        "transactions": [], "emergency": [{**renewed, "withdrawal": "@withdrawal"}]}, None, None))
    entries.append(("first transaction of an address of scheme 2", "emergency transaction", opening, "kern.tx",
                    opening["public_key"]))
    # The declaration of validator 3 after the exit, another one by the same backup key, and the pair they make.
    ours, other = world.exit_declaration(3), world.exit_declaration(3, named=7)
    first_late, second_late = sorted(("declaration after the exit", "second declaration after the exit"),
                                     key=lambda name: ref.canonical_json(without(
                                         ours if name == "declaration after the exit" else other, "signature")))
    entries += [("declaration after the exit", "exit declaration", ours, "kern.emergency",
                 ref.backup_key_text(world.backup[3])),
                ("second declaration after the exit", "exit declaration", other, "kern.emergency",
                 ref.backup_key_text(world.backup[3])),
                ("pair of declarations after the exit", "declaration pair", {
                    "kind": "declaration_pair", "backup_key": ref.backup_key_text(world.backup[3]),
                    "first": "@" + first_late, "second": "@" + second_late}, None, None)]
    objects: dict = {}
    for name, schema, value, purpose, key in entries:
        objects[name] = {"schema": schema, "object": value}
    signs = dict.fromkeys(("withdrawal", "withdrawal of validator 2", "second withdrawal of validator 1"),
                          ("signature", "declaration"))
    signs.update(dict.fromkeys(("transfer of a validator", "transfer of an account", "rotation of a validator",
                                "rescue of an account", "first transaction of an address of scheme 2"),
                               WITNESS_FIELDS))
    for name, schema, value, purpose, key in entries:
        if purpose is not None:
            resolved = resolve(value, objects)
            signed_part = resolved["header"] if schema == "first emergency block" else resolved
            objects[name].update({"signs": ref.canonical_json(without(signed_part, *signs.get(name, ("signature",))))
                                  .hex(), "purpose": purpose, "key": key})

    def case(why: str, of: str, named: str, *changes: tuple, **more: object) -> dict:
        written = [{"at": list(at), **({"gone": True} if value is _GONE else {"value": value})}
                   for at, value in changes]
        if of[0] == "rule_of":
            more["record"] = kept_with(more["record"])            # type: ignore[arg-type]
        return {"why": why, of[0]: of[1], "object": "@" + named, "changes": written, **more}

    def kept_with(members: dict) -> dict:
        """The members of a record, with the table that they write."""
        return {**members, **({"backup_keys": table(members)} if {"declarations", "withdrawals"} & set(members)
                              and "backup_keys" not in members else {})}

    def gone(number: int, *named: tuple[int, int], by: int | None = None, crisis: int = 1) -> dict:
        """The withdrawals of a validator, a level and the backup seed of
        the key each names: the first declaration withdrawn is signed by
        the key of the validator, or of the seed `by`, and each of the
        others by the key that the withdrawal before it names."""
        signers = [number if by is None else by, *(seed for _, seed in named)]
        return {a[number]: [{
            "level": level, "crisis": crisis, "sequence": n, "backup_key": backup_text(signers[n]),
            "emergency_key": text("kpk3.", public_key(backup_seed(signers[n]), 3)), "new_backup_key": backup_text(seed)}
            for n, (level, seed) in enumerate(named)]}

    def backup_text(seed: int) -> str:
        """The backup key of a seed; from 100 on, 48 bytes that no seed gives, which sign nothing here."""
        return ref.backup_key_text(ref.pattern(seed, 1, 48) if seed >= 100 else public_key(backup_seed(seed), 1))

    def registry(number: int, *entries: tuple[int, int]) -> dict:
        """The key registry of a validator, in place of the one of the
        world: an entry per level and backup seed, with the hybrid key of
        the validator."""
        return {a[number]: [{"from": level, "public_key": ref.key_text(world.hybrid[number]),
                             "backup_key": ref.backup_key_text(public_key(backup_seed(seed), 1))}
                            for level, seed in entries]}

    def emergency_keys(number: int, *entries: tuple[int, str]) -> dict:
        """The registry of a validator whose hybrid key is followed by
        these ones, each from a level: the keys an emergency records."""
        return {a[number]: [*registry(number, (0, number))[a[number]], *(
            {"from": level, "public_key": key} for level, key in entries)]}

    def since(level: int, *exits: int) -> dict:
        """The history of a network whose first emergency started at a
        level, with the exit from it at another when one is given, and the
        status of its schemes: in place of those of the world, which knows
        no emergency."""
        return {"regimes": [{"regime": "normal", "level": 0, "crisis": 0},
                            {"regime": "emergency", "level": level, "crisis": 1,
                             "first_block": digest("kern tests: first block")},
                            *({"regime": "exit", "level": at, "crisis": 1} for at in exits)],
                "schemes": [{"scheme": 1, "status": "retired", "retired_at": level},
                            {"scheme": 2, "status": "active"}, {"scheme": 3, "status": "active"}]}

    def faults(number: int, count: int) -> list:
        """Punished faults of a validator: two votes of level P + 2 for each of as many rounds, from round 1."""
        return [{"validator": a[number], "kind": "endorse", "level": P_LEVEL + 2, "round": 1 + n} for n in range(count)]

    def rotated(level: int) -> dict:
        """The registry of validator 0 with a rotation at a level to the
        backup key of seed 6."""
        return registry(0, (0, 0), (level, 6))

    def entries_of(order: list, entry: object) -> list:
        """D with an entry given for validator 1."""
        return [entry if n == 1 else f"@declaration {n}" for n in order]

    reversed_d = [f"@declaration {n}" for n in reversed(d)]
    resolved_d = [declarations[n] for n in d]
    refused = [
        case("a declaration of another kind", ("schema", "declaration"), "declaration 0", (["kind"], "withdrawal"),
             rule="bad_text", where="kind"),
        case("a declaration with a fee", ("schema", "declaration"), "declaration 0", (["fee"], 0),
             rule="unknown_field", where="fee"),
        case("a declaration of crisis 0", ("schema", "declaration"), "declaration 0", (["crisis"], 0),
             rule="out_of_range", where="crisis"),
        case("a declaration whose anchor has no round", ("schema", "declaration"), "declaration 0",
             (["anchor", "round"], _GONE), rule="missing_field", where="anchor.round"),
        case("a declaration that names an emergency key of scheme 2", ("schema", "declaration"), "declaration 0",
             (["emergency_key"], text("kpk2.", public_key(SEED, 2))), rule="bad_key", where="emergency_key"),
        case("a declaration signed with a signature of scheme 3", ("schema", "declaration"), "declaration 0",
             (["signature"], votes[0]["signature"]), rule="bad_signature", where="signature"),
        case("a withdrawal whose declaration is of another sequence", ("schema", "withdrawal"), "withdrawal",
             (["sequence"], 1), rule="inconsistent", where="declaration.sequence"),
        case("a withdrawal that names an emergency key as its new backup key", ("schema", "withdrawal"), "withdrawal",
             (["new_backup_key"], declarations[1]["emergency_key"]), rule="bad_key", where="new_backup_key"),
        case("a pair whose second declaration comes first", ("schema", "declaration pair"), "pair",
             (["first"], pair["second"]), (["second"], pair["first"]), rule="inconsistent", where="second"),
        case("a pair of one declaration twice", ("schema", "declaration pair"), "pair", (["second"], pair["first"]),
             rule="inconsistent", where="second"),
        case("a pair of two validators", ("schema", "declaration pair"), "pair", (["second"], "@declaration 1"),
             rule="inconsistent", where="second.validator"),
        case("a vote that names a level", ("schema", "instance vote"), "pre endorsement", (["level"], P_LEVEL + 1),
             rule="unknown_field", where="level"),
        case("a proposal whose valid round is its round", ("schema", "instance propose message"), "proposal",
             (["valid_round"], 1), rule="inconsistent", where="valid_round"),
        *[case(f"{what} whose valid round is its round", ("schema", schema), named, (["valid_round"], round_),
               rule="inconsistent", where="valid_round") for what, schema, named, round_ in (
            ("a pre endorsement", "instance vote", "pre endorsement of a block proposed again", 2),
            ("a certificate of pre endorsements", "instance certificate", "certificate of a block proposed again", 2),
            ("an emergency pre endorsement", "emergency vote",
             "emergency pre endorsement of a block proposed again", 1),
            ("an emergency certificate of pre endorsements", "emergency certificate",
             "emergency certificate of a block proposed again", 1))],
        *[case(f"{what} that has a valid round", ("schema", schema), named, (["valid_round"], 0),
               rule="inconsistent", where="valid_round") for what, schema, named in (
            ("an endorsement", "instance vote", "vote for x"),
            ("a certificate of endorsements", "instance certificate", "certificate"),
            ("an emergency endorsement", "emergency vote", "emergency vote of the next level for y"),
            ("an emergency certificate of endorsements", "emergency certificate", "emergency certificate"))],
        case("a certificate without a signature", ("schema", "instance certificate"), "certificate",
             (["signatures"], {}), rule="out_of_range", where="signatures"),
        case("a first block of profile 7", ("schema", "first emergency block"), "first block",
             (["header", "profile"], 7), rule="out_of_range", where="header.profile"),
        case("a first block of another network", ("schema", "first emergency block"), "first block",
             (["header", "network_id"], OTHER.hex()), rule="inconsistent", where="header.network_id"),
        case("a first block with transactions", ("schema", "first emergency block"), "first block",
             (["transactions"], []), rule="unknown_field", where="transactions"),
        case("a first block whose declarations are out of their order", ("schema", "first emergency block"),
             "first block", (["declarations"], reversed_d),
             (["header", "declarations_root"], root(list(reversed(resolved_d)))),
             rule="inconsistent", where="declarations.1"),
        case("a first block whose headers are out of their order", ("schema", "first emergency block"),
             "first block", (["headers"], headers[::-1]), (["header", "headers_root"], root(headers[::-1])),
             rule="inconsistent", where="headers.1"),
        case("a first block whose root of D is not the one of D", ("schema", "first emergency block"), "first block",
             (["header", "declarations_root"], root(headers)), rule="inconsistent", where="header.declarations_root"),
        case("a first block whose D joins to a declaration the withdrawal of another validator", ("schema",
             "first emergency block"), "first block with a joined withdrawal",
             (["declarations"], entries_of(d, {**renewed, "withdrawal": "@withdrawal of validator 2"})),
             (["header", "declarations_root"], root(resolve(entries_of(d, {
                 **renewed, "withdrawal": "@withdrawal of validator 2"}), objects))),
             rule="inconsistent", where=f"declarations.{d.index(1)}.withdrawal.validator"),
        case("a first block whose D joins two withdrawals to a declaration", ("schema", "first emergency block"),
             "first block with a joined withdrawal",
             (["declarations"], entries_of(d, {**renewed, "withdrawal": ["@withdrawal", "@withdrawal"]})),
             rule="wrong_type", where=f"declarations.{d.index(1)}.withdrawal"),
        case("a first block whose root of D leaves out the withdrawal it joins", ("schema", "first emergency block"),
             "first block with a joined withdrawal", (["header", "declarations_root"], root(renewed_d)),
             rule="inconsistent", where="header.declarations_root"),
        case("a declaration that carries a withdrawal, outside a D", ("schema", "declaration"),
             "renewed declaration 1", (["withdrawal"], "@withdrawal"), rule="unknown_field", where="withdrawal"),
        case("a final first block whose certificate is of pre endorsements", ("schema", "final first emergency block"),
             "final first block", (["certificate", "kind"], "preendorse"), rule="inconsistent", where="certificate"),
        case("an evidence of two votes of two rounds", ("schema", "emergency evidence"), "evidence",
             (["vote_b"], "@vote of round 2 for y"), rule="inconsistent", where="vote_b.round"),
        case("an evidence that carries a declaration", ("schema", "emergency evidence"), "evidence",
             (["declarations"], ["@declaration 0"]), rule="unknown_field", where="declarations"),
        case("a record that keeps a declaration under another validator", ("schema", "emergency record"), "record",
             (["declarations"], {a[1]: [{"level": 12, "backup_key": ref.backup_key_text(world.backup[0]),
                                         "declaration": "@declaration 0"}]}),
             rule="inconsistent", where=f"declarations.{a[1]}.0.declaration.validator"),
        case("a record that keeps 66 declarations of one validator", ("schema", "emergency record"), "record",
             (["declarations"], {a[0]: 66 * [{"level": 12, "backup_key": ref.backup_key_text(world.backup[0]),
                                             "declaration": "@declaration 0"}]}),
             rule="out_of_range", where=f"declarations.{a[0]}"),
        case("a record that keeps 65 withdrawals of one validator", ("schema", "emergency record"), "record",
             (["withdrawals"], {a[1]: 65 * gone(1, (15, 9))[a[1]]}), rule="out_of_range", where=f"withdrawals.{a[1]}"),
        case("a record whose table holds 257 lines of one address", ("schema", "emergency record"), "record",
             (["backup_keys"], {a[0]: 257 * [line(12, backup_text(0), "signed")]}), rule="out_of_range",
             where=f"backup_keys.{a[0]}"),
        case("a record of the next crisis that keeps a declaration", ("schema", "emergency record"), "record",
             (["crisis"], 2), rule="inconsistent", where=f"declarations.{a[0]}.0"),
        case("a record that keeps the signature of a declaration withdrawn", ("schema", "emergency record"), "record",
             (["withdrawals"], gone(0, (15, 9))),
             (["backup_keys"], {a[0]: [line(12, backup_text(0), "signed"), line(15, backup_text(9), "named")]}),
             rule="inconsistent", where=f"declarations.{a[0]}.0.declaration.signature"),
        case("a record that keeps a declaration that stands without its signature", ("schema", "emergency record"),
             "record", (["declarations", a[0]], [{"level": 12, "backup_key": backup_text(0),
                                                  "declaration": without(declarations[0], "signature")}]),
             rule="inconsistent", where=f"declarations.{a[0]}.0.declaration.signature"),
        case("a record that keeps two declarations of one validator that stand", ("schema", "emergency record"),
             "record", (["declarations", a[0]], [{"level": level, "backup_key": backup_text(0), "declaration": name}
                                                 for level, name in ((12, "@declaration 0"),
                                                                     (13, "@second declaration 0"))]),
             rule="inconsistent", where=f"declarations.{a[0]}"),
        *[case(f"a record that keeps {why}", ("schema", "emergency record"), "record",
               (["declarations"], {a[0]: [{"level": level, "backup_key": backup_text(8 * number),
                                           "declaration": {**without(declarations[0], "signature"),
                                                           "sequence": number}} for level, number in kept]}
                if kept else {}),
               (["withdrawals"], {a[0]: [
                   {**entry, "level": level, "sequence": number}
                   for entry, (level, number) in zip(gone(0, *((level, 9) for level, _ in closed))[a[0]], closed)]}),
               (["backup_keys"], {}), rule="inconsistent", where=where)
          for why, kept, closed, where in (
              ("two withdrawals of one declaration", [(12, 0)], [(13, 0), (15, 0)], f"withdrawals.{a[0]}.1"),
              ("a withdrawal of sequence 1 and none of sequence 0", [], [(13, 1)], f"withdrawals.{a[0]}.0"),
              ("two withdrawals of one level", [], [(13, 0), (13, 1)], f"withdrawals.{a[0]}.1"),
              ("withdrawals whose levels go back", [], [(15, 0), (13, 1)], f"withdrawals.{a[0]}.1"),
              ("a withdrawal of a level below that of its declaration", [(14, 0)], [(13, 0)], f"declarations.{a[0]}.0"),
              ("a declaration of a level below the withdrawal that opens its sequence", [(12, 0), (13, 1)],
               [(14, 0), (15, 1)], f"declarations.{a[0]}.1"),
              ("declarations whose sequences go back", [(14, 1), (12, 0)], [(13, 0), (15, 1)],
               f"declarations.{a[0]}.1"),
              ("two declarations of one sequence", [(12, 0), (13, 0)], [(14, 0)], f"declarations.{a[0]}.1"))],
        case("a record that keeps a declaration whose sequence no withdrawal has opened", ("schema",
             "emergency record"), "record", (["declarations", a[0]], [{
                 "level": 12, "backup_key": backup_text(8), "declaration": "@declaration 0 of sequence 1"}]),
             rule="inconsistent", where=f"declarations.{a[0]}.0"),
        case("a record whose table goes back", ("schema", "emergency record"), "record",
             (["backup_keys", a[2]], [line(9, backup_text(2), "signed"), line(8, backup_text(9), "named")]),
             rule="inconsistent", where=f"backup_keys.{a[2]}.1"),
        case("a record whose table holds two keys named at one level: neither is recorded last", ("schema",
             "emergency record"), "record",
             (["backup_keys", a[2]], [line(8, backup_text(8), "named"), line(8, backup_text(9), "named")]),
             rule="inconsistent", where=f"backup_keys.{a[2]}.1"),
        *[case(f"a record whose table holds, at one level, {why}", ("schema", "emergency record"), "record",
               (["backup_keys", a[2]], [line(8, backup_text(seed), role) for seed, role in lines]),
               rule="inconsistent", where=f"backup_keys.{a[2]}.{len(lines) - 1}")
          for why, lines in (
              ("a key named, then another one that signed", ((9, "named"), (2, "signed"))),
              ("a key that signed, another one named, and a third one that signed",
               ((2, "signed"), (9, "named"), (8, "signed"))),
              ("a key named after the one that a withdrawal named and that signed",
               ((2, "signed"), (9, "named"), (9, "signed"), (8, "named"))),
              ("a key that signed twice after it was named", ((9, "named"), (9, "signed"), (9, "signed"))),
              ("two keys that signed", ((2, "signed"), (9, "signed"))))],
        *[case(f"a record whose exit starts {why}", ("schema", "emergency record"), "record",
               (["exit_votes"], {a[0]: P_LEVEL + 2, **more}), (["exit_level"], level), rule="inconsistent",
               where="exit_level")
          for why, more, level in (("at the level of a vote for it", {}, P_LEVEL + 2),
                                   ("above the level of a vote for it, and below that of another one",
                                    {a[1]: P_LEVEL + 9}, P_LEVEL + 8))],
        case("a record whose exit starts without a vote for it", ("schema", "emergency record"), "record",
             (["exit_level"], P_LEVEL + 8), rule="inconsistent", where="exit_level"),
        case("the rotation of a validator without the signature of its new backup key", ("schema",
             "emergency transaction"), "rotation of a validator", (["backup_signature"], _GONE), rule="missing_field",
             where="backup_signature"),
        case("the rotation of a validator whose new backup key signs with a signature of scheme 3", ("schema",
             "emergency transaction"), "rotation of a validator", (["backup_signature"], turned["signature"]),
             rule="bad_signature", where="backup_signature"),
        case("a transfer with the signature of a new backup key", ("schema", "emergency transaction"),
             "transfer of a validator", (["backup_signature"], turned["backup_signature"]), rule="unknown_field",
             where="backup_signature"),
        case("the rotation of an account with the signature of its new backup key", ("schema",
             "emergency transaction"), "rotation of a validator", (["params", "new_public_key"], text(
                 "kpk2.", public_key(SEED, 2))), (["signature"], rescue["signature"]),
             (["second_signature"], rescue["signature"]), rule="unknown_field", where="backup_signature"),
        case("a first transaction that carries a key of scheme 3", ("schema", "emergency transaction"),
             "first transaction of an address of scheme 2", (["public_key"], declarations[0]["emergency_key"]),
             rule="bad_key", where="public_key"),
        case("a first transaction that carries a key of scheme 2 and no backup key", ("schema",
             "emergency transaction"), "first transaction of an address of scheme 2", (["backup_key"], _GONE),
             rule="inconsistent", where=""),
        case("a rescue that carries a key of scheme 2", ("schema", "emergency transaction"), "rescue of an account",
             (["public_key"], text("kpk2.", public_key(SEED, 2))), (["backup_key"], opening["backup_key"]),
             rule="bad_key", where="public_key"),
        case("a declaration after the exit that names a crisis", ("schema", "exit declaration"),
             "declaration after the exit", (["crisis"], 1), rule="unknown_field", where="crisis"),
        case("a declaration after the exit that names an emergency key of scheme 2", ("schema", "exit declaration"),
             "declaration after the exit", (["emergency_key"], text("kpk2.", public_key(SEED, 2))), rule="bad_key",
             where="emergency_key"),
        case("a declaration after the exit signed with a signature of scheme 3", ("schema", "exit declaration"),
             "declaration after the exit", (["signature"], turned["signature"]), rule="bad_signature",
             where="signature"),
        case("a pair of a declaration of the crisis and of one after the exit", ("schema", "declaration pair"),
             "pair of declarations after the exit", (["second"], "@declaration 1"), rule="inconsistent",
             where="second.kind"),
        case("the same of one validator, in the order of what they sign: nothing but their kinds is wrong", (
             "schema", "declaration pair"), "pair of declarations after the exit", (["first"], world.declaration(3)),
             rule="inconsistent", where="second.kind"),
        case("a pair of declarations after the exit whose second one comes first", ("schema", "declaration pair"),
             "pair of declarations after the exit", (["first"], "@" + second_late), (["second"], "@" + first_late),
             rule="inconsistent", where="second"),
        case("a vote for the exit signed with a signature of scheme 2", ("schema", "exit vote"), "vote for the exit",
             (["signature"], declarations[0]["signature"]), rule="bad_signature", where="signature"),
        case("a vote for the exit for rules of number 0", ("schema", "exit vote"), "vote for the exit",
             (["exit_rules"], 0), rule="out_of_range", where="exit_rules"),
        case("a vote for the exit without the fingerprint of its rules", ("schema", "exit vote"), "vote for the exit",
             (["fingerprint"], _GONE), rule="missing_field", where="fingerprint"),
        case("a vote for the exit that names a fee", ("schema", "exit vote"), "vote for the exit", (["fee"], 0),
             rule="unknown_field", where="fee"),
        case("a record that names the levels of its departures", ("schema", "emergency record"), "record",
             (["departures"], [P_LEVEL + 1]), rule="unknown_field", where="departures"),
        case("an emergency vote that names a crisis", ("schema", "emergency vote"), "emergency pre endorsement",
             (["crisis"], 1), rule="unknown_field", where="crisis"),
        case("an emergency vote signed with a signature of scheme 2", ("schema", "emergency vote"),
             "emergency pre endorsement", (["signature"], declarations[0]["signature"]), rule="bad_signature",
             where="signature"),
        case("an emergency proposal whose valid round is its round", ("schema", "emergency propose message"),
             "emergency proposal", (["valid_round"], 0), rule="inconsistent", where="valid_round"),
        case("an emergency certificate without a signature", ("schema", "emergency certificate"),
             "emergency certificate", (["signatures"], {}), rule="out_of_range", where="signatures"),
        case("an emergency certificate that names a crisis", ("schema", "emergency certificate"),
             "emergency certificate", (["crisis"], 1), rule="unknown_field", where="crisis"),
        case("an emergency header that names a crisis", ("schema", "emergency header"), "emergency header",
             (["crisis"], 1), rule="unknown_field", where="crisis"),
        case("an emergency header without its root of witness leaves", ("schema", "emergency header"),
             "emergency header", (["witness_root"], _GONE), rule="missing_field", where="witness_root"),
        case("an emergency header signed with a signature of scheme 2", ("schema", "emergency header"),
             "emergency header", (["signature"], declarations[2]["signature"]), rule="bad_signature",
             where="signature"),
        case("an evidence of two emergency votes of two levels", ("schema", "emergency evidence"),
             "evidence of two emergency votes", (["vote_b"], "@emergency vote of the next level for y"),
             rule="inconsistent", where="vote_b.level"),
        case("an evidence of a vote of the instance and an emergency vote", ("schema", "emergency evidence"),
             "evidence of two emergency votes", (["vote_a"], "@vote for x"), rule="inconsistent", where="vote_b"),
        case("an evidence of two emergency votes whose second is for the lower hash", ("schema",
             "emergency evidence"), "evidence of two emergency votes", (["vote_a"], "@emergency vote for y"),
             (["vote_b"], "@emergency vote for x"), rule="inconsistent", where="vote_b.block_hash"),
        case("a rotation of a validator to an emergency key of scheme 2", ("schema", "emergency transaction"),
             "rotation of a validator", (["params", "new_public_key"], text("kpk2.", public_key(SEED, 2))),
             rule="inconsistent", where="signature"),
        case("a rotation in an emergency whose first signature is of scheme 2", ("schema", "emergency transaction"),
             "rotation of a validator", (["signature"], rescue["signature"]), rule="inconsistent", where="signature"),
        case("a rotation in an emergency whose second signature is of scheme 2", ("schema", "emergency transaction"),
             "rotation of a validator", (["second_signature"], rescue["signature"]), rule="inconsistent",
             where="second_signature"),
        case("a rotation in an emergency without its second signature", ("schema", "emergency transaction"),
             "rotation of a validator", (["second_signature"], _GONE), rule="missing_field", where="second_signature"),
        case("a rotation in an emergency to a hybrid key", ("schema", "emergency transaction"),
             "rotation of a validator", (["params", "new_public_key"], ref.key_text(world.hybrid[1])), rule="bad_key",
             where="params.new_public_key"),
        case("a transfer in an emergency with a second signature", ("schema", "emergency transaction"),
             "transfer of a validator", (["second_signature"], turned["second_signature"]), rule="unknown_field",
             where="second_signature"),
        case("a rescue signed with a signature of scheme 3", ("schema", "emergency transaction"),
             "rescue of an account", (["signature"], turned["signature"]), rule="bad_signature", where="signature"),
        case("a rescue that names an emergency key of scheme 3", ("schema", "emergency transaction"),
             "rescue of an account", (["params", "emergency_key"], declarations[0]["emergency_key"]), rule="bad_key",
             where="params.emergency_key"),
        case("a block of an emergency that commits to other witness leaves", ("schema", "emergency block"),
             "emergency block", (["header", "witness_root"], digest("kern tests: another root")), rule="inconsistent",
             where="header.witness_root"),
        case("a block of an emergency that commits to other transactions", ("schema", "emergency block"),
             "emergency block", (["header", "txs_root"], digest("kern tests: another root")), rule="inconsistent",
             where="header.txs_root"),
        case("a block of an emergency that commits to other objects", ("schema", "emergency block"),
             "emergency block", (["emergency"], ["@declaration 1", "@evidence of two emergency votes"]),
             rule="inconsistent", where="header.emergency_root"),
        case("a block of an emergency that carries a withdrawal", ("schema", "emergency block"), "emergency block",
             (["emergency"], ["@withdrawal", "@evidence of two emergency votes"]), rule="bad_text",
             where="emergency.0.kind"),
        case("a block of an emergency whose root of objects is that of its declaration without the withdrawal it joins",
             ("schema", "emergency block"), "emergency block with a joined declaration", (["header", "emergency_root"],
                                                                                         root([renewed])),
             rule="inconsistent", where="header.emergency_root"),
        case("a block of an emergency that carries two evidences against one validator", ("schema",
             "emergency block"), "emergency block",
             (["emergency"], ["@evidence", "@evidence of two emergency votes"]),
             (["header", "emergency_root"], root(resolve(["@evidence", two_votes], objects))), rule="inconsistent",
             where="emergency.1"),
    ]

    once = {"withdrawals": gone(1, (15, 9))}
    kept = {"declarations": {a[0]: [{"level": 12, "backup_key": ref.backup_key_text(world.backup[0]),
                                     "declaration": "@declaration 0"}]}}
    after = P_LEVEL + 1
    declared_at_19 = {"declarations": {a[0]: [{"level": 19, "backup_key": ref.backup_key_text(world.backup[0]),
                                               "declaration": "@declaration 0"}]}}
    # A declaration that a block of level 12 included, and that a block of level 15 withdrew.
    declared_before = {**once, "declarations": {a[1]: [{"level": 12, "backup_key": backup_text(1),
                                                        "declaration": without(declarations[1], "signature")}]}}
    every_withdrawal = {"withdrawals": gone(1, *((1 + n // 5, 100 + n) for n in range(63)), (15, 9))}
    two_keys = {"declarations": {a[0]: [{"level": 14, "backup_key": second_key,
                                         "declaration": "@declaration 0 of sequence 1"}]},
                "withdrawals": gone(0, (12, 8))}
    # An emergency that a first block of level `after` has started: validator 0 is in its D, and signs with the key of
    # its declaration from the level after.
    signs_0 = {**since(after), "keys": emergency_keys(0, (after + 1, declarations[0]["emergency_key"]))}
    judged = [
        case("the declaration of validator 0", ("rule_of", "declaration"), "declaration 0", record={}, level=after,
             rule=None),
        case("of an address that is no validator", ("rule_of", "declaration"), "declaration 0",
             (["validator"], ref.address_from_hash(NETWORK, ref.H("kern.addr", NETWORK, b"kern tests: nobody"))),
             record={}, level=after, rule="outside_the_validators"),
        case("its anchor changed after it was signed", ("rule_of", "declaration"), "declaration 0",
             (["anchor", "round"], 3), record={}, level=after, rule="wrong_backup_signature"),
        case("of another crisis", ("rule_of", "declaration"), "declaration 0", record={"crisis": 2}, level=after,
             rule="not_this_crisis"),
        case("once the network has left the emergency", ("rule_of", "declaration"), "declaration 0", record={},
             **since(after, after + 2), level=after + 3, rule="after_the_exit"),
        case("during the emergency", ("rule_of", "declaration"), "declaration 0", record={}, **since(after),
             level=after + 3, rule=None),
        case("of a silenced validator", ("rule_of", "declaration"), "declaration 0",
             record={"silenced": [{"validator": a[0], "crisis": 1}]}, level=after, rule="silenced"),
        case("of a validator silenced in another crisis", ("rule_of", "declaration"), "declaration 0",
             record={"silenced": [{"validator": a[0], "crisis": 2}]}, level=after, rule=None),
        case("a sequence that goes back: one withdrawal is kept", ("rule_of", "declaration"), "declaration 1",
             record=once, level=after, rule="wrong_sequence"),
        case("a second declaration of a backup key that has signed one", ("rule_of", "declaration"),
             "second declaration 0", record=kept, level=after, rule="backup_key_spent"),
        # The table alone says that a key has signed: in the block of a withdrawal, and in every crisis after.
        case("of the next sequence, by the key that signed the one withdrawn, in the block of the withdrawal",
             ("rule_of", "declaration"), "declaration 1", (["sequence"], 1), record=once, level=15,
             rule="backup_key_spent"),
        case("of the second crisis, by a key that signed one in the first", ("rule_of", "declaration"),
             "declaration 0", (["crisis"], 2), record={"crisis": 2, "backup_keys": table(kept)}, level=after,
             rule="backup_key_spent"),
        case("of the second crisis, by a key that a withdrawal of the first replaced", ("rule_of", "declaration"),
             "declaration 1", (["crisis"], 2), record={"crisis": 2, "backup_keys": table(once)}, level=after,
             rule="wrong_backup_signature"),
        case("of the sequence 64: every withdrawal of its validator is made", ("rule_of", "declaration"),
             "declaration 1 of sequence 64", record=every_withdrawal, level=after, rule=None),
        # Rule 1, with the departure of the crisis at the level after P, and a key read later.
        case("a declaration by the first key, a rotation ending its wait at the departure", ("rule_of", "declaration"),
             "declaration 0", record={}, **since(after), keys=rotated(after - BACKUP_KEY_DELAY_BLOCKS),
             level=after + 10, rule=None),
        case("a declaration by the first key, a rotation ending its wait at P", ("rule_of", "declaration"),
             "declaration 0", record={}, **since(after), keys=rotated(P_LEVEL - BACKUP_KEY_DELAY_BLOCKS),
             level=after + 10, rule="wrong_backup_signature"),
        case("a declaration by the first key, a rotation recorded at the departure", ("rule_of", "declaration"),
             "declaration 0", record={}, **since(after), keys=rotated(after), level=after + 10, rule=None),
        case("a declaration by the first key, a rotation recorded after the departure", ("rule_of", "declaration"),
             "declaration 0", record={}, **since(after), keys=rotated(after + 1), level=after + 10,
             rule="wrong_backup_signature"),
        case("a declaration when another of its validator stands, signed by another key", ("rule_of", "declaration"),
             "declaration 0", record={"declarations": {a[0]: [
                 {"level": 12, "backup_key": ref.backup_key_text(public_key(backup_seed(6), 1)),
                  "declaration": "@second declaration 0"}]}}, level=after, rule="declared_already"),
        case("a declaration when another of its validator, of an earlier crisis, was never withdrawn", ("rule_of",
             "declaration"), "declaration 0", record={"backup_keys": {}, "declarations": {a[0]: [
                 {"level": 12, "backup_key": ref.backup_key_text(public_key(backup_seed(6), 1)),
                  "declaration": {**twin, "crisis": 2}}]}}, level=after, rule=None),
        # Rule 1 at a block that included a declaration of validator 0, at level 19: the key of a rotation that
        # did not count yet at that level never counts for it.
        case("a declaration by the first key, a rotation still waiting when a block included it", ("rule_of",
             "declaration"), "declaration 0", record=declared_at_19, keys=rotated(18), level=after + 10, rule=None),
        case("a declaration by the first key, a rotation whose wait ended at the block that included it",
             ("rule_of", "declaration"), "declaration 0", record=declared_at_19, keys=rotated(15), level=after + 10,
             rule="wrong_backup_signature"),
        case("a declaration by the first key, a rotation recorded in the block that included it", ("rule_of",
             "declaration"), "declaration 0", record=declared_at_19, keys=rotated(20), level=after + 10, rule=None),
        case("a declaration by the first key, a rotation recorded after the block that included it", ("rule_of",
             "declaration"), "declaration 0", record=declared_at_19, keys=rotated(21), level=after + 10,
             rule="wrong_backup_signature"),
        # The key of the withdrawal of level 15 against a rotation of validator 1: the key recorded last counts.
        case("a renewed declaration, a rotation recorded before the block of the withdrawal", ("rule_of",
             "declaration"), "renewed declaration 1", record=once, keys=registry(1, (0, 1), (14, 6)),
             level=after + 4, rule=None),
        case("a renewed declaration, a rotation recorded in the block of the withdrawal, after it, when a block "
             "before had included the declaration withdrawn", ("rule_of", "declaration"), "renewed declaration 1",
             record=declared_before, keys=registry(1, (0, 1), (16, 6)), level=after + 4,
             rule="wrong_backup_signature"),
        case("the same, when the withdrawal alone carried that declaration: the rotation waited in its block",
             ("rule_of", "declaration"), "renewed declaration 1", record=once, keys=registry(1, (0, 1), (16, 6)),
             level=after + 4, rule=None),
        case("the same, a rotation recorded in the block after that of the withdrawal", ("rule_of", "declaration"),
             "renewed declaration 1", record=once, keys=registry(1, (0, 1), (17, 6)), level=after + 4,
             rule="wrong_backup_signature"),
        # At the highest levels there are, where twice a level passes 63 bits.
        case("a declaration by the first key, a rotation recorded above level 2^62 whose wait is over", ("rule_of",
             "declaration"), "declaration 0", record={}, keys=rotated(2**62 + 1), level=2**62 + 10,
             rule="wrong_backup_signature"),
        case("a declaration by the first key, a rotation whose wait ends at the highest level there is", ("rule_of",
             "declaration"), "declaration 0", record={}, keys=rotated(TOP - BACKUP_KEY_DELAY_BLOCKS), level=TOP,
             rule="wrong_backup_signature"),
        case("a renewed declaration, a withdrawal in the block before the highest level, and a rotation recorded "
             "before it", ("rule_of", "declaration"), "renewed declaration 1", record={"withdrawals": gone(
                 1, (TOP - 1, 9))}, keys=registry(1, (0, 1), (2**62 + 1, 6)), level=TOP, rule=None),
        # A declaration cuts the rotations of its validator, and of no other address.
        case("a declaration of validator 0, whose rotation waited in the block that included one of validator 1",
             ("rule_of", "declaration"), "declaration 0", record={"declarations": {a[1]: [
                 {"level": 19, "backup_key": backup_text(1), "declaration": "@declaration 1"}]}}, keys=rotated(18),
             level=after + 10, rule="wrong_backup_signature"),
        case("the withdrawal", ("rule_of", "withdrawal"), "withdrawal", record={}, level=after, rule=None),
        case("a withdrawal when the record keeps 64 of its validator", ("rule_of", "withdrawal"), "withdrawal",
             record=every_withdrawal, level=after, rule="withdrawals_full"),
        case("a withdrawal when the record keeps 64 of its validator, of another crisis", ("rule_of",
             "withdrawal"), "withdrawal", record={"backup_keys": {}, "withdrawals": gone(
                 1, *((1 + n // 5, 100 + n) for n in range(64)), crisis=2)}, level=after, rule=None),
        case("a withdrawal that names a key that one of an earlier crisis named", ("rule_of", "withdrawal"),
             "withdrawal", record={"backup_keys": {a[1]: [line(3, backup_text(9), "named"),
                                                          line(4, backup_text(1), "named")]}},
             level=after, rule="known_backup_key"),
        case("a withdrawal that names a key that signed in an earlier crisis, whose other lines have left the table",
             ("rule_of", "withdrawal"), "withdrawal", record={"backup_keys": {a[1]: [
                 line(3, backup_text(9), "signed")]}}, level=after, rule="known_backup_key"),
        case("a withdrawal once a first block is final", ("rule_of", "withdrawal"), "withdrawal",
             record={}, **since(after), level=after + 1, rule="in_emergency"),
        case("a second withdrawal of one declaration", ("rule_of", "withdrawal"), "withdrawal", record=once,
             level=after, rule="withdrawn_already"),
        case("a withdrawal that names the backup key of today", ("rule_of", "withdrawal"), "withdrawal",
             (["new_backup_key"], ref.backup_key_text(world.backup[1])), record={}, level=after,
             rule="known_backup_key"),
        case("a withdrawal that names the key of a rotation that still waits", ("rule_of", "withdrawal"),
             "withdrawal", record={}, keys=registry(1, (0, 1), (after - 2, 9)), level=after, rule=None),
        case("a withdrawal that names the key of a rotation whose wait is over", ("rule_of", "withdrawal"),
             "withdrawal", record={}, keys=registry(1, (0, 1), (P_LEVEL - BACKUP_KEY_DELAY_BLOCKS, 9)),
             level=after, rule="known_backup_key"),
        case("a withdrawal whose new backup key was changed after it was signed", ("rule_of", "withdrawal"),
             "withdrawal", (["new_backup_key"], ref.backup_key_text(public_key(backup_seed(8), 1))), record={},
             level=after, rule="wrong_withdrawal_signature"),
        case("the pair", ("rule_of", "pair"), "pair", record={}, level=after, rule=None),
        case("a pair judged once the record names crisis 2", ("rule_of", "pair"), "pair", record={"crisis": 2},
             level=after, rule="not_this_crisis"),
        # A pair holds only for a key that has counted: here the key of seed 0 is the one of a rotation.
        case("a pair under the key of a rotation that still waits", ("rule_of", "pair"), "pair", record={},
             keys=registry(0, (0, 6), (after - 2, 0)), level=after, rule="not_its_backup_key"),
        case("a pair under the key of a rotation whose wait is over", ("rule_of", "pair"), "pair", record={},
             keys=registry(0, (0, 6), (after - 2, 0)), level=after - 2 + BACKUP_KEY_DELAY_BLOCKS, rule=None),
        case("a pair under the key of a rotation that still waited at the departure", ("rule_of", "pair"), "pair",
             record={}, **since(after), keys=registry(0, (0, 6), (after - 2, 0)), level=after + 10,
             rule="not_its_backup_key"),
        case("a pair under a key that a rotation replaced", ("rule_of", "pair"), "pair", record={},
             keys=registry(0, (0, 0), (1, 6)), level=after, rule="not_its_backup_key"),
        case("a pair under a key that a rotation replaced, which declared in the crisis", ("rule_of", "pair"),
             "pair", record={"declarations": {a[0]: [{"level": 3, "backup_key": ref.backup_key_text(world.backup[0]),
                                                      "declaration": "@declaration 0"}]}},
             keys=registry(0, (0, 0), (1, 6)), level=after, rule=None),
        case("a pair under a key that a withdrawal replaced", ("rule_of", "pair"), "pair",
             record={"withdrawals": gone(0, (10, 9))}, level=after, rule=None),
        case("a pair under a key that signed in an earlier crisis, and that no declaration of this one names",
             ("rule_of", "pair"), "pair", record={"backup_keys": table({"withdrawals": gone(0, (10, 9))})},
             level=after, rule="not_its_backup_key"),
        case("a pair of a validator already silenced", ("rule_of", "pair"), "pair",
             record={"silenced": [{"validator": a[0], "crisis": 1}]}, level=after, rule="silenced_already"),
        case("a pair under the backup key of another validator", ("rule_of", "pair"), "pair",
             (["backup_key"], ref.backup_key_text(world.backup[1])), record={}, level=after,
             rule="not_its_backup_key"),
        case("the proposal of round 1", ("rule_of", "instance message"), "proposal", record={}, rule=None),
        case("a vote for another block", ("rule_of", "instance message"), "vote for x", record={},
             rule="not_its_block"),
        case("a pre endorsement", ("rule_of", "instance message"), "pre endorsement", record={}, rule=None),
        case("a proposal of round 0 by validator 1", ("rule_of", "instance message"), "proposal of round 0",
             record={}, rule="not_its_turn"),
        case("a vote of a validator that has no declaration in D", ("rule_of", "instance message"),
             "vote of validator 3", record={}, rule="not_in_d"),
        case("a vote signed by the key of another validator", ("rule_of", "instance message"),
             "vote signed by another key", record={}, rule="wrong_instance_signature"),
        # Two votes of the instance, read with the key that the registry gives at the level after the first block.
        case("the evidence", ("rule_of", "evidence"), "evidence", record=kept, **signs_0, level=after + 1, rule=None),
        case("the same evidence on a record that knows nothing of its validator", ("rule_of", "evidence"), "evidence",
             record={}, **signs_0, level=after + 1, rule=None),
        case("the same evidence once the network has left the emergency", ("rule_of", "evidence"), "evidence",
             record=kept, **{**signs_0, **since(after, after + 3)}, level=after + 5, rule=None),
        case("the same evidence on a network that knows no emergency", ("rule_of", "evidence"), "evidence", record=kept,
             level=after + 1, rule="not_this_crisis"),
        case("the same evidence on a record of the next crisis", ("rule_of", "evidence"), "evidence",
             record={**kept, "crisis": 2}, **signs_0, level=after + 1, rule="not_this_crisis"),
        case("the same evidence when the registry gives its validator the key of its next declaration, with the "
             "withdrawal of the first in the record: whoever stole the old seed signs these two votes", ("rule_of",
             "evidence"),
             "evidence", record=two_keys, **{**signs_0, "keys": emergency_keys(
                 0, (after + 1, second_of_0["emergency_key"]))}, level=after + 1, rule="wrong_instance_signature"),
        case("an evidence of two votes by the two keys of one validator, the registry giving the second", ("rule_of",
             "evidence"), "evidence of two keys", record=two_keys, **{**signs_0, "keys": emergency_keys(
                 0, (after + 1, second_of_0["emergency_key"]))}, level=after + 1, rule="wrong_instance_signature"),
        case("the same evidence, the registry giving the first", ("rule_of", "evidence"), "evidence of two keys",
             record=two_keys, **signs_0, level=after + 1, rule="wrong_instance_signature"),
        case("the evidence of two votes by one key, that a declaration gave its validator one level later: it was not "
             "in D", ("rule_of", "evidence"), "evidence", record=kept, **{**signs_0, "keys": emergency_keys(
                 0, (after + 2, declarations[0]["emergency_key"]))}, level=after + 3, rule="wrong_instance_signature"),
        case("the same evidence when a rotation has given its validator another key one level later", ("rule_of",
             "evidence"), "evidence", record=kept, **{**signs_0, "keys": emergency_keys(
                 0, (after + 1, declarations[0]["emergency_key"]), (after + 2, second_of_0["emergency_key"]))},
             level=after + 3, rule=None),
        *[case(f"the same evidence against a validator that a pair has silenced{why}", ("rule_of", "evidence"),
               "evidence", record={**kept, "silenced": [{"validator": a[0], "crisis": 1}]}, **{**signs_0, **left},
               level=after + 5, rule=None) for why, left in (
                   ("", {}), (", once the network has left the emergency", since(after, after + 3)))],
        case("the same evidence when 16 faults of its validator were punished", ("rule_of", "evidence"), "evidence",
             record={**kept, "punished": faults(0, 16)}, **signs_0, level=after + 1, rule="faults_full"),
        *[case(f"the same evidence once the network has left the emergency, {why}", ("rule_of", "evidence"), "evidence",
               record=kept, **{**signs_0, **since(after, after + 2)}, level=after + 2 + WINDOW + more, rule=rule)
          for why, more, rule in (
              ("in the last block that can show a fault of it", 0, None),
              ("one level later", 1, "evidence_too_old"))],
        case("an evidence of an offence already punished", ("rule_of", "evidence"), "evidence",
             record={**kept, "punished": [{"validator": a[0], "kind": "endorse", "crisis": 1, "round": 1}]},
             **signs_0, level=after + 1, rule="punished_already"),
        # Two votes of level P + 2, once a first emergency block of level P + 1 has started the emergency.
        case("an evidence of two votes of a block of the emergency", ("rule_of", "evidence"),
             "evidence of two emergency votes", record=kept, **signs_0, level=after + 1, rule=None),
        *[case(f"the same evidence once the network has left the emergency at {where}, {why}", ("rule_of", "evidence"),
               "evidence of two emergency votes", record=kept, **{**signs_0, **since(after, left)}, level=level, rule=rule)
          for where, left, why, level, rule in (
              ("a level above that of its votes", after + 3, "in the last block that can show it", after + 3 + WINDOW,
               None),
              ("a level above that of its votes", after + 3, "one level later", after + 4 + WINDOW, "evidence_too_old"),
              ("their level", after + 1, "a window after it", after + 1 + WINDOW, None),
              ("their level", after + 1, "one level later", after + 2 + WINDOW, "evidence_too_old"))],
        case("the same evidence in a block of a lower level than its votes", ("rule_of", "evidence"),
             "evidence of two emergency votes", record=kept, **signs_0, level=after, rule="not_this_crisis"),
        case("the same evidence when its votes are of the level of the first emergency block", ("rule_of",
             "evidence"), "evidence of two emergency votes", record=kept, **since(after + 1), level=after + 2,
             rule="not_this_crisis"),
        case("the same evidence on a network that knows no emergency", ("rule_of", "evidence"),
             "evidence of two emergency votes", record=kept, level=after + 1, rule="not_this_crisis"),
        case("the same evidence of an offence already punished", ("rule_of", "evidence"),
             "evidence of two emergency votes", record={**kept, "punished": [
                 {"validator": a[0], "kind": "endorse", "level": P_LEVEL + 2, "round": 0}]}, **signs_0,
             level=after + 1, rule="punished_already"),
        case("the same evidence when an offence of the instance of that round was punished", ("rule_of", "evidence"),
             "evidence of two emergency votes", record={**kept, "punished": [
                 {"validator": a[0], "kind": "endorse", "crisis": 1, "round": 0}]}, **signs_0, level=after + 1,
             rule=None),
        case("the same evidence when 15 faults of its validator were punished, and 16 of another one", ("rule_of",
             "evidence"), "evidence of two emergency votes", record={**kept, "punished": faults(0, 15) + faults(1, 16)},
             **signs_0, level=after + 1, rule=None),
        case("the same evidence when 16 faults of its validator were punished", ("rule_of", "evidence"),
             "evidence of two emergency votes", record={**kept, "punished": faults(0, 16)}, **signs_0,
             level=after + 1, rule="faults_full"),
        # The key of a vote of a level is the one that the registry gives at that level, and no other.
        case("the same evidence on a record that knows no key of its validator: the registry gives it", ("rule_of",
             "evidence"), "evidence of two emergency votes", record={}, **signs_0, level=after + 1, rule=None),
        case("the same evidence when the registry gives the emergency key of another declaration at that level, and "
             "the record knows that of the votes: they are by the key of a declaration withdrawn", ("rule_of",
             "evidence"), "evidence of two emergency votes", record=two_keys, **{**signs_0, "keys": emergency_keys(
                 0, (after + 1, second_of_0["emergency_key"]))}, level=after + 1, rule="wrong_instance_signature"),
        case("the same evidence once the network has left the emergency", ("rule_of", "evidence"),
             "evidence of two emergency votes", record=kept, **{**signs_0, **since(after, after + 3)},
             level=after + 5, rule=None),
        case("the same evidence when the registry gives a key of every day at that level", ("rule_of", "evidence"),
             "evidence of two emergency votes", record=kept, **{**signs_0, "keys": registry(0, (0, 0))},
             level=after + 1, rule="wrong_instance_signature"),
        case("the same evidence when the registry gives another key from the level after", ("rule_of", "evidence"),
             "evidence of two emergency votes", record=kept, **{**signs_0, "keys": emergency_keys(
                 0, (after + 1, declarations[0]["emergency_key"]), (after + 2, second_of_0["emergency_key"]))},
             level=after + 2, rule=None),
        case("the same evidence of a level later than that after the first block, when the registry gave another key "
             "before it: the key is that of the level of the votes", ("rule_of", "evidence"),
             "evidence of two emergency votes", record=kept, **{**since(after - 1), "keys": emergency_keys(
                 0, (after, second_of_0["emergency_key"]), (after + 1, declarations[0]["emergency_key"]))},
             level=after + 1, rule=None),
        case("the same evidence when the registry gives that key from the level after alone", ("rule_of", "evidence"),
             "evidence of two emergency votes", record=kept, **{**signs_0, "keys": emergency_keys(
                 0, (after + 1, second_of_0["emergency_key"]), (after + 2, declarations[0]["emergency_key"]))},
             level=after + 2, rule="wrong_instance_signature"),
        case("the first block", ("rule_of", "first block"), "first block", record={}, rule=None),
        # The new backup key of a withdrawal that block P included signs a declaration of D.
        case("a first block after a withdrawal that block P included", ("rule_of", "first block"),
             "first block with a renewed declaration", record={"withdrawals": gone(1, (P_LEVEL, 9))}, rule=None),
        case("a first block after a withdrawal that a block below P included", ("rule_of", "first block"),
             "first block with a renewed declaration", record={"withdrawals": gone(1, (P_LEVEL - 1, 9))}, rule=None),
        # The withdrawal joined to a declaration of D, judged before it on the state after P.
        case("a first block that joins to a declaration the withdrawal which names its key, included in no block",
             ("rule_of", "first block"), "first block with a joined withdrawal", record={}, rule=None),
        case("the same, on a record that holds the declaration withdrawn", ("rule_of", "first block"),
             "first block with a joined withdrawal", record={"declarations": {a[1]: [
                 {"level": 12, "backup_key": backup_text(1), "declaration": "@declaration 1"}]}}, rule=None),
        case("a first block with the same declaration and no withdrawal", ("rule_of", "first block"),
             "first block with a renewed declaration", record={}, rule="wrong_sequence",
             where=f"declarations.{d.index(1)}"),
        case("a first block that joins a withdrawal that block P included", ("rule_of", "first block"),
             "first block with a joined withdrawal", record={"withdrawals": gone(1, (P_LEVEL, 9))},
             rule="withdrawn_already", where=f"declarations.{d.index(1)}.withdrawal"),
        case("a first block that joins a withdrawal whose new backup key was changed", ("rule_of", "first block"),
             "first block with a joined withdrawal", (["declarations"], entries_of(d, {**renewed, "withdrawal": {
                 **withdrawal, "new_backup_key": backup_text(8)}})), record={}, rule="wrong_withdrawal_signature",
             where=f"declarations.{d.index(1)}.withdrawal"),
        case("a first block that joins a withdrawal to a declaration changed after it was signed", ("rule_of",
             "first block"), "first block with a joined withdrawal", (["declarations"], entries_of(d, {
                 **renewed, "anchor": anchor(round_=3), "withdrawal": "@withdrawal"})), record={},
             rule="wrong_backup_signature", where=f"declarations.{d.index(1)}"),
        case("a first block that joins the withdrawal of a sequence to the declaration of another", ("rule_of",
             "first block"), "first block with a joined withdrawal", (["declarations"], entries_of(d, {
                 **third, "withdrawal": "@withdrawal"})), record={}, rule="wrong_sequence",
             where=f"declarations.{d.index(1)}"),
        # Block P included a first withdrawal of the same validator: the key is that of the one joined.
        case("a first block that joins a second withdrawal, block P having included the first: its header is that "
             "of another D", ("rule_of", "first block"), "first block with a joined withdrawal",
             (["declarations"], entries_of(d, {**third, "withdrawal": "@second withdrawal of validator 1"})),
             record={"withdrawals": gone(1, (P_LEVEL, 9))}, rule=None),
        case("a first block that joins a second withdrawal when no block included the first", ("rule_of",
             "first block"), "first block with a joined withdrawal", (["declarations"], entries_of(d, {
                 **third, "withdrawal": "@second withdrawal of validator 1"})), record={}, rule="wrong_sequence",
             where=f"declarations.{d.index(1)}.withdrawal"),
        case("a first block of the level of P", ("rule_of", "first block"), "first block",
             (["header", "level"], P_LEVEL), record={}, rule="not_after_p", where="header.level"),
        case("a first block whose parent is another block", ("rule_of", "first block"), "first block",
             (["header", "parent_hash"], digest("kern tests: another parent")), record={}, rule="not_on_p",
             where="header.parent_hash"),
        case("a first block whose root of the state was changed after it was signed", ("rule_of", "first block"),
             "first block", (["header", "state_root"], digest("kern tests: another state")), record={},
             rule="wrong_first_header_signature", where="header.signature"),
        case("a first block of another checkpoint", ("rule_of", "first block"), "first block",
             record={"checkpoint": digest("kern tests: another checkpoint")}, rule="wrong_checkpoint",
             where="header.previous_checkpoint"),
        case("a first block whose D holds a declaration of a silenced validator", ("rule_of", "first block"),
             "first block", record={"silenced": [{"validator": a[2], "crisis": 1}]}, rule="silenced",
             where=f"declarations.{d.index(2)}"),
        case("a first block whose D names one emergency key for two validators", ("rule_of", "first block"),
             "first block", (["declarations"], [
                 "@declaration that names the key of another validator" if n == copier else f"@declaration {n}"
                 for n in d]), record={}, rule=None),
        case("a first block whose D names an emergency key that the registry holds for another address",
             ("rule_of", "first block"), "first block", record={}, keys={a[3]: [
                 *registry(3, (0, 3))[a[3]], {"from": 9, "public_key": declarations[1]["emergency_key"]}]}, rule=None),
        case("a first block whose D names an emergency key that its validator has had, by a rotation to it",
             ("rule_of", "first block"), "first block", record={}, keys={a[1]: [
                 *registry(1, (0, 6))[a[1]], {"from": 9, "public_key": declarations[1]["emergency_key"],
                                             "backup_key": ref.backup_key_text(world.backup[1])}]},
             rule="known_emergency_key", where=f"declarations.{d.index(1)}"),
        case("a first block whose D names an emergency key that its validator has had before the one it has",
             ("rule_of", "first block"), "first block", record={}, keys={a[1]: [
                 *registry(1, (0, 6))[a[1]],
                 {"from": 9, "public_key": declarations[1]["emergency_key"], "backup_key": backup_text(102)},
                 {"from": 10, "public_key": second_of_0["emergency_key"], "backup_key": backup_text(1)}]},
             rule="known_emergency_key", where=f"declarations.{d.index(1)}"),
        case("a first block dated with its parent", ("rule_of", "first block"), "first block",
             (["header"], "@header dated with its parent"), record={}, rule="too_close_to_p", where="header.timestamp"),
        case("a first block of round 3, whose proposer has no declaration in D", ("rule_of", "first block"),
             "first block", (["header"], "@header of round 3"), record={}, rule="not_in_d", where="header.proposer"),
        # What costs no signature, the declaration of the proposer, the header it signs, then the rest of D.
        case("a first block whose proposer is not the one of its round, and whose D holds a declaration of a silenced "
             "validator", ("rule_of", "first block"), "first block", (["header", "payload_round"], 2),
             record={"silenced": [{"validator": a[0], "crisis": 1}]}, rule="not_its_turn", where="header.proposer"),
        case("a first block of round 3, whose proposer has no declaration in D, which holds one of a silenced "
             "validator", ("rule_of", "first block"), "first block", (["header"], "@header of round 3"),
             record={"silenced": [{"validator": a[0], "crisis": 1}]}, rule="not_in_d", where="header.proposer"),
        case("a first block dated with its parent, whose D holds a declaration of a silenced validator",
             ("rule_of", "first block"), "first block", (["header"], "@header dated with its parent"),
             record={"silenced": [{"validator": a[0], "crisis": 1}]}, rule="too_close_to_p", where="header.timestamp"),
        case("a first block that its proposer did not sign, and whose D holds a declaration of a silenced validator",
             ("rule_of", "first block"), "first block", (["header", "state_root"], digest(
                 "kern tests: another state")), record={"silenced": [{"validator": a[n], "crisis": 1} for n in (0, 2)]},
             rule="wrong_first_header_signature", where="header.signature"),
        case("a first block that its proposer did not sign, and whose D holds the declaration of that proposer, who is "
             "silenced", ("rule_of", "first block"), "first block", (["header", "state_root"], digest(
                 "kern tests: another state")), record={"silenced": [{"validator": a[1], "crisis": 1}]},
             rule="silenced", where=f"declarations.{d.index(1)}"),
        case("a first block that its proposer signed, and whose D holds the declarations of the three validators, all "
             "silenced: that of the proposer is named", ("rule_of", "first block"), "first block",
             record={"silenced": [{"validator": a[n], "crisis": 1} for n in (0, 1, 2)]},
             rule="silenced", where=f"declarations.{d.index(1)}"),
        case("the same when the two others are silenced: the first of them in the order of D is named",
             ("rule_of", "first block"), "first block",
             record={"silenced": [{"validator": a[n], "crisis": 1} for n in (0, 2)]},
             rule="silenced", where=f"declarations.{min(d.index(n) for n in (0, 2))}"),
        case("the final first block", ("rule_of", "final first block"), "final first block", record={}, rule=None),
        case("a final first block whose certificate is of pre endorsements", ("rule_of", "final first block"),
             "final first block", (["certificate", "kind"], "preendorse"), record={},
             rule="not_its_certificate", where="certificate"),
        case("a final first block signed by a validator absent from D", ("rule_of", "final first block"),
             "final first block", (["certificate", "signatures", a[3]], "@vote of validator 3"), record={},
             rule="not_in_d", where=f"certificate.signatures.{a[3]}"),
    ]
    # In the last case the signature under the address of validator 3 is the one of its vote.
    judged[-1]["changes"][0]["value"] = objects["vote of validator 3"]["object"]["signature"]

    # The validators whose hybrid signature counts for a block because it carries their withdrawals (section 9.6).
    standing = {a[n]: [{"level": P_LEVEL - 5, "backup_key": ref.backup_key_text(world.backup[n]),
                        "declaration": f"@declaration {n}"}] for n in range(3)}

    def lifted(why: str, carried: list, lifts: list, kept: dict | None = None, **header: object) -> dict:
        """A block of the level after P that carries these objects, and
        the validators, by their numbers, that it gives back."""
        fields = {"version": 1, "level": after, "payload_round": 0, "timestamp": parent["timestamp"] + 1,
                  "parent_hash": block_hash(parent), "state_root": "0" * 96, "txs_root": root([]),
                  "witness_root": root([]), "proposer": a[3], **({"emergency_root": root(resolve(carried, objects))}
                                                                if carried else {}), **header}
        return {"why": why, "object": {"header": fields, "transactions": [],
                                       **({"emergency": carried} if carried else {})}, "changes": [],
                "record": kept_with({"declarations": standing} if kept is None else kept),
                "block_hash": block_hash(fields), "lifts": sorted(a[n] for n in lifts)}

    two = ["@withdrawal", "@withdrawal of validator 2"]
    lifting = [
        lifted("a block that carries nothing of an emergency", [], []),
        lifted("a block that carries the withdrawal of one validator of the three that have declared", two[:1], [1]),
        lifted("a block that carries the withdrawals of two of them", two, [1, 2]),
        lifted("the same two in the other order", two[::-1], [1, 2]),
        lifted("a withdrawal that carries a declaration no block had included", two[:1], [1], {}),
        lifted("a declaration, then the withdrawal of another validator", ["@declaration 0", two[0]], [1],
               {"declarations": {a[1]: standing[a[1]]}}),
        lifted("a declaration alone", ["@declaration 0"], [], {}),
        lifted("a withdrawal, then one that the record holds already: the second is refused, and nobody counts", two,
               [], {"declarations": {a[1]: standing[a[1]]}, "withdrawals": {a[2]: [{
                   "level": 15, "crisis": 1, "sequence": 0, "backup_key": ref.backup_key_text(world.backup[2]),
                   "emergency_key": declarations[2]["emergency_key"], "new_backup_key": of_2["new_backup_key"]}]}}),
        lifted("a withdrawal in another crisis than its own", two[:1], [], {"crisis": 2}),
        lifted("the withdrawal of one validator, twice", 2 * two[:1], []),
        lifted("a block whose header commits to one of the two withdrawals given with it", two, [],
               emergency_root=root(resolve(two[:1], objects))),
        lifted("a block of the level of P", two, [], level=P_LEVEL),
        lifted("a block of the second level after P", two, [], level=after + 1),
    ]
    return {
        "rule": "The keys, the signatures and the objects of an emergency (docs/api-stability.md, sections 9.24 "
                "to 9.33), on the network `network_id`. Texts of keys and signatures are their text forms. Under "
                "`text_forms`, `text` is the text of `bytes` bytes whose byte i is (factor * i + offset) mod 256, "
                "and a refused text is a spelling that the decoder of its kind refuses. Each entry of "
                "`signatures` is a signature of `message` that verifies for its `purpose` alone, with its key, "
                "and on no other network. Under `random`, each signature verifies over its message and its "
                "context with `public_key`, in the pure mode of FIPS 205; each change turns over the lowest bit "
                "of one byte, of the randomizer, of the FORS part, of the hypertree, of the message or of the "
                "context, or verifies with `other_key` in its place, and must be refused. Under `long_context`, "
                "`signature` verifies over `context` followed by `message` with no context, and must be refused "
                "over `message` with `context` as its context: a context of more than 255 bytes is refused. "
                "`world` is the network "
                "of the objects: four validators, the members of the state after P that the rules read, P, and "
                "the record of the first crisis. In an object, a text that begins with @ stands for the object "
                "of that name. Each object of `objects` is of its schema; `signs` is what its key signs, in the "
                "context of `purpose`, and the signature verifies there alone. `later_block` holds the hash of "
                "the header `emergency header`, a block of an emergency after the first block, which its "
                "messages and its certificate name. Each entry of `witnesses` is a transaction that a key of "
                "an emergency signs: `signs` is what its key signs, in the context of `purpose` alone, and `leaf` "
                "its witness leaf; in a rotation, the new key signs the same bytes, in `kern.rotate` alone; `root` is "
                "the root of those leaves, in their order. A case is its object with its "
                "changes: each sets the member at `at` to `value`, or takes it away. A case of `refused` is "
                "refused by its schema with `rule` at `where`. A case of `judged` is judged on the state of "
                "`world`, where the key registry of each address of `keys` is the one given, as are `regimes` and "
                "`schemes`, and with the "
                "record of `world` and the members given: a declaration and a withdrawal with "
                "the backup key of `level`, a pair at `level`, an evidence in a block of `level`, which is the one "
                "after P where it gives none, a message of the instance with the first block "
                "`first block`, a block "
                "with P as its parent. It breaks `rule`, at `where` for a block, or none. A case of `lifting` is "
                "a block of the hash `block_hash`, on the state of `world` with the record given: the hybrid "
                "signature of each validator of `lifts` counts for it because it carries their withdrawals. "
                "Every signature is "
                "made in the deterministic variant of FIPS 205, by tests/emergency_reference.py.",
        "message": MESSAGE.hex(),
        "text_forms": _text_forms(),
        "signatures": _signatures(),
        "random": _random(),
        "world": {"validators": a, "state": state, "parent": parent, "record": record()},
        "objects": objects,
        "first_block": {"hash": hashed, "fingerprint": fingerprint(header), "declarations_root": root(resolved_d),
                        "headers_root": root(headers)},
        "proposers": [{"crisis": crisis, "round": round_, "proposer": a[(crisis - 1 + round_) % 4]}
                      for crisis in (1, 2, 3) for round_ in range(5)],
        "later_block": {"hash": later_hash},
        "witnesses": {"transactions": [{"why": why, "transaction": tx, "key": key,
                                        "signs": ref.canonical_json(without(tx, *WITNESS_FIELDS)).hex(),
                                        "purpose": "kern.rescue" if tx["kind"] == "rescue_key" else "kern.tx",
                                        "leaf": witness_leaf(tx)}
                                       for why, tx, key in witnessed],
                      "root": ref.merkle_root(NETWORK, [bytes.fromhex(witness_leaf(tx))
                                                        for _, tx, _ in witnessed]).hex()},
        "refused": refused,
        "judged": judged,
        "lifting": lifting,
    }


class _Gone:
    """What stands for a member that a case takes away."""


_GONE = _Gone()
