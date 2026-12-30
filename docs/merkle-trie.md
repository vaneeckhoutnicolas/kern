# State trie — the function `trie` of the state root

This page describes the binary trie of Kern. It is one of the two functions a state can name for its root, `json` and `trie`: the genesis of a network gives the first one, and a protocol vote can change it. The rule is in section 4.6 of [`hybrid-signatures.md`](hybrid-signatures.md) and in section 9.13 of [`api-stability.md`](api-stability.md), with test vectors. The code is in [`kern/state.py`](https://github.com/vaneeckhoutnicolas/kern/blob/main/kern/state.py).

**No proof of an account exists today.** No format of proof is defined, and the node serves none. A header commits to the state through one hash: whoever has the whole state can compute it, and a client that follows headers alone checks nothing of an account.

---

## What the two functions hash

```
json:  state_root = H("kern.state", the state)
trie:  state_root = H("kern.state", the state, in which balances, nonces and contracts
                                    are replaced by one field: accounts_root)
```

`H` is the one hash function of Kern, SHA3-384 over a domain, the identifier of the network and the data (section 4.1 of the note). In both cases the data is the canonical JSON of an object, and every field of the state is under the root: the validators, the registry of keys, the proposals, the parameters and the constants are hashed as they are, whichever function computes it.

With `trie`, the three tables keyed by address leave the object, and `accounts_root`, the root of the trie of the accounts, stands for them.

## The accounts

An account is an address that is in `balances`, in `nonces` or in `contracts`. The value of its leaf is the canonical JSON of:

| Field | Meaning |
|---|---|
| `balance` | What the address holds, 0 when it is not in `balances` |
| `nonce` | Its nonce, 0 when it is not in `nonces` |
| `code_hash` | For a contract, `H("kern.code", ...)` of its code |
| `storage_root` | For a contract, `H("kern.storage", ...)` of the canonical JSON of its storage |

The storage of a contract is one hash, not a trie of its own. The keys of an account are not in the trie: they are in the registry, which is under the state root beside `accounts_root`.

## The trie

A binary trie: each node has two children, and the account of an address is reached by following the bits of its position, from the most significant bit of the first byte.

```
position      = H("kern.trie.key", address)                                 384 bits
node(S, d)    = 48 zero bytes                                               if S is empty
              = H("kern.trie.leaf", count || bits || length || value)       if S holds one account
              = H("kern.trie.branch", node(S0, d + 1) || node(S1, d + 1))   otherwise
accounts_root = node(every account, 0)
```

`S` is the set of the accounts whose positions share their first `d` bits; `S0` holds those whose next bit is 0, and `S1` those whose next bit is 1. In a leaf:

- `count` is how many bits of the position the path has not used, 384 - d, on 2 bytes;
- `bits` are those bits, the first one in the top of the first byte, completed with zero bits to a whole number of bytes;
- `length` is the number of bytes of the value, on 4 bytes.

What follows from that:

- **One shape.** The root depends on the set of accounts alone, not on the order in which they came. A leaf sits at the first depth where no other position shares its path.
- **No confusion between a leaf and a branch.** They are hashed under two domains.
- **Positions are spread by a hash.** An address does not choose where it sits: two addresses at one position would take a collision of `H`.
- **A root holds for one network.** Its identifier is in every hash.

## What it costs

A node computes a root from the state, for every block: with `json` it hashes the whole state, and with `trie` it hashes each account, then the branches, then the rest of the state. Nothing is kept from one block to the next. Both grow with the state.

## Reference

In [`kern/state.py`](https://github.com/vaneeckhoutnicolas/kern/blob/main/kern/state.py): `account` and `accounts`, `trie_key`, `trie_leaf`, `trie_root`, `accounts_root`, `hashed_state` and `state_root`. [`tests/test_state.py`](https://github.com/vaneeckhoutnicolas/kern/blob/main/tests/test_state.py) compares them with the vectors of the note (`tests/vectors/kern/profile.json`), and with those of whole states (`tests/vectors/kern/schemas.json`), which a program written in Go computes too.
