# Test vectors

Vectors that the cryptography of Kern must answer correctly, kept in the
repository so that the tests need no network and so that the Go client runs
the same files.

| Directory | What | From |
|---|---|---|
| `rfc10073/` | Composite ML-DSA, every combination of the standard; Kern uses `id-MLDSA65-ECDSA-P384-SHA512` | IETF, LAMPS working group |
| `nist-acvp/` | ML-DSA key generation and signature verification (FIPS 204); Kern uses the ML-DSA-65 groups, and for verification the external, pure interface. SLH-DSA key generation, signature generation and signature verification (FIPS 205), as three extracts: the test groups of the two parameter sets of `kern/slhdsa.py` | NIST, ACVP Server |
| `wycheproof/` | ML-DSA-65 (verification, and signing from seeds), ECDSA on P-384 with SHA-384, and Ed25519, with many malformed inputs | Project Wycheproof, C2SP |
| `kern/` | The reference vectors of the signature profile (`docs/hybrid-signatures.md`, section 17): its byte rules, the cases of the rules for ECDSA on P-384 and for Ed25519 on which implementations disagree, what precompile 0x01 answers to those of Ed25519 its input can hold, composite signatures exchanged between two programs. The vectors of the schemas of structure version 1 (`docs/api-stability.md`, section 9), and those of that structure whose signatures are real. And the Go program that recomputes them | This repository |

`SOURCES.json` lists every file of this directory with its origin.

## Who runs them

- `tests/test_composite.py` and `tests/test_keys.py` run all of them
  against `kern.composite` and `kern.keys`, and `tests/test_profile_vectors.py`
  recomputes those of `kern/` with the Python references.
- `tests/test_precompile_0x01.py` runs `kern/precompile_0x01.json` through
  precompile 0x01 of the Mini-EVM, and builds that file again with
  `tests/ed25519_reference.py`.
- `tests/test_schema_vectors.py` runs `kern/schemas.json` through
  `tests/schema_reference.py`, which is section 9 of `docs/api-stability.md`
  as executable text.
- `tests/test_schemas.py` runs the vectors of the first and the third
  chapters of that file, and, from `kern/profile.json`, the Mini-EVM
  entry, the four objects of the third chapter and the two hashes under
  `kern.rollup.program` and `kern.evm.code`, through `kern.schemas`, and
  compares that module with the reference on objects drawn at random.
- `tests/test_state.py` runs its states, its accounts and its genesis, and
  the state roots and the state trie of `kern/profile.json`, through
  `kern.state`, and compares that module with the reference the same way.
- `tests/test_transition.py` runs every family of that file that a block
  reads, its whole blocks, its rotations and the moments of its blocks
  included, through `kern.transition`, and compares that module with the
  reference on blocks drawn at random. `tests/test_protected_parameters.py`
  applies the whole blocks again, to hold what no proposal changes.
- `tests/test_emergency_vectors.py` runs the member `emergency` of
  `kern/profile.json` through `kern.keys` and `kern.emergency`: the keys,
  the signatures and the objects of an emergency, and every verdict of a
  form and on a state. `tests/emergency_reference.py` builds that member
  for `tests/profile_reference.py`, from the tables of section 9 of
  `docs/api-stability.md` and without `kern.emergency`, and the Go program
  reads it with tables of its own and verifies every signature with its
  own verification of SLH-DSA.
- `tests/test_signed_vectors.py` runs `kern/signed.json`, the vectors of
  structure version 1 whose signatures are real, through `kern.transition`
  and `kern.state`, every signature verified, and sees that
  `tests/signed_vectors.py` writes the file again, to the byte, from the
  signatures it holds.
- `tests/test_slhdsa.py` runs the three extracts of `nist-acvp/` through
  `kern.slhdsa`: every key, every signature and every verdict of the test
  groups they keep. The Go program runs their twenty keys, their 56
  verdicts and their 56 signatures, with a key generation and a
  verification written with its standard library, which has no SLH-DSA;
  it signs nothing with it.
- `kern/profile_check.go` does the same with the Go standard library alone.
  The continuous integration runs it on every pull request, on the vectors
  of `kern/` and, with `-official`, on the official files. With `-signed`
  it reads `kern/signed.json`, every signature verified, and makes again,
  byte for byte, the half of its signatures that it made; the continuous
  integration runs that mode too, and `tests/signed_vectors.py` runs it on
  the file it builds, which it keeps only if the Go program accepts it.

## Unchanged copies, and three extracts

A file that comes from elsewhere is the original, byte for byte: its
SHA-256 can be compared with the file at the commit named in
`SOURCES.json`. Nothing in it is extracted or reformatted.

Three files of `nist-acvp/` are the exception. The official files of NIST
for SLH-DSA hold twelve parameter sets, and weigh 69 megabytes together.
`kern/slhdsa.py` has two of these sets, and not the pre-hash mode. Each
file `SLH-DSA-*.json` is an extract: the test groups of these two sets
where the mode is not pre-hash, each as NIST writes it, character for
character and in its order, between the text that precedes the first
group of the official file and the text that follows its last one.
`scripts/extract_vectors.py` draws an extract from an official file, and
gives the same extract again when it is run on an extract. `SOURCES.json`
records the official file an extract is drawn from, with its commit, its
size and its SHA-256, and the size and the SHA-256 of the extract.

`.gitattributes` keeps git from converting line endings in the three
directories of official files, and `tests/test_vectors.py` refuses a file
of this directory that `SOURCES.json` does not list, and an official file
or an extract whose size or SHA-256 differs.

The files of `kern/` are built in this repository by the programs
`SOURCES.json` names. They are text for git, which may convert their line
endings: what holds them is their content, recomputed by the tests.

## Frozen values

The signature profile was frozen on 12 November 2026
(`docs/hybrid-signatures.md`, section 18): the values of its vectors no
longer change. `kern/freeze.json` holds a digest of every value the three
vector files of `kern/` had on that day, and `tests/test_vectors.py`
fails when one of them changes or disappears. Vectors can be added for a
rule that exists: a new member in a file, or new cases at the end of a
list.

`kern/schemas.json` is not one of the three: the schemas it holds are a
draft under review, and the file is rebuilt with them.

`kern/signed.json` is not one of them either. It is kept as it was built,
as `kern/composite_signatures.json` is: the signatures it holds that were
made in Python are drawn at random, so the tests do not build it again.
`tests/test_vectors.py` holds a digest of it, and
`tests/test_signed_vectors.py` sees that it is what
`tests/signed_vectors.py` writes from the signatures it holds. Its states
have the fee floor on, at two values the program takes as arguments: a
file built again for other values takes a new digest.

`kern/precompile_0x01.json` is not one of them either: it is an addition,
for a rule that exists. `tests/test_vectors.py` holds a digest of it too,
and `tests/ed25519_reference.py` builds it again, to the last value:
nothing in it is drawn at random.

## Licences

- `rfc10073/`: IETF Trust, see `rfc10073/NOTICE.md`.
- `nist-acvp/`: NIST, see `nist-acvp/NOTICE.md`, which also says how the
  three extracts differ from the official files.
- `wycheproof/`: Apache License 2.0, see `wycheproof/LICENSE`.
- `kern/`: Apache License 2.0, like the rest of this repository.

## Updating

A vector does not expire: it states what the standard says. Upstream files
change when cases are added, and rarely when one is corrected.

1. `python scripts/check_vectors_upstream.py` lists the official files that
   differ from the head of their repository. A scheduled workflow runs it
   every month and fails when one does; it changes nothing.
2. Read the difference. These files fix the verdicts of consensus code.
3. Replace the file with the new original, update its entry in
   `SOURCES.json` (commit, date, size, SHA-256), run the tests and the Go
   program, which assert the number of cases of each file. For an extract,
   the new original is not kept: run `scripts/extract_vectors.py` on it,
   replace the extract, and update both records of its entry, those of the
   official file and those of the extract.

The list of errata on the page of FIPS 204 is read at each release
(`docs/release-tagging.md`).
