// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors

// A second implementation of the signature profile of Kern
// (docs/hybrid-signatures.md), written with the Go standard library alone
// and independently of tests/profile_reference.py. It recomputes every
// value of profile.json, every verdict of ed25519_edge_cases.json and of
// p384_edge_cases.json, and every answer of precompile_0x01.json, two files
// it reads next to the first, verifies the composite signatures of
// composite_signatures.json, those made in Python and those it made itself,
// refuses what must be refused, and fails on the first difference. The
// objects of an emergency in profile.json it reads with tables of its own,
// written from docs/api-stability.md, and verifies their signatures with its
// own verification of SLH-DSA.
//
//	go run profile_check.go profile.json ed25519_edge_cases.json composite_signatures.json
//
// With -official it runs the official vectors kept whole in the directory
// given, the files tests/test_composite.py runs in Python, and must reach
// the same verdicts: RFC 10073 for the combination Kern uses, NIST and
// Project Wycheproof for ML-DSA-65, Project Wycheproof for ECDSA on P-384
// with SHA-384 under the rule of section 2.6, and for Ed25519 under the
// rule of section 2.5; and NIST for SLH-DSA, the keys, the verdicts and the
// signatures of its two parameter sets of Kern, with the key generation and
// the verification of this program.
//
//	go run profile_check.go -official ..
//
// With -schemas it checks the vectors of the schemas of structure version 1
// (docs/api-stability.md, section 9), which tests/schema_vectors.py builds
// with tests/schema_reference.py: the tables of this program were written
// from the document, and must accept and refuse the same objects, compute
// the same roots, charge the same blocks, decide the same proposals,
// release the same payments, mint the same rewards, count the same votes,
// take the same slashes, record the same rotations, lead whole blocks to
// the same states and say of the same blocks that they come too soon.
//
//	go run profile_check.go -schemas schemas.json
//
// With -sign it prints the signatures it makes, the list kept under "go"
// in composite_signatures.json:
//
//	go run profile_check.go -sign composite_signatures.json
//
// With -signed it checks the vectors of structure version 1 whose
// signatures are real (docs/api-stability.md, section 9.11), which
// tests/signed_vectors.py builds: every signature verified with the key of
// its level, it must give the same verdicts and the same roots to the whole
// blocks, the same verdicts to the headers, the propose messages, the
// votes, the certificates and the final blocks on the state before their
// block, and the same draws, quorums and backup keys; and it makes again,
// byte for byte, the half of the signatures that it made itself.
//
//	go run profile_check.go -signed signed.json
//
// With -signer it makes that half: tests/signed_vectors.py runs it and
// sends it one request a line.
//
//	go run profile_check.go -signer
//
// Needs Go 1.27 or later, for crypto/mldsa. Not part of the node and not
// run by the test suite, which is Python; the continuous integration runs
// the first three commands and the one with -signed on every pull request,
// and tests/signed_vectors.py runs the one with -signed on the file it
// builds.
package main

import (
	"bufio"
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/sha3"
	"crypto/sha512"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/big"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

// ---------------------------------------------------------------- section 4.3: canonical JSON

func writeString(s string, out *bytes.Buffer) error {
	if !utf8.ValidString(s) {
		return errors.New("string that is not valid UTF-8")
	}
	out.WriteByte('"')
	for _, r := range s {
		switch {
		case r == '"':
			out.WriteString(`\"`)
		case r == '\\':
			out.WriteString(`\\`)
		case r == '\b':
			out.WriteString(`\b`)
		case r == '\f':
			out.WriteString(`\f`)
		case r == '\n':
			out.WriteString(`\n`)
		case r == '\r':
			out.WriteString(`\r`)
		case r == '\t':
			out.WriteString(`\t`)
		case r < 0x20:
			fmt.Fprintf(out, `\u%04x`, r)
		default:
			out.WriteRune(r)
		}
	}
	out.WriteByte('"')
	return nil
}

func writeValue(v any, out *bytes.Buffer) error {
	switch t := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys) // byte order, which is the order of UTF-8
		out.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				out.WriteByte(',')
			}
			if err := writeString(k, out); err != nil {
				return err
			}
			out.WriteByte(':')
			if err := writeValue(t[k], out); err != nil {
				return err
			}
		}
		out.WriteByte('}')
	case []any:
		out.WriteByte('[')
		for i, item := range t {
			if i > 0 {
				out.WriteByte(',')
			}
			if err := writeValue(item, out); err != nil {
				return err
			}
		}
		out.WriteByte(']')
	case string:
		return writeString(t, out)
	case json.Number:
		n, err := strconv.ParseInt(t.String(), 10, 64) // no float on the way
		if err != nil {
			return errors.New("not an integer of 64 bits")
		}
		out.WriteString(strconv.FormatInt(n, 10))
	case bool:
		if t {
			out.WriteString("true")
		} else {
			out.WriteString("false")
		}
	default:
		return errors.New("value with no canonical form") // null
	}
	return nil
}

func canonicalJSON(v any) ([]byte, error) {
	var out bytes.Buffer
	if err := writeValue(v, &out); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// parse reads JSON without ever going through a floating point number.
func parse(data []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var v any
	err := dec.Decode(&v)
	return v, err
}

func decodeCanonical(data []byte) (any, error) {
	v, err := parse(data)
	if err != nil {
		return nil, err
	}
	again, err := canonicalJSON(v)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(again, data) {
		return nil, errors.New("not the canonical encoding")
	}
	return v, nil
}

// ---------------------------------------------------------------- section 4.1: one hash function

func h(domain string, network, data []byte) []byte {
	if len(domain) < 1 || len(domain) > 255 || len(network) != 32 {
		panic("domain of 1 to 255 bytes, network identifier of 32 bytes")
	}
	d := sha3.New384()
	d.Write([]byte{byte(len(domain))})
	d.Write([]byte(domain))
	d.Write(network)
	d.Write(data)
	return d.Sum(nil)
}

func join(parts ...[]byte) []byte { return bytes.Join(parts, nil) }

// ---------------------------------------------------------------- section 4.4: Merkle trees

func merkleRoot(network []byte, items [][]byte) []byte {
	n := len(items)
	switch n {
	case 0:
		return h("kern.merkle.empty", network, nil)
	case 1:
		return h("kern.merkle.leaf", network, items[0])
	}
	k := 1
	for k*2 < n {
		k *= 2
	}
	return h("kern.merkle.node", network, join(merkleRoot(network, items[:k]), merkleRoot(network, items[k:])))
}

// ---------------------------------------------------------------- section 3.2: key derivation

const derivationLabel = "KERN-KEY-DERIVATION-V2"

func hmac512(key, data []byte) []byte {
	m := hmac.New(sha512.New, key)
	m.Write(data)
	return m.Sum(nil)
}

func extract(seed []byte) []byte { return hmac512(make([]byte, 64), seed) }

// infoOf is the info of one expansion. The scheme number is the first
// thing that differs between the backup key of an identity, of scheme 1,
// and its key of an emergency, of scheme 2: the two are of one parameter
// set, and expand components of the same names.
func infoOf(scheme byte, network []byte, component string) []byte {
	return join([]byte(derivationLabel), []byte{scheme}, network, []byte(component))
}

func info(network []byte, component string) []byte { return infoOf(0x01, network, component) }

// deriveOf is the output of one component: the first bytes of T(1). 32 of
// them for the seed of ML-DSA and for the key for contracts, 56 for the
// scalar of P-384, 24 for each of the three values of a key of FIPS 205,
// whose n is 24 bytes.
func deriveOf(scheme byte, seed, network []byte, component string) []byte {
	size := 32
	if strings.HasPrefix(component, "slhdsa192") {
		size = 24
	} else if component == "ecdsap384" {
		size = 56
	}
	return hmac512(extract(seed), join(infoOf(scheme, network, component), []byte{0x01}))[:size]
}

func derive(seed, network []byte, component string) []byte {
	return deriveOf(0x01, seed, network, component)
}

// ---------------------------------------------------------------- section 3.2: the key generation of FIPS 205
//
// The backup key of an identity and its keys of an emergency are public
// keys of SLH-DSA. The standard library has no SLH-DSA: what follows is
// slh_keygen_internal (FIPS 205, algorithm 18) for the two parameter sets
// Kern uses. It signs nothing; the verification of the standard is written
// at the end of this program. With -official it rebuilds the keys of NIST
// that the repository keeps.

// What the key generation needs of a parameter set: n, the bytes of a hash
// value and of each of the three values a key is built from; d, the layers
// of the hypertree; hp, the height of one of its trees.
type slhSet struct{ n, d, hp int }

var slhSets = map[string]slhSet{
	"SLH-DSA-SHAKE-192s": {24, 7, 9},
	"SLH-DSA-SHAKE-192f": {24, 22, 3},
}

// The types of an address that the key generation uses.
const (
	slhWotsHash = 0
	slhWotsPK   = 1
	slhTree     = 2
	slhWotsPRF  = 5
)

// slhShake is SHAKE256 of its inputs one after the other, on n bytes: PRF,
// F, H and T of the standard are this function for these two sets.
func slhShake(n int, parts ...[]byte) []byte {
	hash := sha3.NewSHAKE256()
	for _, part := range parts {
		hash.Write(part)
	}
	out := make([]byte, n)
	hash.Read(out)
	return out
}

// slhWord is one word of an address: 4 bytes, the most significant first.
func slhWord(value int) []byte {
	return binary.BigEndian.AppendUint32(nil, uint32(value))
}

// slhHead is the first 20 bytes of the 32 of an address: its layer, its
// tree on 12 bytes, and its type. A key generation computes one tree, tree
// 0 of the top layer, so the tree is written as 8 zero bytes and one word.
func slhHead(layer, tree, kind int) []byte {
	head := slhWord(layer)
	head = append(head, make([]byte, 8)...)
	head = append(head, slhWord(tree)...)
	return append(head, slhWord(kind)...)
}

// slhWotsPublicKey is wots_pkGen: each of the 2n+3 chains starts from a
// secret value and is walked to its end, 15 steps away; the ends are
// compressed to one hash value.
func slhWotsPublicKey(n int, skSeed, pkSeed []byte, layer, tree, keypair int) []byte {
	pair, zero := slhWord(keypair), slhWord(0)
	secretHead, stepHead := slhHead(layer, tree, slhWotsPRF), slhHead(layer, tree, slhWotsHash)
	ends := make([]byte, 0, (2*n+3)*n)
	for chain := 0; chain < 2*n+3; chain++ {
		index := slhWord(chain)
		value := slhShake(n, pkSeed, secretHead, pair, index, zero, skSeed)
		for position := 0; position < 15; position++ {
			value = slhShake(n, pkSeed, stepHead, pair, index, slhWord(position), value)
		}
		ends = append(ends, value...)
	}
	return slhShake(n, pkSeed, slhHead(layer, tree, slhWotsPK), pair, zero, zero, ends)
}

// slhTreeRoot is the root of one tree of the hypertree, as xmss_node gives
// it: the WOTS+ public keys of its leaves, then each node from its two
// children.
func slhTreeRoot(n, hp int, skSeed, pkSeed []byte, layer, tree int) []byte {
	level := make([][]byte, 1<<hp)
	for leaf := range level {
		level[leaf] = slhWotsPublicKey(n, skSeed, pkSeed, layer, tree, leaf)
	}
	head, zero := slhHead(layer, tree, slhTree), slhWord(0)
	for height := 1; height <= hp; height++ {
		above := make([][]byte, len(level)/2)
		for index := range above {
			above[index] = slhShake(n, pkSeed, head, zero, slhWord(height), slhWord(index), level[2*index], level[2*index+1])
		}
		level = above
	}
	return level[0]
}

// slhKeygen is slh_keygen_internal: the secret key, then the public key,
// of the key pair that three values of n bytes give. The public key is
// PK.seed and the root of the top tree; the secret key is SK.seed, SK.prf
// and the public key.
func slhKeygen(name string, skSeed, skPrf, pkSeed []byte) (secret, public []byte, err error) {
	set, known := slhSets[name]
	if !known {
		return nil, nil, fmt.Errorf("unknown parameter set %q", name)
	}
	if len(skSeed) != set.n || len(skPrf) != set.n || len(pkSeed) != set.n {
		return nil, nil, fmt.Errorf("each of the three values is %d bytes", set.n)
	}
	public = join(pkSeed, slhTreeRoot(set.n, set.hp, skSeed, pkSeed, set.d-1, 0))
	return join(skSeed, skPrf, public), public, nil
}

const backupKeySize = 48

// What a seed gives beside its hybrid key: under scheme 1 the backup key
// of the identity, under schemes 2 and 3 its two keys of an emergency.
type slhKeyOf struct {
	name       string
	components []string
}

var slhKeysOf = map[byte]slhKeyOf{
	1: {"SLH-DSA-SHAKE-192s", []string{"slhdsa192s-sk-seed", "slhdsa192s-sk-prf", "slhdsa192s-pk-seed"}},
	2: {"SLH-DSA-SHAKE-192s", []string{"slhdsa192s-sk-seed", "slhdsa192s-sk-prf", "slhdsa192s-pk-seed"}},
	3: {"SLH-DSA-SHAKE-192f", []string{"slhdsa192f-sk-seed", "slhdsa192f-sk-prf", "slhdsa192f-pk-seed"}},
}

// slhPublicKey is the public key a seed gives under a scheme number, on
// one network: PK.seed, then PK.root, 48 bytes.
func slhPublicKey(scheme byte, seed, network []byte) []byte {
	of, known := slhKeysOf[scheme]
	if !known {
		panic(fmt.Sprintf("no key of FIPS 205 under scheme %d", scheme))
	}
	_, public, err := slhKeygen(of.name, deriveOf(scheme, seed, network, of.components[0]),
		deriveOf(scheme, seed, network, of.components[1]), deriveOf(scheme, seed, network, of.components[2]))
	if err != nil {
		panic(err)
	}
	return public
}

// ---------------------------------------------------------------- sections 5 and 6

const alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

func base58(data []byte) string {
	n := new(big.Int).SetBytes(data)
	out := ""
	mod := new(big.Int)
	for n.Sign() > 0 {
		n.DivMod(n, big.NewInt(58), mod)
		out = string(alphabet[mod.Int64()]) + out
	}
	for _, b := range data {
		if b != 0 {
			break
		}
		out = "1" + out
	}
	return out
}

func addressFromHash(network, digest []byte) string {
	body := join([]byte{0x7b, 0x03, 0x39}, digest)
	return base58(join(body, h("kern.checksum", network, body)[:4]))
}

// accountAddress is the address of an account of scheme 1.
func accountAddress(network, publicKey, backupKey []byte) (string, []byte) {
	return addressOfPair(network, 0x01, publicKey, backupKey)
}

// addressOfPair is the address of an account: the hash of the scheme number
// of its first pair of keys, 1 or 2, of the public key and of the backup
// key, in that order. It commits to both keys.
func addressOfPair(network []byte, scheme byte, publicKey, backupKey []byte) (string, []byte) {
	digest := h("kern.addr", network, join([]byte{scheme}, publicKey, backupKey))
	return addressFromHash(network, digest), digest
}

// witnessLeaf is the leaf of a transaction in the witness tree. Bit 0 of
// the flags says that the transaction carries the two keys of its sender,
// the public key and then the backup key; bit 1 that it carries a second
// signature.
func witnessLeaf(network, transactionID, signature, publicKey, backupKey, second []byte) []byte {
	flags := byte(0)
	if publicKey != nil {
		flags |= 1
	}
	if second != nil {
		flags |= 2
	}
	return h("kern.witness", network, join(transactionID, []byte{flags}, publicKey, backupKey, signature, second))
}

func pattern(length, factor, offset int) []byte {
	out := make([]byte, length)
	for i := range out {
		out[i] = byte((factor*i + offset) % 256)
	}
	return out
}

// framedPattern is a pattern whose bytes 3,309 and 3,310 are 0x30 and the
// number of bytes after them, as the ECDSA part of a signature begins.
func framedPattern(length, factor, offset int) []byte {
	out := pattern(length, factor, offset)
	out[mldsaSignatureSize], out[mldsaSignatureSize+1] = 0x30, byte(length-mldsaSignatureSize-2)
	return out
}

// ---------------------------------------------------------------- section 5: text forms

func textOf(prefix string, data []byte) string {
	return prefix + base64.RawURLEncoding.EncodeToString(data)
}

// decodeText accepts one text per value: the exact prefix, the exact
// length, the 64 characters of base64url and unused bits at zero. The
// bytes are encoded again and compared, which also refuses the line feeds
// that the decoder of the standard library skips.
func decodeText(prefix string, size int, text string) ([]byte, error) {
	if len(text) != len(prefix)+(4*size+2)/3 || !strings.HasPrefix(text, prefix) {
		return nil, errors.New("not the prefix and the length of this text form")
	}
	data, err := base64.RawURLEncoding.Strict().DecodeString(text[len(prefix):])
	if err != nil {
		return nil, err
	}
	if len(data) != size || textOf(prefix, data) != text {
		return nil, errors.New("not the one text of these bytes")
	}
	return data, nil
}

// decodeSignatureText reads the text of a signature: 3,317 to 3,412 bytes
// written as one text, then framed as section 6.3 says.
func decodeSignatureText(text string) ([]byte, error) {
	for size := signatureMinSize; size <= signatureMaxSize; size++ {
		if len(text) == len("ksig1.")+(4*size+2)/3 {
			data, err := decodeText("ksig1.", size, text)
			if err != nil {
				return nil, err
			}
			if !isFramed(data) {
				return nil, errors.New("an ECDSA part that does not begin with 0x30 and its length")
			}
			return data, nil
		}
	}
	return nil, errors.New("not the prefix and a length of the text of a signature")
}

// ---------------------------------------------------------------- section 4.1: the other byte layouts

// proposerDraw is the first 8 bytes of the hash of the entry of a level and
// of the round on 4 bytes, read as an integer.
func proposerDraw(network, entry []byte, round uint32) uint64 {
	data := binary.BigEndian.AppendUint32(append([]byte{}, entry...), round)
	return binary.BigEndian.Uint64(h("kern.proposer", network, data)[:8])
}

// drawEntry is what the draw of the level after a state reads: the seed of
// the epoch the state holds, its last 8 bytes XORed with that level on 8
// bytes, most significant byte first.
func drawEntry(seed []byte, level uint64) []byte {
	entry := append([]byte{}, seed...)
	var written [8]byte
	binary.BigEndian.PutUint64(written[:], level)
	for i := range written {
		entry[len(entry)-8+i] ^= written[i]
	}
	return entry
}

func evmCreate(network, creator []byte, nonce uint64) []byte {
	return h("kern.evm.create", network, binary.BigEndian.AppendUint64(append([]byte{}, creator...), nonce))[:20]
}

func evmCreate2(network, creator, salt, creationCode []byte) []byte {
	return h("kern.evm.create2", network, join(creator, salt, h("kern.evm.code", network, creationCode)))[:20]
}

// evmSigner is what precompile 0x01 returns, after 12 zero bytes, for the
// Ed25519 public key whose signature it has verified.
func evmSigner(network, publicKey []byte) []byte {
	return h("kern.evm.signer", network, publicKey)[:20]
}

// precompile01 is what precompile 0x01 returns for an input: a message of
// 32 bytes, a public key of 32 and a signature of 64, and nothing after
// them. An input of another length is refused on its length alone, as a
// signature the rule of section 2.5 refuses: 32 zero bytes.
func precompile01(network, input []byte) []byte {
	if len(input) != 128 || !strictVerify(input[32:64], input[:32], input[64:]) {
		return make([]byte, 32)
	}
	return join(make([]byte, 12), evmSigner(network, input[32:64]))
}

// ---------------------------------------------------------------- section 4.6: the state trie and the state root

const keyBits = 384

func bit(key []byte, i int) byte { return key[i/8] >> (7 - uint(i%8)) & 1 }

// trieLeaf states how many bits of the key are left at this depth, then
// those bits, then the length of the value on 4 bytes, then the value.
func trieLeaf(network, key []byte, depth int, value []byte) []byte {
	count := keyBits - depth
	packed := make([]byte, (count+7)/8)
	for i := 0; i < count; i++ {
		packed[i/8] |= bit(key, depth+i) << (7 - uint(i%8))
	}
	data := binary.BigEndian.AppendUint16(nil, uint16(count))
	data = append(data, packed...)
	data = binary.BigEndian.AppendUint32(data, uint32(len(value)))
	return h("kern.trie.leaf", network, append(data, value...))
}

type entry struct{ key, value []byte }

func trieNode(network []byte, entries []entry, depth int) []byte {
	switch len(entries) {
	case 0:
		return make([]byte, 48) // an empty subtree
	case 1:
		return trieLeaf(network, entries[0].key, depth, entries[0].value)
	}
	if depth == keyBits {
		panic("two entries with the same key")
	}
	var left, right []entry
	for _, e := range entries {
		if bit(e.key, depth) == 0 {
			left = append(left, e)
		} else {
			right = append(right, e)
		}
	}
	return h("kern.trie.branch", network, join(trieNode(network, left, depth+1), trieNode(network, right, depth+1)))
}

var accountMaps = []string{"balances", "nonces", "contracts"}

func accountObject(network []byte, state map[string]any, address string) map[string]any {
	of := func(name string) any {
		m, _ := state[name].(map[string]any)
		return m[address]
	}
	out := map[string]any{"balance": json.Number("0"), "nonce": json.Number("0")}
	if v := of("balances"); v != nil {
		out["balance"] = v
	}
	if v := of("nonces"); v != nil {
		out["nonce"] = v
	}
	if contract, ok := of("contracts").(map[string]any); ok {
		storage, err := canonicalJSON(contract["storage"])
		if err != nil {
			panic(err)
		}
		out["code_hash"] = hex.EncodeToString(h("kern.code", network, []byte(contract["code"].(string))))
		out["storage_root"] = hex.EncodeToString(h("kern.storage", network, storage))
	}
	return out
}

func accountsRoot(network []byte, state map[string]any) []byte {
	seen := map[string]bool{}
	for _, name := range accountMaps {
		m, _ := state[name].(map[string]any)
		for address := range m {
			seen[address] = true
		}
	}
	addresses := make([]string, 0, len(seen))
	for address := range seen {
		addresses = append(addresses, address)
	}
	sort.Strings(addresses)
	entries := make([]entry, len(addresses))
	for i, address := range addresses {
		value, err := canonicalJSON(accountObject(network, state, address))
		if err != nil {
			panic(err)
		}
		entries[i] = entry{h("kern.trie.key", network, []byte(address)), value}
	}
	return trieNode(network, entries, 0)
}

// hashedState is the object hashed into the state root: the state itself
// with the function json; with the function trie, the three maps keyed by
// address are replaced by the root of their trie.
func hashedState(network []byte, state map[string]any) []byte {
	hashed := state
	switch state["state_root_function"] {
	case "json":
	case "trie":
		hashed = map[string]any{"accounts_root": hex.EncodeToString(accountsRoot(network, state))}
		for name, value := range state {
			if name != "balances" && name != "nonces" && name != "contracts" {
				hashed[name] = value
			}
		}
	default:
		panic("the state names its root function: json or trie")
	}
	out, err := canonicalJSON(hashed)
	if err != nil {
		panic(err)
	}
	return out
}

// ---------------------------------------------------------------- section 2.5: Ed25519, one verdict

var (
	fieldP, _ = new(big.Int).SetString("7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed", 16)
	orderL, _ = new(big.Int).SetString("1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3ed", 16)
	curveD    = func() *big.Int {
		d := new(big.Int).ModInverse(big.NewInt(121666), fieldP)
		d.Mul(d, big.NewInt(-121665))
		return d.Mod(d, fieldP)
	}()
	sqrtM1 = new(big.Int).Exp(big.NewInt(2), new(big.Int).Rsh(new(big.Int).Sub(fieldP, big.NewInt(1)), 2), fieldP)
)

type point struct{ x, y *big.Int }

func isIdentity(a point) bool { return a.x.Sign() == 0 && a.y.Cmp(big.NewInt(1)) == 0 }

func addPoints(a, b point) point {
	mul := func(u, v *big.Int) *big.Int { return new(big.Int).Mod(new(big.Int).Mul(u, v), fieldP) }
	k := mul(curveD, mul(mul(a.x, b.x), mul(a.y, b.y)))
	one := big.NewInt(1)
	xNum := new(big.Int).Add(mul(a.x, b.y), mul(b.x, a.y))
	yNum := new(big.Int).Add(mul(a.y, b.y), mul(a.x, b.x))
	xDen := new(big.Int).ModInverse(new(big.Int).Mod(new(big.Int).Add(one, k), fieldP), fieldP)
	yDen := new(big.Int).ModInverse(new(big.Int).Mod(new(big.Int).Sub(one, k), fieldP), fieldP)
	return point{mul(xNum, xDen), mul(yNum, yDen)}
}

func scalarMul(n *big.Int, a point) point {
	result := point{big.NewInt(0), big.NewInt(1)}
	addend := a
	for i := 0; i < n.BitLen(); i++ {
		if n.Bit(i) == 1 {
			result = addPoints(result, addend)
		}
		addend = addPoints(addend, addend)
	}
	return result
}

// decodeStrictly follows RFC 8032, section 5.1.3: nil unless b is the one
// encoding of a point of the curve.
func decodeStrictly(b []byte) *point {
	if len(b) != 32 {
		return nil
	}
	le := make([]byte, 32)
	for i := range b {
		le[31-i] = b[i]
	}
	sign := uint(le[0] >> 7)
	le[0] &= 0x7f
	y := new(big.Int).SetBytes(le)
	if y.Cmp(fieldP) >= 0 {
		return nil
	}
	yy := new(big.Int).Mod(new(big.Int).Mul(y, y), fieldP)
	num := new(big.Int).Mod(new(big.Int).Sub(yy, big.NewInt(1)), fieldP)
	den := new(big.Int).ModInverse(new(big.Int).Mod(new(big.Int).Add(new(big.Int).Mul(curveD, yy), big.NewInt(1)), fieldP), fieldP)
	xx := new(big.Int).Mod(new(big.Int).Mul(num, den), fieldP)
	x := new(big.Int).Exp(xx, new(big.Int).Rsh(new(big.Int).Add(fieldP, big.NewInt(3)), 3), fieldP)
	if new(big.Int).Mod(new(big.Int).Mul(x, x), fieldP).Cmp(xx) != 0 {
		x.Mod(x.Mul(x, sqrtM1), fieldP)
	}
	if new(big.Int).Mod(new(big.Int).Mul(x, x), fieldP).Cmp(xx) != 0 {
		return nil
	}
	if x.Bit(0) != sign {
		x.Mod(x.Neg(x), fieldP)
	}
	if x.Bit(0) != sign { // x is 0 and the sign bit is set
		return nil
	}
	return &point{x, y}
}

// isAKey is rule 2 alone, the check made when a key is recorded: the
// canonical encoding of a point of the subgroup of prime order, other than
// the identity.
func isAKey(publicKey []byte) bool {
	a := decodeStrictly(publicKey)
	return a != nil && !isIdentity(*a) && isIdentity(scalarMul(orderL, *a))
}

func strictVerify(publicKey, message, signature []byte) bool {
	if len(publicKey) != 32 || len(signature) != 64 {
		return false
	}
	r := decodeStrictly(signature[:32])
	if r == nil || isIdentity(*r) {
		return false
	}
	le := make([]byte, 32)
	for i := 0; i < 32; i++ {
		le[31-i] = signature[32+i]
	}
	if new(big.Int).SetBytes(le).Cmp(orderL) >= 0 {
		return false
	}
	if !isAKey(publicKey) {
		return false
	}
	return ed25519.Verify(ed25519.PublicKey(publicKey), message, signature) // the exact equation
}

func lenientVerify(publicKey, message, signature []byte) bool {
	return len(publicKey) == 32 && ed25519.Verify(ed25519.PublicKey(publicKey), message, signature)
}

// ---------------------------------------------------------------- section 2.6: ECDSA on P-384, one verdict
//
// The rule of Kern for the ECDSA component of a composite signature,
// checked here with big integers, then the equation by crypto/ecdsa: the
// library is a test of conformance, not the definition.

var (
	p384Params = elliptic.P384().Params()
	p384HalfN  = new(big.Int).Rsh(p384Params.N, 1) // (n - 1) / 2: the highest s Kern accepts
)

const (
	p384Size          = 48
	ecdsaKeySize      = 97  // 0x04, then x and y on 48 bytes each
	ecdsaSignatureMin = 8   // DER: r and s of one byte each
	ecdsaSignatureMax = 103 // DER: r on 49 bytes, s on 48, being low
)

// p384PublicKeyIsValid is rule 1: 97 bytes, 0x04, x and y each below p, on
// the curve. The cofactor is 1: such a point is in the group of order n.
func p384PublicKeyIsValid(publicKey []byte) bool {
	if len(publicKey) != ecdsaKeySize || publicKey[0] != 0x04 {
		return false
	}
	x, y := new(big.Int).SetBytes(publicKey[1:1+p384Size]), new(big.Int).SetBytes(publicKey[1+p384Size:])
	p := p384Params.P
	if x.Cmp(p) >= 0 || y.Cmp(p) >= 0 {
		return false
	}
	right := new(big.Int).Mul(x, x)
	right.Mul(right, x)
	right.Sub(right, new(big.Int).Mul(big.NewInt(3), x))
	right.Add(right, p384Params.B)
	right.Mod(right, p)
	return new(big.Int).Mod(new(big.Int).Mul(y, y), p).Cmp(right) == 0
}

// derInteger reads the INTEGER of rule 2 that starts at at: 0x02, one byte
// of length from 1 to 49, the shortest big-endian encoding of a positive
// number. It returns the number and where it ends.
func derInteger(data []byte, at int) (*big.Int, int, bool) {
	if at+2 > len(data) || data[at] != 0x02 {
		return nil, 0, false
	}
	length := int(data[at+1])
	end := at + 2 + length
	if length < 1 || length > p384Size+1 || end > len(data) {
		return nil, 0, false
	}
	if data[at+2]&0x80 != 0 {
		return nil, 0, false // a negative number
	}
	if length > 1 && data[at+2] == 0 && data[at+3]&0x80 == 0 {
		return nil, 0, false // a zero byte that is not needed
	}
	return new(big.Int).SetBytes(data[at+2 : end]), end, true
}

// signatureValues is rules 2 to 4 with the highest s given: the low bound
// for the rule of Kern, n - 1 for the reading of the RFC.
func signatureValues(signature []byte, highest *big.Int) (*big.Int, *big.Int, bool) {
	if len(signature) < ecdsaSignatureMin || len(signature) > ecdsaSignatureMax+1 {
		return nil, nil, false
	}
	if signature[0] != 0x30 || int(signature[1]) != len(signature)-2 {
		return nil, nil, false
	}
	r, at, ok := derInteger(signature, 2)
	if !ok {
		return nil, nil, false
	}
	s, end, ok := derInteger(signature, at)
	if !ok || end != len(signature) {
		return nil, nil, false
	}
	one := big.NewInt(1)
	if r.Cmp(one) < 0 || r.Cmp(p384Params.N) >= 0 || s.Cmp(one) < 0 || s.Cmp(highest) > 0 {
		return nil, nil, false
	}
	return r, s, true
}

func equationHolds(publicKey, message, signature []byte) bool {
	public, err := ecdsa.ParseUncompressedPublicKey(elliptic.P384(), publicKey)
	if err != nil {
		return false
	}
	digest := sha512.Sum384(message)
	return ecdsa.VerifyASN1(public, digest[:], signature)
}

// p384Verify is the rule of Kern: the key, the encoding with the low s,
// then the equation of FIPS 186-5 with SHA-384.
func p384Verify(publicKey, message, signature []byte) bool {
	if !p384PublicKeyIsValid(publicKey) {
		return false
	}
	if _, _, ok := signatureValues(signature, p384HalfN); !ok {
		return false
	}
	return equationHolds(publicKey, message, signature)
}

// p384VerifyAsTheRFC is what RFC 10073 and FIPS 186-5 accept: the same,
// with a high s as well.
func p384VerifyAsTheRFC(publicKey, message, signature []byte) bool {
	if !p384PublicKeyIsValid(publicKey) {
		return false
	}
	if _, _, ok := signatureValues(signature, new(big.Int).Sub(p384Params.N, big.NewInt(1))); !ok {
		return false
	}
	return equationHolds(publicKey, message, signature)
}

func derOfInteger(value *big.Int) []byte {
	body := value.Bytes()
	if len(body) == 0 || body[0]&0x80 != 0 {
		body = append([]byte{0}, body...)
	}
	return join([]byte{0x02, byte(len(body))}, body)
}

// derSignature writes r and s as the rule reads them.
func derSignature(r, s *big.Int) []byte {
	content := join(derOfInteger(r), derOfInteger(s))
	return join([]byte{0x30, byte(len(content))}, content)
}

// twin is the other signature of the same message anyone can write without
// the key: (r, n - s).
func twin(signature []byte) []byte {
	r, s, ok := signatureValues(signature, new(big.Int).Sub(p384Params.N, big.NewInt(1)))
	if !ok {
		panic("not a signature in DER with r and s in range")
	}
	return derSignature(r, new(big.Int).Sub(p384Params.N, s))
}

// p384Scalar is the private scalar of FIPS 186-5, appendix A.2.1, from the
// 56 bytes of its component: d = (c mod (n - 1)) + 1.
func p384Scalar(material []byte) *big.Int {
	d := new(big.Int).Mod(new(big.Int).SetBytes(material), new(big.Int).Sub(p384Params.N, big.NewInt(1)))
	return d.Add(d, big.NewInt(1))
}

func p384PrivateKey(d *big.Int) *ecdsa.PrivateKey {
	key, err := ecdsa.ParseRawPrivateKey(elliptic.P384(), d.FillBytes(make([]byte, p384Size)))
	if err != nil {
		panic(err)
	}
	return key
}

// p384PublicKey is the point of a scalar, written uncompressed.
func p384PublicKey(d *big.Int) []byte {
	public, err := p384PrivateKey(d).PublicKey.Bytes()
	if err != nil {
		panic(err)
	}
	return public
}

// ecPrivateKey is the ECPrivateKey of RFC 5915 that RFC 10073 puts in a
// composite private key: version 1, the scalar on 48 bytes, the OID of
// secp384r1, no public key. 64 bytes.
func ecPrivateKey(d *big.Int) []byte {
	return join(unhex("303e0201010430"), d.FillBytes(make([]byte, p384Size)), unhex("a00706052b81040022"))
}

// p384Sign writes the ECDSA component the way the vectors are signed: the
// nonce of RFC 6979, which crypto/ecdsa uses when it is given no source of
// randomness, then the low s, then the DER of the rule. A node draws its
// nonce (section 2.6); the vectors must be rebuilt byte for byte.
func p384Sign(d *big.Int, message []byte) []byte {
	digest := sha512.Sum384(message)
	written, err := p384PrivateKey(d).Sign(nil, digest[:], crypto.SHA384)
	if err != nil {
		panic(err)
	}
	r, s, ok := signatureValues(written, new(big.Int).Sub(p384Params.N, big.NewInt(1)))
	if !ok {
		panic("crypto/ecdsa wrote a signature that the grammar of the rule refuses")
	}
	if s.Cmp(p384HalfN) > 0 {
		s = new(big.Int).Sub(p384Params.N, s)
	}
	return derSignature(r, s)
}

// ---------------------------------------------------------------- section 2.1: composite signatures

const (
	prefix             = "CompositeAlgorithmSignatures2025"
	label              = "COMPSIG-MLDSA65-ECDSA-P384-SHA512"
	mldsaPublicKeySize = 1952
	mldsaSignatureSize = 3309
	publicKeySize      = mldsaPublicKeySize + ecdsaKeySize      // 2,049
	signatureMinSize   = mldsaSignatureSize + ecdsaSignatureMin // 3,317
	signatureMaxSize   = mldsaSignatureSize + ecdsaSignatureMax // 3,412
)

// isFramed is section 6.3: what makes the bytes of a signature readable
// without a length next to them. Its ECDSA part begins as DER does: 0x30,
// then the number of bytes that follow.
func isFramed(signature []byte) bool {
	return len(signature) >= signatureMinSize && len(signature) <= signatureMaxSize &&
		signature[mldsaSignatureSize] == 0x30 && int(signature[mldsaSignatureSize+1]) == len(signature)-mldsaSignatureSize-2
}

// The seven purposes of a hybrid key, which are those of an emergency key
// too; then those of a backup key and of nothing else, a rescue, a
// declaration and the proof that the key is held; then those that the
// emergency key of scheme 3 of a validator alone signs in, the withdrawal of
// a declaration and a vote for the exit.
var purposes = []string{"kern.tx", "kern.header", "kern.propose", "kern.preendorse", "kern.endorse", "kern.batch", "kern.rotate"}
var backupPurposes = []string{"kern.rescue", "kern.emergency", "kern.possess"}
var validatorPurposes = []string{"kern.withdraw", "kern.exit"}

// every is the twelve purposes, in the order of the vectors.
var every = append(append([]string{}, purposes...), "kern.rescue", "kern.emergency", "kern.withdraw", "kern.exit",
	"kern.possess")

func signingContext(purpose string, network []byte) []byte {
	return join([]byte(purpose), []byte{0}, network)
}

// representative is M' of RFC 10073, section 2.2.
func representative(message, context []byte) []byte {
	digest := sha512.Sum512(message)
	return join([]byte(prefix), []byte(label), []byte{byte(len(context))}, context, digest[:])
}

func compositePublicKey(seed, network []byte) []byte {
	sk, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), derive(seed, network, "mldsa65"))
	if err != nil {
		panic(err)
	}
	return join(sk.PublicKey().Bytes(), p384PublicKey(p384Scalar(derive(seed, network, "ecdsap384"))))
}

// compositeSign signs with both components. ML-DSA is used in its
// deterministic mode, and ECDSA with the nonce of RFC 6979, so that these
// signatures can be rebuilt; a node draws the randomness of both.
func compositeSign(seed, network, message, context []byte) []byte {
	sk, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), derive(seed, network, "mldsa65"))
	if err != nil {
		panic(err)
	}
	m := representative(message, context)
	first, err := sk.SignDeterministic(m, &mldsa.Options{Context: label})
	if err != nil {
		panic(err)
	}
	return join(first, p384Sign(p384Scalar(derive(seed, network, "ecdsap384")), m))
}

// compositeVerify is true only if both components are valid: the ECDSA
// one under the rule of section 2.6, the ML-DSA one with the Label as its
// context.
func compositeVerify(publicKey, message, signature, context []byte) bool {
	if len(publicKey) != publicKeySize || len(signature) < signatureMinSize || len(signature) > signatureMaxSize ||
		len(context) > 255 {
		return false
	}
	m := representative(message, context)
	if !p384Verify(publicKey[mldsaPublicKeySize:], m, signature[mldsaSignatureSize:]) {
		return false
	}
	pk, err := mldsa.NewPublicKey(mldsa.MLDSA65(), publicKey[:mldsaPublicKeySize])
	if err != nil {
		return false
	}
	return mldsa.Verify(pk, m, signature[:mldsaSignatureSize], &mldsa.Options{Context: label}) == nil
}

type signed struct {
	Purpose   string `json:"purpose"`
	Signature string `json:"signature"`
}

type signatures struct {
	Seed      string   `json:"seed"`
	NetworkID string   `json:"network_id"`
	Message   string   `json:"message"`
	PublicKey string   `json:"public_key"`
	Python    []signed `json:"python"`
	Go        []signed `json:"go"`
	Invalid   []struct {
		Why       string `json:"why"`
		PublicKey string `json:"public_key"`
		Signature string `json:"signature"`
	} `json:"invalid"`
}

func readSignatures(path string) signatures {
	raw, err := os.ReadFile(path)
	if err != nil {
		panic(err)
	}
	var s signatures
	if err := json.Unmarshal(raw, &s); err != nil {
		panic(err)
	}
	return s
}

func ownSignatures(s signatures) []signed {
	seed, network, message := unhex(s.Seed), unhex(s.NetworkID), unhex(s.Message)
	out := make([]signed, len(purposes))
	for i, purpose := range purposes {
		out[i] = signed{purpose, hex.EncodeToString(compositeSign(seed, network, message, signingContext(purpose, network)))}
	}
	return out
}

func checkSignatures(s signatures) {
	seed, network, message := unhex(s.Seed), unhex(s.NetworkID), unhex(s.Message)
	publicKey := unhex(s.PublicKey)
	check("composite public key", bytes.Equal(publicKey, compositePublicKey(seed, network)))
	for name, list := range map[string][]signed{"Python": s.Python, "Go": s.Go} {
		check("seven signatures made by "+name, len(list) == len(purposes))
		for i, c := range list {
			signature := unhex(c.Signature)
			check(name+" signature has its purpose", i < len(purposes) && c.Purpose == purposes[i])
			check(name+" signature verifies: "+c.Purpose, compositeVerify(publicKey, message, signature, signingContext(c.Purpose, network)))
			for _, other := range purposes { // and in no other context
				if other != c.Purpose {
					check(name+" signature for "+c.Purpose+" refused for "+other,
						!compositeVerify(publicKey, message, signature, signingContext(other, network)))
				}
			}
		}
	}
	own := ownSignatures(s)
	for i, c := range s.Go {
		check("signature rebuilt byte for byte: "+c.Purpose, i < len(own) && own[i] == c)
	}
	// The ECDSA part is the one of RFC 6979 with the low s: the two programs wrote the same one.
	for i, c := range s.Python {
		mine := unhex(c.Signature)
		check("same ECDSA part in Python and in Go: "+c.Purpose, i < len(s.Go) &&
			bytes.Equal(mine[mldsaSignatureSize:], unhex(s.Go[i].Signature)[mldsaSignatureSize:]))
	}
	context := signingContext("kern.tx", network)
	for _, c := range s.Invalid {
		key, signature := publicKey, unhex(c.Signature)
		if c.PublicKey != "" {
			key = unhex(c.PublicKey)
		}
		check("refused: "+c.Why, !compositeVerify(key, message, signature, context))
	}
}

// ---------------------------------------------------------------- the official vectors

func mldsaVerifies(publicKey, message, signature, context []byte) bool {
	pk, err := mldsa.NewPublicKey(mldsa.MLDSA65(), publicKey)
	if err != nil {
		return false
	}
	return mldsa.Verify(pk, message, signature, &mldsa.Options{Context: string(context)}) == nil
}

func has(list []string, name string) bool {
	for _, item := range list {
		if item == name {
			return true
		}
	}
	return false
}

// checkOfficial runs the files of RFC 10073, NIST and Project Wycheproof
// kept under dir, and counts what it finds: the figures are the ones the
// Python tests assert on the same files.
func checkOfficial(dir string) {
	var sources struct {
		Files []struct {
			Path   string `json:"path"`
			Bytes  int    `json:"bytes"`
			SHA256 string `json:"sha256"`
		} `json:"files"`
	}
	read := func(name string, into any) []byte {
		raw, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(name)))
		if err != nil {
			panic(err)
		}
		if err := json.Unmarshal(raw, into); err != nil {
			panic(err)
		}
		return raw
	}
	read("SOURCES.json", &sources)
	// load reads a file and checks that it is the one SOURCES.json lists, byte for byte.
	load := func(name string, into any) {
		raw := read(name, into)
		digest := sha256.Sum256(raw)
		listed := false
		for _, f := range sources.Files {
			if f.Path == name {
				listed = f.Bytes == len(raw) && f.SHA256 == hex.EncodeToString(digest[:])
			}
		}
		check("the file SOURCES.json lists, byte for byte: "+name, listed)
	}
	unbase64 := func(s string) []byte {
		b, err := base64.StdEncoding.DecodeString(s)
		if err != nil {
			panic(err)
		}
		return b
	}

	// RFC 10073: the vector of the combination Kern uses.
	var rfc struct {
		M     string `json:"m"`
		Ctx   string `json:"ctx"`
		Tests []struct {
			TcID         string `json:"tcId"`
			PK           string `json:"pk"`
			SK           string `json:"sk"`
			S            string `json:"s"`
			SWithContext string `json:"sWithContext"`
		} `json:"tests"`
	}
	load("rfc10073/testvectors.json", &rfc)
	message, context := unbase64(rfc.M), unbase64(rfc.Ctx)
	found := 0
	for _, t := range rfc.Tests {
		if t.TcID != "id-MLDSA65-ECDSA-P384-SHA512" {
			continue
		}
		found++
		pk, sk, plain, withContext := unbase64(t.PK), unbase64(t.SK), unbase64(t.S), unbase64(t.SWithContext)
		sizes := len(sk) == 96 && len(pk) == publicKeySize && len(plain) == 3411 && len(withContext) == 3412
		check("RFC 10073: sizes of the private key, the public key and the signatures", sizes && len(context) > 0)
		if !sizes {
			continue
		}
		// Serialization: the ML-DSA seed, then the ECPrivateKey without its public key; the ML-DSA
		// key, then the point uncompressed; the ML-DSA signature, then the ECDSA one in DER.
		first, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), sk[:32])
		if err != nil {
			panic(err)
		}
		d := new(big.Int).SetBytes(sk[32+7 : 32+7+p384Size])
		check("RFC 10073: the ECDSA part of the private key is the ECPrivateKey of Kern", bytes.Equal(sk[32:], ecPrivateKey(d)))
		public := join(first.PublicKey().Bytes(), p384PublicKey(d))
		check("RFC 10073: the published private key gives the published public key", bytes.Equal(public, pk))
		check("RFC 10073: the published signature verifies", compositeVerify(pk, message, plain, nil))
		// The signature with a context has a high s: valid for the RFC, refused by the rule of Kern;
		// its twin, with the low s, is accepted.
		m := representative(message, context)
		check("RFC 10073: the signature with a context is valid for the RFC, both halves",
			p384VerifyAsTheRFC(pk[mldsaPublicKeySize:], m, withContext[mldsaSignatureSize:]) &&
				mldsaVerifies(pk[:mldsaPublicKeySize], m, withContext[:mldsaSignatureSize], []byte(label)))
		check("RFC 10073: the signature with a context is refused by the rule, for its high s",
			!compositeVerify(pk, message, withContext, context))
		twinned := join(withContext[:mldsaSignatureSize], twin(withContext[mldsaSignatureSize:]))
		check("RFC 10073: its twin with the low s is accepted", len(twinned) == 3411 && compositeVerify(pk, message, twinned, context))
		check("RFC 10073: a signature without context is refused with one", !compositeVerify(pk, message, plain, context))
		check("RFC 10073: a signature with a context is refused without it", !compositeVerify(pk, message, twinned, nil))
		check("RFC 10073: another message is refused", !compositeVerify(pk, join(message, []byte(".")), plain, nil))
	}
	check("RFC 10073: 21 combinations, one of them the combination of Kern", len(rfc.Tests) == 21 && found == 1)
	fmt.Println("RFC 10073: id-MLDSA65-ECDSA-P384-SHA512 among", len(rfc.Tests), "combinations: the public key from its private key, 2 signatures verified, one of them as its twin, 3 refusals")

	// NIST: key generation and signature verification for ML-DSA-65.
	var keyGen struct {
		TestGroups []struct {
			ParameterSet string `json:"parameterSet"`
			Tests        []struct {
				TcID int    `json:"tcId"`
				Seed string `json:"seed"`
				PK   string `json:"pk"`
			} `json:"tests"`
		} `json:"testGroups"`
	}
	load("nist-acvp/ML-DSA-keyGen-FIPS204.json", &keyGen)
	nistKeys, groups := 0, 0
	for _, g := range keyGen.TestGroups {
		if g.ParameterSet != "ML-DSA-65" {
			continue
		}
		groups++
		for _, t := range g.Tests {
			sk, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), unhex(t.Seed))
			check(fmt.Sprintf("NIST key generation %d", t.TcID), err == nil && bytes.Equal(sk.PublicKey().Bytes(), unhex(t.PK)))
			nistKeys++
		}
	}
	check("NIST: one group of 25 keys for ML-DSA-65", groups == 1 && nistKeys == 25)

	// NIST, SLH-DSA: the key generation, for the two parameter sets of Kern, with the
	// key generation of this program. The file is an extract: the test groups of these
	// two sets.
	var slhKeyGen struct {
		TestGroups []struct {
			ParameterSet string `json:"parameterSet"`
			Tests        []struct {
				TcID   int    `json:"tcId"`
				SkSeed string `json:"skSeed"`
				SkPrf  string `json:"skPrf"`
				PkSeed string `json:"pkSeed"`
				SK     string `json:"sk"`
				PK     string `json:"pk"`
			} `json:"tests"`
		} `json:"testGroups"`
	}
	load("nist-acvp/SLH-DSA-keyGen-FIPS205.json", &slhKeyGen)
	slhKeys := map[string]int{}
	for _, g := range slhKeyGen.TestGroups {
		for _, t := range g.Tests {
			secret, public, err := slhKeygen(g.ParameterSet, unhex(t.SkSeed), unhex(t.SkPrf), unhex(t.PkSeed))
			check(fmt.Sprintf("NIST SLH-DSA key generation %d", t.TcID),
				err == nil && bytes.Equal(secret, unhex(t.SK)) && bytes.Equal(public, unhex(t.PK)))
			slhKeys[g.ParameterSet]++
		}
	}
	check("NIST: two groups of 10 keys, for SLH-DSA-SHAKE-192s and SLH-DSA-SHAKE-192f",
		len(slhKeyGen.TestGroups) == 2 && slhKeys["SLH-DSA-SHAKE-192s"] == 10 && slhKeys["SLH-DSA-SHAKE-192f"] == 10)
	checkSlhVerification(load)

	var sigVer struct {
		TestGroups []struct {
			ParameterSet       string `json:"parameterSet"`
			SignatureInterface string `json:"signatureInterface"`
			PreHash            string `json:"preHash"`
			Tests              []struct {
				TcID       int    `json:"tcId"`
				TestPassed bool   `json:"testPassed"`
				PK         string `json:"pk"`
				Message    string `json:"message"`
				Context    string `json:"context"`
				Signature  string `json:"signature"`
				Reason     string `json:"reason"`
			} `json:"tests"`
		} `json:"testGroups"`
	}
	load("nist-acvp/ML-DSA-sigVer-FIPS204.json", &sigVer)
	nistValid, nistInvalid := 0, 0
	groups = 0
	reasons := map[string]bool{}
	for _, g := range sigVer.TestGroups {
		if g.ParameterSet != "ML-DSA-65" || g.SignatureInterface != "external" || g.PreHash != "pure" {
			continue
		}
		groups++
		for _, t := range g.Tests {
			got := mldsaVerifies(unhex(t.PK), unhex(t.Message), unhex(t.Signature), unhex(t.Context))
			check(fmt.Sprintf("NIST signature verification %d", t.TcID), got == t.TestPassed)
			if t.TestPassed {
				nistValid++
			} else {
				nistInvalid++
				reasons[t.Reason] = true
			}
		}
	}
	check("NIST: one group for ML-DSA-65, external and pure: 3 valid, 12 invalid", groups == 1 && nistValid == 3 && nistInvalid == 12)
	check("NIST: the four ways the invalid cases were made", len(reasons) == 4 && reasons["modified signature - z"] &&
		reasons["modified signature - hint"] && reasons["modified signature - commitment"] && reasons["modified message"])
	fmt.Printf("NIST: %d SLH-DSA keys from their three values, for SLH-DSA-SHAKE-192s and SLH-DSA-SHAKE-192f\n",
		slhKeys["SLH-DSA-SHAKE-192s"]+slhKeys["SLH-DSA-SHAKE-192f"])
	fmt.Printf("NIST: %d ML-DSA-65 keys from their seeds, %d signature verifications (%d valid, %d invalid)\n",
		nistKeys, nistValid+nistInvalid, nistValid, nistInvalid)

	// Project Wycheproof: ML-DSA-65, verification.
	var verify struct {
		NumberOfTests int `json:"numberOfTests"`
		TestGroups    []struct {
			PublicKey string `json:"publicKey"`
			Tests     []struct {
				TcID   int      `json:"tcId"`
				Msg    string   `json:"msg"`
				Sig    string   `json:"sig"`
				Ctx    string   `json:"ctx"`
				Result string   `json:"result"`
				Flags  []string `json:"flags"`
			} `json:"tests"`
		} `json:"testGroups"`
	}
	load("wycheproof/mldsa_65_verify_test.json", &verify)
	wpValid, wpInvalid := 0, 0
	flags := map[string]int{}
	for _, g := range verify.TestGroups {
		for _, t := range g.Tests {
			got := mldsaVerifies(unhex(g.PublicKey), unhex(t.Msg), unhex(t.Sig), unhex(t.Ctx))
			check(fmt.Sprintf("Wycheproof ML-DSA-65 verification %d", t.TcID), got == (t.Result == "valid"))
			if t.Result == "valid" {
				wpValid++
			} else if t.Result == "invalid" {
				wpInvalid++
			}
			for _, f := range t.Flags {
				flags[f]++
			}
		}
	}
	check("Wycheproof ML-DSA-65: 79 valid and 131 invalid, 210 in all", wpValid == 79 && wpInvalid == 131 && verify.NumberOfTests == 210)
	for _, f := range []string{"InvalidHintsEncoding", "InfinityNormViolation", "IncorrectSignatureLength",
		"IncorrectPublicKeyLength", "InvalidContext", "ZeroPublicKey"} {
		check("Wycheproof ML-DSA-65: cases flagged "+f, flags[f] > 0)
	}

	// Project Wycheproof: ML-DSA-65, keys and signatures from seeds.
	var signSeed struct {
		TestGroups []struct {
			PrivateSeed string `json:"privateSeed"`
			PublicKey   string `json:"publicKey"`
			Tests       []struct {
				TcID   int      `json:"tcId"`
				Msg    *string  `json:"msg"`
				Sig    string   `json:"sig"`
				Ctx    string   `json:"ctx"`
				Result string   `json:"result"`
				Flags  []string `json:"flags"`
			} `json:"tests"`
		} `json:"testGroups"`
	}
	load("wycheproof/mldsa_65_sign_seed_test.json", &signSeed)
	seedKeys, refusedSeeds, verified, rebuilt, refusedContexts, withoutMessage := 0, 0, 0, 0, 0, 0
	for _, g := range signSeed.TestGroups {
		sk, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), unhex(g.PrivateSeed))
		if err != nil {
			refusedSeeds++
			for _, t := range g.Tests {
				check(fmt.Sprintf("Wycheproof ML-DSA-65: a refused seed has only invalid cases (%d)", t.TcID), t.Result == "invalid")
			}
			continue
		}
		check("Wycheproof ML-DSA-65: the seed gives the published key", bytes.Equal(sk.PublicKey().Bytes(), unhex(g.PublicKey)))
		seedKeys++
		for _, t := range g.Tests {
			if t.Msg == nil { // vectors given as a precomputed digest only
				withoutMessage++
				continue
			}
			msg, ctx := unhex(*t.Msg), unhex(t.Ctx)
			own, err := sk.SignDeterministic(msg, &mldsa.Options{Context: string(ctx)})
			if t.Result == "invalid" {
				check(fmt.Sprintf("Wycheproof ML-DSA-65: signing refused (%d)", t.TcID), err != nil)
				refusedContexts++
				continue
			}
			check(fmt.Sprintf("Wycheproof ML-DSA-65: signature from a seed verifies (%d)", t.TcID),
				err == nil && mldsaVerifies(unhex(g.PublicKey), msg, unhex(t.Sig), ctx))
			verified++
			if !has(t.Flags, "Randomized") { // made without randomness: the same bytes here
				check(fmt.Sprintf("Wycheproof ML-DSA-65: signature rebuilt byte for byte (%d)", t.TcID), bytes.Equal(own, unhex(t.Sig)))
				rebuilt++
			}
		}
	}
	check("Wycheproof ML-DSA-65: 39 keys, 3 refused seeds, 84 signatures, 1 refused context, 17 vectors without a message",
		seedKeys == 39 && refusedSeeds == 3 && verified == 84 && refusedContexts == 1 && withoutMessage == 17)
	check("Wycheproof ML-DSA-65: 83 signatures made without randomness, rebuilt byte for byte", rebuilt == 83)
	fmt.Printf("Wycheproof ML-DSA-65: %d verifications (%d valid, %d invalid); %d keys from their seeds, %d seeds refused, "+
		"%d signatures verified, %d of them rebuilt byte for byte, %d context refused, %d vectors without a message\n",
		wpValid+wpInvalid, wpValid, wpInvalid, seedKeys, refusedSeeds, verified, rebuilt, refusedContexts, withoutMessage)

	// Project Wycheproof: ECDSA on P-384 with SHA-384, in two classes. The vectors give the
	// verdict of the RFC and of FIPS 186-5; the rule of Kern refuses, besides, every valid
	// signature whose s is high, and accepts its twin.
	var ecdsaVectors struct {
		NumberOfTests int `json:"numberOfTests"`
		TestGroups    []struct {
			Type      string `json:"type"`
			SHA       string `json:"sha"`
			PublicKey struct {
				Curve        string `json:"curve"`
				Uncompressed string `json:"uncompressed"`
			} `json:"publicKey"`
			Tests []struct {
				TcID   int    `json:"tcId"`
				Msg    string `json:"msg"`
				Sig    string `json:"sig"`
				Result string `json:"result"`
			} `json:"tests"`
		} `json:"testGroups"`
	}
	load("wycheproof/ecdsa_secp384r1_sha384_test.json", &ecdsaVectors)
	ecdsaVerdicts := map[string]int{}
	for _, g := range ecdsaVectors.TestGroups {
		pk := unhex(g.PublicKey.Uncompressed)
		check("Wycheproof ECDSA: a group of P-384 with SHA-384, and its key passes rule 1",
			g.Type == "EcdsaVerify" && g.SHA == "SHA-384" && g.PublicKey.Curve == "secp384r1" && p384PublicKeyIsValid(pk))
		for _, t := range g.Tests {
			msg, sig, valid := unhex(t.Msg), unhex(t.Sig), t.Result == "valid"
			check(fmt.Sprintf("Wycheproof ECDSA %d, %s, as the RFC reads it", t.TcID, t.Result),
				p384VerifyAsTheRFC(pk, msg, sig) == valid)
			ours := p384Verify(pk, msg, sig)
			ecdsaVerdicts[fmt.Sprintf("%s %t", t.Result, ours)]++
			if valid && !ours {
				_, s, _ := signatureValues(sig, new(big.Int).Sub(p384Params.N, big.NewInt(1)))
				check(fmt.Sprintf("Wycheproof ECDSA %d: refused for its high s alone, its twin accepted", t.TcID),
					s.Cmp(p384HalfN) > 0 && p384Verify(pk, msg, twin(sig)))
			}
		}
	}
	check("Wycheproof ECDSA: 105 groups, 504 cases; the rule accepts 105 valid, refuses 89 valid for their high s and the 310 invalid",
		len(ecdsaVectors.TestGroups) == 105 && ecdsaVectors.NumberOfTests == 504 && len(ecdsaVerdicts) == 3 &&
			ecdsaVerdicts["valid true"] == 105 && ecdsaVerdicts["valid false"] == 89 && ecdsaVerdicts["invalid false"] == 310)
	fmt.Printf("Wycheproof ECDSA P-384: the verdicts of the RFC on %d cases; under the rule, %d valid accepted, %d valid "+
		"refused for their high s, their twins accepted, %d invalid refused\n", ecdsaVectors.NumberOfTests,
		ecdsaVerdicts["valid true"], ecdsaVerdicts["valid false"], ecdsaVerdicts["invalid false"])

	// Project Wycheproof: Ed25519, under the rule of section 2.5.
	var eddsa struct {
		NumberOfTests int `json:"numberOfTests"`
		TestGroups    []struct {
			PublicKey struct {
				PK string `json:"pk"`
			} `json:"publicKey"`
			Tests []struct {
				TcID   int      `json:"tcId"`
				Msg    string   `json:"msg"`
				Sig    string   `json:"sig"`
				Result string   `json:"result"`
				Flags  []string `json:"flags"`
			} `json:"tests"`
		} `json:"testGroups"`
	}
	load("wycheproof/ed25519_test.json", &eddsa)
	verdicts, leftOpen := map[string]int{}, map[string]int{}
	for _, g := range eddsa.TestGroups {
		pk := unhex(g.PublicKey.PK)
		for _, t := range g.Tests {
			got := strictVerify(pk, unhex(t.Msg), unhex(t.Sig))
			check(fmt.Sprintf("Wycheproof Ed25519 %d, %s", t.TcID, t.Result), got == (t.Result == "valid"))
			verdicts[fmt.Sprintf("%s %t", t.Result, got)]++
			if t.Result == "acceptable" {
				for _, f := range t.Flags {
					leftOpen[f]++
				}
			}
		}
	}
	// What the vectors call valid is accepted, what they call invalid is refused, and the
	// cases they leave to the implementation are all refused: a public key of small or
	// mixed order is not a key.
	check("Wycheproof Ed25519: 117 valid accepted, 64 invalid refused, 29 left open refused",
		len(verdicts) == 3 && verdicts["valid true"] == 117 && verdicts["invalid false"] == 64 &&
			verdicts["acceptable false"] == 29 && eddsa.NumberOfTests == 210)
	check("Wycheproof Ed25519: what is left open is 8 keys of small order and 21 of mixed order",
		len(leftOpen) == 2 && leftOpen["SmallOrderPublicKey"] == 8 && leftOpen["MixedOrderPublicKey"] == 21)
	fmt.Printf("Wycheproof Ed25519: %d valid accepted, %d invalid refused, %d left to the implementation refused "+
		"(%d with a key of small order, %d of mixed order)\n", verdicts["valid true"], verdicts["invalid false"],
		verdicts["acceptable false"], leftOpen["SmallOrderPublicKey"], leftOpen["MixedOrderPublicKey"])
}

// ---------------------------------------------------------------- the schemas of structure version 1
//
// docs/api-stability.md, section 9. Chapter 1 comes first: what is signed
// and what travels. The tables below were written from that section, not
// from tests/schema_reference.py, and the checks are not made in the same
// order: a vector that broke two rules at once would get two answers.
// Chapter 2, what is kept, follows the reception of a text.

const (
	maxJSONNesting           = 64
	maxTransactionNesting    = 32
	maxFrameBytes            = 16777216
	maxTransactionBytes      = 131072
	maxBlockBytes            = 8388608
	maxCertificateSignatures = 1024
	maxCodeBytes             = 65536
	maxValueBytes            = 4096
	maxContractFields        = 256
	maxClaimBytes            = 16384
	maxRecipients            = 64
	maxInt                   = math.MaxInt64
	maxRound                 = math.MaxUint32
)

// A schema answers "" to a value it accepts, or the name of the rule that
// refuses it.
type schema func(v any) string

var schemaNetwork []byte

func integer(low, high int64) schema {
	return func(v any) string {
		n, ok := v.(json.Number)
		if !ok {
			return "wrong_type"
		}
		i, err := strconv.ParseInt(n.String(), 10, 64)
		if err != nil {
			if _, isInteger := new(big.Int).SetString(n.String(), 10); isInteger {
				return "out_of_range"
			}
			return "wrong_type"
		}
		if i < low || i > high {
			return "out_of_range"
		}
		return ""
	}
}

func boolean(v any) string {
	if _, ok := v.(bool); !ok {
		return "wrong_type"
	}
	return ""
}

// onlyTrue is true and no other value: what an object says by a member it
// may leave out, so that one meaning has one sequence of bytes.
func onlyTrue(v any) string {
	if said, ok := v.(bool); !ok {
		return "wrong_type"
	} else if !said {
		return "out_of_range"
	}
	return ""
}

func oneOf(values ...string) schema {
	return func(v any) string {
		s, ok := v.(string)
		if !ok {
			return "wrong_type"
		}
		if !has(values, s) {
			return "bad_text"
		}
		return ""
	}
}

// letters is a string of low to high characters, each allowed at its place.
func letters(low, high int, allowed func(i int, c byte) bool) schema {
	return func(v any) string {
		s, ok := v.(string)
		if !ok {
			return "wrong_type"
		}
		if len(s) < low || len(s) > high {
			return "bad_text"
		}
		for i := 0; i < len(s); i++ {
			if !allowed(i, s[i]) {
				return "bad_text"
			}
		}
		return ""
	}
}

func isDigit(c byte) bool  { return c >= '0' && c <= '9' }
func isLower(c byte) bool  { return c >= 'a' && c <= 'z' }
func isLetter(c byte) bool { return isLower(c) || c >= 'A' && c <= 'Z' }

func hexOf(characters int) schema {
	return letters(characters, characters, func(_ int, c byte) bool { return isDigit(c) || c >= 'a' && c <= 'f' })
}

// anyText is any string of low to high bytes of UTF-8.
func anyText(low, high int) schema {
	return func(v any) string {
		s, ok := v.(string)
		if !ok {
			return "wrong_type"
		}
		if !utf8.ValidString(s) || len(s) < low || len(s) > high {
			return "bad_text"
		}
		return ""
	}
}

// addressHash is the hash inside an address of this network, or nil: 75
// characters of base 58 that spell the prefix, a hash, and the checksum of
// both on this network.
func addressHash(network []byte, text string) []byte {
	if len(text) != 75 {
		return nil
	}
	n := new(big.Int)
	for i := 0; i < len(text); i++ {
		digit := strings.IndexByte(alphabet, text[i])
		if digit < 0 {
			return nil
		}
		n.Mul(n, big.NewInt(58)).Add(n, big.NewInt(int64(digit)))
	}
	if n.BitLen() > 8*55 {
		return nil
	}
	raw := n.FillBytes(make([]byte, 55))
	if raw[0] != 0x7b || raw[1] != 0x03 || raw[2] != 0x39 || addressFromHash(network, raw[3:51]) != text {
		return nil
	}
	return raw[3:51]
}

func anAddress(v any) string {
	s, ok := v.(string)
	if !ok {
		return "wrong_type"
	}
	if addressHash(schemaNetwork, s) == nil {
		return "bad_address"
	}
	return ""
}

func aKey(v any) string {
	s, ok := v.(string)
	if !ok {
		return "wrong_type"
	}
	if _, err := decodeText("kpk1.", publicKeySize, s); err != nil {
		return "bad_key"
	}
	return ""
}

// schemeOf is the number of the scheme that the text of a public key names,
// with its bytes: 2,049 for scheme 1, 48 for schemes 2 and 3; 0 for a text
// that is none.
func schemeOf(text string) (int, []byte) {
	for scheme, prefix := range []string{"kpk1.", "kpk2.", "kpk3."} {
		if data, err := decodeText(prefix, []int{publicKeySize, 48, 48}[scheme], text); err == nil {
			return scheme + 1, data
		}
	}
	return 0, nil
}

// aSchemeKey is the text form of a public key of any scheme.
func aSchemeKey(v any) string {
	s, ok := v.(string)
	if !ok {
		return "wrong_type"
	}
	if scheme, _ := schemeOf(s); scheme == 0 {
		return "bad_key"
	}
	return ""
}

// aBackupKey is the text form of a backup key: 48 bytes, and any 48 bytes
// are one (note, section 4.5, rule 4).
func aBackupKey(v any) string {
	s, ok := v.(string)
	if !ok {
		return "wrong_type"
	}
	if _, err := decodeText("kbk1.", backupKeySize, s); err != nil {
		return "bad_key"
	}
	return ""
}

func aSignature(v any) string {
	s, ok := v.(string)
	if !ok {
		return "wrong_type"
	}
	if _, err := decodeSignatureText(s); err != nil {
		return "bad_signature"
	}
	return ""
}

// listOf has low to high items; a negative high is no bound of its own.
func listOf(item schema, low, high int) schema {
	return func(v any) string {
		list, ok := v.([]any)
		if !ok {
			return "wrong_type"
		}
		if len(list) < low || high >= 0 && len(list) > high {
			return "out_of_range"
		}
		for _, entry := range list {
			if r := item(entry); r != "" {
				return r
			}
		}
		return ""
	}
}

func sortedNames(m map[string]any) []string {
	names := make([]string, 0, len(m))
	for name := range m {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func mapOf(name, value schema, low, high int) schema {
	return func(v any) string {
		m, ok := v.(map[string]any)
		if !ok {
			return "wrong_type"
		}
		if len(m) < low || len(m) > high {
			return "out_of_range"
		}
		for _, member := range sortedNames(m) {
			if r := value(m[member]); r != "" {
				return r
			}
			if r := name(member); r != "" {
				return r
			}
		}
		return ""
	}
}

type field struct {
	is       schema
	optional bool
}

func required(is schema) field { return field{is, false} }
func optional(is schema) field { return field{is, true} }

// object has the fields given and no other member. The fields are checked
// in the order of their names, then the members that are not fields are
// looked for, then the rules that tie fields together are applied.
func object(fields map[string]field, rules ...func(o map[string]any) string) schema {
	names := make([]string, 0, len(fields))
	for name := range fields {
		names = append(names, name)
	}
	sort.Strings(names)
	return func(v any) string {
		o, ok := v.(map[string]any)
		if !ok {
			return "wrong_type"
		}
		for _, name := range names {
			value, present := o[name]
			if !present {
				if !fields[name].optional {
					return "missing_field"
				}
				continue
			}
			if r := fields[name].is(value); r != "" {
				return r
			}
		}
		for member := range o {
			if _, known := fields[member]; !known {
				return "unknown_field"
			}
		}
		for _, rule := range rules {
			if r := rule(o); r != "" {
				return r
			}
		}
		return ""
	}
}

func hasMember(o map[string]any, name string) bool { _, ok := o[name]; return ok }

func number(v any) int64 {
	n, err := strconv.ParseInt(v.(json.Number).String(), 10, 64)
	if err != nil {
		panic(err)
	}
	return n
}

func depthOf(v any) int {
	deepest := 0
	switch t := v.(type) {
	case map[string]any:
		for _, inner := range t {
			deepest = max(deepest, depthOf(inner))
		}
		return deepest + 1
	case []any:
		for _, inner := range t {
			deepest = max(deepest, depthOf(inner))
		}
		return deepest + 1
	}
	return 0
}

// without is the canonical JSON of an object without some of its members.
func without(o map[string]any, names ...string) []byte {
	kept := map[string]any{}
	for name, value := range o {
		if !has(names, name) {
			kept[name] = value
		}
	}
	encoding, err := canonicalJSON(kept)
	if err != nil {
		panic(err)
	}
	return encoding
}

var (
	aLevel      = integer(0, maxInt)
	aRound      = integer(0, maxRound)
	anAmount    = integer(0, maxInt)
	aHash       = hexOf(96)
	aName       = letters(1, 64, func(i int, c byte) bool { return isLetter(c) || c == '_' || i > 0 && isDigit(c) })
	aChain      = letters(1, 64, func(i int, c byte) bool { return isLower(c) || i > 0 && (isDigit(c) || c == '-') })
	aSchemaName = letters(1, 128, func(_ int, c byte) bool {
		return isLetter(c) || isDigit(c) || c == '.' || c == '-' || c == '_'
	})
	aSubject = letters(1, 256, func(_ int, c byte) bool { return c >= 0x20 && c <= 0x7e })
)

// aValue is what a contract holds in a field or takes as a parameter.
func aValue(v any) string {
	switch t := v.(type) {
	case bool:
		return ""
	case json.Number:
		return integer(math.MinInt64, maxInt)(t)
	case string:
		return anyText(0, maxValueBytes)(t)
	}
	return "wrong_type"
}

var someFields = mapOf(aName, aValue, 0, maxContractFields)

// aClaim is any object of canonical JSON, up to a size.
func aClaim(v any) string {
	if _, ok := v.(map[string]any); !ok {
		return "wrong_type"
	}
	encoding, err := canonicalJSON(v)
	if err != nil {
		return "wrong_type"
	}
	if len(encoding) > maxClaimBytes {
		return "too_long"
	}
	return ""
}

// validRound is what a vote, a proposal and a certificate say of the valid round: it is below the round, and no
// endorsement has one.
func validRound(o map[string]any) string {
	if hasMember(o, "valid_round") && (o["kind"] == "endorse" || number(o["valid_round"]) >= number(o["round"])) {
		return "inconsistent"
	}
	return ""
}

var aVote = object(map[string]field{
	"kind": required(oneOf("preendorse", "endorse")), "level": required(aLevel), "round": required(aRound),
	"block_hash": required(aHash), "validator": required(anAddress), "valid_round": optional(aRound),
	"signature": required(aSignature),
}, validRound)

var aProposeMessage = object(map[string]field{
	"kind": required(oneOf("propose")), "level": required(aLevel), "round": required(aRound),
	"block_hash": required(aHash), "validator": required(anAddress), "valid_round": optional(aRound),
	"signature": required(aSignature),
}, validRound)

var aCertificate = object(map[string]field{
	"kind": required(oneOf("preendorse", "endorse")), "level": required(aLevel), "round": required(aRound),
	"block_hash": required(aHash), "valid_round": optional(aRound),
	"signatures": required(mapOf(anAddress, aSignature, 1, maxCertificateSignatures)),
}, validRound)

var someParameters = object(map[string]field{
	"i_min_ppm": optional(integer(0, 1000000)), "i_max_ppm": optional(integer(0, 1000000)),
	"target_staking_ratio_ppm": optional(integer(0, 1000000)), "target_block_time_ms": optional(integer(1, 3600000)),
	"treasury_share_ppm": optional(integer(0, 1000000)),
	"fee_floor_enabled":  optional(boolean), "fee_floor_base": optional(integer(0, 1000000000000)),
	"fee_floor_per_byte": optional(integer(0, 1000000000)),
	"max_block_bytes":    optional(integer(maxTransactionBytes, maxBlockBytes)),
}, func(o map[string]any) string {
	if len(o) == 0 {
		return "inconsistent"
	}
	return ""
})

var aProtocolPayload = object(map[string]field{
	"params": optional(someParameters), "swap": optional(oneOf("state_root_function")),
	"to": optional(oneOf("json", "trie")),
}, func(o map[string]any) string {
	if hasMember(o, "swap") != hasMember(o, "to") || !hasMember(o, "swap") && !hasMember(o, "params") {
		return "inconsistent"
	}
	return ""
})

var aTreasuryPayload = object(map[string]field{
	"recipients": required(listOf(object(map[string]field{
		"address": required(anAddress), "amount": required(integer(1, maxInt)),
	}), 1, maxRecipients)),
	"memo": optional(anyText(1, 256)),
}, func(o map[string]any) string {
	total := new(big.Int)
	for _, recipient := range o["recipients"].([]any) {
		total.Add(total, big.NewInt(number(recipient.(map[string]any)["amount"])))
	}
	if !total.IsInt64() {
		return "out_of_range"
	}
	return ""
})

// aProposal is the `params` of governance_propose: the payload is the one
// of its track.
func aProposal(v any) string {
	o, ok := v.(map[string]any)
	if !ok {
		return "wrong_type"
	}
	payload := aProtocolPayload
	if track, _ := o["track"].(string); track == "treasury" {
		payload = aTreasuryPayload
	}
	return object(map[string]field{
		"track": required(oneOf("protocol", "treasury")), "payload": required(payload),
		"salt": required(integer(0, maxInt)),
	})(v)
}

// kinds gives each kind of transaction the fields it has besides the
// common ones.
var kinds = map[string]map[string]schema{
	"transfer":           {"recipient": anAddress, "amount": anAmount},
	"originate":          {"code": anyText(1, maxCodeBytes), "initial_storage": someFields},
	"call":               {"recipient": anAddress, "amount": anAmount, "entry": aName, "params": someFields},
	"governance_propose": {"params": aProposal},
	"governance_vote": {"params": object(map[string]field{
		"track": required(oneOf("protocol", "treasury")), "proposal_id": required(aHash),
		"vote": required(oneOf("yes", "no", "abstain")),
	})},
	"release_payment": {"params": object(map[string]field{"proposal_id": required(aHash)})},
	"cancel_payment":  {"params": object(map[string]field{"proposal_id": required(aHash)})},
	"slash_equivocation": {"params": object(map[string]field{
		"proposal_id": required(aHash), "equivocator": required(anAddress),
	})},
	"slash_consensus_equivocation": {"params": object(map[string]field{
		"msg_a": required(aVote), "msg_b": required(aVote),
	})},
	"delegate_stake": {"amount": integer(1, maxInt), "params": object(map[string]field{
		"validator": required(anAddress),
	})},
	"undelegate_stake": {},
	"attest": {"amount": anAmount, "params": object(map[string]field{
		"schema_id": required(aSchemaName), "subject": required(aSubject), "claim": required(aClaim),
	})},
	"revoke_attestation": {"params": object(map[string]field{"attestation_id": required(aHash)})},
	"slash_attestation_equivocation": {"params": object(map[string]field{
		"attestation_id_1": required(aHash), "attestation_id_2": required(aHash),
	})},
	"rotate_key": {"params": object(map[string]field{"new_public_key": required(aKey),
		"new_backup_key": required(aBackupKey)})},
}

func aTransaction(v any) string { return transactionOf(v, kinds, aSignature) }

// transactionOf is the form of a transaction whose kinds are those of a
// table, each signature of it being of one form.
func transactionOf(v any, kinds map[string]map[string]schema, signed schema) string {
	tx, ok := v.(map[string]any)
	if !ok {
		return "wrong_type"
	}
	if depthOf(v) > maxTransactionNesting {
		return "too_deep"
	}
	if encoding, err := canonicalJSON(v); err != nil {
		return "wrong_type"
	} else if len(encoding) > maxTransactionBytes {
		return "too_long"
	}
	kind, present := tx["kind"]
	if !present {
		return "missing_field"
	}
	name, isText := kind.(string)
	if !isText {
		return "wrong_type"
	}
	own, known := kinds[name]
	if !known {
		return "bad_text"
	}
	fields := map[string]field{
		"kind": required(oneOf(name)), "sender": required(anAddress), "nonce": required(integer(0, maxInt)),
		"fee": required(anAmount), "gas_limit": required(integer(0, maxInt)), "chain_id": required(aChain),
		"signature": required(signed), "public_key": optional(aKey), "backup_key": optional(aBackupKey),
	}
	for member, is := range own {
		fields[member] = required(is)
	}
	if name == "rotate_key" {
		fields["second_signature"] = required(signed)
	}
	return object(fields, bothKeysOrNeither)(v)
}

// A transaction carries its public key and its backup key together, or
// neither: the first transaction of an account, and no other.
func bothKeysOrNeither(tx map[string]any) string {
	if hasMember(tx, "public_key") != hasMember(tx, "backup_key") {
		return "inconsistent"
	}
	return ""
}

var witnessFields = []string{"signature", "public_key", "backup_key", "second_signature", "backup_signature"}

func transactionID(tx map[string]any) []byte {
	return h("kern.tx", schemaNetwork, without(tx, witnessFields...))
}

func transactionSize(tx map[string]any) int { return len(without(tx)) }

func bytesOf(o map[string]any, name, prefix string, size int) []byte {
	text, present := o[name]
	if !present {
		return nil
	}
	data, err := decodeText(prefix, size, text.(string))
	if err != nil {
		panic(err)
	}
	return data
}

// signatureOf is the bytes of a signature a transaction carries, of its
// own length: section 6.3 frames it, so that the leaf reads one way.
func signatureOf(o map[string]any, name string) []byte {
	text, present := o[name]
	if !present {
		return nil
	}
	data, err := decodeSignatureText(text.(string))
	if err != nil {
		panic(err)
	}
	return data
}

func witnessLeafOf(tx map[string]any) []byte {
	return witnessLeaf(schemaNetwork, transactionID(tx), signatureOf(tx, "signature"),
		bytesOf(tx, "public_key", "kpk1.", publicKeySize), bytesOf(tx, "backup_key", "kbk1.", backupKeySize),
		signatureOf(tx, "second_signature"))
}

var aHeader = object(map[string]field{
	"version": required(integer(1, 1)), "level": required(aLevel), "payload_round": required(aRound),
	"timestamp": required(integer(0, maxInt)), "parent_hash": required(aHash), "state_root": required(aHash),
	"txs_root": required(aHash), "witness_root": required(aHash), "draw_salt": required(hexOf(32)), "proposer": required(anAddress),
	"emergency_root": optional(aHash), "signature": required(aSignature),
})

func blockHash(header map[string]any) string {
	return hex.EncodeToString(h("kern.block", schemaNetwork, without(header, "signature")))
}

// anObjectOfAnEmergency is what a block of normal operation carries of an
// emergency (section 9.7): a declaration, a withdrawal or a pair of
// declarations, by its kind, each of its own form.
func anObjectOfAnEmergency(v any) string {
	o, ok := v.(map[string]any)
	if !ok {
		return "wrong_type"
	}
	kind, present := o["kind"]
	if !present {
		return "missing_field"
	}
	switch kind {
	case "declaration":
		return aDeclaration(v)
	case "withdrawal":
		return aWithdrawal(v)
	case "declaration_pair":
		return aDeclarationPair(v)
	}
	if _, isText := kind.(string); !isText {
		return "wrong_type"
	}
	return "bad_text"
}

// emergencyCarried is the rule of the objects of an emergency of a block:
// they go with the root of its header, which is the root of their
// canonical JSON in their order, and they share the size of the block.
func emergencyCarried(o map[string]any, header map[string]any, size int) string {
	objects, carried := o["emergency"]
	if _, rooted := header["emergency_root"]; rooted != carried {
		return "inconsistent"
	}
	if !carried {
		return ""
	}
	var leaves [][]byte
	for _, item := range objects.([]any) {
		encoding, _ := canonicalJSON(item)
		leaves, size = append(leaves, encoding), size+len(encoding)
	}
	if hex.EncodeToString(merkleRoot(schemaNetwork, leaves)) != header["emergency_root"] {
		return "inconsistent"
	}
	if size > maxBlockBytes {
		return "too_long"
	}
	return ""
}

var aBlock = object(map[string]field{
	"header": required(aHeader), "transactions": required(listOf(aTransaction, 0, -1)),
	"emergency": optional(listOf(anObjectOfAnEmergency, 1, -1)),
}, func(o map[string]any) string {
	header := o["header"].(map[string]any)
	var ids, leaves [][]byte
	size := 0
	for _, entry := range o["transactions"].([]any) {
		tx := entry.(map[string]any)
		ids, leaves, size = append(ids, transactionID(tx)), append(leaves, witnessLeafOf(tx)), size+transactionSize(tx)
	}
	if hex.EncodeToString(merkleRoot(schemaNetwork, leaves)) != header["witness_root"] ||
		hex.EncodeToString(merkleRoot(schemaNetwork, ids)) != header["txs_root"] {
		return "inconsistent"
	}
	if size > maxBlockBytes {
		return "too_long"
	}
	return emergencyCarried(o, header, size)
})

// certifies is the rule of a block and the certificate that makes it final.
func certifies(o map[string]any) string {
	header := o["block"].(map[string]any)["header"].(map[string]any)
	certificate := o["certificate"].(map[string]any)
	if certificate["block_hash"] != blockHash(header) || number(certificate["level"]) != number(header["level"]) ||
		number(certificate["round"]) < number(header["payload_round"]) || certificate["kind"] != "endorse" {
		return "inconsistent"
	}
	return ""
}

var aFinalBlock = object(map[string]field{"block": required(aBlock), "certificate": required(aCertificate)}, certifies)

var frames = map[string]schema{
	"hello": object(map[string]field{
		"kind": required(oneOf("hello")), "network_id": required(hexOf(64)), "level": required(aLevel),
	}),
	"proposal": object(map[string]field{
		"kind": required(oneOf("proposal")), "block": required(aBlock), "proposal": required(aProposeMessage),
		"proof": optional(aCertificate),
	}, func(o map[string]any) string {
		header := o["block"].(map[string]any)["header"].(map[string]any)
		message := o["proposal"].(map[string]any)
		if hasMember(o, "proof") {
			proof := o["proof"].(map[string]any)
			if !hasMember(message, "valid_round") || proof["kind"] != "preendorse" ||
				number(proof["round"]) != number(message["valid_round"]) ||
				number(proof["level"]) != number(message["level"]) || proof["block_hash"] != message["block_hash"] ||
				number(header["payload_round"]) > number(message["valid_round"]) {
				return "inconsistent"
			}
		} else if hasMember(message, "valid_round") || number(header["payload_round"]) != number(message["round"]) {
			return "inconsistent"
		}
		if message["block_hash"] != blockHash(header) || number(message["level"]) != number(header["level"]) {
			return "inconsistent"
		}
		return ""
	}),
	"consensus": object(map[string]field{"kind": required(oneOf("consensus")), "msg": required(aVote)}),
	"block": object(map[string]field{
		"kind": required(oneOf("block")), "block": required(aBlock), "certificate": required(aCertificate),
	}, certifies),
	"transaction": object(map[string]field{"kind": required(oneOf("transaction")), "tx": required(aTransaction)}),
	"get_blocks": object(map[string]field{
		"kind": required(oneOf("get_blocks")), "from": required(integer(1, maxInt)), "to": required(integer(1, maxInt)),
	}, func(o map[string]any) string {
		if number(o["to"]) < number(o["from"]) {
			return "inconsistent"
		}
		return ""
	}),
	"blocks": object(map[string]field{
		"kind": required(oneOf("blocks")), "blocks": required(listOf(aFinalBlock, 0, -1)),
	}, func(o map[string]any) string {
		blocks := o["blocks"].([]any)
		for i := 1; i < len(blocks); i++ {
			level := func(entry any) int64 {
				return number(entry.(map[string]any)["block"].(map[string]any)["header"].(map[string]any)["level"])
			}
			if level(blocks[i]) != level(blocks[i-1])+1 {
				return "inconsistent"
			}
		}
		return ""
	}),
}

func aFrame(v any) string {
	o, ok := v.(map[string]any)
	if !ok {
		return "wrong_type"
	}
	kind, present := o["kind"]
	if !present {
		return "missing_field"
	}
	name, isText := kind.(string)
	if !isText {
		return "wrong_type"
	}
	frame, known := frames[name]
	if !known {
		return "bad_text"
	}
	if r := frame(v); r != "" {
		return r
	}
	if encoding, err := canonicalJSON(v); err != nil {
		return "wrong_type"
	} else if len(encoding) > maxFrameBytes {
		return "too_long"
	}
	return ""
}

var schemas = map[string]schema{
	"json": func(v any) string {
		if _, err := canonicalJSON(v); err != nil {
			return "wrong_type"
		}
		return ""
	},
	"transaction": aTransaction, "vote": aVote, "propose message": aProposeMessage, "certificate": aCertificate,
	"header": aHeader, "block": aBlock, "final block": aFinalBlock, "frame": aFrame,
	"state": aState, "account": anAccount, "genesis": aGenesis,
	"rollup batch": aBatch, "inclusion request": aRequest, "Mini-EVM state": anEvmState, "verifier key": aVerifierKey,
}

// nestingOf reads the nesting of a JSON text on its bytes: brackets and
// braces outside strings.
func nestingOf(text []byte) int {
	depth, deepest := 0, 0
	inString, escaped := false, false
	for _, c := range text {
		switch {
		case inString && escaped:
			escaped = false
		case inString && c == '\\':
			escaped = true
		case inString && c == '"':
			inString = false
		case inString:
		case c == '"':
			inString = true
		case c == '[' || c == '{':
			depth++
			deepest = max(deepest, depth)
		case c == ']' || c == '}':
			depth--
		}
	}
	return deepest
}

// receive is what a node does with bytes that come from outside. A genesis
// is read the same way, and has no bound on its length.
func receive(name string, text []byte) string {
	if name == "frame" && len(text) > maxFrameBytes || name == "transaction" && len(text) > maxTransactionBytes {
		return "too_long"
	}
	if nestingOf(text) > maxJSONNesting {
		return "too_deep"
	}
	value, err := decodeCanonical(text)
	if err != nil {
		return "not_canonical"
	}
	return schemas[name](value)
}

// ---------------------------------------------------------------- chapter 2: what is kept
//
// docs/api-stability.md, sections 9.12 to 9.16: the state, the account of
// the state trie, the key registry, the genesis, and what a block does.
// Written from that text. A rule of this chapter is a sentence of the
// document with a check of its own. An object is refused for its form at
// once; when its form is right every rule is looked at, the object that
// breaks one is `inconsistent`, and `broken` names the sentences it breaks:
// a refused vector names the one sentence it is meant to break.

const maxValidators = 1024
const maxGuardians = 8
const maxPending = 64 // the pending slashes of one validator
const maxNarrow = 62  // those of them that take from what backed their offence alone

type sentence struct {
	text  string
	holds func(o map[string]any) bool
}

var (
	broken    []string // the sentences the last object checked breaks
	sentences []string // every sentence of this chapter that this program checks on an object
)

func rule(text string, holds func(o map[string]any) bool) sentence {
	if !has(sentences, text) {
		sentences = append(sentences, text)
	}
	return sentence{text, holds}
}

// judge answers for an object of a schema, with the sentences it breaks.
func judge(name string, v any) (string, []string) {
	broken = nil
	verdict := schemas[name](v)
	return verdict, broken
}

// ruled is an object of chapter 2 or 3. Its fields are checked from the last
// name to the first, then the members that are not fields are looked for,
// then every rule is applied, whether an earlier one was broken or not.
func ruled(fields map[string]field, rules ...sentence) schema {
	names := make([]string, 0, len(fields))
	for name := range fields {
		names = append(names, name)
	}
	sort.Sort(sort.Reverse(sort.StringSlice(names)))
	return func(v any) string {
		o, ok := v.(map[string]any)
		if !ok {
			return "wrong_type"
		}
		inconsistent := false
		for _, name := range names {
			value, present := o[name]
			if !present {
				if !fields[name].optional {
					return "missing_field"
				}
				continue
			}
			switch r := fields[name].is(value); r {
			case "":
			case "inconsistent":
				inconsistent = true
			default:
				return r
			}
		}
		for member := range o {
			if _, known := fields[member]; !known {
				return "unknown_field"
			}
		}
		for _, rule := range rules {
			if !rule.holds(o) {
				broken = append(broken, rule.text)
				inconsistent = true
			}
		}
		if inconsistent {
			return "inconsistent"
		}
		return ""
	}
}

// each applies a schema to every value: a form that is refused answers at
// once, and a rule that is broken is remembered until all have been seen.
func each(values []any, item schema) string {
	inconsistent := false
	for _, value := range values {
		switch r := item(value); r {
		case "":
		case "inconsistent":
			inconsistent = true
		default:
			return r
		}
	}
	if inconsistent {
		return "inconsistent"
	}
	return ""
}

// someOf is a list of low to high items; a negative high is any number.
func someOf(item schema, low, high int) schema {
	return func(v any) string {
		list, ok := v.([]any)
		if !ok {
			return "wrong_type"
		}
		if len(list) < low || high >= 0 && len(list) > high {
			return "out_of_range"
		}
		return each(list, item)
	}
}

// tableOf is a map whose names are data; a negative high is any number of
// entries. The names are checked before the values.
func tableOf(name, value schema, low, high int) schema {
	return func(v any) string {
		m, ok := v.(map[string]any)
		if !ok {
			return "wrong_type"
		}
		if len(m) < low || high >= 0 && len(m) > high {
			return "out_of_range"
		}
		values := make([]any, 0, len(m))
		for _, member := range sortedNames(m) {
			if r := name(member); r != "" {
				return r
			}
			values = append(values, m[member])
		}
		return each(values, value)
	}
}

func listAt(o map[string]any, name string) []any         { list, _ := o[name].([]any); return list }
func mapAt(o map[string]any, name string) map[string]any { m, _ := o[name].(map[string]any); return m }
func textAt(o map[string]any, name string) string        { s, _ := o[name].(string); return s }
func levelAt(o map[string]any, name string) uint64       { return uint64(number(o[name])) }
func amountAt(o map[string]any, name string) *big.Int    { return big.NewInt(number(o[name])) }
func objectsOf(list []any) []map[string]any {
	out := make([]map[string]any, len(list))
	for i, item := range list {
		out[i] = item.(map[string]any)
	}
	return out
}

var (
	aPositive   = integer(1, maxInt)
	aPeriod     = integer(1, maxRound)
	someBallots = tableOf(anAddress, oneOf("yes", "no", "abstain"), 0, maxValidators)
	aCode       = anyText(1, maxCodeBytes)
	aNetwork    = hexOf(64)
)

var aContract = ruled(map[string]field{"code": required(aCode), "storage": required(someFields)})

var aKeyEntry = ruled(map[string]field{"from": required(aLevel), "public_key": required(aSchemeKey),
	"backup_key": optional(aBackupKey)},
	rule("An entry without `backup_key` holds a key of scheme 2 or 3.", func(entry map[string]any) bool {
		return hasMember(entry, "backup_key") || schemeOfEntry(entry) != 1
	}))

var aValidator = ruled(map[string]field{"address": required(anAddress), "stake": required(aPositive)})

var aTranche = ruled(map[string]field{"level": required(aLevel), "amount": required(aPositive)})

// The tranches of a delegation: their levels grow, and they add up to it.
var tranchesAddUp = rule("`amount` is the sum of the amounts of `tranches`, whose levels grow.",
	func(o map[string]any) bool {
		total := new(big.Int)
		for i, tranche := range objectsOf(listAt(o, "tranches")) {
			if i > 0 && levelAt(tranche, "level") <= levelAt(listAt(o, "tranches")[i-1].(map[string]any), "level") {
				return false
			}
			total.Add(total, amountAt(tranche, "amount"))
		}
		return total.Cmp(amountAt(o, "amount")) == 0
	})

var aDelegation = ruled(map[string]field{
	"validator": required(anAddress), "amount": required(aPositive), "tranches": required(someOf(aTranche, 1, -1)),
	"ends_at": optional(aLevel),
}, tranchesAddUp)

var anUnbonding = ruled(map[string]field{
	"delegator": required(anAddress), "validator": required(anAddress), "amount": required(aPositive),
	"tranches": required(someOf(aTranche, 1, -1)), "unbonding_from": required(aLevel), "release_at": required(aLevel),
}, tranchesAddUp)

var anAttestation = ruled(map[string]field{
	"issuer": required(anAddress), "schema_id": required(aSchemaName), "subject": required(aSubject),
	"claim": required(aClaim), "bond": required(anAmount), "issued_at": required(aLevel),
	"revoked_at": optional(aLevel), "slashed": required(boolean),
},
	rule("An attestation that is slashed holds no bond.", func(o map[string]any) bool {
		return o["slashed"] == false || number(o["bond"]) == 0
	}),
	rule("`revoked_at` is not lower than `issued_at`.", func(o map[string]any) bool {
		return !hasMember(o, "revoked_at") || levelAt(o, "revoked_at") >= levelAt(o, "issued_at")
	}))

var aSlashedVote = ruled(map[string]field{
	"validator": required(anAddress), "kind": required(oneOf("preendorse", "endorse")), "level": required(aLevel),
	"round": required(aRound),
})

var aDoubleVote = ruled(map[string]field{
	"voter": required(anAddress), "phase": required(oneOf("exploration", "adoption")), "level": required(aLevel),
	"reported": required(boolean),
})

var aPendingSlash = ruled(map[string]field{
	"due": required(aLevel), "offence": required(aLevel), "reporter": required(anAddress),
	"validator": required(anAddress), "ended_from": optional(aLevel),
})

// The phases of each track before a proposal is over, with the constant
// that gives the length of each, and the three phases in which it is over.
var (
	phasesOf = map[string][][2]string{
		"protocol": {{"submitted", "protocol_proposal_blocks"}, {"exploration", "protocol_exploration_blocks"},
			{"cooldown", "protocol_cooldown_blocks"}, {"adoption", "protocol_adoption_blocks"}},
		"treasury": {{"submitted", "treasury_proposal_blocks"}, {"voting", "treasury_vote_blocks"},
			{"passed", "treasury_release_blocks"}},
	}
	overIn = map[string][3]string{"protocol": {"activated", "rejected", "closed"},
		"treasury": {"executed", "rejected", "closed"}}
	tracks = []string{"treasury", "protocol"}
)

func isOver(track string, proposal map[string]any) bool {
	for _, phase := range overIn[track] {
		if textAt(proposal, "phase") == phase {
			return true
		}
	}
	return false
}

// overOrBonded: a proposal that is over says since when and holds nothing;
// one that is not holds its bond and has no end.
func overOrBonded(track string) sentence {
	return rule(fmt.Sprintf("`ended_at` is present exactly when `phase` is `%s`, `%s` or `%s`, and `bond` exactly "+
		"when it is not.", overIn[track][0], overIn[track][1], overIn[track][2]), func(o map[string]any) bool {
		over := isOver(track, o)
		return hasMember(o, "ended_at") == over && hasMember(o, "bond") != over
	})
}

var aProtocolProposal = ruled(map[string]field{
	"proposal_id": required(aHash), "submitter": required(anAddress), "payload": required(aProtocolPayload),
	"submitted_at": required(aLevel), "ended_at": optional(aLevel), "bond": optional(anAmount),
	"phase": required(oneOf("submitted", "exploration", "cooldown", "adoption", "activated", "rejected",
		"closed")),
	"exploration_votes": required(someBallots), "adoption_votes": required(someBallots),
	"double_votes": required(someOf(aDoubleVote, 0, 2*maxValidators)),
},
	rule("A voter has one double vote in a phase at most, and a vote in that phase.", func(o map[string]any) bool {
		seen := map[[2]string]bool{}
		for _, double := range objectsOf(listAt(o, "double_votes")) {
			pair := [2]string{textAt(double, "phase"), textAt(double, "voter")}
			if seen[pair] || !hasMember(mapAt(o, pair[0]+"_votes"), pair[1]) {
				return false
			}
			seen[pair] = true
		}
		return true
	}),
	overOrBonded("protocol"))

var aTreasuryProposal = ruled(map[string]field{
	"proposal_id": required(aHash), "submitter": required(anAddress), "payload": required(aTreasuryPayload),
	"submitted_at": required(aLevel), "ended_at": optional(aLevel), "bond": optional(anAmount),
	"phase": required(oneOf("submitted", "voting", "passed", "executed", "rejected", "closed")),
	"votes": required(someBallots), "released_by": optional(anAddress),
},
	// A guardian other than the first has released a payment that still waits, and no other proposal.
	rule("`released_by` is present only when `phase` is `passed`.", func(o map[string]any) bool {
		return !hasMember(o, "released_by") || textAt(o, "phase") == "passed"
	}),
	overOrBonded("treasury"))

var theGovernance = ruled(map[string]field{
	"protocol": required(someOf(aProtocolProposal, 0, -1)), "treasury": required(someOf(aTreasuryProposal, 0, -1)),
})

// The nine parameters of a proposal, each with the range it has there, and
// all of them present.
// feeFloorCap is the most a transaction pays to the fee floor, in mukrn: 100 KRN.
const feeFloorCap = 100000000

// largestFloor is the floor of the largest transaction a block can carry, by
// the two values of the floor that values holds, 0 for one it does not hold.
// The largest transaction has maxTransactionBytes bytes: max_block_bytes is
// never lower. The two ranges keep the sum within 64 bits.
func largestFloor(values map[string]any) int64 {
	floor := int64(0)
	if hasMember(values, "fee_floor_base") {
		floor += number(values["fee_floor_base"])
	}
	if hasMember(values, "fee_floor_per_byte") {
		floor += number(values["fee_floor_per_byte"]) * maxTransactionBytes
	}
	return floor
}

var theParameters = ruled(map[string]field{
	"i_min_ppm": required(integer(0, 1000000)), "i_max_ppm": required(integer(0, 1000000)),
	"target_staking_ratio_ppm": required(integer(0, 1000000)), "target_block_time_ms": required(integer(1, 3600000)),
	"treasury_share_ppm": required(integer(0, 1000000)),
	"fee_floor_enabled":  required(boolean), "fee_floor_base": required(integer(0, 1000000000000)),
	"fee_floor_per_byte": required(integer(0, 1000000000)),
	"max_block_bytes":    required(integer(maxTransactionBytes, maxBlockBytes)),
}, rule("`i_min_ppm` is not above `i_max_ppm`.", func(o map[string]any) bool {
	return number(o["i_min_ppm"]) <= number(o["i_max_ppm"])
}), rule("`fee_floor_base` plus 131,072 times `fee_floor_per_byte`, the floor of the largest transaction, is not "+
	"above 100,000,000.", func(o map[string]any) bool {
	return largestFloor(o) <= feeFloorCap
}))

var theConstants = ruled(map[string]field{
	"epoch_blocks": required(aPeriod), "weight_period_blocks": required(aPeriod),
	"delegation_unbonding_blocks": required(aPeriod), "report_window_blocks": required(aPeriod),
	"attestation_unbonding_blocks": required(integer(0, maxRound)),
	"protocol_proposal_blocks":     required(aPeriod), "protocol_exploration_blocks": required(aPeriod),
	"protocol_cooldown_blocks": required(aPeriod), "protocol_adoption_blocks": required(aPeriod),
	"treasury_proposal_blocks": required(aPeriod), "treasury_vote_blocks": required(aPeriod),
	"guardian_delay_blocks": required(aPeriod), "treasury_release_blocks": required(aPeriod),
	"protocol_bond": required(anAmount), "treasury_bond": required(anAmount),
	"backup_key_delay_blocks": required(aPeriod),
	// The least time between two blocks, in seconds: 1 at least, so that no two carry the same moment.
	"min_block_seconds": required(integer(1, maxRound)),
	// How far behind its clock a validator lets the block of a first proposal be dated, in seconds.
	"behind_seconds":     required(integer(1, maxRound)),
	"declaration_blocks": required(aPeriod), "emergency_round_ms": required(integer(1, maxRound)),
	// The most creations and the most calls of a contract a block holds: 1 at least.
	"creations_per_block": required(integer(1, maxRound)), "calls_per_block": required(integer(1, maxRound)),
	// The most bytes the creations and the calls of a block add to the contracts of a state: 1 at least.
	"contract_bytes_per_block":    required(integer(1, maxRound)),
	"emergency_min_block_seconds": required(integer(1, maxRound)),
	// The rescue of an account: what it costs, and how many a block holds.
	"rescue_fee": required(integer(1, maxInt)), "rescues_per_block": required(integer(1, maxRound)),
	// From the block where the votes for the exit pass two thirds to the first level of the exit.
	"exit_delay_blocks": required(aPeriod),
},
	// Past the delay the other guardians can release a payment: the delay ends with the wait at the latest.
	rule("`guardian_delay_blocks` is not above `treasury_release_blocks`.", func(o map[string]any) bool {
		return number(o["guardian_delay_blocks"]) <= number(o["treasury_release_blocks"])
	}),
	// The weights of the period before count for a period more what stopped weighing, and what they back can be
	// reported for a window after that: it is all held until then. A period is longer than a wait, so the slash of an
	// offence of the last level at which a delegation weighs is in the queue before the delegation can return.
	rule("`delegation_unbonding_blocks` is not lower than `weight_period_blocks` plus `report_window_blocks`.",
		func(o map[string]any) bool {
			return levelAt(o, "delegation_unbonding_blocks") >=
				levelAt(o, "weight_period_blocks")+levelAt(o, "report_window_blocks")
		}),
	rule("`weight_period_blocks` is not lower than `epoch_blocks` plus `backup_key_delay_blocks`, nor than `epoch_blocks` "+
		"plus `declaration_blocks`.", func(o map[string]any) bool {
		period, epoch := levelAt(o, "weight_period_blocks"), levelAt(o, "epoch_blocks")
		return period >= epoch+levelAt(o, "backup_key_delay_blocks") && period >= epoch+levelAt(o, "declaration_blocks")
	}),
	rule("`weight_period_blocks` is a multiple of `epoch_blocks`.", func(o map[string]any) bool {
		return levelAt(o, "weight_period_blocks")%levelAt(o, "epoch_blocks") == 0
	}))

// boundaryOf gives the boundary of a level: the first multiple of the period
// of the weights that is not below that level plus the wait. What the block of
// a level asks of the weights is done there. A level, a wait and a period stay
// under 2^64 together.
func boundaryOf(constants map[string]any, level uint64) uint64 {
	waited, period := level+levelAt(constants, "backup_key_delay_blocks"), levelAt(constants, "weight_period_blocks")
	if over := waited % period; over != 0 {
		waited += period - over
	}
	return waited
}

// endsOf gives the level at which each phase of a proposal ends. A level
// and six periods stay under 2^64, so the sums are made without a sign.
func endsOf(track string, proposal, constants map[string]any) map[string]uint64 {
	ends, level := map[string]uint64{}, levelAt(proposal, "submitted_at")
	for _, phase := range phasesOf[track] {
		level += levelAt(constants, phase[1])
		ends[phase[0]] = level
	}
	return ends
}

// proposalsOf lists the proposals of a state, each with its track.
type tracked struct {
	track    string
	proposal map[string]any
}

func proposalsOf(state map[string]any) []tracked {
	var out []tracked
	for _, track := range tracks {
		for _, proposal := range objectsOf(listAt(mapAt(state, "governance"), track)) {
			out = append(out, tracked{track, proposal})
		}
	}
	return out
}

func validatorsOf(state map[string]any) map[string]bool {
	listed := map[string]bool{}
	for _, validator := range objectsOf(listAt(state, "validators")) {
		listed[textAt(validator, "address")] = true
	}
	return listed
}

func keyBytes(entry any) []byte {
	_, key := schemeOf(textAt(entry.(map[string]any), "public_key"))
	return key
}

func schemeOfEntry(entry any) int {
	scheme, _ := schemeOf(textAt(entry.(map[string]any), "public_key"))
	return scheme
}

func backupBytes(entry any) []byte {
	return bytesOf(entry.(map[string]any), "backup_key", "kbk1.", backupKeySize)
}

// everythingIn adds up what exists in a state: what accounts hold and what
// is bonded. Each amount fits 63 bits and their sum may not: it is made
// without a bound.
func everythingIn(state map[string]any) *big.Int {
	total := new(big.Int)
	for _, balance := range mapAt(state, "balances") {
		total.Add(total, big.NewInt(number(balance)))
	}
	for _, validator := range objectsOf(listAt(state, "validators")) {
		total.Add(total, amountAt(validator, "stake"))
	}
	for _, delegation := range mapAt(state, "delegations") {
		total.Add(total, amountAt(delegation.(map[string]any), "amount"))
	}
	for _, leaving := range objectsOf(listAt(state, "delegation_unbonding")) {
		total.Add(total, amountAt(leaving, "amount"))
	}
	for _, attestation := range mapAt(state, "attestations") {
		total.Add(total, amountAt(attestation.(map[string]any), "bond"))
	}
	for _, p := range proposalsOf(state) {
		if hasMember(p.proposal, "bond") {
			total.Add(total, amountAt(p.proposal, "bond"))
		}
	}
	return total
}

// lastSnapshot is the level of the last snapshot of the weights in the state
// of a level: the last boundary that is not above it.
func lastSnapshot(constants map[string]any, level uint64) uint64 {
	return level / levelAt(constants, "weight_period_blocks") * levelAt(constants, "weight_period_blocks")
}

// hasWaited says whether a tranche weighs in the snapshot of a level: one
// wait has passed since the block that bonded it. A level and a wait stay
// under 2^64, and nothing is subtracted.
func hasWaited(constants, tranche map[string]any, snapshot uint64) bool {
	return levelAt(tranche, "level")+levelAt(constants, "backup_key_delay_blocks") <= snapshot
}

// weightsOf gives, by address, what the snapshot of a level counts for each
// validator of some tables: its stake, and the tranches that have waited by
// then in the delegations to it that stand.
func weightsOf(tables, constants map[string]any, snapshot uint64) map[string]*big.Int {
	weights := map[string]*big.Int{}
	for _, validator := range objectsOf(listAt(tables, "validators")) {
		if _, twice := weights[textAt(validator, "address")]; !twice {
			weights[textAt(validator, "address")] = amountAt(validator, "stake")
		}
	}
	for _, raw := range mapAt(tables, "delegations") {
		delegation := raw.(map[string]any)
		weight, listed := weights[textAt(delegation, "validator")]
		for _, tranche := range objectsOf(listAt(delegation, "tranches")) {
			if listed && hasWaited(constants, tranche, snapshot) {
				weight.Add(weight, amountAt(tranche, "amount"))
			}
		}
	}
	return weights
}

// A regime of the history of a state, and the status of a scheme.
var aRegime = ruled(map[string]field{
	"regime": required(oneOf("normal", "emergency", "exit")), "level": required(aLevel),
	"crisis": required(integer(0, 1<<32-1)), "first_block": optional(aHash),
})
var aSchemeStatus = ruled(map[string]field{
	"scheme": required(integer(1, 255)), "status": required(oneOf("active", "emergency_only", "retired")),
	"retired_at": optional(aLevel),
})

// departuresOf are the levels at which an emergency of the history started.
func departuresOf(state map[string]any) []int64 {
	started := []int64{}
	for _, entry := range objectsOf(listAt(state, "regimes")) {
		if entry["regime"] == "emergency" {
			started = append(started, number(entry["level"]))
		}
	}
	return started
}

// firstSchemes is the status of the schemes before any emergency.
func firstSchemes() []any {
	return []any{map[string]any{"scheme": json.Number("1"), "status": "active"},
		map[string]any{"scheme": json.Number("2"), "status": "emergency_only"},
		map[string]any{"scheme": json.Number("3"), "status": "emergency_only"}}
}

var aState = ruled(map[string]field{
	"level": required(aLevel), "chain_id": required(aChain), "state_root_function": required(oneOf("json", "trie")),
	"total_supply": required(anAmount), "treasury_address": required(anAddress),
	"guardians": required(someOf(anAddress, 3, maxGuardians)),
	"balances":  required(tableOf(anAddress, aPositive, 0, -1)), "nonces": required(tableOf(anAddress, aPositive, 0, -1)),
	"contracts":  required(tableOf(anAddress, aContract, 0, -1)),
	"keys":       required(tableOf(anAddress, someOf(aKeyEntry, 1, -1), 0, -1)),
	"validators": required(someOf(aValidator, 1, maxValidators)), "consensus_set": required(someOf(aValidator, 1, maxValidators)),
	"previous_consensus_set": required(someOf(aValidator, 1, maxValidators)),
	"draw_seed":              required(aHash),
	"draw_bits":              required(aHash),
	"draw_weights":           required(someOf(aValidator, 1, maxValidators)),
	"delegations":            required(tableOf(anAddress, aDelegation, 0, -1)),
	"delegation_unbonding":   required(someOf(anUnbonding, 0, -1)),
	"attestations":           required(tableOf(aHash, anAttestation, 0, -1)),
	"consensus_slashes":      required(someOf(aSlashedVote, 0, -1)), "governance": required(theGovernance),
	"pending_slashes": required(someOf(aPendingSlash, 0, -1)),
	"parameters":      required(theParameters), "constants": required(theConstants),
	"emergency": required(aRecord), "regimes": required(someOf(aRegime, 1, 3073)),
	"schemes": required(someOf(aSchemeStatus, 3, 3)),
},
	// The regimes and the schemes.
	rule("An entry of `keys` of scheme 1 is `from` the level of the first `emergency` of `regimes` at most, or is the "+
		"first of its address, followed by one of scheme 2 at the next level; and one of scheme 2 or 3 is `from` a level "+
		"above that of the first `emergency`: of scheme 3 for a validator, and of scheme 2 for any other address.",
		func(s map[string]any) bool {
			started, listed := departuresOf(s), validatorsOf(s)
			for address, entries := range mapAt(s, "keys") {
				held := objectsOf(entries.([]any))
				for i, entry := range held {
					from, scheme := number(entry["from"]), schemeOfEntry(entry)
					if i == 0 && scheme == 1 && len(held) > 1 && schemeOfEntry(held[1]) == 2 && number(held[1]["from"]) == from+1 {
						continue // a rescue recorded the two: the address commits to its first pair
					}
					switch {
					case scheme == 1 && len(started) > 0 && from > started[0]:
						return false
					case scheme != 1 && (len(started) == 0 || from <= started[0] || listed[address] != (scheme == 3)):
						return false
					}
				}
			}
			return true
		}),
	rule("Each of `declarations` of `emergency` has a `signed` line of its `level` and its `backup_key` in the "+
		"`backup_keys` of its address there. Each of `withdrawals` has a `named` line of its `level` and its "+
		"`new_backup_key`, and a `signed` line of its `backup_key` of that `level` or of one below.",
		func(s map[string]any) bool { return tracesHaveLines(mapAt(s, "emergency")) }),
	rule("The `crisis` of `emergency` is the one of the last of `regimes`, plus 1 when that regime is `normal`.",
		func(s map[string]any) bool {
			history := objectsOf(listAt(s, "regimes"))
			last := history[len(history)-1]
			due := number(last["crisis"])
			if last["regime"] == "normal" {
				due++
			}
			return number(mapAt(s, "emergency")["crisis"]) == due
		}),
	rule("Each of `exit_votes` of `emergency` is of a validator and of a level above that of the last `emergency` of "+
		"`regimes` and not above `level`, and there is none when the last of `regimes` is `normal`. `exit_level` of "+
		"`emergency` is above `level` when the last of `regimes` is `emergency`, if it is present, and is the `level` of "+
		"the last of `regimes` when that one is an `exit`. In an `exit`, each of `punished` of `emergency` is less than "+
		"`report_window_blocks` levels old, counted from its `level` or from that of the `exit`, the highest.",
		func(s map[string]any) bool {
			record, history, listed := mapAt(s, "emergency"), objectsOf(listAt(s, "regimes")), validatorsOf(s)
			last, started := history[len(history)-1], departuresOf(s)
			for holder, at := range mapAt(record, "exit_votes") {
				if last["regime"] == "normal" || !listed[holder] || number(at) > number(s["level"]) ||
					number(at) <= started[len(started)-1] {
					return false
				}
			}
			for _, fault := range objectsOf(listAt(record, "punished")) {
				if until, ends := shownUntil(s, fault); ends && until <= levelAt(s, "level") {
					return false
				}
			}
			leaves := int64(-1) // no level is below 0: the exit of nobody
			if hasMember(record, "exit_level") {
				leaves = number(record["exit_level"])
			}
			switch last["regime"] {
			case "exit":
				return leaves == number(last["level"])
			case "emergency":
				return leaves == -1 || leaves > number(s["level"])
			}
			return true
		}),
	rule("`schemes` holds schemes 1, 2 and 3, in this order. Before the first `emergency` of `regimes`, scheme 1 is "+
		"`active` and schemes 2 and 3 are `emergency_only`; from it on, scheme 1 is `retired` at its level and schemes 2 "+
		"and 3 are `active`.", func(s map[string]any) bool {
		due := firstSchemes()
		if started := departuresOf(s); len(started) > 0 {
			due = []any{map[string]any{"scheme": json.Number("1"), "status": "retired",
				"retired_at": json.Number(strconv.FormatInt(started[0], 10))},
				map[string]any{"scheme": json.Number("2"), "status": "active"},
				map[string]any{"scheme": json.Number("3"), "status": "active"}}
		}
		return sameValue(s["schemes"], due)
	}),
	rule("`first_block` is present in an `emergency` whose `level` is below the `level` of the state, and in no other "+
		"regime.", func(s map[string]any) bool {
		for _, entry := range objectsOf(listAt(s, "regimes")) {
			below := entry["regime"] == "emergency" && number(entry["level"]) < number(s["level"])
			if hasMember(entry, "first_block") != below {
				return false
			}
		}
		return true
	}),
	rule("The first of `regimes` is `normal`, of level 0 and of crisis 0. After it, an `emergency` follows a `normal` "+
		"and is of the next crisis, an `exit` follows an `emergency` and a `normal` an `exit`, of the same crisis; their "+
		"levels grow, and none is above `level`.", func(s map[string]any) bool {
		// The place of an entry gives its regime, and its crisis: a cycle is three entries.
		for i, entry := range objectsOf(listAt(s, "regimes")) {
			level := number(entry["level"])
			if entry["regime"] != []string{"normal", "emergency", "exit"}[i%3] || number(entry["crisis"]) != int64((i+2)/3) ||
				level > number(s["level"]) || i == 0 && level != 0 ||
				i > 0 && level <= number(listAt(s, "regimes")[i-1].(map[string]any)["level"]) {
				return false
			}
		}
		return true
	}),
	// Votes.
	// A double vote has no check of its own here: its voter has a vote in the same phase.
	rule("A vote, a slashed vote and a pending slash are those of a validator.", func(s map[string]any) bool {
		listed := validatorsOf(s)
		for _, p := range proposalsOf(s) {
			for _, votes := range []string{"votes", "exploration_votes", "adoption_votes"} {
				for voter := range mapAt(p.proposal, votes) {
					if !listed[voter] {
						return false
					}
				}
			}
		}
		for _, table := range []string{"pending_slashes", "consensus_slashes"} {
			for _, entry := range objectsOf(listAt(s, table)) {
				if !listed[textAt(entry, "validator")] {
					return false
				}
			}
		}
		return true
	}),
	// Proposals.
	rule("A proposal that is over ended less than `report_window_blocks` levels before `level`.",
		func(s map[string]any) bool {
			for _, p := range proposalsOf(s) {
				if isOver(p.track, p.proposal) && hasMember(p.proposal, "ended_at") &&
					levelAt(p.proposal, "ended_at")+levelAt(mapAt(s, "constants"), "report_window_blocks") <= levelAt(s, "level") {
					return false
				}
			}
			return true
		}),
	// A vote rejects a treasury proposal at the level at which it ends. A payment that passed ends later: a
	// guardian releases or cancels it in a block that follows, or its wait ends.
	rule("A protocol proposal that is `activated` or `rejected` ended when a vote did: at the end of `adoption` if it "+
		"is activated, of `exploration` or of `adoption` if it is rejected. A treasury proposal that is `executed` or "+
		"`rejected` ended at the end of `voting` or while it waited: after the end of `voting` if it is executed, and "+
		"not after the end of `passed`.",
		func(s map[string]any) bool {
			for _, p := range proposalsOf(s) {
				if !isOver(p.track, p.proposal) || !hasMember(p.proposal, "ended_at") || p.proposal["phase"] == "closed" {
					continue
				}
				ends, ended := endsOf(p.track, p.proposal, mapAt(s, "constants")), levelAt(p.proposal, "ended_at")
				rejected := textAt(p.proposal, "phase") == "rejected"
				switch {
				case p.track == "treasury" && ended > ends["passed"]:
					return false
				case p.track == "treasury" && (ended > ends["voting"] || ended == ends["voting"] && rejected):
				case p.track == "protocol" && ended == ends["adoption"]:
				case p.track == "protocol" && ended == ends["exploration"] && rejected:
				default:
					return false
				}
			}
			return true
		}),
	rule("Each slashed vote is of a level above that of the last `emergency` of `regimes`, when there is one.",
		func(s map[string]any) bool {
			for _, vote := range objectsOf(listAt(s, "consensus_slashes")) {
				if started := departuresOf(s); len(started) > 0 && number(vote["level"]) <= started[len(started)-1] {
					return false
				}
			}
			return true
		}),
	// A first emergency block closes what waits for a decision, and nothing is submitted in an emergency.
	rule("A proposal that is `closed` ended at the level of an `emergency` of `regimes`, above `submitted_at` and not "+
		"above the end of its last phase.", func(s map[string]any) bool {
		started := map[int64]bool{}
		for _, level := range departuresOf(s) {
			started[level] = true
		}
		for _, p := range proposalsOf(s) {
			if p.proposal["phase"] != "closed" || !hasMember(p.proposal, "ended_at") {
				continue
			}
			ends, last := endsOf(p.track, p.proposal, mapAt(s, "constants")), phasesOf[p.track][len(phasesOf[p.track])-1][0]
			ended := levelAt(p.proposal, "ended_at")
			if !started[int64(ended)] || ended <= levelAt(p.proposal, "submitted_at") || ended > ends[last] {
				return false
			}
		}
		return true
	}),
	rule("Every proposal is over when the last of `regimes` is `emergency`.", func(s map[string]any) bool {
		for _, p := range proposalsOf(s) {
			if lastRegime(s) == "emergency" && !isOver(p.track, p.proposal) {
				return false
			}
		}
		return true
	}),
	// Payments that wait.
	rule("When `released_by` is present, the end of `voting` plus `guardian_delay_blocks` is not above `level`.",
		func(s map[string]any) bool {
			constants := mapAt(s, "constants")
			for _, payment := range objectsOf(listAt(mapAt(s, "governance"), "treasury")) {
				if hasMember(payment, "released_by") &&
					endsOf("treasury", payment, constants)["voting"]+levelAt(constants, "guardian_delay_blocks") > levelAt(s, "level") {
					return false
				}
			}
			return true
		}),
	rule("`released_by` is a guardian other than the first.", func(s map[string]any) bool {
		for _, payment := range objectsOf(listAt(mapAt(s, "governance"), "treasury")) {
			if !hasMember(payment, "released_by") {
				continue
			}
			another := false
			for i, guardian := range listAt(s, "guardians") {
				another = another || i > 0 && guardian == payment["released_by"]
			}
			if !another {
				return false
			}
		}
		return true
	}),
	rule("A proposal that is not over is in the phase of its level: that phase started at `level` or before, and ends "+
		"above it.", func(s map[string]any) bool {
		for _, p := range proposalsOf(s) {
			if isOver(p.track, p.proposal) {
				continue
			}
			ends, started := endsOf(p.track, p.proposal, mapAt(s, "constants")), levelAt(p.proposal, "submitted_at")
			for _, phase := range phasesOf[p.track] {
				if phase[0] == textAt(p.proposal, "phase") {
					break
				}
				started = ends[phase[0]]
			}
			if started > levelAt(s, "level") || ends[textAt(p.proposal, "phase")] <= levelAt(s, "level") {
				return false
			}
		}
		return true
	}),
	rule("The bond of a proposal is `protocol_bond` or `treasury_bond`, as its track says.", func(s map[string]any) bool {
		for _, p := range proposalsOf(s) {
			if hasMember(p.proposal, "bond") && number(p.proposal["bond"]) != number(mapAt(s, "constants")[p.track+"_bond"]) {
				return false
			}
		}
		return true
	}),
	rule("The proposals of a track are in the order of their submission, and no two have the same `proposal_id`.",
		func(s map[string]any) bool {
			for _, track := range tracks {
				seen, last := map[string]bool{}, uint64(0)
				for _, proposal := range objectsOf(listAt(mapAt(s, "governance"), track)) {
					if seen[textAt(proposal, "proposal_id")] || levelAt(proposal, "submitted_at") < last {
						return false
					}
					seen[textAt(proposal, "proposal_id")], last = true, levelAt(proposal, "submitted_at")
				}
			}
			return true
		}),
	// What is due.
	rule("No validator has more than 64 pending slashes.", func(s map[string]any) bool {
		waiting := map[string]int{}
		for _, slash := range objectsOf(listAt(s, "pending_slashes")) {
			waiting[textAt(slash, "validator")]++
		}
		for _, count := range waiting {
			if count > maxPending {
				return false
			}
		}
		return true
	}),
	rule("The 63rd and the 64th pending slashes of one validator, in the order of the list, hold `ended_from`.",
		func(s map[string]any) bool {
			waiting := map[string]int{}
			for _, slash := range objectsOf(listAt(s, "pending_slashes")) {
				waiting[textAt(slash, "validator")]++
				if waiting[textAt(slash, "validator")] > maxNarrow && !hasMember(slash, "ended_from") {
					return false
				}
			}
			return true
		}),
	// 0 stands for every report of a level up to the window: the last of these leads to `due`, or past it.
	rule("The `ended_from` of a pending slash is the level of its report less `report_window_blocks`, or 0 where that is "+
		"less than 0: the level of a report that the rule of `due` allows.", func(s map[string]any) bool {
		constants, level := mapAt(s, "constants"), levelAt(s, "level")
		window := levelAt(constants, "report_window_blocks")
		for _, slash := range objectsOf(listAt(s, "pending_slashes")) {
			if !hasMember(slash, "ended_from") {
				continue
			}
			from, offence, due := levelAt(slash, "ended_from"), levelAt(slash, "offence"), levelAt(slash, "due")
			report := from + window
			if from == 0 {
				if report = min(window, level); offence > report || boundaryOf(constants, report) < due {
					return false
				}
			} else if report < offence || report > level || from > offence || boundaryOf(constants, report) != due {
				return false
			}
		}
		return true
	}),
	// The boundary of a level only grows with it, by one period at a time: the report was made at some level between
	// the offence and the last one it can be of when the slash is due between the boundaries of these two.
	rule("The level `due` of a pending slash is a boundary above `level`: the boundary of the level of its report, which is "+
		"not above `level`, nor before the `offence`, nor more than `report_window_blocks` levels after it. The list is in "+
		"the order of `due`.", func(s map[string]any) bool {
		constants, level, before := mapAt(s, "constants"), levelAt(s, "level"), uint64(0)
		for _, slash := range objectsOf(listAt(s, "pending_slashes")) {
			due, offence := levelAt(slash, "due"), levelAt(slash, "offence")
			last := offence + levelAt(constants, "report_window_blocks")
			if last > level {
				last = level
			}
			if due <= level || due != lastSnapshot(constants, due) || due < before || offence > last ||
				due < boundaryOf(constants, offence) || due > boundaryOf(constants, last) {
				return false
			}
			before = due
		}
		return true
	}),
	rule("The level `ends_at` of a delegation is a boundary above `level`, and not above the boundary of `level`.",
		func(s map[string]any) bool {
			constants, level := mapAt(s, "constants"), levelAt(s, "level")
			for _, raw := range mapAt(s, "delegations") {
				delegation := raw.(map[string]any)
				if !hasMember(delegation, "ends_at") {
					continue
				}
				if ends := levelAt(delegation, "ends_at"); ends <= level || ends > boundaryOf(constants, level) ||
					ends != lastSnapshot(constants, ends) {
					return false
				}
			}
			return true
		}),
	rule("No two slashed votes are of the same validator, kind, level and round, and none is `report_window_blocks` "+
		"levels old or more.", func(s map[string]any) bool {
		seen := map[string]bool{}
		for _, vote := range objectsOf(listAt(s, "consensus_slashes")) {
			offence := string(without(vote))
			if seen[offence] || levelAt(vote, "level")+levelAt(mapAt(s, "constants"), "report_window_blocks") <= levelAt(s, "level") {
				return false
			}
			seen[offence] = true
		}
		return true
	}),
	rule("An attestation revoked `attestation_unbonding_blocks` levels before `level`, or earlier, holds no bond.",
		func(s map[string]any) bool {
			for _, value := range mapAt(s, "attestations") {
				attestation := value.(map[string]any)
				if hasMember(attestation, "revoked_at") && number(attestation["bond"]) != 0 &&
					levelAt(attestation, "revoked_at")+levelAt(mapAt(s, "constants"), "attestation_unbonding_blocks") <= levelAt(s, "level") {
					return false
				}
			}
			return true
		}),
	rule("A delegation that is unbonding, and whose `release_at` is not above `level`, is one that a pending slash "+
		"reaches: a slash of its `validator` that takes its share of one of its tranches when it bites (section 9.17), "+
		"even where that share is rounded down to 0.", func(s map[string]any) bool {
		for _, leaving := range objectsOf(listAt(s, "delegation_unbonding")) {
			if levelAt(leaving, "release_at") <= levelAt(s, "level") && !heldBySlash(s, mapAt(s, "constants"), leaving) {
				return false
			}
		}
		return true
	}),
	rule("The level `unbonding_from` of a delegation that is unbonding is a boundary, and its `release_at` is "+
		"`delegation_unbonding_blocks` levels after. The list is in the order in which the delegations ended, and of "+
		"their delegators where they ended at one level.", func(s map[string]any) bool {
		last, delegator := uint64(0), ""
		for _, leaving := range objectsOf(listAt(s, "delegation_unbonding")) {
			from, release := levelAt(leaving, "unbonding_from"), levelAt(leaving, "release_at")
			if from < last || from == last && textAt(leaving, "delegator") < delegator ||
				release != from+levelAt(mapAt(s, "constants"), "delegation_unbonding_blocks") ||
				from != lastSnapshot(mapAt(s, "constants"), from) {
				return false
			}
			last, delegator = from, textAt(leaving, "delegator")
		}
		return true
	}),
	rule("Nothing happened after `level`: the level of a tranche, `unbonding_from`, `issued_at`, `revoked_at`, the level "+
		"of a slashed vote, `ended_at`, the level of a double vote and the levels that `emergency` keeps of declarations, "+
		"of withdrawals, of backup keys and of punished votes are not above it.", func(s map[string]any) bool {
		var levels []any
		for _, offence := range objectsOf(listAt(mapAt(s, "emergency"), "punished")) {
			levels = append(levels, offence["level"])
		}
		for _, member := range []string{"declarations", "withdrawals", "backup_keys"} {
			for _, entries := range mapAt(mapAt(s, "emergency"), member) {
				for _, entry := range objectsOf(entries.([]any)) {
					levels = append(levels, entry["level"])
				}
			}
		}
		tranches := func(holding map[string]any) {
			for _, tranche := range objectsOf(listAt(holding, "tranches")) {
				levels = append(levels, tranche["level"])
			}
		}
		for _, delegation := range mapAt(s, "delegations") {
			tranches(delegation.(map[string]any))
		}
		for _, leaving := range objectsOf(listAt(s, "delegation_unbonding")) {
			tranches(leaving)
			levels = append(levels, leaving["unbonding_from"])
		}
		for _, attestation := range mapAt(s, "attestations") {
			levels = append(levels, attestation.(map[string]any)["issued_at"], attestation.(map[string]any)["revoked_at"])
		}
		for _, vote := range objectsOf(listAt(s, "consensus_slashes")) {
			levels = append(levels, vote["level"])
		}
		for _, p := range proposalsOf(s) {
			levels = append(levels, p.proposal["ended_at"])
			for _, double := range objectsOf(listAt(p.proposal, "double_votes")) {
				levels = append(levels, double["level"])
			}
		}
		for _, level := range levels {
			if level != nil && number(level) > number(s["level"]) {
				return false
			}
		}
		return true
	}),
	// Stakes and supply.
	rule("A delegation names a validator other than its delegator, and so does a delegation that is unbonding.",
		func(s map[string]any) bool {
			listed := validatorsOf(s)
			for delegator, delegation := range mapAt(s, "delegations") {
				if to := textAt(delegation.(map[string]any), "validator"); !listed[to] || to == delegator {
					return false
				}
			}
			for _, leaving := range objectsOf(listAt(s, "delegation_unbonding")) {
				if to := textAt(leaving, "validator"); !listed[to] || to == textAt(leaving, "delegator") {
					return false
				}
			}
			return true
		}),
	rule("`total_supply` is the sum of `balances`, of the stakes of `validators`, of the amounts of `delegations` and of "+
		"`delegation_unbonding`, of the bonds of `attestations` and of the bonds of the proposals of `governance`.",
		func(s map[string]any) bool { return everythingIn(s).Cmp(amountAt(s, "total_supply")) == 0 }),
	// Keys.
	// A backup key is held to no address: only the address that had it may not have it again.
	rule("A public key stands once among the entries of an address, and once among all those of `keys` that have a "+
		"`backup_key`, but for those of scheme 1 `from` a level above that of the first `emergency` of `regimes`. No key "+
		"of an address has the ML-DSA part or the ECDSA part of an earlier key of that address. No address has the same "+
		"backup key twice; two addresses may have the same one. "+
		"No entry of `keys` of an address has a backup key that `backup_keys` of `emergency` holds for that address with a "+
		"`level` below its `from`.",
		func(s map[string]any) bool {
			recorded, started := map[string]bool{}, departuresOf(s)
			for address, entries := range mapAt(s, "keys") {
				first, second, backups := map[string]bool{}, map[string]bool{}, map[string]bool{}
				mine := map[string]bool{}
				for _, entry := range entries.([]any) {
					// A key of scheme 1 has two parts, a key of scheme 2 or 3 none; the text names the scheme.
					key, text := keyBytes(entry), textAt(entry.(map[string]any), "public_key")
					signed := signedItsEntry(entry.(map[string]any), started)
					if mine[text] || signed && recorded[text] {
						return false
					}
					mine[text], recorded[text] = true, recorded[text] || signed
					if schemeOfEntry(entry) == 1 {
						mldsaPart, ecdsaPart := string(key[:mldsaPublicKeySize]), string(key[mldsaPublicKeySize:])
						if first[mldsaPart] || second[ecdsaPart] {
							return false
						}
						first[mldsaPart], second[ecdsaPart] = true, true
					}
					if !hasMember(entry.(map[string]any), "backup_key") {
						continue
					}
					backup := string(backupBytes(entry))
					if backups[backup] {
						return false
					}
					for _, line := range linesOf(mapAt(s, "emergency"), address) {
						if string(backupBytes(line)) == backup &&
							levelAt(line, "level") < levelAt(entry.(map[string]any), "from") {
							return false
						}
					}
					backups[backup] = true
				}
			}
			return true
		}),
	rule("The first pair of keys of an address is the pair whose hash is that address.", func(s map[string]any) bool {
		for address, entries := range mapAt(s, "keys") {
			first := entries.([]any)[0]
			scheme := schemeOfEntry(first)
			if scheme == 3 || !hasMember(first.(map[string]any), "backup_key") {
				return false
			}
			if hashed, _ := addressOfPair(schemaNetwork, byte(scheme), keyBytes(first), backupBytes(first)); hashed != address {
				return false
			}
		}
		return true
	}),
	rule("In `keys`, the levels `from` of an address grow, and none is above `level` plus 1.", func(s map[string]any) bool {
		for _, entries := range mapAt(s, "keys") {
			for i, entry := range objectsOf(entries.([]any)) {
				from := levelAt(entry, "from")
				if from > levelAt(s, "level")+1 || i > 0 && from <= levelAt(entries.([]any)[i-1].(map[string]any), "from") {
					return false
				}
			}
		}
		return true
	}),
	rule("Every address of `nonces` is in `keys`, and every address of `keys` is in `nonces` or is a validator.",
		func(s map[string]any) bool {
			listed := validatorsOf(s)
			for address := range mapAt(s, "keys") {
				if !hasMember(mapAt(s, "nonces"), address) && !listed[address] {
					return false
				}
			}
			for address := range mapAt(s, "nonces") {
				if !hasMember(mapAt(s, "keys"), address) {
					return false
				}
			}
			return true
		}),
	// A contract has no key, and so no nonce: an address that has sent a transaction has a key.
	rule("An address of `contracts` is not in `keys`.", func(s map[string]any) bool {
		for address := range mapAt(s, "contracts") {
			if hasMember(mapAt(s, "keys"), address) {
				return false
			}
		}
		return true
	}),
	// The guardians sign, so each is an account; none is a validator, whose key signs at every block.
	rule("A guardian is not `treasury_address`, an address of `contracts` or a validator.", func(s map[string]any) bool {
		listed := validatorsOf(s)
		for _, guardian := range listAt(s, "guardians") {
			address, _ := guardian.(string)
			if address == textAt(s, "treasury_address") || hasMember(mapAt(s, "contracts"), address) || listed[address] {
				return false
			}
		}
		return true
	}),
	rule("`guardians` holds an address once.", func(s map[string]any) bool {
		seen := map[any]bool{}
		for _, guardian := range listAt(s, "guardians") {
			if seen[guardian] {
				return false
			}
			seen[guardian] = true
		}
		return true
	}),
	// The treasury: nobody signs for its address, so that only a payment voted and released moves what it holds.
	rule("`treasury_address` is not in `keys`.", func(s map[string]any) bool {
		return !hasMember(mapAt(s, "keys"), textAt(s, "treasury_address"))
	}),
	// Validators.
	rule("Every validator has a key in `keys`.", func(s map[string]any) bool {
		for address := range validatorsOf(s) {
			if !hasMember(mapAt(s, "keys"), address) {
				return false
			}
		}
		return true
	}),
	// A weight is read again from the state alone, whatever led to it.
	rule("The weight of a validator in `consensus_set` is its stake plus, in each delegation to it, the tranches whose "+
		"level is not above that of the last snapshot less `backup_key_delay_blocks`. The last snapshot is of the last "+
		"boundary that is not above `level`.",
		func(s map[string]any) bool {
			constants := mapAt(s, "constants")
			weights := weightsOf(s, constants, lastSnapshot(constants, levelAt(s, "level")))
			for _, weighed := range objectsOf(listAt(s, "consensus_set")) {
				if weight, listed := weights[textAt(weighed, "address")]; listed && amountAt(weighed, "stake").Cmp(weight) != 0 {
					return false
				}
			}
			return true
		}),
	rule("`validators` holds an address once, and `consensus_set`, `previous_consensus_set` and `draw_weights` hold the "+
		"same addresses in the same order.",
		func(s map[string]any) bool {
			listed := objectsOf(listAt(s, "validators"))
			if len(validatorsOf(s)) != len(listed) {
				return false
			}
			for _, name := range []string{"consensus_set", "previous_consensus_set", "draw_weights"} {
				weighed := objectsOf(listAt(s, name))
				if len(listed) != len(weighed) {
					return false
				}
				for i := range listed {
					if textAt(listed[i], "address") != textAt(weighed[i], "address") {
						return false
					}
				}
			}
			return true
		}))

var anAccount = ruled(map[string]field{
	"balance": required(anAmount), "nonce": required(integer(0, maxInt)), "code_hash": optional(aHash),
	"storage_root": optional(aHash),
}, rule("`code_hash` and `storage_root` are present together.", func(o map[string]any) bool {
	return hasMember(o, "code_hash") == hasMember(o, "storage_root")
}))

var theGenesis = ruled(map[string]field{
	"version": required(integer(1, 1)), "scheme": required(integer(1, 1)), "network_id": required(aNetwork),
	"timestamp": required(integer(0, maxInt)), "state": required(aState), "holds_value": optional(onlyTrue),
},
	rule("`previous_consensus_set` and `draw_weights` are `consensus_set`.", func(g map[string]any) bool {
		written := func(name string) []byte { return without(map[string]any{"is": mapAt(g, "state")[name]}) }
		return bytes.Equal(written("draw_weights"), written("consensus_set")) &&
			bytes.Equal(written("previous_consensus_set"), written("consensus_set"))
	}),
	rule("The `draw_bits` of `state` is 48 bytes of zeros.", func(g map[string]any) bool {
		return bytes.Equal(unhex(textAt(mapAt(g, "state"), "draw_bits")), make([]byte, 48))
	}),
	rule("The `draw_seed` of `state` is 48 bytes of zeros.", func(g map[string]any) bool {
		return textAt(mapAt(g, "state"), "draw_seed") == strings.Repeat("0", 96)
	}),
	rule("Each validator has one key, current from level 0.", func(g map[string]any) bool {
		state := mapAt(g, "state")
		for address := range validatorsOf(state) {
			// Every key of a validator is current from level 0: there is then one only, since the levels grow.
			entries, _ := mapAt(state, "keys")[address].([]any)
			for _, entry := range objectsOf(entries) {
				if levelAt(entry, "from") != 0 {
					return false
				}
			}
		}
		return true
	}),
	rule("`nonces`, `contracts`, `delegations`, `delegation_unbonding`, `attestations`, `consensus_slashes`, "+
		"`pending_slashes` and the two lists of `governance` are empty.", func(g map[string]any) bool {
		state := mapAt(g, "state")
		return len(mapAt(state, "nonces"))+len(mapAt(state, "contracts"))+len(mapAt(state, "delegations"))+
			len(listAt(state, "delegation_unbonding"))+len(mapAt(state, "attestations"))+
			len(listAt(state, "consensus_slashes"))+len(listAt(state, "pending_slashes"))+len(proposalsOf(state)) == 0
	}),
	rule("`emergency` is the record before the first crisis: crisis 1, no checkpoint before it, and nothing "+
		"declared, withdrawn, silenced or punished, and no vote for the exit.", func(g map[string]any) bool {
		return sameValue(mapAt(g, "state")["emergency"], firstRecord())
	}),
	rule("The `level` of `state` is 0.", func(g map[string]any) bool { return number(mapAt(g, "state")["level"]) == 0 }))

// firstRecord is what a state retains of an emergency before its first
// crisis, the record a genesis holds (section 9.15): no checkpoint stands
// before it, as the block of level 0 names no parent.
func firstRecord() map[string]any {
	return map[string]any{"crisis": json.Number("1"), "checkpoint": strings.Repeat("0", 96),
		"declarations": map[string]any{}, "withdrawals": map[string]any{}, "backup_keys": map[string]any{},
		"silenced": []any{}, "punished": []any{}, "exit_votes": map[string]any{}}
}

// aGenesis is read on the network it names: that identifier is in the
// checksum of every address of its state, whatever network the reader
// had in mind.
func aGenesis(v any) string {
	o, ok := v.(map[string]any)
	if !ok {
		return "wrong_type"
	}
	reader := schemaNetwork
	defer func() { schemaNetwork = reader }()
	if named, present := o["network_id"]; present {
		if r := aNetwork(named); r != "" {
			return r
		}
		schemaNetwork = unhex(named.(string))
	}
	return theGenesis(v)
}

// accountsOf gives the accounts of a state as the state trie holds them:
// one for each address of balances, nonces or contracts.
func accountsOf(network []byte, state map[string]any) map[string]any {
	accounts := map[string]any{}
	for _, name := range accountMaps {
		for address := range mapAt(state, name) {
			accounts[address] = accountObject(network, state, address)
		}
	}
	return accounts
}

// firstHeader gives the ten fields of the block of level 0, which a node
// computes from its genesis, in canonical JSON, and the hash of that block.
func firstHeader(genesis map[string]any) ([]byte, string) {
	network, state := unhex(textAt(genesis, "network_id")), mapAt(genesis, "state")
	nothing := hex.EncodeToString(merkleRoot(network, nil))
	fields, err := canonicalJSON(map[string]any{
		"version": json.Number("1"), "level": json.Number("0"), "payload_round": json.Number("0"),
		"timestamp": genesis["timestamp"], "parent_hash": strings.Repeat("0", 96),
		"state_root": hex.EncodeToString(h("kern.state", network, hashedState(network, state))),
		"txs_root":   nothing, "witness_root": nothing, "draw_salt": strings.Repeat("0", 32),
		"proposer": textAt(listAt(state, "validators")[0].(map[string]any), "address"),
	})
	if err != nil {
		panic(err)
	}
	return fields, hex.EncodeToString(h("kern.block", network, fields))
}

// ------------------------------------------------- what a block charges

// chargeBlock applies a block of transfers to the balances and the nonces
// of a state, and gives what it leaves, or the rule that makes the block
// invalid and the position of the transaction that breaks it (-1 when the
// rule is about the block as a whole). For each transaction the fee is
// looked at first, then the nonce, the chain, the floor and the sender,
// which is never the treasury address, and the size of the block last: a
// vector breaks one rule, so the order gives one answer.
func chargeBlock(state map[string]any, proposer string, transactions []any) (map[string]any, string, int) {
	parameters := mapAt(state, "parameters")
	balances, nonces := map[string]*big.Int{}, map[string]uint64{}
	for address, balance := range mapAt(state, "balances") {
		balances[address] = big.NewInt(number(balance))
	}
	for address, nonce := range mapAt(state, "nonces") {
		nonces[address] = uint64(number(nonce))
	}
	move := func(address string, by *big.Int) {
		if _, holds := balances[address]; !holds {
			balances[address] = new(big.Int)
		}
		balances[address].Add(balances[address], by)
	}
	held := func(address string) *big.Int {
		if balance, holds := balances[address]; holds {
			return balance
		}
		return new(big.Int)
	}
	failed, size := []any{}, 0
	for i, raw := range transactions {
		tx := raw.(map[string]any)
		sender, fee, amount := textAt(tx, "sender"), amountAt(tx, "fee"), amountAt(tx, "amount")
		if held(sender).Cmp(fee) < 0 {
			return nil, "unpaid_fee", i
		}
		// The nonce is the number of transactions of the sender applied so far, and the last one a state can
		// hold is 2^63 - 1: a sender that has reached it sends nothing more.
		if levelAt(tx, "nonce") != nonces[sender] || nonces[sender] == maxInt {
			return nil, "wrong_nonce", i
		}
		if textAt(tx, "chain_id") != textAt(state, "chain_id") {
			return nil, "wrong_chain", i
		}
		floor := number(parameters["fee_floor_base"]) + number(parameters["fee_floor_per_byte"])*int64(transactionSize(tx))
		if parameters["fee_floor_enabled"] == true && fee.Cmp(big.NewInt(floor)) < 0 {
			return nil, "fee_under_floor", i
		}
		if sender == textAt(state, "treasury_address") {
			return nil, "sent_by_treasury", i
		}
		size += transactionSize(tx)
		move(sender, new(big.Int).Neg(fee))
		move(proposer, fee)
		nonces[sender]++
		if held(sender).Cmp(amount) < 0 {
			failed = append(failed, json.Number(strconv.Itoa(i))) // it stays in the block, and has paid
			continue
		}
		move(sender, new(big.Int).Neg(amount))
		move(textAt(tx, "recipient"), amount)
	}
	if int64(size) > number(parameters["max_block_bytes"]) {
		return nil, "block_too_large", -1
	}
	left, taken := map[string]any{}, map[string]any{}
	for address, balance := range balances {
		if balance.Sign() != 0 { // a balance of zero is not written
			left[address] = json.Number(balance.String())
		}
	}
	for address, nonce := range nonces {
		taken[address] = json.Number(strconv.FormatUint(nonce, 10))
	}
	return map[string]any{"balances": left, "nonces": taken, "failed": failed}, "", -1
}

// ------------------------------------------------- deciding proposals

// decideAll settles the proposals that are decided at a level: the
// protocol track, then the treasury track, each list in its order, and
// each proposal entirely before the next one is looked at. Nothing is paid
// here: a treasury proposal whose vote passes waits for a guardian.
func decideAll(before map[string]any, protocol, treasury []any) map[string]any {
	parameters := map[string]any{}
	for name, value := range mapAt(before, "parameters") {
		parameters[name] = value
	}
	function, holds, burned := before["state_root_function"], amountAt(before, "treasury"), new(big.Int)
	two := big.NewInt(2)
	lose := func(bond *big.Int) {
		half := new(big.Int).Quo(bond, two) // rounded down
		burned.Add(burned, half)
		holds.Add(holds, new(big.Int).Sub(bond, half))
	}
	phases := map[string][]any{"protocol": {}, "treasury": {}}
	for _, proposal := range objectsOf(protocol) {
		payload := mapAt(proposal, "payload")
		lowest, highest := parameters["i_min_ppm"], parameters["i_max_ppm"]
		if set, ok := mapAt(payload, "params")["i_min_ppm"]; ok {
			lowest = set
		}
		if set, ok := mapAt(payload, "params")["i_max_ppm"]; ok {
			highest = set
		}
		changed := map[string]any{}
		for name, value := range parameters {
			changed[name] = value
		}
		for name, value := range mapAt(payload, "params") {
			changed[name] = value
		}
		if proposal["passes"] != true || number(lowest) > number(highest) || largestFloor(changed) > feeFloorCap {
			lose(amountAt(before, "protocol_bond"))
			phases["protocol"] = append(phases["protocol"], "rejected")
			continue
		}
		for name, value := range mapAt(payload, "params") {
			parameters[name] = value
		}
		if hasMember(payload, "swap") {
			function = payload["to"]
		}
		phases["protocol"] = append(phases["protocol"], "activated")
	}
	for _, proposal := range objectsOf(treasury) {
		// A vote that fails rejects a proposal, and so does a wait that ends: only a vote that passes is left.
		if textAt(proposal, "phase") != "voting" || proposal["passes"] != true {
			lose(amountAt(before, "treasury_bond"))
			phases["treasury"] = append(phases["treasury"], "rejected")
			continue
		}
		phases["treasury"] = append(phases["treasury"], "passed")
	}
	return map[string]any{"protocol": phases["protocol"], "treasury": phases["treasury"], "parameters": parameters,
		"state_root_function": function, "treasury_holds": json.Number(holds.String()), "burned": json.Number(burned.String())}
}

// ------------------------------------------------- what a guardian does

// guardianRules are the rules an operation of a guardian keeps, in the
// order of the document: a vector names the first one that is broken.
var guardianRules = []string{"not_a_guardian", "not_waiting", "not_the_first", "too_early", "released_twice", "unfunded"}

// guardBlock applies the transactions of guardians of one block to the
// payments that wait. Every rule is looked at on its own for each
// operation; an operation that breaks one fails, and changes nothing.
func guardBlock(before map[string]any, operations []any) map[string]any {
	guardians := listAt(before, "guardians")
	level, delay := levelAt(before, "level"), levelAt(before, "guardian_delay_blocks")
	bond, holds, burned := amountAt(before, "treasury_bond"), amountAt(before, "treasury"), new(big.Int)
	payments := map[string]map[string]any{}
	for name, payment := range mapAt(before, "payments") {
		copied := map[string]any{}
		for member, value := range payment.(map[string]any) {
			copied[member] = value
		}
		payments[name] = copied
	}
	did := []any{}
	for _, operation := range objectsOf(operations) {
		sender, release := textAt(operation, "sender"), textAt(operation, "kind") == "release_payment"
		payment, known := payments[textAt(operation, "proposal_id")]
		waits := known && textAt(payment, "phase") == "passed"
		place := -1 // where the sender stands among the guardians: 0 is the first
		for i, guardian := range guardians {
			if guardian == sender && place < 0 {
				place = i
			}
		}
		another := place > 0
		late := waits && level >= levelAt(payment, "voted")+delay
		recorded, _ := payment["released_by"].(string)
		// A release pays when the first guardian sends it, or when a second one of the others does.
		pays := release && waits && (place == 0 || another && late && recorded != "" && recorded != sender)
		breaks := map[string]bool{
			"not_a_guardian": place < 0,
			"not_waiting":    !waits,
			"not_the_first":  !release && place != 0,
			"too_early":      release && another && waits && !late,
			"released_twice": release && another && waits && recorded == sender,
			"unfunded":       pays && amountAt(payment, "total").Cmp(holds) > 0,
		}
		failed := ""
		for _, name := range guardianRules {
			if breaks[name] && failed == "" {
				failed = name
			}
		}
		switch {
		case failed != "":
			did = append(did, failed)
		case !release: // cancelled: its bond goes where the bond of a rejected proposal goes
			half := new(big.Int).Quo(bond, big.NewInt(2))
			burned.Add(burned, half)
			holds.Add(holds, new(big.Int).Sub(bond, half))
			payment["phase"] = "rejected"
			delete(payment, "released_by")
			did = append(did, "cancelled")
		case pays:
			holds.Sub(holds, amountAt(payment, "total"))
			holds.Add(holds, amountAt(payment, "to_itself")) // what the treasury pays itself is still there
			payment["phase"] = "executed"
			delete(payment, "released_by")
			did = append(did, "paid")
		default: // the first release of a guardian other than the first
			payment["released_by"] = sender
			did = append(did, "recorded")
		}
	}
	after := map[string]any{}
	for name, payment := range payments {
		left := map[string]any{"phase": payment["phase"]}
		if released, present := payment["released_by"]; present {
			left["released_by"] = released
		}
		after[name] = left
	}
	return map[string]any{"did": did, "treasury_holds": json.Number(holds.String()),
		"burned": json.Number(burned.String()), "payments": after}
}

// ------------------------------------------------- the arithmetic of a block

// Every amount of a state fits 63 bits, and the products of section 9.17 do
// not: what is staked times 1,000,000 passes 2^64 on a network of twenty
// million KRN. Everything below is computed without a bound, and every
// division is rounded down.
var (
	million     = big.NewInt(1000000)
	yearMillis  = big.NewInt(31557600000) // 365.25 days
	largestMass = big.NewInt(maxInt)
)

func times(first *big.Int, others ...*big.Int) *big.Int {
	out := new(big.Int).Set(first)
	for _, other := range others {
		out.Mul(out, other)
	}
	return out
}

// over divides two numbers that are not negative, and rounds down.
func over(a, b *big.Int) *big.Int { return new(big.Int).Quo(a, b) }

func asNumber(n *big.Int) json.Number { return json.Number(n.String()) }

// credits is what addresses receive. Nothing is written for nothing.
type credits map[string]*big.Int

func (c credits) add(address string, amount *big.Int) {
	if amount.Sign() == 0 {
		return
	}
	if _, known := c[address]; !known {
		c[address] = new(big.Int)
	}
	c[address].Add(c[address], amount)
}

func (c credits) written() map[string]any {
	out := map[string]any{}
	for address, amount := range c {
		out[address] = asNumber(amount)
	}
	return out
}

// rewardOf mints the reward of a block on a part of a state and shares it:
// the treasury, the delegators of the proposer, and the proposer for all the
// rest. The bound of the supply is applied before anything is shared.
func rewardOf(before map[string]any, proposer string) map[string]any {
	parameters, supply := mapAt(before, "parameters"), amountAt(before, "total_supply")
	staked, backing := new(big.Int), new(big.Int)
	for _, validator := range objectsOf(listAt(before, "validators")) {
		staked.Add(staked, amountAt(validator, "stake"))
		if textAt(validator, "address") == proposer {
			backing.Add(backing, amountAt(validator, "stake"))
		}
	}
	delegated := map[string]*big.Int{} // what each delegator of the proposer has bonded to it
	for delegator, raw := range mapAt(before, "delegations") {
		delegation := raw.(map[string]any)
		staked.Add(staked, amountAt(delegation, "amount"))
		if textAt(delegation, "validator") == proposer {
			delegated[delegator] = amountAt(delegation, "amount")
			backing.Add(backing, delegated[delegator])
		}
	}
	ratio := over(times(staked, million), supply)
	rate, target := amountAt(parameters, "i_min_ppm"), amountAt(parameters, "target_staking_ratio_ppm")
	if ratio.Cmp(target) < 0 {
		d := new(big.Int).Sub(million, over(times(ratio, million), target))
		c := over(times(d, d, new(big.Int).Sub(big.NewInt(3000000), times(d, big.NewInt(2)))), times(million, million))
		spread := new(big.Int).Sub(amountAt(parameters, "i_max_ppm"), rate)
		rate.Add(rate, over(times(spread, c), million))
	}
	blocks := over(yearMillis, amountAt(parameters, "target_block_time_ms"))
	reward := over(times(supply, rate), times(million, blocks))
	if left := new(big.Int).Sub(largestMass, supply); reward.Cmp(left) > 0 {
		reward = left // the supply never passes 2^63 - 1
	}
	paid := credits{}
	toTreasury := over(times(reward, amountAt(parameters, "treasury_share_ppm")), million)
	paid.add(textAt(before, "treasury_address"), toTreasury)
	received := new(big.Int).Sub(reward, toTreasury)
	shared := new(big.Int).Sub(received, over(received, big.NewInt(10))) // without the commission
	kept := new(big.Int).Set(received)
	for delegator, amount := range delegated {
		share := over(times(shared, amount), backing)
		paid.add(delegator, share)
		kept.Sub(kept, share)
	}
	paid.add(proposer, kept)
	return map[string]any{"staked": asNumber(staked), "rate": asNumber(rate), "reward": asNumber(reward),
		"credits": paid.written(), "total_supply": asNumber(new(big.Int).Add(supply, reward))}
}

// tallyOf counts a vote: each validator of the snapshot for its weight, or
// for the square root of it on the treasury track, and nothing for a
// validator that abstains or says nothing.
func tallyOf(snapshot []any, ballots map[string]any, track string) map[string]any {
	yes, no, total := new(big.Int), new(big.Int), new(big.Int)
	for _, entry := range objectsOf(snapshot) {
		weight := amountAt(entry, "stake")
		if track == "treasury" {
			weight.Sqrt(weight) // the largest integer whose square is not above the weight
		}
		total.Add(total, weight)
		switch ballots[textAt(entry, "address")] {
		case "yes":
			yes.Add(yes, weight)
		case "no":
			no.Add(no, weight)
		}
	}
	voted := new(big.Int).Add(yes, no)
	quorum := times(voted, big.NewInt(4)).Cmp(total) >= 0
	majority := times(yes, big.NewInt(5)).Cmp(times(voted, big.NewInt(4))) >= 0
	if track == "treasury" {
		majority = times(yes, big.NewInt(2)).Cmp(voted) > 0
	}
	return map[string]any{"yes": asNumber(yes), "no": asNumber(no), "total": asNumber(total),
		"quorum": quorum, "passes": quorum && majority}
}

// ------------------------------------------------- what a slash takes

// slashRules are the rules a report of an offence keeps, in the order of
// the document: a vector names the first one that is broken.
var slashRules = []string{"no_double_vote", "not_an_offence", "not_a_validator", "not_yet", "too_old",
	"slashed_already", "not_two", "no_contradiction", "slashed_before", "not_at_once", "due_out_of_range", "pending_full",
	"nothing_to_take"}

var slashedTables = []string{"validators", "delegations", "delegation_unbonding", "attestations", "consensus_slashes",
	"pending_slashes", "protocol"}

// departureRule is the rule of the two reports whose proof is the state,
// once an emergency has started: it is looked at after the rules of the
// report itself, and before the two that several reports share.
const departureRule = "before_a_departure"

func firstBroken(breaks map[string]bool) string {
	for _, name := range slashRules {
		if name == "due_out_of_range" && breaks[departureRule] { // before the rules that several reports share
			return departureRule
		}
		if breaks[name] {
			return name
		}
	}
	return ""
}

// lastDeparture is the level of the last first emergency block, 0 when the
// history has none or is not given.
func lastDeparture(tables map[string]any) uint64 {
	last := uint64(0)
	if _, given := tables["regimes"]; given {
		for _, level := range departuresOf(tables) {
			last = uint64(level)
		}
	}
	return last
}

// thirtyIn100 is the share a slash takes of a stake, of a tranche or of a bond.
func thirtyIn100(of *big.Int) *big.Int { return over(times(of, big.NewInt(30)), big.NewInt(100)) }

// A cut is what a slash takes of one tranche.
type cut struct {
	holding, tranche map[string]any
	amount           *big.Int
}

// answers says whether a tranche of a delegation, one that stands or one that
// has stopped weighing, answers for a slash of the validator it is bonded to:
// it backed the offence; or, for a slash that holds `ended_from`, a snapshot
// has counted it, and it still weighs when the slash bites, or it stopped at
// that level or after.
func answers(constants, slash, holding, tranche map[string]any) bool {
	offence, bonded, until := levelAt(slash, "offence"), levelAt(tranche, "level"), uint64(math.MaxUint64)
	if hasMember(holding, "unbonding_from") {
		until = levelAt(holding, "unbonding_from")
	}
	if bonded <= offence && offence <= until {
		return true
	}
	if !hasMember(slash, "ended_from") || until < levelAt(slash, "ended_from") {
		return false
	}
	return boundaryOf(constants, bonded) < min(until, levelAt(slash, "due"))
}

// cutsOf looks for what a slash takes when it bites: its share of the stake
// of its validator, and one of every tranche that answers for it. Nothing
// moves.
func cutsOf(tables, constants, slash map[string]any) (map[string]any, *big.Int, []cut) {
	offender := textAt(slash, "validator")
	var validator map[string]any
	for _, entry := range objectsOf(listAt(tables, "validators")) {
		if textAt(entry, "address") == offender {
			validator = entry
		}
	}
	var cuts []cut
	look := func(holding map[string]any) {
		if textAt(holding, "validator") != offender {
			return
		}
		for _, tranche := range objectsOf(listAt(holding, "tranches")) {
			if amount := thirtyIn100(amountAt(tranche, "amount")); amount.Sign() > 0 && answers(constants, slash, holding, tranche) {
				cuts = append(cuts, cut{holding, tranche, amount})
			}
		}
	}
	for _, delegation := range mapAt(tables, "delegations") {
		look(delegation.(map[string]any))
	}
	for _, leaving := range objectsOf(listAt(tables, "delegation_unbonding")) {
		look(leaving)
	}
	return validator, thirtyIn100(amountAt(validator, "stake")), cuts
}

// biteOf takes from the stake and the tranches what a slash takes, and gives
// what it took of the stake, and all that it took.
func biteOf(tables, constants, slash map[string]any) (*big.Int, *big.Int) {
	validator, taken, cuts := cutsOf(tables, constants, slash)
	validator["stake"] = asNumber(new(big.Int).Sub(amountAt(validator, "stake"), taken))
	gone := new(big.Int).Set(taken)
	for _, c := range cuts {
		c.tranche["amount"] = asNumber(new(big.Int).Sub(amountAt(c.tranche, "amount"), c.amount))
		c.holding["amount"] = asNumber(new(big.Int).Sub(amountAt(c.holding, "amount"), c.amount))
		gone.Add(gone, c.amount)
	}
	return taken, gone
}

// recount counts the weights again in the block of a level, on what is left
// of what the last snapshot counted, the one taken before that block.
func recount(tables, constants map[string]any, level uint64) {
	weights := weightsOf(tables, constants, lastSnapshot(constants, level-1))
	for _, weighed := range objectsOf(listAt(tables, "consensus_set")) {
		weighed["stake"] = asNumber(weights[textAt(weighed, "address")])
	}
}

// slashNow slashes a validator at once, in the block that a state is worked
// out for, for an offence of a level that no hybrid signature proves. Nobody
// reported it to be paid: all that it takes is burned.
func slashNow(state map[string]any, offender string, offence uint64) {
	constants := mapAt(state, "constants")
	_, gone := biteOf(state, constants, map[string]any{"validator": offender, "offence": levelOf(offence)})
	recount(state, constants, levelAt(state, "level"))
	supply := amountAt(state, "total_supply")
	state["total_supply"] = asNumber(supply.Sub(supply, gone))
}

// matureAt does what is due in the block of a level, once its transactions
// are applied: the slashes that wait for that level bite, in the order of
// their list, then the delegations whose end is due stop weighing, in the
// order of the addresses of their delegators. The weights are then counted
// again, on what is left of what the last snapshot counted, the one taken
// before this block. It gives what each slash did, what they burned together,
// and the delegators.
func matureAt(tables, constants map[string]any, book credits, level uint64) ([]any, *big.Int, []any) {
	bitten, burned, stopped, waiting := []any{}, new(big.Int), []any{}, []any{}
	for _, slash := range objectsOf(listAt(tables, "pending_slashes")) {
		if levelAt(slash, "due") != level {
			waiting = append(waiting, slash)
			continue
		}
		taken, gone := biteOf(tables, constants, slash)
		tenth := over(taken, big.NewInt(10))
		gone.Sub(gone, tenth)
		book.add(textAt(slash, "reporter"), tenth)
		burned.Add(burned, gone)
		bitten = append(bitten, map[string]any{"validator": slash["validator"], "reporter": slash["reporter"],
			"received": asNumber(tenth), "burned": asNumber(gone)})
	}
	tables["pending_slashes"] = waiting
	delegations := mapAt(tables, "delegations")
	for _, delegator := range sortedNames(delegations) {
		delegation := delegations[delegator].(map[string]any)
		if !hasMember(delegation, "ends_at") || levelAt(delegation, "ends_at") != level {
			continue
		}
		delete(delegations, delegator)
		stopped = append(stopped, delegator)
		tables["delegation_unbonding"] = append(listAt(tables, "delegation_unbonding"), map[string]any{
			"delegator": delegator, "validator": delegation["validator"], "amount": delegation["amount"],
			"tranches": delegation["tranches"], "unbonding_from": levelOf(level),
			"release_at": levelOf(level + levelAt(constants, "delegation_unbonding_blocks"))})
	}
	if len(bitten)+len(stopped) > 0 {
		recount(tables, constants, level)
	}
	return bitten, burned, stopped
}

// heldBySlash says whether a pending slash of a state, or of the tables of a
// block, still has something to do with a delegation that has stopped
// weighing: one of its tranches answers for it. The first one is the oldest,
// and answers whenever another one does.
func heldBySlash(tables, constants, leaving map[string]any) bool {
	first := objectsOf(listAt(leaving, "tranches"))[0]
	for _, slash := range objectsOf(listAt(tables, "pending_slashes")) {
		if slash["validator"] == leaving["validator"] && answers(constants, slash, leaving, first) {
			return true
		}
	}
	return false
}

// releaseAt returns to their delegators the delegations that the block of a
// level releases, those whose level has come and that no slash holds, and
// gives those delegators.
func releaseAt(tables, constants map[string]any, book credits, level uint64) []any {
	held, released := []any{}, []any{}
	for _, leaving := range objectsOf(listAt(tables, "delegation_unbonding")) {
		if levelAt(leaving, "release_at") <= level && !heldBySlash(tables, constants, leaving) {
			book.add(textAt(leaving, "delegator"), amountAt(leaving, "amount"))
			released = append(released, leaving["delegator"])
			continue
		}
		held = append(held, leaving)
	}
	tables["delegation_unbonding"] = held
	return released
}

// matureBlock takes the tables that the transactions of a block left through
// what matures in it, and then through what it releases.
func matureBlock(before map[string]any) map[string]any {
	tables := map[string]any{}
	for _, name := range []string{"validators", "consensus_set", "delegations", "delegation_unbonding",
		"pending_slashes"} {
		tables[name] = deepCopy(before[name])
	}
	book, level := bookOf(mapAt(before, "balances")), levelAt(before, "level")
	bitten, burned, stopped := matureAt(tables, before, book, level)
	tables["bitten"], tables["burned"], tables["stopped"] = bitten, asNumber(burned), stopped
	tables["released"] = releaseAt(tables, before, book, level)
	tables["balances"] = book.balances()
	return tables
}

// withItsBit moves 48 bytes one bit to the left, the first bit falling out,
// and puts the last bit of the hash of a block in the place that is free, in
// hexadecimal text (section 9.16, step 9).
func withItsBit(bits, hash []byte) string {
	moved, carried := make([]byte, len(bits)), hash[len(hash)-1]&1
	for i := len(bits) - 1; i >= 0; i-- {
		moved[i], carried = bits[i]<<1|carried, bits[i]>>7
	}
	return hex.EncodeToString(moved)
}

// reportOffence applies the report of an offence to the tables of a state:
// `reported` for a validator, whose slash then waits, `slashed` for two
// attestations, with what each address receives and what is burned, or the
// first rule it breaks. A report that fails changes nothing. When `signed`
// is given, it says of a vote whether its validator signed it with the key
// of its level: the two votes of a report of consensus are asked once the
// rules that read them hold, before anything is recorded (section 9.17).
func reportOffence(tables map[string]any, protocol []any, level uint64, constants, operation map[string]any,
	signed func(vote map[string]any) bool) (string, credits, *big.Int) {
	sender, params := textAt(operation, "sender"), mapAt(operation, "params")
	window := levelAt(constants, "report_window_blocks")
	breaks, paid := map[string]bool{}, credits{}
	if textAt(operation, "kind") == "slash_attestation_equivocation" {
		first, second := textAt(params, "attestation_id_1"), textAt(params, "attestation_id_2")
		one, isOne := mapAt(tables, "attestations")[first].(map[string]any)
		two, isTwo := mapAt(tables, "attestations")[second].(map[string]any)
		if !isOne || !isTwo || first == second {
			return "not_two", nil, nil
		}
		claimOne, _ := canonicalJSON(one["claim"])
		claimTwo, _ := canonicalJSON(two["claim"])
		before := func(a, b map[string]any) bool {
			return hasMember(a, "revoked_at") && levelAt(a, "revoked_at") < levelAt(b, "issued_at")
		}
		larger := amountAt(one, "bond")
		if other := amountAt(two, "bond"); other.Cmp(larger) > 0 {
			larger = other
		}
		taken := thirtyIn100(larger)
		breaks["no_contradiction"] = textAt(one, "issuer") != textAt(two, "issuer") || textAt(one, "schema_id") != textAt(two, "schema_id") ||
			textAt(one, "subject") != textAt(two, "subject") || bytes.Equal(claimOne, claimTwo)
		breaks["slashed_before"] = one["slashed"] == true || two["slashed"] == true
		breaks["not_at_once"] = before(one, two) || before(two, one)
		started := lastDeparture(tables)
		breaks[departureRule] = levelAt(one, "issued_at") < started || levelAt(two, "issued_at") < started
		breaks["nothing_to_take"] = taken.Sign() == 0
		if broken := firstBroken(breaks); broken != "" {
			return broken, nil, nil
		}
		back := new(big.Int).Add(amountAt(one, "bond"), amountAt(two, "bond"))
		paid.add(textAt(one, "issuer"), back.Sub(back, taken))
		toSender := over(taken, big.NewInt(10))
		paid.add(sender, toSender)
		for _, attestation := range []map[string]any{one, two} {
			attestation["bond"], attestation["slashed"] = json.Number("0"), true
		}
		return "slashed", paid, new(big.Int).Sub(taken, toSender)
	}
	started := lastDeparture(tables)
	var offender string
	var offence uint64
	var mark func()
	if textAt(operation, "kind") == "slash_equivocation" {
		// The first double vote that nobody reported and that is not too old. Without one, the report breaks the rule
		// on the age of an offence when there is one that nobody reported, and the first rule when there is none.
		breaks["no_double_vote"] = true
		for _, proposal := range objectsOf(protocol) {
			if textAt(proposal, "proposal_id") != textAt(params, "proposal_id") {
				continue
			}
			for _, double := range objectsOf(listAt(proposal, "double_votes")) {
				if mark != nil || textAt(double, "voter") != textAt(params, "equivocator") || double["reported"] == true {
					continue
				}
				breaks["no_double_vote"] = false
				breaks["too_old"] = levelAt(double, "level")+window < level
				if !breaks["too_old"] {
					offender, offence = textAt(double, "voter"), levelAt(double, "level")
					mark = func() { double["reported"] = true }
					breaks[departureRule] = offence < started
				}
			}
		}
	} else {
		one, two := mapAt(params, "msg_a"), mapAt(params, "msg_b")
		offender, offence = textAt(one, "validator"), levelAt(one, "level")
		vote := map[string]any{"validator": one["validator"], "kind": one["kind"], "level": one["level"], "round": one["round"]}
		mine, _ := canonicalJSON(vote)
		theirs, _ := canonicalJSON(map[string]any{"validator": two["validator"], "kind": two["kind"], "level": two["level"], "round": two["round"]})
		breaks["not_an_offence"] = !bytes.Equal(mine, theirs) || textAt(one, "block_hash") == textAt(two, "block_hash")
		breaks["not_a_validator"] = !validatorsOf(tables)[offender]
		breaks["not_yet"] = offence > level
		breaks["too_old"] = offence+window < level
		for _, kept := range listAt(tables, "consensus_slashes") {
			if encoding, _ := canonicalJSON(kept); bytes.Equal(encoding, mine) {
				breaks["slashed_already"] = true
			}
		}
		mark = func() { tables["consensus_slashes"] = append(listAt(tables, "consensus_slashes"), vote) }
	}
	if broken := firstBroken(breaks); broken != "" {
		return broken, nil, nil
	}
	if signed != nil && textAt(operation, "kind") == "slash_consensus_equivocation" &&
		!(signed(mapAt(params, "msg_a")) && signed(mapAt(params, "msg_b"))) {
		return "votes_not_signed", nil, nil
	}
	due := boundaryOf(constants, level)
	if due > maxInt {
		return "due_out_of_range", nil, nil
	}
	waiting := 0
	for _, slash := range objectsOf(listAt(tables, "pending_slashes")) {
		if textAt(slash, "validator") == offender {
			waiting++
		}
	}
	if waiting >= maxPending {
		return "pending_full", nil, nil
	}
	recorded := map[string]any{"validator": offender, "offence": levelOf(offence), "reporter": sender, "due": levelOf(due)}
	if waiting >= maxNarrow {
		recorded["ended_from"] = levelOf(level - min(level, window))
	}
	if _, taken, cuts := cutsOf(tables, constants, recorded); taken.Sign() == 0 && len(cuts) == 0 {
		return "nothing_to_take", nil, nil
	}
	mark()
	tables["pending_slashes"] = append(listAt(tables, "pending_slashes"), recorded)
	return "reported", paid, new(big.Int)
}

// slashBlock applies the reports of offences of one block to the tables a
// slash reads and writes.
func slashBlock(before map[string]any, operations []any) map[string]any {
	tables := map[string]any{}
	for _, name := range slashedTables {
		tables[name] = deepCopy(before[name])
	}
	if history, given := before["regimes"]; given {
		tables["regimes"] = history
	}
	did, paid, burned := []any{}, credits{}, new(big.Int)
	for _, operation := range objectsOf(operations) {
		outcome, received, gone := reportOffence(tables, listAt(tables, "protocol"), levelAt(before, "level"),
			before, operation, nil)
		did = append(did, outcome)
		if outcome != "slashed" && outcome != "reported" {
			continue
		}
		for address, amount := range received {
			paid.add(address, amount)
		}
		burned.Add(burned, gone)
	}
	delete(tables, "regimes")
	tables["did"], tables["credits"], tables["burned"] = did, paid.written(), asNumber(burned)
	return tables
}

// ------------------------------------------------- what each kind of transaction does

// The rules of the operations and of the keys a first transaction carries,
// each list in the order of the document: a vector names the first rule
// that is broken.
var (
	keyRules        = []string{"key_missing", "key_carried_again", "key_of_another", "not_a_key", "key_known"}
	delegatingRules = []string{"no_such_validator", "own_validator", "other_validator", "delegation_ending",
		"stake_not_held", "no_delegation", "ending_already", "release_out_of_range"}
	proposingRules = []string{"not_by_a_validator", "known_proposal", "crossed_rates", "floor_above_its_cap",
		"bond_not_held", "voter_not_a_validator", "unknown_proposal", "vote_not_open"}
	attestingRules = []string{"amount_not_held", "unknown_attestation", "not_the_issuer", "revoked_already",
		"slashed_attestation"}
	contractRules = []string{"code_refused", "fields_out_of_bounds", "undeclared_field", "wrong_value",
		"address_not_named", "invariant_refused", "not_a_contract", "payment_not_held", "wrong_parameters",
		"execution_refused", "adds_too_much"}
	rotatingRules = []string{"key_recorded", "earlier_part", "earlier_backup_key", "rotated_already",
		"level_out_of_range"}
)

func firstOf(rules []string, breaks map[string]bool) string {
	for _, name := range rules {
		if breaks[name] {
			return name
		}
	}
	return ""
}

func levelOf(level uint64) json.Number { return json.Number(strconv.FormatUint(level, 10)) }

// held is what an address holds: nothing, when the book does not know it.
func (c credits) held(address string) *big.Int {
	if amount, known := c[address]; known {
		return amount
	}
	return new(big.Int)
}

// bookOf reads a table of balances, and balances writes one: a balance of
// zero is not written.
func bookOf(balances map[string]any) credits {
	book := credits{}
	for address, balance := range balances {
		book.add(address, big.NewInt(number(balance)))
	}
	return book
}

func (c credits) balances() map[string]any {
	out := map[string]any{}
	for address, amount := range c {
		if amount.Sign() != 0 {
			out[address] = asNumber(amount)
		}
	}
	return out
}

// signedItsEntry is whether the key of an entry of the registry signed what
// recorded it, in a genesis, a first transaction or a rotation (section
// 9.14). An entry without a backup key was opened by a declaration or by a
// rescue; and a hybrid key `from` a level above the first emergency block
// was carried by a rescue, which the backup key alone signs. `started` are
// the levels of the first emergency blocks.
func signedItsEntry(entry map[string]any, started []int64) bool {
	return hasMember(entry, "backup_key") &&
		(len(started) == 0 || schemeOfEntry(entry) != 1 || number(entry["from"]) <= started[0])
}

// heldAgainst is whether a key that signs what records it for an address is
// refused: the address has had it, or another one has recorded it the same
// way. A key that nothing proves another address to hold keeps nobody out.
func heldAgainst(keys map[string]any, holder string, text any, started []int64) bool {
	for address, entries := range keys {
		for _, entry := range objectsOf(entries.([]any)) {
			if entry["public_key"] == text && (address == holder || signedItsEntry(entry, started)) {
				return true
			}
		}
	}
	return false
}

// hasHad is whether an address has a public key among its own.
func hasHad(keys map[string]any, holder, text string) bool {
	for _, entry := range objectsOf(listAt(keys, holder)) {
		if entry["public_key"] == text {
			return true
		}
	}
	return false
}

// keyRule looks at the two keys a transaction carries, on the registry as
// the transactions before it left it. It gives the rule the transaction
// breaks, or records the keys it carries from the level of the block. The
// address of the sender is the hash of the pair; what no other address may
// have recorded is the public key alone, and not for a rescue, which that
// key does not sign.
func keyRule(keys map[string]any, level uint64, tx map[string]any, started []int64) string {
	sender := textAt(tx, "sender")
	_, hasOne := keys[sender]
	if !hasMember(tx, "public_key") {
		if hasOne {
			return ""
		}
		return "key_missing"
	}
	scheme, carried := schemeOf(textAt(tx, "public_key"))
	hashed, _ := addressOfPair(schemaNetwork, byte(scheme), carried, bytesOf(tx, "backup_key", "kbk1.", backupKeySize))
	breaks := map[string]bool{"key_carried_again": hasOne, "key_of_another": hashed != sender,
		"not_a_key": scheme == 1 && !p384PublicKeyIsValid(carried[mldsaPublicKeySize:])}
	breaks["key_known"] = tx["kind"] != "rescue_key" && heldAgainst(keys, sender, tx["public_key"], started)
	if rule := firstOf(keyRules, breaks); rule != "" {
		return rule
	}
	keys[sender] = []any{map[string]any{"from": levelOf(level), "public_key": tx["public_key"],
		"backup_key": tx["backup_key"]}}
	return ""
}

// keysBlock gives the key registry the transactions of a block leave, or
// the rule that makes the block invalid and the transaction that breaks it.
func keysBlock(before map[string]any, transactions []any) (map[string]any, string, int) {
	keys := deepCopy(before["keys"]).(map[string]any)
	for i, tx := range objectsOf(transactions) {
		if rule := keyRule(keys, levelAt(before, "level"), tx, departuresOf(before)); rule != "" {
			return nil, rule, i
		}
	}
	return keys, "", -1
}

// rotateOperation applies a rotate_key to the key registry, in the block of
// a level: the two new keys are recorded for its sender with the level that
// follows, or a rule is broken and nothing is recorded. The level is looked
// at first, then the keys the sender has had, then those of the registry
// that signed what recorded them; what is broken is named in the order of the document. No
// signature is verified: a new key that is no key of anything, whose second
// signature could not verify, is not a case these vectors hold. `record` is
// the record of an emergency of the state, or nil: a backup key that its
// table holds for the sender is one the sender has had.
func rotateOperation(keys map[string]any, level uint64, tx, record map[string]any, started []int64) string {
	sender, params := textAt(tx, "sender"), mapAt(tx, "params")
	mine, _ := keys[sender].([]any)
	if len(mine) == 0 {
		panic("a sender without a key: no block applies its rotation")
	}
	scheme, fresh := schemeOf(textAt(params, "new_public_key"))
	backup := bytesOf(params, "new_backup_key", "kbk1.", backupKeySize)
	if scheme == 1 && !p384PublicKeyIsValid(fresh[mldsaPublicKeySize:]) {
		panic("a new key that passes no check: its second signature verifies nothing, and no block holds it")
	}
	breaks := map[string]bool{"level_out_of_range": level >= maxInt,
		"rotated_already": levelAt(mine[len(mine)-1].(map[string]any), "from") > level}
	for _, entry := range mine {
		had := keyBytes(entry)
		// Two hybrid keys have parts, and no other key has any.
		if scheme == 1 && schemeOfEntry(entry) == 1 && (bytes.Equal(had[:mldsaPublicKeySize], fresh[:mldsaPublicKeySize]) ||
			bytes.Equal(had[mldsaPublicKeySize:], fresh[mldsaPublicKeySize:])) {
			breaks["earlier_part"] = true
		}
		if hasMember(entry.(map[string]any), "backup_key") && bytes.Equal(backupBytes(entry), backup) {
			breaks["earlier_backup_key"] = true
		}
	}
	for _, line := range linesOf(record, sender) {
		if bytes.Equal(backupBytes(line), backup) {
			breaks["earlier_backup_key"] = true
		}
	}
	breaks["key_recorded"] = heldAgainst(keys, sender, params["new_public_key"], started)
	if rule := firstOf(rotatingRules, breaks); rule != "" {
		return rule
	}
	keys[sender] = append(mine, map[string]any{"from": levelOf(level + 1), "public_key": params["new_public_key"],
		"backup_key": params["new_backup_key"]})
	return "rotated"
}

// rotationsBlock gives what the rotations of a block did, each on the
// registry as those before it left it, and the registry afterwards.
func rotationsBlock(before map[string]any, transactions []any) (map[string]any, []any) {
	keys, did := deepCopy(before["keys"]).(map[string]any), []any{}
	for _, tx := range objectsOf(transactions) {
		did = append(did, rotateOperation(keys, levelAt(before, "level"), tx, mapAt(before, "emergency"),
			departuresOf(before)))
	}
	return keys, did
}

// stakeOperation applies a delegate_stake or an undelegate_stake. Neither
// moves a weight: the second writes the level at which the delegation stops
// weighing.
func stakeOperation(tables, constants map[string]any, book credits, level uint64, tx map[string]any) string {
	sender, delegations := textAt(tx, "sender"), mapAt(tables, "delegations")
	mine, delegated := delegations[sender].(map[string]any)
	stakes := map[string]*big.Int{}
	for _, validator := range objectsOf(listAt(tables, "validators")) {
		stakes[textAt(validator, "address")] = amountAt(validator, "stake")
	}
	if textAt(tx, "kind") == "delegate_stake" {
		validator, amount := textAt(mapAt(tx, "params"), "validator"), amountAt(tx, "amount")
		_, listed := stakes[validator]
		breaks := map[string]bool{"stake_not_held": book.held(sender).Cmp(amount) < 0, "own_validator": validator == sender,
			"other_validator": delegated && textAt(mine, "validator") != validator, "no_such_validator": !listed,
			"delegation_ending": delegated && hasMember(mine, "ends_at")}
		if rule := firstOf(delegatingRules, breaks); rule != "" {
			return rule
		}
		book.add(sender, new(big.Int).Neg(amount))
		if !delegated {
			mine = map[string]any{"validator": validator, "amount": json.Number("0"), "tranches": []any{}}
			delegations[sender] = mine
		}
		mine["amount"] = asNumber(new(big.Int).Add(amountAt(mine, "amount"), amount))
		tranches := listAt(mine, "tranches")
		if n := len(tranches); n > 0 && levelAt(tranches[n-1].(map[string]any), "level") == level {
			last := tranches[n-1].(map[string]any)
			last["amount"] = asNumber(new(big.Int).Add(amountAt(last, "amount"), amount))
		} else {
			mine["tranches"] = append(tranches, map[string]any{"level": levelOf(level), "amount": asNumber(amount)})
		}
		return "delegated"
	}
	ends := boundaryOf(constants, level)
	breaks := map[string]bool{"release_out_of_range": ends+levelAt(constants, "delegation_unbonding_blocks") > maxInt,
		"ending_already": delegated && hasMember(mine, "ends_at"), "no_delegation": !delegated}
	if rule := firstOf(delegatingRules, breaks); rule != "" {
		return rule
	}
	mine["ends_at"] = levelOf(ends)
	return "ending"
}

// governOperation applies a governance_propose or a governance_vote.
// bonds holds protocol_bond and treasury_bond.
func governOperation(tables map[string]any, book credits, bonds map[string]any, level uint64, tx map[string]any) string {
	sender, params := textAt(tx, "sender"), mapAt(tx, "params")
	track, governance := textAt(params, "track"), mapAt(tables, "governance")
	isValidator := false
	for _, validator := range objectsOf(listAt(tables, "validators")) {
		isValidator = isValidator || textAt(validator, "address") == sender
	}
	if textAt(tx, "kind") == "governance_propose" {
		payload, bond := mapAt(params, "payload"), amountAt(bonds, track+"_bond")
		encoded, _ := canonicalJSON(map[string]any{"submitter": sender, "payload": payload, "salt": params["salt"]})
		identifier := hex.EncodeToString(h("kern.gov.id", schemaNetwork, encoded))
		breaks := map[string]bool{"bond_not_held": book.held(sender).Cmp(bond) < 0,
			"not_by_a_validator": track == "protocol" && !isValidator}
		if rates := mapAt(payload, "params"); hasMember(rates, "i_min_ppm") && hasMember(rates, "i_max_ppm") {
			breaks["crossed_rates"] = number(rates["i_min_ppm"]) > number(rates["i_max_ppm"])
		}
		breaks["floor_above_its_cap"] = largestFloor(mapAt(payload, "params")) > feeFloorCap
		for _, proposal := range objectsOf(listAt(governance, track)) {
			breaks["known_proposal"] = breaks["known_proposal"] || textAt(proposal, "proposal_id") == identifier
		}
		if rule := firstOf(proposingRules, breaks); rule != "" {
			return rule
		}
		book.add(sender, new(big.Int).Neg(bond))
		proposal := map[string]any{"proposal_id": identifier, "submitter": sender, "payload": deepCopy(payload),
			"submitted_at": levelOf(level), "phase": "submitted", "bond": asNumber(bond)}
		if track == "protocol" {
			proposal["exploration_votes"], proposal["adoption_votes"] = map[string]any{}, map[string]any{}
			proposal["double_votes"] = []any{}
		} else {
			proposal["votes"] = map[string]any{}
		}
		governance[track] = append(listAt(governance, track), proposal)
		return "submitted"
	}
	var named map[string]any
	for _, proposal := range objectsOf(listAt(governance, track)) {
		if textAt(proposal, "proposal_id") == textAt(params, "proposal_id") {
			named = proposal
		}
	}
	phase := textAt(named, "phase")
	open := track == "treasury" && phase == "voting" || track == "protocol" && (phase == "exploration" || phase == "adoption")
	breaks := map[string]bool{"vote_not_open": named != nil && !open, "unknown_proposal": named == nil,
		"voter_not_a_validator": !isValidator}
	if rule := firstOf(proposingRules, breaks); rule != "" {
		return rule
	}
	if track == "treasury" {
		mapAt(named, "votes")[sender] = params["vote"] // the last vote of a validator replaces its first
		return "voted"
	}
	votes := mapAt(named, phase+"_votes")
	first, voted := votes[sender]
	if !voted {
		votes[sender] = params["vote"] // the first vote of a phase stands
		return "voted"
	}
	doubled := first == params["vote"]
	for _, double := range objectsOf(listAt(named, "double_votes")) {
		doubled = doubled || textAt(double, "voter") == sender && textAt(double, "phase") == phase
	}
	if !doubled {
		named["double_votes"] = append(listAt(named, "double_votes"), map[string]any{"voter": sender, "phase": phase,
			"level": levelOf(level), "reported": false})
	}
	return "voted"
}

// paysNoFloor says whether a transaction is one that the fee floor is not asked
// of (section 9.16): a proposal of a validator, or its first vote in a phase,
// that the governance takes once the fee is paid. It is tried on a copy.
func paysNoFloor(state map[string]any, book credits, tx map[string]any) bool {
	kind, sender := textAt(tx, "kind"), textAt(tx, "sender")
	if kind != "governance_propose" && kind != "governance_vote" || !validatorsOf(state)[sender] {
		return false
	}
	tried := map[string]any{"validators": state["validators"], "governance": deepCopy(state["governance"])}
	purse := credits{sender: new(big.Int).Sub(book.held(sender), amountAt(tx, "fee"))}
	voters := func() int {
		count := 0
		for _, p := range proposalsOf(tried) {
			for _, votes := range []string{"votes", "exploration_votes", "adoption_votes"} {
				count += len(mapAt(p.proposal, votes))
			}
		}
		return count
	}
	before := voters()
	did := governOperation(tried, purse, mapAt(state, "constants"), levelAt(state, "level"), tx)
	return did == "submitted" || did == "voted" && voters() > before
}

// attestOperation applies an attest or a revoke_attestation.
func attestOperation(tables map[string]any, book credits, level uint64, tx map[string]any) string {
	sender, params, attestations := textAt(tx, "sender"), mapAt(tx, "params"), mapAt(tables, "attestations")
	if textAt(tx, "kind") == "attest" {
		amount := amountAt(tx, "amount")
		if book.held(sender).Cmp(amount) < 0 {
			return "amount_not_held"
		}
		encoded, _ := canonicalJSON(map[string]any{"issuer": sender, "schema_id": params["schema_id"],
			"subject": params["subject"], "claim": params["claim"], "attest_nonce": tx["nonce"]})
		identifier := hex.EncodeToString(h("kern.attestation.id", schemaNetwork, encoded))
		if hasMember(attestations, identifier) {
			panic("two attestations of one sender under one nonce: no block holds them")
		}
		book.add(sender, new(big.Int).Neg(amount))
		attestations[identifier] = map[string]any{"issuer": sender, "schema_id": params["schema_id"],
			"subject": params["subject"], "claim": deepCopy(params["claim"]), "bond": asNumber(amount),
			"issued_at": levelOf(level), "slashed": false}
		return "attested"
	}
	named, known := attestations[textAt(params, "attestation_id")].(map[string]any)
	breaks := map[string]bool{"unknown_attestation": !known}
	if known {
		breaks["slashed_attestation"] = named["slashed"] == true
		breaks["revoked_already"] = hasMember(named, "revoked_at")
		breaks["not_the_issuer"] = textAt(named, "issuer") != sender
	}
	if rule := firstOf(attestingRules, breaks); rule != "" {
		return rule
	}
	named["revoked_at"] = levelOf(level)
	return "revoked"
}

// spoken is what the language says of the transactions of a vector, by
// their positions. This program has no interpreter of the language: it
// reads what the language declares, takes, holds and leaves, builds what
// an execution receives and finds it in the vector, and notes what it
// asked, so that a vector says nothing that is not asked.
type spoken struct {
	language map[string]any
	asked    map[string]bool
	wrong    []string // what is wrong with the vector itself
}

func speaking(language map[string]any) *spoken {
	return &spoken{language: language, asked: map[string]bool{}}
}

func (s *spoken) ask(position int, name string) (any, bool) {
	at := strconv.Itoa(position)
	answers, known := s.language[at].(map[string]any)
	if !known {
		s.wrong = append(s.wrong, "nothing is said of the language for the transaction "+at)
		return nil, false
	}
	s.asked[at], s.asked[at+"/"+name] = true, true
	answer, given := answers[name]
	return answer, given
}

func (s *spoken) receives(position int, built map[string]any) {
	given, _ := s.ask(position, "receives")
	mine, _ := canonicalJSON(built)
	theirs, err := canonicalJSON(given)
	if err != nil || !bytes.Equal(mine, theirs) {
		s.wrong = append(s.wrong, "transaction "+strconv.Itoa(position)+": not what its execution is said to receive")
	}
}

func (s *spoken) done() []string {
	for at, answers := range s.language {
		if !s.asked[at] {
			s.wrong = append(s.wrong, "transaction "+at+": more is said of the language than is asked")
		}
		for name := range answers.(map[string]any) {
			if !s.asked[at+"/"+name] {
				s.wrong = append(s.wrong, "transaction "+at+": "+name+" is said and not asked")
			}
		}
	}
	return s.wrong
}

// ofType says whether a value is of a type of the language.
func ofType(v any, name string) bool {
	switch t := v.(type) {
	case json.Number:
		return name == "int"
	case bool:
		return name == "bool"
	case string:
		return name == "string" || name == "address" && addressHash(schemaNetwork, t) != nil
	}
	return false
}

// contractOperation applies an originate or a call, around the language.
func contractOperation(tables map[string]any, book credits, bound int64, tx map[string]any,
	language *spoken, position int) string {
	sender, contracts := textAt(tx, "sender"), mapAt(tables, "contracts")
	if textAt(tx, "kind") == "originate" {
		named := mapAt(tx, "initial_storage")
		answer, accepted := language.ask(position, "declares")
		if !accepted {
			return "code_refused"
		}
		declared := answer.(map[string]any)
		breaks := map[string]bool{"fields_out_of_bounds": len(declared) > maxContractFields}
		for name, kind := range declared {
			_, given := named[name]
			breaks["address_not_named"] = breaks["address_not_named"] || kind == "address" && !given
			breaks["fields_out_of_bounds"] = breaks["fields_out_of_bounds"] || aName(name) != ""
		}
		for name, value := range named {
			kind, known := declared[name].(string)
			breaks["undeclared_field"] = breaks["undeclared_field"] || !known
			breaks["wrong_value"] = breaks["wrong_value"] || known && !ofType(value, kind)
		}
		if rule := firstOf(contractRules, breaks); rule != "" {
			return rule
		}
		address := addressFromHash(schemaNetwork, h("kern.addr.contract", schemaNetwork, transactionID(tx)))
		storage := map[string]any{}
		for name, kind := range declared {
			storage[name] = map[string]any{"int": json.Number("0"), "bool": false, "string": ""}[kind.(string)]
			if value, given := named[name]; given {
				storage[name] = value
			}
		}
		language.receives(position, map[string]any{"sender": sender, "amount": json.Number("0"), "self": address,
			"balance": asNumber(book.held(address)), "storage": storage})
		holds, said := language.ask(position, "holds")
		if !said {
			language.wrong = append(language.wrong, "whether the invariants hold is not said")
		}
		if holds != true {
			return "invariant_refused"
		}
		created := map[string]any{"code": tx["code"], "storage": deepCopy(storage)}
		if weightOf(created) > bound {
			return "adds_too_much"
		}
		contracts[address] = created
		return "originated"
	}
	recipient, amount := textAt(tx, "recipient"), amountAt(tx, "amount")
	contract, known := contracts[recipient].(map[string]any)
	breaks := map[string]bool{"payment_not_held": book.held(sender).Cmp(amount) < 0, "not_a_contract": !known}
	if rule := firstOf(contractRules, breaks); rule != "" {
		return rule
	}
	params := mapAt(tx, "params")
	answer, isEntry := language.ask(position, "takes")
	takes, _ := answer.(map[string]any)
	fits := isEntry && len(takes) == len(params)
	for name, value := range params {
		kind, declared := takes[name].(string)
		fits = fits && declared && ofType(value, kind)
	}
	if !fits {
		return "wrong_parameters"
	}
	language.receives(position, map[string]any{"sender": sender, "amount": tx["amount"], "self": recipient,
		"balance": asNumber(new(big.Int).Add(book.held(recipient), amount)), "storage": contract["storage"]})
	left, succeeded := language.ask(position, "leaves")
	if !succeeded {
		return "execution_refused"
	}
	if weightOf(left)-weightOf(contract["storage"]) > bound { // the code stays: a call adds what its storage grows by
		return "adds_too_much"
	}
	book.add(sender, new(big.Int).Neg(amount)) // the amount moves only when the execution succeeds
	book.add(recipient, amount)
	contract["storage"] = deepCopy(left)
	return "called"
}

// operateBlock applies the operations of one block to the tables one of
// the families of kinds reads and writes: what each operation did, and the
// tables afterwards.
func operateBlock(before map[string]any, operations []any, tables []string, language *spoken) map[string]any {
	after, did := map[string]any{}, []any{}
	for _, name := range tables {
		after[name] = deepCopy(before[name])
	}
	book := bookOf(mapAt(after, "balances"))
	for i, tx := range objectsOf(operations) {
		switch textAt(tx, "kind") {
		case "delegate_stake", "undelegate_stake":
			did = append(did, stakeOperation(after, before, book, levelAt(before, "level"), tx))
		case "governance_propose", "governance_vote":
			did = append(did, governOperation(after, book, before, levelAt(before, "level"), tx))
		case "attest", "revoke_attestation":
			did = append(did, attestOperation(after, book, levelAt(before, "level"), tx))
		case "originate", "call":
			did = append(did, contractOperation(after, book, number(before["contract_bytes_per_block"]), tx, language, i))
		default:
			panic("an operation that these families do not hold")
		}
	}
	after["balances"], after["did"] = book.balances(), did
	return after
}

// ------------------------------------------------- the key of an address at a level

// currentText is the text of the key of an address at a level (section
// 9.14), or none: that of the last entry of the registry whose `from` is
// not above that level. A signature made for a level is verified with the
// key that was current at that level.
func currentText(state map[string]any, address string, level uint64) string {
	text := ""
	for _, entry := range objectsOf(listAt(mapAt(state, "keys"), address)) {
		if levelAt(entry, "from") <= level {
			text = textAt(entry, "public_key")
		}
	}
	return text
}

// standingLevels are the levels of the block that included each declaration
// of a validator, in the crisis of a record, and of the block that included
// its withdrawal, or the last level there is for one that stands.
func standingLevels(record map[string]any, holder string) [][2]uint64 {
	out := [][2]uint64{}
	if record == nil {
		return out
	}
	for _, item := range objectsOf(listAt(mapAt(record, "declarations"), holder)) {
		declaration, window := mapAt(item, "declaration"), [2]uint64{levelAt(item, "level"), maxInt}
		if number(declaration["crisis"]) != number(record["crisis"]) {
			continue
		}
		for _, w := range objectsOf(listAt(mapAt(record, "withdrawals"), holder)) {
			if number(w["crisis"]) == number(declaration["crisis"]) && number(w["sequence"]) == number(declaration["sequence"]) {
				window[1] = levelAt(w, "level")
			}
		}
		out = append(out, window)
	}
	return out
}

// declaredIn is whether a declaration of a validator stands for the
// transactions of the block of a level (section 9.14): from those of the
// block that includes it to those of the block of its withdrawal.
func declaredIn(record map[string]any, holder string, level uint64) bool {
	for _, window := range standingLevels(record, holder) {
		if window[0] <= level && level <= window[1] {
			return true
		}
	}
	return false
}

// declaredAt is whether a declaration of a validator stands at a level: from
// the level after the block that included it to the block that included its
// withdrawal, for a declaration of the crisis of the record (section 9.14).
func declaredAt(state map[string]any, holder string, level uint64) bool {
	record := mapAt(state, "emergency")
	for _, item := range objectsOf(listAt(mapAt(record, "declarations"), holder)) {
		declaration, stands := mapAt(item, "declaration"), levelAt(item, "level") < level
		stands = stands && number(declaration["crisis"]) == number(record["crisis"])
		for _, w := range objectsOf(listAt(mapAt(record, "withdrawals"), holder)) {
			if number(w["crisis"]) == number(declaration["crisis"]) &&
				number(w["sequence"]) == number(declaration["sequence"]) && levelAt(w, "level") < level {
				stands = false
			}
		}
		if stands {
			return true
		}
	}
	return false
}

// schemeSigns is whether a scheme signs for an address at a level (section
// 9.14): scheme 1 below the level of its retirement, and from the first
// departure on scheme 3 for a validator and scheme 2 for any other address.
func schemeSigns(state map[string]any, holder string, scheme int, level uint64) bool {
	started := departuresOf(state)
	if len(started) == 0 || int64(level) < started[0] {
		return scheme == 1
	}
	return scheme == map[bool]int{true: 3, false: 2}[validatorsOf(state)[holder]]
}

// lifting is the validators whose hybrid signature counts for one block, by
// its hash, though a declaration of them stands on the state before it: the
// block carries their withdrawals (sections 9.6 and 9.14).
type lifting struct {
	block   string
	holders map[string]bool
}

// liftedBy reads them in a block of the level after the state. The header
// commits to the objects, each withdrawal is of another validator, and each
// one breaks no rule of a withdrawal on that state; or it is nobody.
func liftedBy(state, block map[string]any) lifting {
	header, level := mapAt(block, "header"), levelAt(state, "level")+1
	found := lifting{blockHash(header), map[string]bool{}}
	if !hasMember(block, "emergency") || levelAt(header, "level") != level {
		return found
	}
	carried, leaves := listAt(block, "emergency"), [][]byte{}
	withdrawals, holders := []map[string]any{}, map[string]bool{}
	for _, object := range objectsOf(carried) {
		encoding, _ := canonicalJSON(object)
		leaves = append(leaves, encoding)
		if object["kind"] == "withdrawal" {
			withdrawals = append(withdrawals, object)
			holders[textAt(object, "validator")] = true
		}
	}
	if header["emergency_root"] != hex.EncodeToString(merkleRoot(schemaNetwork, leaves)) ||
		len(holders) != len(withdrawals) {
		return found
	}
	for _, withdrawal := range withdrawals {
		if emergencyWithdrawalRule(state, mapAt(state, "emergency"), withdrawal, int64(level)) != "" {
			return found
		}
	}
	found.holders = holders
	return found
}

// forBlock is whether a signature of an address for a block is one of them.
func (l lifting) forBlock(holder, block string) bool { return l.block == block && l.holders[holder] }

// withdrawnAt is whether the block of a level included the withdrawal of a
// declaration of a validator: its votes of that level counted.
func withdrawnAt(record map[string]any, holder string, level uint64) bool {
	for _, window := range standingLevels(record, holder) {
		if window[1] == level {
			return true
		}
	}
	return false
}

// signingKey is the text of the key a signature of an address at a level
// verifies with, read by a block of another level or of that one; or none.
// One that is lifted counts although a declaration of its validator stands.
func signingKey(state map[string]any, holder string, level, authorizesAt uint64, lifted bool) string {
	text := currentText(state, holder, level)
	scheme, _ := schemeOf(text)
	if scheme == 0 || !schemeSigns(state, holder, scheme, level) || !schemeSigns(state, holder, scheme, authorizesAt) ||
		scheme == 1 && !lifted && declaredAt(state, holder, level) ||
		scheme == 3 && silencedIn(mapAt(state, "emergency"), holder) {
		return ""
	}
	return text
}

// textVerifies says whether the text of a signature verifies on bytes with
// a key given as a text, by the scheme that the key names.
func textVerifies(key string, message []byte, text any, purpose string) bool {
	scheme, public := schemeOf(key)
	if scheme == 1 {
		return verifies(public, message, text, purpose)
	}
	written, isText := text.(string)
	return scheme != 0 && isText && hashVerifies(key, written, message, purpose, schemaNetwork)
}

// waitedFor is the scheme of every day whose key authorized the rotation that
// recorded an entry of a registry, that of the entry before it, or 0: the
// backup key of an entry waits when there is one, and only then. A first
// entry replaces nothing, an entry without a backup key was opened by one,
// and no emergency retires a key built on hash functions alone (section 9.14).
func waitedFor(entries []map[string]any, position int) int {
	if position == 0 || !hasMember(entries[position], "backup_key") {
		return 0
	}
	if scheme, _ := schemeOf(textAt(entries[position-1], "public_key")); scheme == 1 {
		return scheme
	}
	return 0
}

// currentBackupKey is the backup key of an address at a level (section
// 9.14): an entry gives its own from its `from`, or backup_key_delay_blocks
// levels after it when a key of every day authorized its rotation; the last
// recorded of those is the one, and one without a backup key leaves none.
// Two numbers of 63 bits at most: their sum fits 64 bits.
func currentBackupKey(state map[string]any, address string, level uint64) []byte {
	delay := levelAt(mapAt(state, "constants"), "backup_key_delay_blocks")
	var key []byte
	entries := objectsOf(listAt(mapAt(state, "keys"), address))
	for position, entry := range entries {
		from := levelAt(entry, "from")
		if waitedFor(entries, position) != 0 {
			from += delay
		}
		if from > level {
			continue
		}
		key = nil
		if hasMember(entry, "backup_key") {
			key = backupBytes(entry)
		}
	}
	return key
}

// messagePurposes are the contexts of the messages of the consensus, by kind.
var messagePurposes = map[string]string{
	"propose": "kern.propose", "preendorse": "kern.preendorse", "endorse": "kern.endorse",
}

// verifies says whether the text of a signature verifies on bytes with a
// key, in the context of a purpose on the network of the vectors. No key
// verifies nothing.
func verifies(key, message []byte, text any, purpose string) bool {
	written, isText := text.(string)
	if key == nil || !isText {
		return false
	}
	signature, err := decodeSignatureText(written)
	return err == nil && compositeVerify(key, message, signature, signingContext(purpose, schemaNetwork))
}

// transactionSigned is the eighth rule of what a block charges (section
// 9.16): the signature of a transaction verifies with the key of its sender
// at the level of the block, the one it carries when it carries one, in the
// context kern.tx; and the second signature of a rotate_key verifies with
// the new key, in the context kern.rotate. Both sign the transaction
// without its witness.
func transactionSigned(state map[string]any, level uint64, tx map[string]any) bool {
	sender, key := textAt(tx, "sender"), textAt(tx, "public_key")
	if key == "" {
		key = signingKey(state, sender, level, level, false)
		// A declaration that this block includes stands for its transactions already.
		if scheme, _ := schemeOf(key); scheme == 1 && declaredIn(mapAt(state, "emergency"), sender, level) {
			return false
		}
	} else if scheme, _ := schemeOf(key); !schemeSigns(state, sender, scheme, level) {
		return false
	}
	message := without(tx, witnessFields...)
	if !textVerifies(key, message, tx["signature"], "kern.tx") {
		return false
	}
	if textAt(tx, "kind") != "rotate_key" {
		return true
	}
	// The second signature is by the new key, whose scheme signs for the sender.
	fresh := textAt(mapAt(tx, "params"), "new_public_key")
	scheme, _ := schemeOf(fresh)
	if !schemeSigns(state, sender, scheme, level) || !textVerifies(fresh, message, tx["second_signature"], "kern.rotate") {
		return false
	}
	// That of a validator between two keys of scheme 3 proves that its new backup key is held, and no other does.
	proof, given := tx["backup_signature"].(string)
	return given == (scheme == 3) && (!given ||
		hashVerifies(textAt(mapAt(tx, "params"), "new_backup_key"), proof, message, "kern.possess", schemaNetwork))
}

// messageSigned says whether a vote or a propose message is signed by its
// validator: its signature verifies, in the context of its kind, with the
// key of that address at the level of the message. A report asks it of the
// two votes it quotes, and the consensus of every message it judges, with the
// validators that the block it names lifts.
func messageSigned(state, message map[string]any, by lifting) bool {
	return messageSignedFor(state, message, levelAt(message, "level"),
		by.forBlock(textAt(message, "validator"), textAt(message, "block_hash")))
}

// messageSignedFor says the same of a message that a block of another level
// reads: a vote that a report quotes.
func messageSignedFor(state, message map[string]any, authorizesAt uint64, lifted bool) bool {
	key := signingKey(state, textAt(message, "validator"), levelAt(message, "level"), authorizesAt, lifted)
	return textVerifies(key, without(message, "signature"), message["signature"],
		messagePurposes[textAt(message, "kind")])
}

// takeObjects is the first step of a block for the objects of an emergency it
// carries (section 9.16): each is judged on the state as those before it left
// it, at the level of the block, and recorded; or the rule that the first one
// that breaks one breaks, and its place among the objects. The state is
// changed in place.
func takeObjects(state map[string]any, objects []any, level uint64) (string, int) {
	record := mapAt(state, "emergency")
	for place, object := range objectsOf(objects) {
		rule, at := "", int64(level)
		switch object["kind"] {
		case "declaration":
			holder, late := textAt(object, "validator"), lastRegime(state) != "normal"
			if late {
				rule = lateDeclarationRule(state, record, object, level)
			} else {
				rule = emergencyDeclarationRule(state, record, object, at)
			}
			if rule == "" {
				signer := emergencyBackupKey(state, record, holder, at)
				if late {
					rule = lateEntry(state, holder, textAt(object, "emergency_key"), level)
				}
				if rule == "" {
					if hasMember(object, "withdrawal") {
						recordWithdrawal(record, mapAt(object, "withdrawal"), level, signer)
						signer = textAt(mapAt(object, "withdrawal"), "new_backup_key")
					}
					recordDeclaration(record, object, level, signer)
				}
			}
		case "withdrawal":
			holder := textAt(object, "validator")
			if rule = emergencyWithdrawalRule(state, record, object, at); rule == "" {
				recordWithdrawal(record, object, level, emergencyBackupKey(state, record, holder, at))
			}
		case "late_declaration":
			holder := textAt(object, "validator")
			if rule = exitDeclarationRule(state, record, object, level); rule == "" {
				signer := emergencyBackupKey(state, record, holder, at)
				if rule = lateEntry(state, holder, textAt(object, "emergency_key"), level); rule == "" {
					writeLine(record, holder, level, signer, "signed")
				}
			}
		case "declaration_pair":
			first := mapAt(object, "first")
			if rule = emergencyPairRule(state, record, object, at); rule == "" {
				record["silenced"] = append(listAt(record, "silenced"),
					map[string]any{"validator": first["validator"], "crisis": record["crisis"]})
				slashNow(state, textAt(first, "validator"), level)
			}
		case "emergency_evidence":
			if rule = emergencyEvidenceRule(state, record, object, level); rule == "" {
				vote, offence := mapAt(object, "vote_a"), map[string]any{}
				for _, name := range []string{"validator", "kind", "crisis", "level", "round"} {
					if hasMember(vote, name) {
						offence[name] = vote[name]
					}
				}
				record["punished"] = append(listAt(record, "punished"), offence)
				at := lastDeparture(state) // where a vote of the instance stands: at the first emergency block
				if hasMember(vote, "level") {
					at = levelAt(vote, "level")
				}
				slashNow(state, textAt(vote, "validator"), at)
			}
		case "exit_vote":
			if rule = exitVoteRule(state, record, object, level); rule == "" {
				mapAt(record, "exit_votes")[textAt(object, "validator")] = levelOf(level)
			}
		default:
			panic("an object of an emergency of no kind that a block carries")
		}
		if rule != "" {
			return rule, place
		}
	}
	return "", -1
}

// openExit is the passage from an emergency to its exit (section 9.37), the
// first thing the block of the level that the votes gave does: the history
// gains a regime, and nothing else changes.
func openExit(state map[string]any, level uint64) {
	record, history := mapAt(state, "emergency"), listAt(state, "regimes")
	if lastRegime(state) != "emergency" || !hasMember(record, "exit_level") || levelAt(record, "exit_level") != level {
		return
	}
	state["regimes"] = append(history, map[string]any{"regime": "exit", "level": levelOf(level),
		"crisis": record["crisis"]})
}

// countExitVotes counts the votes for the exit that the record holds, once a
// block has taken its objects, on the weights that these leave: at the block
// where they pass two thirds, the record keeps the level at which the exit
// starts, if there is such a level, and no later block changes it.
func countExitVotes(state map[string]any, level uint64) {
	record := mapAt(state, "emergency")
	voters := sortedNames(mapAt(record, "exit_votes"))
	leaves := level + levelAt(mapAt(state, "constants"), "exit_delay_blocks") // under 2^64: a level and a period
	if len(voters) > 0 && !hasMember(record, "exit_level") && leaves <= math.MaxInt64 && holdsQuorum(state, voters) {
		record["exit_level"] = levelOf(leaves)
	}
}

// exitRules is the number of the rules of the exit that this program plays,
// and exitFingerprint what a vote for the exit names them by on the network
// of the vectors that are read: the root of a tree without a leaf, until the
// texts it is the root of are fixed.
const exitRules = 1

func exitFingerprint() string { return hex.EncodeToString(merkleRoot(schemaNetwork, nil)) }

// exitVoteRules are the rules of a vote for the exit, in the order of
// section 9.37, and exitVoteRule gives the first one that a vote breaks, on
// the state its block finds it on and at the level of that block.
var exitVoteRules = []string{"not_this_crisis", "after_the_exit", "no_emergency_key", "not_these_rules",
	"voted_already", "silenced", "wrong_exit_signature"}

func exitVoteRule(state, record, vote map[string]any, level uint64) string {
	holder, regime, key := textAt(vote, "validator"), lastRegime(state), ""
	if entries, known := mapAt(state, "keys")[holder]; known {
		for _, entry := range objectsOf(entries.([]any)) { // the last one that has started
			if levelAt(entry, "from") <= level {
				key = textAt(entry, "public_key")
			}
		}
	}
	_, voted := mapAt(record, "exit_votes")[holder]
	switch {
	case regime == "normal" || number(vote["crisis"]) != number(record["crisis"]):
		return "not_this_crisis"
	case regime == "exit":
		return "after_the_exit"
	case !strings.HasPrefix(key, "kpk3."):
		return "no_emergency_key"
	case number(vote["exit_rules"]) != exitRules || textAt(vote, "fingerprint") != exitFingerprint():
		return "not_these_rules"
	case voted:
		return "voted_already"
	case silencedIn(record, holder):
		return "silenced"
	case !hashVerifies(key, textAt(vote, "signature"), without(vote, "signature"), "kern.exit", schemaNetwork):
		return "wrong_exit_signature"
	}
	return ""
}

// lateEntry records, for a validator that declares in a block of an
// emergency, the emergency key it names, from the level after the block:
// a key that this validator has had is refused.
func lateEntry(state map[string]any, holder, key string, level uint64) string {
	keys := mapAt(state, "keys")
	if hasHad(keys, holder, key) {
		return "known_emergency_key"
	}
	if level < math.MaxInt64 {
		keys[holder] = append(listAt(keys, holder), map[string]any{"from": levelOf(level + 1), "public_key": key})
	}
	return ""
}

// writeLine adds a line to the table of backup keys of an address in a
// record: at 256 lines, the oldest one leaves.
func writeLine(record map[string]any, holder string, level uint64, key, role string) {
	table := mapAt(record, "backup_keys")
	lines := append(listAt(table, holder), map[string]any{"level": levelOf(level), "backup_key": key, "role": role})
	if len(lines) > 256 {
		lines = lines[len(lines)-256:]
	}
	table[holder] = lines
}

// recordDeclaration keeps a declaration that a block of a level included,
// with the backup key that signed it; one that is there already changes
// nothing.
func recordDeclaration(record, declaration map[string]any, level uint64, key string) {
	declarations, holder := mapAt(record, "declarations"), textAt(declaration, "validator")
	for _, entry := range objectsOf(listAt(declarations, holder)) {
		if bytes.Equal(without(mapAt(entry, "declaration"), "signature"), without(declaration, "signature", "withdrawal")) {
			return
		}
	}
	kept := deepCopy(declaration).(map[string]any)
	delete(kept, "withdrawal") // it is recorded apart
	declarations[holder] = append(listAt(declarations, holder), map[string]any{"level": levelOf(level),
		"backup_key": key, "declaration": kept})
	writeLine(record, holder, level, key, "signed")
}

// recordWithdrawal keeps a withdrawal that a block of a level included: the
// declaration withdrawn loses its signature, and the lines of the key that
// signed it, unless it has one, and of the key named are written.
func recordWithdrawal(record, withdrawal map[string]any, level uint64, key string) {
	holder, named := textAt(withdrawal, "validator"), textAt(withdrawal, "new_backup_key")
	for _, entry := range objectsOf(listAt(mapAt(record, "declarations"), holder)) {
		if d := mapAt(entry, "declaration"); number(d["sequence"]) == number(withdrawal["sequence"]) {
			delete(d, "signature")
		}
	}
	withdrawals := mapAt(record, "withdrawals")
	withdrawals[holder] = append(listAt(withdrawals, holder), map[string]any{"level": levelOf(level),
		"crisis": withdrawal["crisis"], "sequence": withdrawal["sequence"], "backup_key": key,
		"emergency_key": mapAt(withdrawal, "declaration")["emergency_key"], "new_backup_key": named})
	if !hasSigned(record, holder, key) {
		writeLine(record, holder, level, key, "signed")
	}
	writeLine(record, holder, level, named, "named")
}

// verifying is what applyBlock is given to verify the signatures of a block:
// those of its transactions, which make it invalid, and the two votes each
// report quotes, which make the report fail. It keeps what each report of
// an offence of consensus did, by position.
type verifying struct{ reports map[string]any }

// weightOfContracts gives what the contracts of a state weigh: the bytes of
// the canonical JSON of the entry of each, its code and its storage.
func weightOfContracts(state map[string]any) int64 {
	total := int64(0)
	for _, entry := range mapAt(state, "contracts") {
		total += weightOf(entry)
	}
	return total
}

// weightOf gives the bytes of the canonical JSON of a value of a state.
func weightOf(value any) int64 {
	text, err := canonicalJSON(value)
	if err != nil {
		panic(err)
	}
	return int64(len(text))
}

// ------------------------------------------------- a whole block

// itsBond ends a proposal at a level: one that is over holds no bond, and
// says since when. It gives the bond it held.
func itsBond(proposal map[string]any, level any) *big.Int {
	bond := amountAt(proposal, "bond")
	delete(proposal, "bond")
	delete(proposal, "released_by")
	proposal["ended_at"] = level
	return bond
}

// openWeights is what step 1 of a block does to the weights of the state
// before it, whose level is already that of the block: at a boundary, but for
// an emergency, what each validator weighed at the last level of the period
// that ends, and at the start of an epoch the weights of its draws, what
// weighs before anything of the block.
func openWeights(after map[string]any) {
	constants, level := mapAt(after, "constants"), levelAt(after, "level")
	snapshot := lastSnapshot(constants, level)
	if snapshot == level && lastRegime(after) != "emergency" {
		after["previous_consensus_set"] = deepCopy(after["consensus_set"])
	}
	if level%levelAt(constants, "epoch_blocks") == 0 {
		after["draw_weights"] = weighingAt(after, snapshot)
	}
}

// closeBlock does steps 3 to 9 of a block on the state its transactions
// left, whose balances are in the book.
func closeBlock(after, header map[string]any, book credits, supply *big.Int) {
	level, proposer := levelAt(header, "level"), textAt(header, "proposer")
	constants, parameters := mapAt(after, "constants"), mapAt(after, "parameters")
	treasury, governance := textAt(after, "treasury_address"), mapAt(after, "governance")
	window, snapshot := levelAt(constants, "report_window_blocks"), lastSnapshot(constants, level)
	_, burned, _ := matureAt(after, constants, book, level) // step 3
	supply.Sub(supply, burned)
	after["total_supply"] = asNumber(supply) // step 4
	minted := rewardOf(after, proposer)
	for address, amount := range mapAt(minted, "credits") {
		book.add(address, big.NewInt(number(amount)))
	}
	supply = amountAt(minted, "total_supply")
	for _, raw := range mapAt(after, "attestations") { // step 5
		attestation := raw.(map[string]any)
		if hasMember(attestation, "revoked_at") &&
			levelAt(attestation, "revoked_at")+levelAt(constants, "attestation_unbonding_blocks") == level {
			book.add(textAt(attestation, "issuer"), amountAt(attestation, "bond"))
			attestation["bond"] = json.Number("0")
		}
	}
	releaseAt(after, constants, book, level) // step 6
	decided := map[string][]map[string]any{} // step 7
	entries := map[string][]any{"protocol": {}, "treasury": {}}
	for _, track := range []string{"protocol", "treasury"} {
		for _, proposal := range objectsOf(listAt(governance, track)) {
			phase := textAt(proposal, "phase")
			if isOver(track, proposal) || endsOf(track, proposal, constants)[phase] != level {
				continue
			}
			votes := "votes"
			if track == "protocol" {
				votes = phase + "_votes"
			}
			counted := phase == "exploration" || phase == "adoption" || phase == "voting"
			passes := counted && tallyOf(listAt(after, "consensus_set"), mapAt(proposal, votes), track)["passes"] == true
			switch {
			case phase == "submitted" && track == "protocol":
				proposal["phase"] = "exploration"
			case phase == "submitted":
				proposal["phase"] = "voting"
			case phase == "cooldown":
				proposal["phase"] = "adoption"
			case phase == "exploration" && passes:
				proposal["phase"] = "cooldown"
			default: // a vote that decides, or a wait that ends
				decided[track] = append(decided[track], proposal)
				entry := map[string]any{"phase": phase, "payload": proposal["payload"]}
				if counted {
					entry["passes"] = passes
				}
				entries[track] = append(entries[track], entry)
			}
		}
	}
	settled := decideAll(map[string]any{"parameters": parameters, "state_root_function": after["state_root_function"],
		"treasury": asNumber(book.held(treasury)), "protocol_bond": constants["protocol_bond"],
		"treasury_bond": constants["treasury_bond"]}, entries["protocol"], entries["treasury"])
	after["parameters"], after["state_root_function"] = settled["parameters"], settled["state_root_function"]
	book.add(treasury, new(big.Int).Sub(amountAt(settled, "treasury_holds"), book.held(treasury)))
	supply.Sub(supply, amountAt(settled, "burned"))
	for _, track := range []string{"protocol", "treasury"} {
		for i, proposal := range decided[track] {
			proposal["phase"] = listAt(settled, track)[i]
			if proposal["phase"] == "passed" {
				continue // it waits for a guardian, and its bond stays held
			}
			if bond := itsBond(proposal, header["level"]); proposal["phase"] == "activated" {
				book.add(textAt(proposal, "submitter"), bond)
			}
		}
	}
	for _, track := range []string{"protocol", "treasury"} { // step 8
		staying := []any{}
		for _, proposal := range objectsOf(listAt(governance, track)) {
			if !hasMember(proposal, "ended_at") || levelAt(proposal, "ended_at")+window != level {
				staying = append(staying, proposal)
			}
		}
		governance[track] = staying
	}
	recent := []any{}
	for _, vote := range objectsOf(listAt(after, "consensus_slashes")) {
		if levelAt(vote, "level")+window != level {
			recent = append(recent, vote)
		}
	}
	after["consensus_slashes"] = recent
	record, shown := mapAt(after, "emergency"), []any{} // the faults that a later block can still show
	for _, fault := range objectsOf(listAt(record, "punished")) {
		if until, ends := shownUntil(after, fault); !ends || until > level {
			shown = append(shown, fault)
		}
	}
	record["punished"] = shown
	after["draw_bits"] = withItsBit(unhex(textAt(after, "draw_bits")), unhex(textAt(header, "parent_hash"))) // step 9
	if snapshot == level && lastRegime(after) != "emergency" {
		after["consensus_set"] = weighingAt(after, level)
	}
	if level%levelAt(constants, "epoch_blocks") == 0 {
		after["draw_seed"] = after["draw_bits"] // the seed of the draws of the next epoch
	}
	balances := map[string]any{}
	for address, balance := range book {
		if balance.Sign() != 0 { // a balance of zero is not written
			balances[address] = asNumber(balance)
		}
	}
	after["balances"], after["total_supply"] = balances, asNumber(supply)
}

// The rules of a rescue of its own, in the order in which they are looked
// at: after the chain, the nonce and the keys that the transaction carries,
// and before its signature.
var rescueRules = []string{"rescue_of_a_validator", "rescue_not_needed", "no_key_for_a_rescue", "rescue_key_recorded",
	"rescue_out_of_range", "wrong_rescue_fee", "too_many_rescues"}

// rescued takes a rescue on the state of its block, whose balances are in
// the book: the rule it breaks, or nothing once it is done. `taken` counts
// the rescues that the block has taken.
func rescued(state map[string]any, book credits, supply *big.Int, level uint64, tx map[string]any,
	taken *int64, verify bool) string {
	holder, fee, constants := textAt(tx, "sender"), amountAt(tx, "fee"), mapAt(state, "constants")
	keys, nonces, minimum := mapAt(state, "keys"), mapAt(state, "nonces"), amountAt(constants, "rescue_fee")
	sent := uint64(0)
	if nonce, known := nonces[holder]; known {
		sent = uint64(number(nonce))
	}
	if tx["chain_id"] != state["chain_id"] {
		return "wrong_chain"
	}
	if levelAt(tx, "nonce") != sent || sent == maxInt {
		return "wrong_nonce"
	}
	if validatorsOf(state)[holder] {
		return "rescue_of_a_validator"
	}
	// Read before the pair that is carried is recorded, which signs nothing either.
	signs := signingKey(state, holder, level, level, false) != ""
	if rule := keyRule(keys, level, tx, departuresOf(state)); rule != "" { // it records the pair that is carried
		return rule
	}
	if signs {
		return "rescue_not_needed"
	}
	key, named := emergencyBackupKey(state, mapAt(state, "emergency"), holder, int64(level)),
		textAt(mapAt(tx, "params"), "emergency_key")
	held := objectsOf(listAt(keys, holder))
	if key == "" || levelAt(held[len(held)-1], "from") > level { // the backup key has signed, in this block or before
		return "no_key_for_a_rescue"
	}
	if hasHad(keys, holder, named) {
		return "rescue_key_recorded"
	}
	delegated := new(big.Int)
	if delegation, given := mapAt(state, "delegations")[holder].(map[string]any); given {
		delegated = amountAt(delegation, "amount")
	}
	price := minimum // what the block takes: nothing from an account whose delegation in force is of the price
	if delegated.Cmp(minimum) >= 0 {
		price = new(big.Int)
	}
	switch {
	case level == math.MaxInt64:
		return "rescue_out_of_range"
	case fee.Cmp(minimum) != 0:
		return "wrong_rescue_fee"
	case book.held(holder).Cmp(price) < 0:
		return "unpaid_fee"
	case *taken >= number(constants["rescues_per_block"]):
		return "too_many_rescues"
	case verify && !hashVerifies(key, textAt(tx, "signature"), without(tx, witnessFields...), "kern.rescue",
		schemaNetwork):
		return "wrong_signature"
	}
	*taken++
	book.add(holder, new(big.Int).Neg(price)) // burned: nobody receives it
	supply.Sub(supply, price)
	nonces[holder] = levelOf(sent + 1)
	keys[holder] = append(listAt(keys, holder), map[string]any{"from": levelOf(level + 1), "public_key": named})
	return ""
}

// stopped are the kinds of transactions that a block of an emergency does
// not hold: what they change waits for the exit.
var stopped = map[string]bool{"delegate_stake": true, "undelegate_stake": true, "governance_propose": true,
	"governance_vote": true, "release_payment": true, "cancel_payment": true, "rotate_key": true}

// applyBlock takes a whole state through a block, by the nine steps of
// section 9.16, and gives the state the block leads to and the positions of
// the transactions whose operation failed; or the rule that makes the block
// invalid and the position of the transaction that breaks it (-1 when the
// rule is about the block as a whole). The root of the state is looked at by
// the caller. The whole blocks of the vectors hold every kind of
// transaction. The signatures are verified when `verified` is given, each
// with the key of its level: the vectors of the schemas hold fillers where
// signatures stand, and give none. Neither the draw of the proposer nor the
// moment of the block is looked at: headerRule and cadenceRule read them on
// two headers.
func applyBlock(state, block map[string]any, language *spoken,
	verified *verifying) (map[string]any, []any, string, int) {
	header, transactions := mapAt(block, "header"), listAt(block, "transactions")
	level, proposer := levelAt(header, "level"), textAt(header, "proposer")
	if level != levelAt(state, "level")+1 {
		return nil, nil, "wrong_level", -1
	}
	// The rules on the block as a whole that its transactions and its objects alone tell come before any of them is looked
	// at, in the order of section 9.18: the size of the block, then its creations and its calls, counted by their kind.
	carried, size := []any{}, 0
	if hasMember(block, "emergency") {
		carried = listAt(block, "emergency")
	}
	for _, object := range carried {
		encoding, _ := canonicalJSON(object)
		size += len(encoding)
	}
	for _, raw := range transactions {
		size += transactionSize(raw.(map[string]any))
	}
	if int64(size) > number(mapAt(state, "parameters")["max_block_bytes"]) {
		return nil, nil, "block_too_large", -1
	}
	executed := map[string]int64{}
	for _, raw := range transactions {
		executed[textAt(raw.(map[string]any), "kind")]++
	}
	bounds := mapAt(state, "constants")
	if executed["originate"] > number(bounds["creations_per_block"]) ||
		executed["call"] > number(bounds["calls_per_block"]) {
		return nil, nil, "too_many_executions", -1
	}
	after := deepCopy(state).(map[string]any)
	after["level"] = header["level"] // step 1
	openExit(after, level)
	openWeights(after)
	history := objectsOf(listAt(after, "regimes"))
	if last := history[len(history)-1]; last["regime"] == "emergency" && !hasMember(last, "first_block") {
		last["first_block"] = header["parent_hash"] // the block after a first emergency block names it
	}
	if rule, place := takeObjects(after, carried, level); rule != "" {
		return nil, nil, rule, place
	}
	countExitVotes(after, level)
	constants, parameters, nonces := mapAt(after, "constants"), mapAt(after, "parameters"), mapAt(after, "nonces")
	treasury, governance := textAt(after, "treasury_address"), mapAt(after, "governance")
	supply := amountAt(after, "total_supply")
	book := credits{} // what every address holds
	for address, balance := range mapAt(after, "balances") {
		book.add(address, big.NewInt(number(balance)))
	}
	holds := func(address string) *big.Int {
		if balance, known := book[address]; known {
			return balance
		}
		return new(big.Int)
	}
	pay := func(from, to string, amount *big.Int) {
		book.add(from, new(big.Int).Neg(amount))
		book.add(to, amount)
	}
	lose := func(bond *big.Int) { // half of a lost bond is burned, rounded down, and the rest goes to the treasury
		half := over(bond, big.NewInt(2))
		supply.Sub(supply, half)
		book.add(treasury, new(big.Int).Sub(bond, half))
	}
	failed, rescues := []any{}, int64(0)
	for i, raw := range transactions { // step 2
		tx := raw.(map[string]any)
		sender, fee := textAt(tx, "sender"), amountAt(tx, "fee")
		if textAt(tx, "kind") == "rescue_key" {
			rule := "not_in_this_regime"
			if len(departuresOf(after)) > 0 {
				rule = rescued(after, book, supply, level, tx, &rescues, verified != nil)
			}
			if rule != "" {
				return nil, nil, rule, i
			}
			continue
		}
		floor := number(parameters["fee_floor_base"]) + number(parameters["fee_floor_per_byte"])*int64(transactionSize(tx))
		taken := uint64(0)
		if nonce, sent := nonces[sender]; sent {
			taken = uint64(number(nonce))
		}
		opens := strings.HasPrefix(textAt(tx, "public_key"), "kpk2.") // an address of scheme 2: the exit opens it
		switch {
		case lastRegime(after) == "emergency" && (stopped[textAt(tx, "kind")] || opens):
			return nil, nil, "not_in_this_regime", i
		case sender == treasury:
			return nil, nil, "sent_by_treasury", i
		case textAt(tx, "chain_id") != textAt(after, "chain_id"):
			return nil, nil, "wrong_chain", i
		case parameters["fee_floor_enabled"] == true && fee.Cmp(big.NewInt(floor)) < 0 && !paysNoFloor(after, book, tx):
			return nil, nil, "fee_under_floor", i
		case levelAt(tx, "nonce") != taken || taken == maxInt:
			return nil, nil, "wrong_nonce", i
		case holds(sender).Cmp(fee) < 0:
			return nil, nil, "unpaid_fee", i
		}
		if rule := keyRule(mapAt(after, "keys"), level, tx, departuresOf(after)); rule != "" {
			return nil, nil, rule, i // the key a first transaction carries, or lacks
		}
		if verified != nil && !transactionSigned(after, level, tx) {
			return nil, nil, "wrong_signature", i
		}
		pay(sender, proposer, fee)
		nonces[sender] = json.Number(strconv.FormatUint(taken+1, 10))
		done := false
		switch textAt(tx, "kind") {
		case "transfer":
			if amount := amountAt(tx, "amount"); holds(sender).Cmp(amount) >= 0 {
				pay(sender, textAt(tx, "recipient"), amount)
				done = true
			}
		case "release_payment", "cancel_payment":
			named := textAt(mapAt(tx, "params"), "proposal_id")
			payments := map[string]any{}
			var payment map[string]any
			for _, proposal := range objectsOf(listAt(governance, "treasury")) {
				if textAt(proposal, "proposal_id") != named {
					continue
				}
				payment = proposal
				total, toItself := new(big.Int), new(big.Int)
				for _, recipient := range objectsOf(listAt(mapAt(proposal, "payload"), "recipients")) {
					total.Add(total, amountAt(recipient, "amount"))
					if textAt(recipient, "address") == treasury {
						toItself.Add(toItself, amountAt(recipient, "amount"))
					}
				}
				waiting := map[string]any{"phase": proposal["phase"], "total": asNumber(total), "to_itself": asNumber(toItself),
					"voted": json.Number(strconv.FormatUint(endsOf("treasury", proposal, constants)["voting"], 10))}
				if hasMember(proposal, "released_by") {
					waiting["released_by"] = proposal["released_by"]
				}
				payments[named] = waiting
			}
			guarded := guardBlock(map[string]any{"level": header["level"], "guardians": after["guardians"],
				"treasury": asNumber(holds(treasury)), "treasury_bond": constants["treasury_bond"],
				"guardian_delay_blocks": constants["guardian_delay_blocks"], "payments": payments},
				[]any{map[string]any{"sender": sender, "kind": tx["kind"], "proposal_id": named}})
			switch listAt(guarded, "did")[0] {
			case "recorded":
				payment["released_by"], done = sender, true
			case "cancelled":
				lose(itsBond(payment, header["level"]))
				payment["phase"], done = "rejected", true
			case "paid":
				for _, recipient := range objectsOf(listAt(mapAt(payment, "payload"), "recipients")) {
					pay(treasury, textAt(recipient, "address"), amountAt(recipient, "amount"))
				}
				book.add(textAt(payment, "submitter"), itsBond(payment, header["level"]))
				payment["phase"], done = "executed", true
			}
		case "delegate_stake", "undelegate_stake":
			done = !has(delegatingRules, stakeOperation(after, constants, book, level, tx))
		case "governance_propose", "governance_vote":
			done = !has(proposingRules, governOperation(after, book, constants, level, tx))
		case "attest", "revoke_attestation":
			done = !has(attestingRules, attestOperation(after, book, level, tx))
		case "originate", "call":
			bound := number(constants["contract_bytes_per_block"])
			done = !has(contractRules, contractOperation(after, book, bound, tx, language, i))
		case "rotate_key":
			done = !has(rotatingRules, rotateOperation(mapAt(after, "keys"), level, tx, mapAt(after, "emergency"),
				departuresOf(after)))
		default:
			var signed func(vote map[string]any) bool
			if verified != nil {
				signed = func(vote map[string]any) bool {
					return messageSignedFor(after, vote, level,
						withdrawnAt(mapAt(after, "emergency"), textAt(vote, "validator"), levelAt(vote, "level")))
				}
			}
			outcome, received, burned := reportOffence(after, listAt(governance, "protocol"), level, constants, tx, signed)
			if verified != nil && textAt(tx, "kind") == "slash_consensus_equivocation" {
				verified.reports[strconv.Itoa(i)] = outcome
			}
			if outcome == "slashed" || outcome == "reported" {
				for address, amount := range received {
					book.add(address, amount)
				}
				supply.Sub(supply, burned)
				done = true
			}
		}
		if !done {
			failed = append(failed, json.Number(strconv.Itoa(i))) // it stays in the block, and has paid
		}
	}
	if weightOfContracts(after)-weightOfContracts(state) > number(constants["contract_bytes_per_block"]) {
		return nil, nil, "contracts_grow_too_much", -1
	}
	if !validatorsOf(after)[proposer] {
		panic("the proposer of a whole block of the vectors is a validator")
	}
	closeBlock(after, header, book, supply) // steps 3 to 9
	return after, failed, "", -1
}

// weighingAt is what the snapshot of a boundary counts for each validator of a
// state, in the order of `validators`: the form of its lists of weights.
func weighingAt(state map[string]any, level uint64) []any {
	weights, weighing := weightsOf(state, mapAt(state, "constants"), level), []any{}
	for _, validator := range objectsOf(listAt(state, "validators")) {
		weighing = append(weighing, map[string]any{"address": validator["address"],
			"stake": asNumber(weights[textAt(validator, "address")])})
	}
	return weighing
}

// ------------------------------------------------- the first emergency block

// cancelled gives a state without what hybrid signatures asked for and that
// still waits in it (section 9.35): no pending slash, no end of a delegation,
// no tranche that the last snapshot did not count, and no delegation that a
// slash held past its release.
func cancelled(state map[string]any) map[string]any {
	after := deepCopy(state).(map[string]any)
	constants, level, balances := mapAt(after, "constants"), levelAt(after, "level"), credits{}
	for address, balance := range mapAt(after, "balances") {
		balances.add(address, big.NewInt(number(balance)))
	}
	after["pending_slashes"] = []any{}
	delegations := mapAt(after, "delegations")
	for delegator, raw := range delegations {
		delegation, kept, counts := raw.(map[string]any), []any{}, new(big.Int)
		delete(delegation, "ends_at")
		for _, tranche := range objectsOf(listAt(delegation, "tranches")) {
			if hasWaited(constants, tranche, lastSnapshot(constants, level)) {
				kept = append(kept, tranche)
				counts.Add(counts, amountAt(tranche, "amount"))
				continue
			}
			balances.add(delegator, amountAt(tranche, "amount"))
		}
		if delegation["tranches"], delegation["amount"] = kept, asNumber(counts); len(kept) == 0 {
			delete(delegations, delegator)
		}
	}
	leaving := []any{}
	for _, holding := range objectsOf(listAt(after, "delegation_unbonding")) {
		if levelAt(holding, "release_at") > level {
			leaving = append(leaving, holding)
			continue
		}
		balances.add(textAt(holding, "delegator"), amountAt(holding, "amount"))
	}
	after["delegation_unbonding"] = leaving
	written := map[string]any{}
	for address, balance := range balances {
		if balance.Sign() != 0 {
			written[address] = asNumber(balance)
		}
	}
	after["balances"] = written
	return after
}

// departureOf gives the state that a first emergency block leads to from
// the state after P (section 9.35). It judges nothing: firstBlockRule and
// finalFirstBlockRule do. The key that signed a declaration of D is read as
// they read it, on the state after P.
func departureOf(state, block map[string]any) map[string]any {
	header, record := mapAt(block, "header"), mapAt(state, "emergency")
	after, level := cancelled(state), levelAt(header, "level")
	after["level"] = header["level"]
	for _, declaration := range objectsOf(listAt(block, "declarations")) {
		holder := textAt(declaration, "validator")
		signer := emergencyBackupKey(state, record, holder, levelOfD(state, record, declaration))
		if hasMember(declaration, "withdrawal") {
			withdrawal := mapAt(declaration, "withdrawal")
			recordWithdrawal(mapAt(after, "emergency"), withdrawal, level, signer)
			signer = textAt(withdrawal, "new_backup_key")
		}
		recordDeclaration(mapAt(after, "emergency"), declaration, level, signer)
		if keys := mapAt(after, "keys"); level < math.MaxInt64 {
			keys[holder] = append(listAt(keys, holder),
				map[string]any{"from": levelOf(level + 1), "public_key": declaration["emergency_key"]})
		}
	}
	after["regimes"] = append(listAt(after, "regimes"),
		map[string]any{"regime": "emergency", "level": header["level"], "crisis": record["crisis"]})
	for i, status := range objectsOf(listAt(after, "schemes")) {
		switch {
		case i > 0:
			status["status"] = "active"
		case status["status"] == "active":
			status["status"], status["retired_at"] = "retired", header["level"]
		}
	}
	book := credits{}
	for address, balance := range mapAt(after, "balances") {
		book.add(address, big.NewInt(number(balance)))
	}
	for _, p := range proposalsOf(after) {
		if !isOver(p.track, p.proposal) { // no vote decides it any more: its bond returns whole
			p.proposal["phase"] = "closed"
			book.add(textAt(p.proposal, "submitter"), itsBond(p.proposal, header["level"]))
		}
	}
	after["consensus_slashes"] = []any{} // no report of two hybrid votes takes any more
	closeBlock(after, header, book, amountAt(after, "total_supply"))
	zeros := strings.Repeat("0", 96)
	after["draw_seed"], after["draw_bits"], after["draw_weights"] = zeros, zeros, deepCopy(after["consensus_set"])
	return after
}

// ------------------------------------------------- the moment of a block

// cadenceOf is cadenceRule with the interval of a regime: that of an
// emergency and of the exit from one is a constant of its own.
func cadenceOf(regime any, constants, parent, header map[string]any) string {
	if regime != "normal" {
		constants = map[string]any{"min_block_seconds": constants["emergency_min_block_seconds"]}
	}
	return cadenceRule(constants, parent, header)
}

// cadenceRule gives the rule a block breaks by its moment, or the empty
// string: its timestamp is at least that of its parent plus the constant
// min_block_seconds. The parent is the header of the block of the level
// before, and for the block of level 1 the ten fields of the block of level
// 0. None of the three numbers is negative, and the sum of two of them may
// pass 64 bits: what separates the two moments is compared with the
// constant, and nothing is added.
func cadenceRule(constants, parent, header map[string]any) string {
	earlier, later := number(parent["timestamp"]), number(header["timestamp"])
	if later < earlier || later-earlier < number(constants["min_block_seconds"]) {
		return "too_soon"
	}
	return ""
}

// clockSeconds is how far ahead of its clock a node lets a block be dated.
const clockSeconds = 10

// aheadOf says whether a block is dated more than clockSeconds ahead of a
// clock, which is read in whole seconds: a node does not apply such a
// block, and a validator does not vote for it. The clock is taken from the
// moment of the block: the last second there is, plus ten, would not fit.
func aheadOf(header map[string]any, clock int64) bool {
	dated := number(header["timestamp"])
	return dated > clock && dated-clock > clockSeconds
}

// behindOf says whether a block is dated more than behind_seconds, a
// constant of the network, behind a clock: a validator does not vote for
// such a block when it is the block of a first proposal. A block proposed
// again keeps the moment of its first proposal, and is not judged so. The
// moment of the block is taken from the clock, as in aheadOf.
func behindOf(constants, header map[string]any, clock int64) bool {
	dated := number(header["timestamp"])
	return clock > dated && clock-dated > number(constants["behind_seconds"])
}

// ------------------------------------------------- what the consensus checks

// The rules of what the consensus checks of a header, a propose message, a
// vote, a certificate and a final block (section 9.6). Each is judged on the
// state before its block, the one its parent left, where the consensus reads
// its validators and their keys; each function names the first rule broken,
// in the order section 9.6 gives.
var consensusRules = []string{"not_this_level", "wrong_parent", "not_the_proposer", "wrong_header_signature",
	"signer_not_a_validator", "no_quorum", "wrong_message_signature", "not_the_certificate_of_the_block"}

// proposerOf is the validator the draw names for a round on the entry of a
// level (note, section 4.1): the number of the draw modulo the total of the
// weights of `draw_weights`, then the first validator, in the order of that
// list, at which the running total exceeds it. No other rule reads that list.
// The total is counted without a bound.
func proposerOf(state map[string]any, entry []byte, round uint32) string {
	drawn := objectsOf(listAt(state, "draw_weights"))
	total := new(big.Int)
	for _, entry := range drawn {
		total.Add(total, amountAt(entry, "stake"))
	}
	if total.Sign() <= 0 {
		panic("weights that add up to nothing are not those of a state: the draw names nobody")
	}
	number := new(big.Int).Mod(new(big.Int).SetUint64(proposerDraw(schemaNetwork, entry, round)), total)
	running := new(big.Int)
	for _, entry := range drawn {
		if running.Add(running, amountAt(entry, "stake")).Cmp(number) > 0 {
			return textAt(entry, "address")
		}
	}
	panic("the running total ends at the total, which exceeds the draw")
}

func isValidator(state map[string]any, address string) bool {
	for _, entry := range objectsOf(listAt(state, "consensus_set")) {
		if textAt(entry, "address") == address {
			return true
		}
	}
	return false
}

// holdsQuorum is the quorum of a certificate (section 9.6): the validators
// given, each counted once however often it is given, hold more than two
// thirds of the weights of the snapshot; two thirds exactly are not enough.
// Nothing is divided, and both products are counted without a bound: three
// times what is held passes 64 bits when the stake nears 2^63 - 1.
func holdsQuorum(state map[string]any, signers []string) bool {
	weights, total, held, counted := map[string]*big.Int{}, new(big.Int), new(big.Int), map[string]bool{}
	for _, entry := range objectsOf(listAt(state, "consensus_set")) {
		weights[textAt(entry, "address")] = amountAt(entry, "stake")
		total.Add(total, amountAt(entry, "stake"))
	}
	for _, signer := range signers {
		weight, known := weights[signer]
		if !known {
			panic("an address that is not a validator holds no weight")
		}
		if !counted[signer] {
			counted[signer] = true
			held.Add(held, weight)
		}
	}
	return new(big.Int).Mul(held, big.NewInt(3)).Cmp(new(big.Int).Mul(total, big.NewInt(2))) > 0
}

// headerRule is what the consensus checks of the header of a block, on the
// state before it and the header of its parent, which for the block of
// level 1 is the block of level 0 of the genesis: the level after the
// state, the hash of the parent, the proposer the draw names for the round
// `payload_round` at that level on the seed of the epoch, then its signature
// in the context kern.header, with the key of the proposer at the level of
// the header.
func headerRule(state, parent, header map[string]any, by lifting) string {
	if rule := headerButItsSignature(state, parent, header); rule != "" {
		return rule
	}
	if !headerSigned(state, header, by.forBlock(textAt(header, "proposer"), blockHash(header))) {
		return "wrong_header_signature"
	}
	return ""
}

// headerButItsSignature is what headerRule asks before the signature.
func headerButItsSignature(state, parent, header map[string]any) string {
	if levelAt(header, "level") != levelAt(state, "level")+1 {
		return "not_this_level"
	}
	parentHash := blockHash(parent)
	if textAt(header, "parent_hash") != parentHash {
		return "wrong_parent"
	}
	entry := drawEntry(unhex(textAt(state, "draw_seed")), uint64(levelAt(state, "level")+1))
	if textAt(header, "proposer") != proposerOf(state, entry, uint32(levelAt(header, "payload_round"))) {
		return "not_the_proposer"
	}
	return ""
}

// headerSigned says whether the header verifies with the key of its proposer, whose hybrid signature counts
// though a declaration of it stands when lifted is true.
func headerSigned(state, header map[string]any, lifted bool) bool {
	proposedAt := levelAt(header, "level")
	key := signingKey(state, textAt(header, "proposer"), proposedAt, proposedAt, lifted)
	return textVerifies(key, without(header, "signature"), header["signature"], "kern.header")
}

// proposeRule is what the consensus checks of a propose message: the level
// after the state, the validator the draw names for its round at that level
// on the seed of the epoch, then its signature. The parent is not read.
func proposeRule(state, parent, message map[string]any, by lifting) string {
	if levelAt(message, "level") != levelAt(state, "level")+1 {
		return "not_this_level"
	}
	entry := drawEntry(unhex(textAt(state, "draw_seed")), uint64(levelAt(state, "level")+1))
	if textAt(message, "validator") != proposerOf(state, entry, uint32(levelAt(message, "round"))) {
		return "not_the_proposer"
	}
	if !messageSigned(state, message, by) {
		return "wrong_message_signature"
	}
	return ""
}

// voteRule is what the consensus checks of a vote: the level after the
// state, a signer of the snapshot, then its signature. Which block it is for
// is not looked at.
func voteRule(state, vote map[string]any, by lifting) string {
	switch {
	case levelAt(vote, "level") != levelAt(state, "level")+1:
		return "not_this_level"
	case !isValidator(state, textAt(vote, "validator")):
		return "signer_not_a_validator"
	case !messageSigned(state, vote, by):
		return "wrong_message_signature"
	}
	return ""
}

// certificateRule is what the consensus checks of a certificate: the level
// after the state, every signer a validator, the quorum, which costs no
// verification, then every signature, each that of the vote made of the four
// fields of the certificate and of its address.
func certificateRule(state, certificate map[string]any, by lifting) string {
	if rule := certificateButItsSignatures(state, certificate); rule != "" {
		return rule
	}
	return certificateSigned(state, certificate, by)
}

// certificateButItsSignatures is what certificateRule asks before the signatures.
func certificateButItsSignatures(state, certificate map[string]any) string {
	if levelAt(certificate, "level") != levelAt(state, "level")+1 {
		return "not_this_level"
	}
	signers := sortedNames(mapAt(certificate, "signatures"))
	for _, address := range signers {
		if !isValidator(state, address) {
			return "signer_not_a_validator"
		}
	}
	if !holdsQuorum(state, signers) {
		return "no_quorum"
	}
	return ""
}

// certificateSigned says whether every signature of a certificate verifies, by the name of the rule or an empty text.
func certificateSigned(state, certificate map[string]any, by lifting) string {
	signatures := mapAt(certificate, "signatures")
	for _, address := range sortedNames(signatures) {
		vote := map[string]any{"kind": certificate["kind"], "level": certificate["level"],
			"round": certificate["round"], "block_hash": certificate["block_hash"], "validator": address,
			"signature": signatures[address]}
		if hasMember(certificate, "valid_round") {
			vote["valid_round"] = certificate["valid_round"]
		}
		if !messageSigned(state, vote, by) {
			return "wrong_message_signature"
		}
	}
	return ""
}

// finalBlockRule judges a block and the certificate that makes it final in
// one go, before the block is applied: first that the certificate is the one
// of this block, an endorsement of its level, at its payload round or after
// it, of its hash; then what costs no signature of the header, of its moment
// and of the certificate, each on the state before the block; then the
// signature of the header and those of the certificate, with the validators
// that the block lifts: they are read only if a declaration of the proposer,
// or of a signer, stands, and once the hybrid signature of the header holds.
func finalBlockRule(state, parent, finalBlock map[string]any) string {
	header, certificate := mapAt(mapAt(finalBlock, "block"), "header"), mapAt(finalBlock, "certificate")
	if textAt(certificate, "kind") != "endorse" || levelAt(certificate, "level") != levelAt(header, "level") ||
		levelAt(certificate, "round") < levelAt(header, "payload_round") ||
		textAt(certificate, "block_hash") != blockHash(header) {
		return "not_the_certificate_of_the_block"
	}
	// What costs no signature, then the header as if its withdrawals were valid, and only then the withdrawals.
	if rule := headerButItsSignature(state, parent, header); rule != "" {
		return rule
	}
	if rule := cadenceOf(lastRegime(state), mapAt(state, "constants"), parent, header); rule != "" {
		return rule
	}
	if rule := certificateButItsSignatures(state, certificate); rule != "" {
		return rule
	}
	if !headerSigned(state, header, true) {
		return "wrong_header_signature"
	}
	proposer := textAt(header, "proposer")
	by, silent := lifting{}, declaredAt(state, proposer, levelAt(header, "level"))
	for signer := range mapAt(certificate, "signatures") {
		silent = silent || declaredAt(state, signer, levelAt(header, "level"))
	}
	if silent {
		by = liftedBy(state, mapAt(finalBlock, "block"))
	}
	if signingKey(state, proposer, levelAt(header, "level"), levelAt(header, "level"),
		by.forBlock(proposer, blockHash(header))) == "" {
		return "wrong_header_signature"
	}
	return certificateSigned(state, certificate, by)
}

// ------------------------------------------------- one request at a time

// exchangeOn follows a connection as the node that asks for blocks sees
// it: a request it would send, a blocks frame it receives, or four bytes
// it reads before a frame.
func exchangeOn(steps []any) []string {
	var verdicts []string
	var waiting []int64 // the first and the last level of the request that waits
	closed := false
	for _, step := range objectsOf(steps) {
		switch {
		case closed:
			verdicts = append(verdicts, "closed")
		case hasMember(step, "prefix"):
			if _, refused := announcedBy(unhex(textAt(step, "prefix"))); refused != "" {
				closed = true
				verdicts = append(verdicts, "refused")
			} else {
				verdicts = append(verdicts, "accepted")
			}
		case hasMember(step, "blocks"):
			var levels []int64
			for _, level := range listAt(step, "blocks") {
				levels = append(levels, number(level))
			}
			if waiting == nil || answerRule(waiting[0], waiting[1], levels) != "" {
				verdicts = append(verdicts, "refused")
			} else {
				waiting = nil
				verdicts = append(verdicts, "accepted")
			}
		case waiting != nil: // a request, while one waits
			verdicts = append(verdicts, "refused")
		default:
			waiting = []int64{number(listAt(step, "ask")[0]), number(listAt(step, "ask")[1])}
			verdicts = append(verdicts, "accepted")
		}
	}
	return verdicts
}

// ---------------------------------------------------------------- chapter 3: what is hashed outside blocks

// Written from sections 9.19 to 9.23 of docs/api-stability.md: the four
// objects the note gives a hash domain and that stand neither in a block
// nor in the state. Forms and hashes, and nothing of what a rollup does.

const (
	maxBatchTransactions = 1024
	maxPayloadBytes      = 32768
	maxEvmStack          = 1024
	maxEvmBytes          = 1048576
	maxEvmStorage        = 16384
	maxVerifierKeyPoints = 257
)

// someBytes is bytes written in hexadecimal, two characters for each
// byte: low to high bytes, a multiple of step.
func someBytes(low, high, step int) schema {
	return func(v any) string {
		s, ok := v.(string)
		if !ok {
			return "wrong_type"
		}
		if len(s)%2 != 0 || len(s)/2 < low || len(s)/2 > high || (len(s)/2)%step != 0 {
			return "bad_text"
		}
		for i := 0; i < len(s); i++ {
			if !isDigit(s[i]) && (s[i] < 'a' || s[i] > 'f') {
				return "bad_text"
			}
		}
		return ""
	}
}

// digitsUpTo is a whole number from 0 to high written in decimal: no sign,
// and no zero in front of another digit, so that a number has one text.
func digitsUpTo(high *big.Int) schema {
	longest := len(high.String())
	return func(v any) string {
		s, ok := v.(string)
		if !ok {
			return "wrong_type"
		}
		if s == "" || len(s) > longest || len(s) > 1 && s[0] == '0' {
			return "bad_text"
		}
		for i := 0; i < len(s); i++ {
			if !isDigit(s[i]) {
				return "bad_text"
			}
		}
		if n, _ := new(big.Int).SetString(s, 10); n.Cmp(high) > 0 {
			return "bad_text"
		}
		return ""
	}
}

func lastOf(bits uint) *big.Int {
	return new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), bits), big.NewInt(1))
}

// The prime of the base field of the curve BN254, as section 9.2 writes it.
var bn254Prime, _ = new(big.Int).SetString("21888242871839275222246405745257275088696311157297823662689037894645226208583", 10)

var (
	aRollup       = letters(1, 64, func(i int, c byte) bool { return isLower(c) || i > 0 && (isDigit(c) || c == '-') })
	aWord         = digitsUpTo(lastOf(256))
	anEvmAddress  = digitsUpTo(lastOf(160))
	aFieldElement = digitsUpTo(new(big.Int).Sub(bn254Prime, big.NewInt(1)))
	aPoint        = listOf(aFieldElement, 2, 2)
	aPointOfTwo   = listOf(aPoint, 2, 2)
)

// The sentences of chapter 3, kept apart from those of chapter 2.
var outsideSentences []string

func outsideRule(text string, holds func(o map[string]any) bool) sentence {
	outsideSentences = append(outsideSentences, text)
	return sentence{text, holds}
}

var aBatch = ruled(map[string]field{
	"rollup_id": required(aRollup), "batch_index": required(integer(0, maxInt)),
	"parent_state_root": required(aHash), "state_root": required(aHash),
	"tx_hashes": required(listOf(aHash, 0, maxBatchTransactions)), "tx_data_hash": required(aHash),
	"timestamp": required(integer(0, maxInt)), "sequencer": required(anAddress), "signature": required(aSignature),
})

var aRequest = ruled(map[string]field{
	"rollup_id": required(aRollup), "sender": required(anAddress),
	"l2_tx_payload": required(someBytes(1, maxPayloadBytes, 1)), "posted_at_l1_level": required(aLevel),
	"posted_at_l1_timestamp": required(integer(0, maxInt)), "deadline_blocks": required(aPeriod),
}, outsideRule("The level of the deadline, `posted_at_l1_level` plus `deadline_blocks`, is at most 2^63 - 1.",
	func(o map[string]any) bool {
		deadline := new(big.Int).Add(amountAt(o, "posted_at_l1_level"), amountAt(o, "deadline_blocks"))
		return deadline.Cmp(big.NewInt(maxInt)) <= 0
	}))

var anEvmContext = ruled(map[string]field{
	"address": required(anEvmAddress), "caller": required(anEvmAddress), "value": required(aWord),
	"calldata": required(someBytes(0, maxEvmBytes, 1)), "block_number": required(aLevel),
	"block_timestamp": required(integer(0, maxInt)),
})

var anEvmState = ruled(map[string]field{
	"pc": required(integer(0, maxInt)), "stack": required(listOf(aWord, 0, maxEvmStack)),
	"memory": required(someBytes(0, maxEvmBytes, 32)), "gas": required(integer(0, maxInt)),
	"halted": required(boolean), "output": required(someBytes(0, maxEvmBytes, 1)), "reverted": required(boolean),
	"storage": required(mapOf(aWord, aWord, 0, maxEvmStorage)), "context": required(anEvmContext),
},
	outsideRule("A state that is `reverted` is `halted`.", func(o map[string]any) bool {
		return o["halted"] == true || o["reverted"] != true
	}),
	outsideRule("`output` is empty unless the state is `halted`.", func(o map[string]any) bool {
		return o["halted"] == true || textAt(o, "output") == ""
	}),
	outsideRule("No slot of `storage` holds `\"0\"`.", func(o map[string]any) bool {
		for _, held := range mapAt(o, "storage") {
			if held == "0" {
				return false
			}
		}
		return true
	}))

var aVerifierKey = ruled(map[string]field{
	"alpha1": required(aPoint), "beta2": required(aPointOfTwo), "gamma2": required(aPointOfTwo),
	"delta2": required(aPointOfTwo), "ic": required(listOf(aPoint, 1, maxVerifierKeyPoints)),
})

// ---------------------------------------------------------------- the vectors of the schemas

func fillerOf(what string, n int64, length int) []byte {
	return sha3.SumSHAKE256([]byte(fmt.Sprintf("kern schema vectors, %s %d", what, n)), length)
}

// fillerKey is the key n of $key: an ML-DSA part of filler bytes, then a
// point of P-384 for n from 0, and 0x04 and bytes that are no point for n
// below 0.
func fillerKey(n int64) []byte {
	mldsaPart := fillerOf("key", n, mldsaPublicKeySize)
	if n < 0 {
		return join(mldsaPart, []byte{0x04}, fillerOf("key point", n, 2*p384Size))
	}
	return join(mldsaPart, p384PublicKey(p384Scalar(fillerOf("key point", n, p384Size+8))))
}

// fillerSignature is the signature n of $sig: filler bytes, framed.
func fillerSignature(n int64) []byte {
	out := fillerOf("signature", n, signatureMaxSize)
	out[mldsaSignatureSize], out[mldsaSignatureSize+1] = 0x30, byte(signatureMaxSize-mldsaSignatureSize-2)
	return out
}

func deepCopy(v any) any {
	switch t := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(t))
		for name, inner := range t {
			out[name] = deepCopy(inner)
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, inner := range t {
			out[i] = deepCopy(inner)
		}
		return out
	}
	return v
}

type schemaVectors struct {
	objects map[string]any // accepted vectors, by name, directives carried out
}

// expand carries out the directives of a value of the file.
func (s *schemaVectors) expand(v any, index int64) any {
	switch t := v.(type) {
	case []any:
		out := make([]any, len(t))
		for i, item := range t {
			out[i] = s.expand(item, index)
		}
		return out
	case map[string]any:
		if len(t) == 1 {
			for name, argument := range t {
				if strings.HasPrefix(name, "$") {
					return s.directive(name, argument, index)
				}
			}
		}
		out := make(map[string]any, len(t))
		for name, item := range t {
			out[name] = s.expand(item, index)
		}
		return out
	}
	return v
}

func (s *schemaVectors) directive(name string, argument any, index int64) any {
	count := func(v any) int64 { return number(s.expand(v, index)) }
	switch name {
	case "$ref":
		object, known := s.objects[argument.(string)]
		if !known {
			panic("no accepted vector named " + argument.(string))
		}
		return deepCopy(object)
	case "$index":
		return json.Number(strconv.FormatInt(index+number(argument), 10))
	case "$key":
		return textOf("kpk1.", fillerKey(count(argument)))
	case "$sig":
		return textOf("ksig1.", fillerSignature(count(argument)))
	case "$address":
		return addressFromHash(schemaNetwork, fillerOf("address", count(argument), 48))
	case "$backup":
		return textOf("kbk1.", fillerOf("backup key", count(argument), backupKeySize))
	case "$hash_key":
		parts := argument.([]any)
		scheme := count(parts[0])
		return textOf(fmt.Sprintf("kpk%d.", scheme), fillerOf(fmt.Sprintf("key of scheme %d,", scheme), count(parts[1]), 48))
	case "$account_of_scheme_2":
		n := count(argument)
		address, _ := addressOfPair(schemaNetwork, 0x02, fillerOf("key of scheme 2,", n, 48),
			fillerOf("backup key", n, backupKeySize))
		return address
	case "$account":
		n := count(argument)
		address, _ := accountAddress(schemaNetwork, fillerKey(n), fillerOf("backup key", n, backupKeySize))
		return address
	case "$account_of":
		parts := argument.([]any)
		address, _ := accountAddress(schemaNetwork, fillerKey(count(parts[0])),
			fillerOf("backup key", count(parts[1]), backupKeySize))
		return address
	case "$key_of_parts":
		parts := argument.([]any)
		first, second := fillerKey(count(parts[0])), fillerKey(count(parts[1]))
		return textOf("kpk1.", join(first[:mldsaPublicKeySize], second[mldsaPublicKeySize:]))
	case "$canonical":
		encoding, err := canonicalJSON(s.expand(argument, index))
		if err != nil {
			panic(err)
		}
		return string(encoding)
	case "$text":
		parts := argument.([]any)
		return strings.Repeat(parts[1].(string), int(number(parts[0])))
	case "$concat":
		var out strings.Builder
		for _, part := range argument.([]any) {
			switch piece := s.expand(part, index).(type) {
			case string:
				out.WriteString(piece)
			case json.Number:
				out.WriteString(piece.String())
			default:
				panic("a part that is neither a text nor an integer")
			}
		}
		return out.String()
	case "$list":
		parts := argument.([]any)
		out := make([]any, number(parts[0]))
		for i := range out {
			out[i] = s.expand(parts[1], int64(i))
		}
		return out
	case "$map":
		parts := argument.([]any)
		out := map[string]any{}
		for i := int64(0); i < number(parts[0]); i++ {
			out[s.expand(parts[1], i).(string)] = s.expand(parts[2], i)
		}
		return out
	}
	panic("unknown directive " + name)
}

// locate follows a path to the array or object that holds its last step.
func locate(v any, path string) (any, string) {
	steps := strings.Split(path, ".")
	for _, step := range steps[:len(steps)-1] {
		switch t := v.(type) {
		case []any:
			i, _ := strconv.Atoi(step)
			v = t[i]
		case map[string]any:
			v = t[step]
		}
	}
	return v, steps[len(steps)-1]
}

// put replaces what stands at a path, in a copy; a position one past the
// end of a list adds an item. The empty path is the value itself.
func put(v any, path string, value any) any {
	if path == "" {
		return value
	}
	steps := strings.Split(path, ".")
	return putAt(v, steps, value)
}

func putAt(v any, steps []string, value any) any {
	switch t := v.(type) {
	case []any:
		i, _ := strconv.Atoi(steps[0])
		out := append([]any{}, t...)
		if i == len(out) {
			out = append(out, nil)
		}
		if len(steps) == 1 {
			out[i] = value
		} else {
			out[i] = putAt(out[i], steps[1:], value)
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(t)+1)
		for name, inner := range t {
			out[name] = inner
		}
		if len(steps) == 1 {
			out[steps[0]] = value
		} else {
			out[steps[0]] = putAt(out[steps[0]], steps[1:], value)
		}
		return out
	}
	panic("a path that leads nowhere")
}

// drop removes the member at a path, or the item at that position of a
// list, in a copy.
func drop(v any, path string) any {
	holder, last := locate(v, path)
	var left any
	switch t := holder.(type) {
	case []any:
		i, _ := strconv.Atoi(last)
		left = append(append([]any{}, t[:i]...), t[i+1:]...)
	case map[string]any:
		members := make(map[string]any, len(t))
		for name, inner := range t {
			if name != last {
				members[name] = inner
			}
		}
		left = members
	default:
		panic("a path that leads nowhere")
	}
	if !strings.Contains(path, ".") {
		return left
	}
	return put(v, path[:strings.LastIndex(path, ".")], left)
}

func joinPath(path, step string) string {
	if path == "" {
		return step
	}
	return path + "." + step
}

type mutation struct {
	change, path string
	object       any
}

// mutationsOf lists the objects one change away from an accepted one, as
// the description of the file says.
func mutationsOf(root any, maps, free []string) []mutation {
	var out []mutation
	var walk func(node any, path string)
	walk = func(node any, path string) {
		switch t := node.(type) {
		case map[string]any:
			out = append(out, mutation{"x", path, put(root, path, "x")})
			if has(free, path) {
				return
			}
			if !has(maps, path) {
				for _, member := range sortedNames(t) {
					out = append(out, mutation{"remove", joinPath(path, member), drop(root, joinPath(path, member))})
				}
				out = append(out, mutation{"add", path, put(root, joinPath(path, "zz"), json.Number("0"))})
			}
			for _, member := range sortedNames(t) {
				walk(t[member], joinPath(path, member))
			}
		case []any:
			out = append(out, mutation{"x", path, put(root, path, "x")})
			if has(free, path) {
				return
			}
			for i, item := range t {
				walk(item, joinPath(path, strconv.Itoa(i)))
			}
		case bool:
			out = append(out, mutation{"1", path, put(root, path, json.Number("1"))})
		case json.Number:
			out = append(out, mutation{"digits", path, put(root, path, t.String())})
			out = append(out, mutation{"true", path, put(root, path, true)})
		case string:
			out = append(out, mutation{"0", path, put(root, path, json.Number("0"))})
		}
	}
	walk(root, "")
	return out
}

func pinOf(encoding []byte) string {
	digest := sha3.Sum384(encoding)
	return hex.EncodeToString(digest[:8])
}

type schemaVector struct {
	Name      string          `json:"name"`
	Schema    string          `json:"schema"`
	From      string          `json:"from"`
	Remove    []string        `json:"remove"`
	Set       json.RawMessage `json:"set"`
	Object    json.RawMessage `json:"object"`
	Text      json.RawMessage `json:"text"`
	Rule      string          `json:"rule"`
	Why       string          `json:"why"`
	Bytes     int             `json:"bytes"`
	Pin       string          `json:"pin"`
	Prefix    string          `json:"prefix"`
	Signed    string          `json:"signed"`
	Context   string          `json:"context"`
	ID        string          `json:"id"`
	Leaf      string          `json:"witness_leaf"`
	Hash      string          `json:"hash"`
	Proposal  string          `json:"proposal_id"`
	Attested  string          `json:"attestation_id"`
	Breaks    string          `json:"breaks"`
	StateRoot string          `json:"state_root"`
	Accounts  json.RawMessage `json:"accounts"`
	TrieRoot  string          `json:"accounts_root"`
	Hashed    string          `json:"hashed"`
	BlockHash string          `json:"block_hash"`
	Mutations *struct {
		Optional []string `json:"optional"`
		Maps     []string `json:"maps"`
		Free     []string `json:"free"`
	} `json:"mutations"`
}

// ------------------------------------------- the four bytes of a frame

// announcedBy reads the four bytes that precede a frame: how many bytes
// of canonical JSON follow, and the rule that refuses them when that is
// more than a frame holds. The four bytes are a number without a sign,
// most significant byte first, and are not counted in the bound.
func announcedBy(four []byte) (uint64, string) {
	var n uint64
	for _, b := range four {
		n = n<<8 | uint64(b)
	}
	if n > maxFrameBytes {
		return n, "too_long"
	}
	return n, ""
}

// ------------------------------------- a request for blocks, its answer

// A blocks frame that holds no block: {"blocks":[],"kind":"blocks"}.
const emptyBlocksFrame = 29

// answerTo gives the levels of the blocks a node sends in answer to a
// get_blocks from first to last, when it holds the final blocks whose
// sizes held gives. The run it holds from first is found before any size
// is added up, and the sizes are then counted from the bound downward.
func answerTo(held map[int64]int, first, last int64) []int64 {
	run := []int64{}
	for level := first; ; level++ {
		if _, ok := held[level]; !ok {
			break
		}
		run = append(run, level)
		if level == last { // no level above the last one asked for, and no level after the highest there is
			break
		}
	}
	left := maxFrameBytes - emptyBlocksFrame
	for n, level := range run {
		left -= held[level]
		if n > 0 {
			left-- // the comma before every block but the first
		}
		if left < 0 {
			return run[:n]
		}
	}
	return run
}

// answerRule gives the rule that refuses a blocks frame whose blocks are
// of these levels as the answer to a get_blocks from first to last, or
// the empty string. The end is looked at before the start, and the order
// of the levels last.
func answerRule(first, last int64, levels []int64) string {
	if len(levels) == 0 {
		return ""
	}
	for _, level := range levels {
		if level > last {
			return "inconsistent"
		}
	}
	if levels[0] != first {
		return "inconsistent"
	}
	// A level is never negative: one more than the highest level there is wraps
	// around to a negative number, which is the level of no block.
	for n := 1; n < len(levels); n++ {
		if levels[n] != levels[n-1]+1 {
			return "inconsistent"
		}
	}
	return ""
}

// checkSchemas runs the vectors of the schemas with the tables above.
// operated is a vector of one of the families of operations: the tables
// before a block, its operations, and what they did and left.
type operated struct {
	Why        string          `json:"why"`
	Before     json.RawMessage `json:"before"`
	Operations json.RawMessage `json:"operations"`
	Then       json.RawMessage `json:"then"`
}

func checkSchemas(path string) {
	raw, err := os.ReadFile(path)
	if err != nil {
		panic(err)
	}
	var file struct {
		NetworkID     string         `json:"network_id"`
		Limits        map[string]int `json:"limits"`
		Accepted      []schemaVector `json:"accepted"`
		Refused       []schemaVector `json:"refused"`
		AcceptedTexts []schemaVector `json:"accepted_texts"`
		RefusedTexts  []schemaVector `json:"refused_texts"`
		Prefixes      []struct {
			Prefix    string  `json:"prefix"`
			Announces *uint64 `json:"announces"`
			Rule      string  `json:"rule"`
			Why       string  `json:"why"`
		} `json:"prefixes"`
		Answers []struct {
			Held   [][2]int64 `json:"held"`
			From   int64      `json:"from"`
			To     int64      `json:"to"`
			Levels []int64    `json:"levels"`
			Why    string     `json:"why"`
		} `json:"answers"`
		Replies []struct {
			From   int64   `json:"from"`
			To     int64   `json:"to"`
			Levels []int64 `json:"levels"`
			Rule   string  `json:"rule"`
			Why    string  `json:"why"`
		} `json:"replies"`
		BlockRules map[string]string `json:"block_rules"`
		Charges    []struct {
			Why          string          `json:"why"`
			State        json.RawMessage `json:"state"`
			Proposer     string          `json:"proposer"`
			Transactions json.RawMessage `json:"transactions"`
			Rule         string          `json:"rule"`
			At           *int            `json:"at"`
			Then         json.RawMessage `json:"then"`
		} `json:"charges"`
		Decisions []struct {
			Why      string          `json:"why"`
			Before   json.RawMessage `json:"before"`
			Protocol json.RawMessage `json:"protocol"`
			Treasury json.RawMessage `json:"treasury"`
			Then     json.RawMessage `json:"then"`
		} `json:"decisions"`
		GuardianRules map[string]string `json:"guardian_rules"`
		Payments      []struct {
			Why        string          `json:"why"`
			Before     json.RawMessage `json:"before"`
			Operations json.RawMessage `json:"operations"`
			Then       json.RawMessage `json:"then"`
		} `json:"payments"`
		Rewards []struct {
			Why      string          `json:"why"`
			Before   json.RawMessage `json:"before"`
			Proposer string          `json:"proposer"`
			Then     json.RawMessage `json:"then"`
		} `json:"rewards"`
		Tallies []struct {
			Why      string          `json:"why"`
			Track    string          `json:"track"`
			Snapshot json.RawMessage `json:"consensus_set"`
			Ballots  json.RawMessage `json:"ballots"`
			Then     json.RawMessage `json:"then"`
		} `json:"tallies"`
		SlashRules     map[string]string `json:"slash_rules"`
		DepartureRules map[string]string `json:"departure_rules"`
		Slashes        []struct {
			Why        string          `json:"why"`
			Before     json.RawMessage `json:"before"`
			Operations json.RawMessage `json:"operations"`
			Then       json.RawMessage `json:"then"`
		} `json:"slashes"`
		Matures []struct {
			Why    string          `json:"why"`
			Before json.RawMessage `json:"before"`
			Then   json.RawMessage `json:"then"`
		} `json:"matures"`
		KeyRules          map[string]string `json:"key_rules"`
		FirstTransactions []struct {
			Why          string          `json:"why"`
			Before       json.RawMessage `json:"before"`
			Transactions json.RawMessage `json:"transactions"`
			Rule         string          `json:"rule"`
			At           *int            `json:"at"`
			Then         json.RawMessage `json:"then"`
		} `json:"first_transactions"`
		DelegatingRules map[string]string `json:"delegating_rules"`
		Delegations     []operated        `json:"delegations"`
		ProposingRules  map[string]string `json:"proposing_rules"`
		Proposals       []operated        `json:"proposals"`
		AttestingRules  map[string]string `json:"attesting_rules"`
		Attestations    []operated        `json:"attestations"`
		ContractRules   map[string]string `json:"contract_rules"`
		Contracts       []struct {
			Why          string          `json:"why"`
			Before       json.RawMessage `json:"before"`
			Transactions json.RawMessage `json:"transactions"`
			Language     json.RawMessage `json:"language"`
			Then         json.RawMessage `json:"then"`
		} `json:"contracts"`
		RotatingRules map[string]string `json:"rotating_rules"`
		Rotations     []struct {
			Why          string          `json:"why"`
			Before       json.RawMessage `json:"before"`
			Transactions json.RawMessage `json:"transactions"`
			Then         json.RawMessage `json:"then"`
		} `json:"rotations"`
		CadenceRules map[string]string `json:"cadence_rules"`
		PassageRules map[string]string `json:"passage_rules"`
		Passages     []struct {
			Why    string          `json:"why"`
			From   string          `json:"from"`
			Cycles int             `json:"cycles"`
			Asks   json.RawMessage `json:"asks"`
			Line   *string         `json:"line"`
			Rule   *string         `json:"rule"`
		} `json:"passages"`
		Cadences []struct {
			Why       string          `json:"why"`
			Constants json.RawMessage `json:"constants"`
			Genesis   string          `json:"genesis"`
			Parent    json.RawMessage `json:"parent"`
			Header    json.RawMessage `json:"header"`
			Rule      string          `json:"rule"`
		} `json:"cadences"`
		Clocks []struct {
			Why       string          `json:"why"`
			Header    json.RawMessage `json:"header"`
			Clock     *int64          `json:"clock"`
			Constants json.RawMessage `json:"constants"`
			Ahead     *bool           `json:"ahead"`
			Behind    *bool           `json:"behind"`
		} `json:"clocks"`
		WholeBlockRules map[string]string `json:"whole_block_rules"`
		Transitions     []struct {
			Why      string          `json:"why"`
			Name     string          `json:"name"`
			From     string          `json:"from"`
			Block    json.RawMessage `json:"block"`
			Language json.RawMessage `json:"language"`
			Rule     string          `json:"rule"`
			At       *int            `json:"at"`
			Then     *struct {
				Failed    json.RawMessage `json:"failed"`
				Remove    []string        `json:"remove"`
				Set       json.RawMessage `json:"set"`
				StateRoot string          `json:"state_root"`
				Bytes     int             `json:"bytes"`
				Pin       string          `json:"pin"`
			} `json:"then"`
		} `json:"transitions"`
		Departures []struct {
			Why   string          `json:"why"`
			Name  string          `json:"name"`
			From  string          `json:"from"`
			Block json.RawMessage `json:"block"`
			Then  struct {
				Remove []string        `json:"remove"`
				Set    json.RawMessage `json:"set"`
				Bytes  int             `json:"bytes"`
				Pin    string          `json:"pin"`
			} `json:"then"`
		} `json:"departures"`
		RescueRules     map[string]string `json:"rescue_rules"`
		RegimeRules     map[string]string `json:"regime_rules"`
		EmergencyBlocks []struct {
			Why   string          `json:"why"`
			Name  string          `json:"name"`
			From  string          `json:"from"`
			Block json.RawMessage `json:"block"`
			Rule  string          `json:"rule"`
			At    *int            `json:"at"`
			Then  *struct {
				Failed    json.RawMessage `json:"failed"`
				Remove    []string        `json:"remove"`
				Set       json.RawMessage `json:"set"`
				StateRoot string          `json:"state_root"`
				Bytes     int             `json:"bytes"`
				Pin       string          `json:"pin"`
			} `json:"then"`
		} `json:"emergency_blocks"`
		RegimeCadences []struct {
			Why       string          `json:"why"`
			Regime    string          `json:"regime"`
			Constants json.RawMessage `json:"constants"`
			Parent    int64           `json:"parent"`
			Timestamp int64           `json:"timestamp"`
			Rule      string          `json:"rule"`
		} `json:"regime_cadences"`
		Exchanges []struct {
			Why      string          `json:"why"`
			Steps    json.RawMessage `json:"steps"`
			Verdicts []string        `json:"verdicts"`
		} `json:"exchanges"`
		Served []struct {
			Why      string     `json:"why"`
			Held     [][2]int64 `json:"held"`
			Requests [][2]int64 `json:"requests"`
			Answers  [][]int64  `json:"answers"`
		} `json:"served"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		panic(err)
	}
	schemaNetwork = unhex(file.NetworkID)
	limits := map[string]int{
		"json_nesting": maxJSONNesting, "transaction_nesting": maxTransactionNesting, "frame_bytes": maxFrameBytes,
		"transaction_bytes": maxTransactionBytes, "block_bytes": maxBlockBytes,
		"certificate_signatures": maxCertificateSignatures, "code_bytes": maxCodeBytes, "value_bytes": maxValueBytes,
		"contract_fields": maxContractFields, "claim_bytes": maxClaimBytes, "recipients": maxRecipients,
		"validators": maxValidators, "guardians": maxGuardians, "pending_slashes_per_validator": maxPending,
		"batch_transactions": maxBatchTransactions, "payload_bytes": maxPayloadBytes, "evm_stack": maxEvmStack,
		"evm_bytes": maxEvmBytes, "evm_storage": maxEvmStorage, "verifier_key_points": maxVerifierKeyPoints,
	}
	check("the limits of the file are the limits of this program", fmt.Sprint(limits) == fmt.Sprint(file.Limits))

	vectors := schemaVectors{objects: map[string]any{}}
	kept := map[string]string{} // the schema of each accepted vector
	derived, states := 0, 0
	shown := map[string]bool{} // the sentences of chapter 2 that a refused vector breaks, alone
	outside := 0               // the objects of chapter 3, each with its hash or its identifier
	shownOutside := map[string]bool{}
	for _, v := range file.Accepted {
		object := vectors.expand(mustParse(v.Object), 0)
		encoding, err := canonicalJSON(object)
		check("accepted "+v.Name+": the object", err == nil && len(encoding) == v.Bytes && pinOf(encoding) == v.Pin)
		verdict, breaks := judge(v.Schema, object)
		check("accepted "+v.Name, verdict == "" && len(breaks) == 0)
		// A frame travels after four bytes that give the length of its canonical JSON, and nothing else does.
		four := hex.EncodeToString(binary.BigEndian.AppendUint32(nil, uint32(len(encoding))))
		check("accepted "+v.Name+": the four bytes", (v.Schema == "frame" && v.Prefix == four) || (v.Schema != "frame" && v.Prefix == ""))
		vectors.objects[v.Name], kept[v.Name] = object, v.Schema
		o := object.(map[string]any)
		switch v.Schema {
		case "transaction":
			check(v.Name+": identifier", same(transactionID(o), v.ID))
			check(v.Name+": witness leaf", same(witnessLeafOf(o), v.Leaf))
			check(v.Name+": what is signed", v.Signed == "" || string(without(o, witnessFields...)) == v.Signed)
			params, _ := o["params"].(map[string]any)
			if o["kind"] == "governance_propose" {
				id, _ := canonicalJSON(map[string]any{"submitter": o["sender"], "payload": params["payload"], "salt": params["salt"]})
				check(v.Name+": proposal identifier", same(h("kern.gov.id", schemaNetwork, id), v.Proposal))
			}
			if o["kind"] == "attest" {
				id, _ := canonicalJSON(map[string]any{"issuer": o["sender"], "schema_id": params["schema_id"],
					"subject": params["subject"], "claim": params["claim"], "attest_nonce": o["nonce"]})
				check(v.Name+": attestation identifier", same(h("kern.attestation.id", schemaNetwork, id), v.Attested))
			}
		case "header":
			check(v.Name+": hash", blockHash(o) == v.Hash)
			check(v.Name+": what is signed", string(without(o, "signature")) == v.Signed)
		case "vote", "propose message":
			check(v.Name+": what is signed", string(without(o, "signature")) == v.Signed)
			check(v.Name+": context", "kern."+o["kind"].(string) == v.Context && has(purposes, v.Context))
		case "state":
			check(v.Name+": state root", same(h("kern.state", schemaNetwork, hashedState(schemaNetwork, o)), v.StateRoot))
			check(v.Name+": root of the accounts", same(accountsRoot(schemaNetwork, o), v.TrieRoot))
			if v.Accounts != nil {
				mine, _ := canonicalJSON(accountsOf(schemaNetwork, o))
				theirs, _ := canonicalJSON(mustParse(v.Accounts))
				check(v.Name+": accounts", bytes.Equal(mine, theirs))
				for address, account := range accountsOf(schemaNetwork, o) {
					check(v.Name+": the account of "+address, anAccount(account) == "")
				}
				states++
			}
		case "genesis":
			hashed, hash := firstHeader(o)
			check(v.Name+": the ten fields of the block of level 0", string(hashed) == v.Hashed)
			check(v.Name+": the hash of the block of level 0", hash == v.BlockHash)
		case "rollup batch":
			// The hash is taken on the batch without its signature, which is also what the sequencer signs.
			check(v.Name+": hash", same(h("kern.batch", schemaNetwork, without(o, "signature")), v.Hash))
			check(v.Name+": what is signed", v.Signed == "" || string(without(o, "signature")) == v.Signed)
			check(v.Name+": context", v.Context == "" || v.Context == "kern.batch" && has(purposes, v.Context))
			outside++
		case "inclusion request":
			check(v.Name+": hash", same(h("kern.mailbox", schemaNetwork, encoding), v.Hash))
			outside++
		case "Mini-EVM state":
			check(v.Name+": hash", same(h("kern.evm", schemaNetwork, encoding), v.Hash))
			outside++
		case "verifier key":
			check(v.Name+": identifier", same(h("kern.zk_claims.vk", schemaNetwork, encoding), v.ID))
			outside++
		}
		if v.Mutations == nil {
			continue
		}
		for _, m := range mutationsOf(object, v.Mutations.Maps, v.Mutations.Free) {
			answer, _ := judge(v.Schema, m.object)
			refused := answer != ""
			expected := !(m.change == "remove" && has(v.Mutations.Optional, m.path))
			check(fmt.Sprintf("%s: %s at %q", v.Name, m.change, m.path), refused == expected)
			derived++
		}
	}
	for _, v := range file.Refused {
		var object any
		name := v.Schema
		if v.From != "" {
			name = kept[v.From]
			object = vectors.objects[v.From]
			for _, path := range v.Remove {
				object = drop(object, path)
			}
			if v.Set != nil {
				values := mustParse(v.Set).(map[string]any)
				for _, path := range sortedNames(values) {
					object = put(object, path, vectors.expand(values[path], 0))
				}
			}
		} else {
			object = vectors.expand(mustParse(v.Object), 0)
		}
		encoding, err := canonicalJSON(object)
		check("refused, "+v.Why+": the object", err == nil && len(encoding) == v.Bytes && pinOf(encoding) == v.Pin)
		verdict, breaks := judge(name, object)
		check("refused, "+v.Why+": "+verdict+", expected "+v.Rule, verdict == v.Rule)
		// A refused state names the one sentence it breaks; this program finds that sentence broken, and no other.
		ofChapter2 := name == "state" || name == "account" || name == "genesis"
		ofChapter3 := name == "inclusion request" || name == "Mini-EVM state"
		check("refused, "+v.Why+": the sentence it breaks", (v.Breaks != "") == ((ofChapter2 || ofChapter3) && v.Rule == "inconsistent"))
		if v.Breaks != "" {
			check("refused, "+v.Why+": breaks "+fmt.Sprint(breaks), len(breaks) == 1 && breaks[0] == v.Breaks)
			if ofChapter3 {
				shownOutside[v.Breaks] = true
			} else {
				shown[v.Breaks] = true
			}
		}
	}
	for _, text := range outsideSentences {
		check("a refused vector breaks the sentence: "+text, shownOutside[text])
	}
	check("the sentences of chapter 3 that a vector breaks are those this program checks", len(shownOutside) == len(outsideSentences))
	for _, text := range sentences {
		check("a refused vector breaks the sentence: "+text, shown[text])
	}
	check("the sentences of chapter 2 that a vector breaks are those this program checks", len(shown) == len(sentences) && states == 1)
	for _, v := range file.AcceptedTexts {
		text := []byte(vectors.expand(mustParse(v.Text), 0).(string))
		check("text, "+v.Why+": the text", len(text) == v.Bytes && pinOf(text) == v.Pin)
		check("text, "+v.Why, receive(v.Schema, text) == "")
		prefix := binary.BigEndian.AppendUint32(nil, uint32(len(text)))
		check("text, "+v.Why+": prefix", v.Prefix == "" || hex.EncodeToString(prefix) == v.Prefix)
	}
	for _, v := range file.RefusedTexts {
		text := []byte(vectors.expand(mustParse(v.Text), 0).(string))
		check("text, "+v.Why+": the text", len(text) == v.Bytes && pinOf(text) == v.Pin)
		check("text, "+v.Why+": "+receive(v.Schema, text)+", expected "+v.Rule, receive(v.Schema, text) == v.Rule)
	}
	for _, v := range file.Prefixes {
		four := unhex(v.Prefix)
		n, rule := announcedBy(four)
		check("four bytes "+v.Prefix+": four of them", len(four) == 4)
		check("four bytes "+v.Prefix+": "+rule+", expected "+v.Rule, rule == v.Rule)
		check("four bytes "+v.Prefix+": what they announce", (v.Announces == nil) == (rule != "") && (v.Announces == nil || *v.Announces == n))
	}
	for _, v := range file.Answers {
		held := map[int64]int{}
		for _, block := range v.Held {
			held[block[0]] = int(block[1])
		}
		levels := answerTo(held, v.From, v.To)
		check("answer, "+v.Why+": "+fmt.Sprint(levels), fmt.Sprint(levels) == fmt.Sprint(v.Levels))
		check("answer, "+v.Why+": an answer to its request", answerRule(v.From, v.To, levels) == "")
	}
	for _, v := range file.Replies {
		rule := answerRule(v.From, v.To, v.Levels)
		check("reply, "+v.Why+": "+rule+", expected "+v.Rule, rule == v.Rule)
	}
	blockRules := []string{"block_too_large", "fee_under_floor", "wrong_chain", "wrong_nonce", "unpaid_fee", "sent_by_treasury"}
	check("the rules of a block are those of this program", fmt.Sprint(sortedNames(asAny(file.BlockRules))) == fmt.Sprint(sortedCopy(blockRules)))
	for _, v := range file.Charges {
		state := mustParse(v.State).(map[string]any)
		transactions := vectors.expand(mustParse(v.Transactions), 0).([]any)
		for _, tx := range transactions {
			check("block, "+v.Why+": a transfer", aTransaction(tx) == "" && tx.(map[string]any)["kind"] == "transfer")
		}
		then, rule, at := chargeBlock(state, v.Proposer, transactions)
		check("block, "+v.Why+": "+rule+", expected "+v.Rule, rule == v.Rule && (rule == "" || has(blockRules, rule)))
		if rule != "" {
			check("block, "+v.Why+": the transaction that breaks the rule", (v.At == nil && at == -1) || (v.At != nil && *v.At == at))
			check("block, "+v.Why+": an invalid block leaves nothing", v.Then == nil)
			continue
		}
		mine, _ := canonicalJSON(then)
		theirs, _ := canonicalJSON(mustParse(v.Then))
		check("block, "+v.Why+": what it leaves", bytes.Equal(mine, theirs))
	}
	for _, v := range file.Decisions {
		then := decideAll(mustParse(v.Before).(map[string]any), mustParse(v.Protocol).([]any), mustParse(v.Treasury).([]any))
		mine, _ := canonicalJSON(then)
		theirs, _ := canonicalJSON(mustParse(v.Then))
		check("decision, "+v.Why, bytes.Equal(mine, theirs))
		check("decision, "+v.Why+": parameters a state can hold", theParameters(then["parameters"]) == "")
	}
	check("the rules of a guardian are those of this program", fmt.Sprint(sortedNames(asAny(file.GuardianRules))) == fmt.Sprint(sortedCopy(guardianRules)))
	for _, v := range file.Payments {
		then := guardBlock(mustParse(v.Before).(map[string]any), mustParse(v.Operations).([]any))
		mine, _ := canonicalJSON(then)
		theirs, _ := canonicalJSON(mustParse(v.Then))
		check("payment, "+v.Why, bytes.Equal(mine, theirs))
	}
	for _, v := range file.Rewards {
		mine, _ := canonicalJSON(rewardOf(mustParse(v.Before).(map[string]any), v.Proposer))
		theirs, _ := canonicalJSON(mustParse(v.Then))
		check("reward, "+v.Why, bytes.Equal(mine, theirs))
	}
	for _, v := range file.Tallies {
		mine, _ := canonicalJSON(tallyOf(mustParse(v.Snapshot).([]any), mustParse(v.Ballots).(map[string]any), v.Track))
		theirs, _ := canonicalJSON(mustParse(v.Then))
		check("vote, "+v.Why, bytes.Equal(mine, theirs) && has(tracks, v.Track))
	}
	check("the rule of a report across a departure",
		fmt.Sprint(sortedNames(asAny(file.DepartureRules))) == "["+departureRule+"]")
	check("the rules of a slash are those of this program", fmt.Sprint(sortedNames(asAny(file.SlashRules))) == fmt.Sprint(sortedCopy(slashRules)))
	for _, v := range file.Slashes {
		mine, _ := canonicalJSON(slashBlock(mustParse(v.Before).(map[string]any), mustParse(v.Operations).([]any)))
		theirs, _ := canonicalJSON(mustParse(v.Then))
		check("slash, "+v.Why, bytes.Equal(mine, theirs))
	}
	for _, v := range file.Matures {
		mine, _ := canonicalJSON(matureBlock(mustParse(v.Before).(map[string]any)))
		theirs, _ := canonicalJSON(mustParse(v.Then))
		check("what matures, "+v.Why, bytes.Equal(mine, theirs))
	}
	named := func(rules map[string]string, mine []string) bool {
		return fmt.Sprint(sortedNames(asAny(rules))) == fmt.Sprint(sortedCopy(mine))
	}
	check("the rules of the key of a first transaction are those of this program", named(file.KeyRules, keyRules))
	for _, v := range file.FirstTransactions {
		before := vectors.expand(mustParse(v.Before), 0).(map[string]any)
		transactions := vectors.expand(mustParse(v.Transactions), 0).([]any)
		for _, tx := range transactions {
			form, _ := judge("transaction", tx)
			check("first transaction, "+v.Why+": a transaction", form == "")
		}
		keys, rule, at := keysBlock(before, transactions)
		check("first transaction, "+v.Why+": "+rule+", expected "+v.Rule, rule == v.Rule && (rule == "" || has(keyRules, rule)))
		if rule != "" {
			check("first transaction, "+v.Why+": the transaction that breaks the rule", v.At != nil && *v.At == at && len(v.Then) == 0)
			continue
		}
		mine, _ := canonicalJSON(keys)
		theirs, _ := canonicalJSON(mapAt(vectors.expand(mustParse(v.Then), 0).(map[string]any), "keys"))
		check("first transaction, "+v.Why+": the registry it leaves", bytes.Equal(mine, theirs) && v.At == nil)
	}
	families := []struct {
		what    string
		rules   map[string]string
		mine    []string
		tables  []string
		vectors []operated
	}{
		{"delegation", file.DelegatingRules, delegatingRules,
			[]string{"balances", "validators", "delegations"}, file.Delegations},
		{"proposal or vote", file.ProposingRules, proposingRules, []string{"balances", "validators", "governance"}, file.Proposals},
		{"attestation", file.AttestingRules, attestingRules, []string{"balances", "attestations"}, file.Attestations},
	}
	for _, family := range families {
		check("the rules of a "+family.what+" are those of this program", named(family.rules, family.mine))
		for _, v := range family.vectors {
			result := operateBlock(mustParse(v.Before).(map[string]any), mustParse(v.Operations).([]any), family.tables, nil)
			if family.what == "proposal or vote" {
				delete(result, "validators") // read, and never written
			}
			mine, _ := canonicalJSON(result)
			theirs, _ := canonicalJSON(mustParse(v.Then))
			check(family.what+", "+v.Why, bytes.Equal(mine, theirs))
		}
	}
	check("the rules of a contract are those of this program", named(file.ContractRules, contractRules))
	for _, v := range file.Contracts {
		transactions := vectors.expand(mustParse(v.Transactions), 0).([]any)
		for _, tx := range transactions {
			form, _ := judge("transaction", tx)
			check("contract, "+v.Why+": a transaction", form == "")
		}
		language := speaking(mustParse(v.Language).(map[string]any))
		mine, _ := canonicalJSON(operateBlock(mustParse(v.Before).(map[string]any), transactions, []string{"balances", "contracts"}, language))
		theirs, _ := canonicalJSON(mustParse(v.Then))
		wrong := language.done()
		check("contract, "+v.Why+fmt.Sprint(wrong), bytes.Equal(mine, theirs) && len(wrong) == 0)
	}
	check("the rules of a rotation are those of this program", named(file.RotatingRules, rotatingRules))
	for _, v := range file.Rotations {
		before := vectors.expand(mustParse(v.Before), 0).(map[string]any)
		transactions := vectors.expand(mustParse(v.Transactions), 0).([]any)
		for _, tx := range transactions {
			form, _ := judge("transaction", tx)
			check("rotation, "+v.Why+": a rotate_key", form == "" && tx.(map[string]any)["kind"] == "rotate_key")
		}
		keys, did := rotationsBlock(before, transactions)
		mine, _ := canonicalJSON(map[string]any{"did": did, "keys": keys})
		theirs, _ := canonicalJSON(vectors.expand(mustParse(v.Then), 0))
		check("rotation, "+v.Why, bytes.Equal(mine, theirs))
	}
	wholeBlockRules := []string{"wrong_level", "too_many_executions", "contracts_grow_too_much", "wrong_state_root"}
	check("the rules of a whole block are those of this program", fmt.Sprint(sortedNames(asAny(file.WholeBlockRules))) == fmt.Sprint(sortedCopy(wholeBlockRules)))
	for _, v := range file.Transitions {
		state, known := vectors.objects[v.From].(map[string]any)
		check("whole block, "+v.Why+": the state it is applied to", known)
		block := vectors.expand(mustParse(v.Block), 0).(map[string]any)
		form, _ := judge("block", block)
		check("whole block, "+v.Why+": a block", form == "")
		language := speaking(map[string]any{})
		if len(v.Language) > 0 {
			language = speaking(mustParse(v.Language).(map[string]any))
		}
		after, failed, rule, at := applyBlock(state, block, language, nil)
		root := ""
		if rule == "" {
			// A header commits to the state its block leads to, by the function that state names.
			root = hex.EncodeToString(h("kern.state", schemaNetwork, hashedState(schemaNetwork, after)))
			if root != textAt(mapAt(block, "header"), "state_root") {
				rule = "wrong_state_root"
			}
		}
		check("whole block, "+v.Why+": "+rule+", expected "+v.Rule, rule == v.Rule && (rule == "" || has(wholeBlockRules, rule) || has(blockRules, rule) || has(keyRules, rule)))
		if rule != "" {
			check("whole block, "+v.Why+": the transaction that breaks the rule", (v.At == nil && at == -1) || (v.At != nil && *v.At == at))
			check("whole block, "+v.Why+": an invalid block leads to no state", v.Then == nil && v.Name == "")
			continue
		}
		expected := any(state)
		for _, path := range v.Then.Remove {
			expected = drop(expected, path)
		}
		values := mustParse(v.Then.Set).(map[string]any)
		for _, path := range sortedNames(values) {
			expected = put(expected, path, values[path])
		}
		mine, _ := canonicalJSON(after)
		theirs, _ := canonicalJSON(expected)
		check("whole block, "+v.Why+": the state it leads to", bytes.Equal(mine, theirs) && len(mine) == v.Then.Bytes && pinOf(mine) == v.Then.Pin)
		verdict, breaks := judge("state", after)
		check("whole block, "+v.Why+": a state that keeps every rule", verdict == "" && len(breaks) == 0)
		check("whole block, "+v.Why+": the root of its header", root == v.Then.StateRoot)
		mine, _ = canonicalJSON(failed)
		theirs, _ = canonicalJSON(mustParse(v.Then.Failed))
		check("whole block, "+v.Why+": the operations that failed", bytes.Equal(mine, theirs))
		wrong := language.done()
		check("whole block, "+v.Why+": what the language says of its contracts"+fmt.Sprint(wrong), len(wrong) == 0)
		if v.Name != "" {
			vectors.objects[v.Name] = after
		}
	}
	for _, v := range file.Departures {
		state, known := vectors.objects[v.From].(map[string]any)
		check("departure, "+v.Why+": the state after P", known)
		block := vectors.expand(mustParse(v.Block), 0).(map[string]any)
		check("departure, "+v.Why+": a first emergency block", aFirstBlock(block) == "")
		expected := any(state)
		for _, path := range v.Then.Remove {
			expected = drop(expected, path)
		}
		values := vectors.expand(mustParse(v.Then.Set), 0).(map[string]any)
		for _, path := range sortedNames(values) {
			expected = put(expected, path, values[path])
		}
		after := departureOf(state, block)
		mine, _ := canonicalJSON(after)
		theirs, _ := canonicalJSON(expected)
		check("departure, "+v.Why+": the state it leads to", bytes.Equal(mine, theirs) && len(mine) == v.Then.Bytes &&
			pinOf(mine) == v.Then.Pin)
		verdict, breaks := judge("state", after)
		check("departure, "+v.Why+": a state that keeps every rule", verdict == "" && len(breaks) == 0)
		if v.Name != "" {
			vectors.objects[v.Name] = after
		}
	}
	check("the rules of a rescue are those of this program", named(file.RescueRules, rescueRules))
	check("the rule of a regime", fmt.Sprint(sortedNames(asAny(file.RegimeRules))) == "[not_in_this_regime]")
	for _, v := range file.EmergencyBlocks {
		state, known := vectors.objects[v.From].(map[string]any)
		block := vectors.expand(mustParse(v.Block), 0).(map[string]any)
		check("block of an emergency, "+v.Why+": its form and its state", known && anEmergencyBlock(block) == "")
		after, failed, rule, at := applyBlock(state, block, speaking(map[string]any{}), nil)
		check("block of an emergency, "+v.Why+": "+rule+", expected "+v.Rule, rule == v.Rule && (rule == "" ||
			rule == "not_in_this_regime" || has(rescueRules, rule) || has(blockRules, rule) || has(keyRules, rule)))
		if rule != "" {
			check("block of an emergency, "+v.Why+": the transaction that breaks the rule",
				v.At != nil && *v.At == at && v.Then == nil)
			continue
		}
		expected := any(state)
		for _, path := range v.Then.Remove {
			expected = drop(expected, path)
		}
		values := vectors.expand(mustParse(v.Then.Set), 0).(map[string]any)
		for _, path := range sortedNames(values) {
			expected = put(expected, path, values[path])
		}
		mine, _ := canonicalJSON(after)
		theirs, _ := canonicalJSON(expected)
		check("block of an emergency, "+v.Why+": the state it leads to", bytes.Equal(mine, theirs) &&
			len(mine) == v.Then.Bytes && pinOf(mine) == v.Then.Pin)
		verdict, breaks := judge("state", after)
		check("block of an emergency, "+v.Why+": a state that keeps every rule", verdict == "" && len(breaks) == 0)
		root := hex.EncodeToString(h("kern.state", schemaNetwork, hashedState(schemaNetwork, after)))
		check("block of an emergency, "+v.Why+": its root",
			root == v.Then.StateRoot && root == textAt(mapAt(block, "header"), "state_root"))
		mine, _ = canonicalJSON(failed)
		theirs, _ = canonicalJSON(mustParse(v.Then.Failed))
		check("block of an emergency, "+v.Why+": the operations that failed", bytes.Equal(mine, theirs))
		if v.Name != "" {
			vectors.objects[v.Name] = after
		}
	}
	for _, v := range file.RegimeCadences {
		at := func(moment int64) map[string]any {
			return map[string]any{"timestamp": json.Number(strconv.FormatInt(moment, 10))}
		}
		rule := cadenceOf(v.Regime, mustParse(v.Constants).(map[string]any), at(v.Parent), at(v.Timestamp))
		check("moment, "+v.Why, rule == v.Rule)
	}
	cadenceRules := []string{"too_soon"}
	check("the rules of the moment of a block are those of this program", named(file.CadenceRules, cadenceRules))
	check("the rules of a passage", strings.Join(sortedCopy(passageRules), " ") ==
		strings.Join(sortedNames(asAny(file.PassageRules)), " "))
	for _, v := range file.Passages {
		state := vectors.objects[v.From].(map[string]any)
		if v.Cycles > 0 {
			state = withMember(state, "regimes", wholeCycles(v.Cycles))
		}
		line, rule := admittedPassage(state, mustParse(v.Asks).(map[string]any))
		check("a passage: "+v.Why, line == orNothing(v.Line) && rule == orNothing(v.Rule))
	}
	for _, v := range file.Cadences {
		header := vectors.expand(mustParse(v.Header), 0).(map[string]any)
		form, _ := judge("header", header)
		check("moment, "+v.Why+": a header", form == "")
		var parent, constants map[string]any
		if v.Genesis != "" {
			// The block of level 1: its parent is the block of level 0, computed from the genesis, whose
			// first state gives the constant.
			genesis, known := vectors.objects[v.Genesis].(map[string]any)
			check("moment, "+v.Why+": its genesis", known && kept[v.Genesis] == "genesis" && len(v.Parent) == 0 && len(v.Constants) == 0)
			fields, hash := firstHeader(genesis)
			parent, constants = mustParse(fields).(map[string]any), mapAt(mapAt(genesis, "state"), "constants")
			check("moment, "+v.Why+": the block of level 1 of that genesis", levelAt(header, "level") == 1 && header["parent_hash"] == hash)
		} else {
			parent = vectors.expand(mustParse(v.Parent), 0).(map[string]any)
			constants = mustParse(v.Constants).(map[string]any)
			form, _ := judge("header", parent)
			check("moment, "+v.Why+": the header of its parent", form == "" && header["parent_hash"] == blockHash(parent) &&
				levelAt(header, "level") == levelAt(parent, "level")+1)
			check("moment, "+v.Why+": the constant", len(constants) == 1 && integer(1, maxRound)(constants["min_block_seconds"]) == "")
		}
		rule := cadenceRule(constants, parent, header)
		check("moment, "+v.Why+": "+rule+", expected "+v.Rule, rule == v.Rule && (rule == "" || has(cadenceRules, rule)))
	}
	for _, v := range file.Clocks {
		header := vectors.expand(mustParse(v.Header), 0).(map[string]any)
		form, _ := judge("header", header)
		check("clock, "+v.Why, form == "" && v.Clock != nil && v.Ahead != nil && *v.Clock >= 0 && aheadOf(header, *v.Clock) == *v.Ahead)
		constants, _ := mustParse(v.Constants).(map[string]any)
		known := len(constants) == 1 && integer(1, maxRound)(constants["behind_seconds"]) == ""
		check("clock, "+v.Why+": the constant", known)
		check("clock, "+v.Why+": behind",
			known && v.Behind != nil && v.Clock != nil && behindOf(constants, header, *v.Clock) == *v.Behind)
	}
	for _, v := range file.Exchanges {
		verdicts := exchangeOn(mustParse(v.Steps).([]any))
		check("exchange, "+v.Why+": "+fmt.Sprint(verdicts), fmt.Sprint(verdicts) == fmt.Sprint(v.Verdicts))
	}
	for _, v := range file.Served {
		held := map[int64]int{}
		for _, block := range v.Held {
			held[block[0]] = int(block[1])
		}
		// One answer for each request, in the order in which the requests came.
		answers := make([][]int64, len(v.Requests))
		for i, request := range v.Requests {
			answers[i] = answerTo(held, request[0], request[1])
		}
		check("served, "+v.Why+": "+fmt.Sprint(answers), fmt.Sprint(answers) == fmt.Sprint(v.Answers))
	}
	if failures == 0 {
		fmt.Printf("schemas: %d objects accepted, %d refused, %d texts, %d objects one change away, %d prefixes, %d answers and %d replies, as the Python reference\n",
			len(file.Accepted), len(file.Refused), len(file.AcceptedTexts)+len(file.RefusedTexts), derived,
			len(file.Prefixes), len(file.Answers), len(file.Replies))
		fmt.Printf("what is kept: %d sentences each broken alone, %d blocks charged, %d decisions, %d blocks of guardians, %d blocks with their parents, %d blocks on a clock, %d exchanges, %d connections served and %d passages asked of the table, as the Python reference\n",
			len(sentences), len(file.Charges), len(file.Decisions), len(file.Payments), len(file.Cadences), len(file.Clocks),
			len(file.Exchanges), len(file.Served), len(file.Passages))
		fmt.Printf("the arithmetic of a block: %d rewards, %d votes, %d blocks of reports, %d of what matures, %d whole blocks, %d first emergency blocks and %d of those that follow, as the Python reference\n",
			len(file.Rewards), len(file.Tallies), len(file.Slashes), len(file.Matures), len(file.Transitions), len(file.Departures),
			len(file.EmergencyBlocks))
		fmt.Printf("what each kind of transaction does: %d blocks of first transactions, %d of rotations, %d of delegations, %d of proposals and votes, %d of attestations and %d of contracts, as the Python reference\n",
			len(file.FirstTransactions), len(file.Rotations), len(file.Delegations), len(file.Proposals), len(file.Attestations),
			len(file.Contracts))
		fmt.Printf("what is hashed outside blocks: %d objects with their hash or their identifier, %d sentences each broken alone, as the Python reference\n",
			outside, len(outsideSentences))
	}
}

func asAny(m map[string]string) map[string]any {
	out := make(map[string]any, len(m))
	for name, value := range m {
		out[name] = value
	}
	return out
}

func sortedCopy(names []string) []string {
	out := append([]string{}, names...)
	sort.Strings(out)
	return out
}

// ---------------------------------------------------------------- the vectors with real signatures

// signRequests signs what tests/signed_vectors.py asks of this program for the
// half of signed.json that it signs: one request a line on the standard input,
// the seed of the key, the network the key is derived for, the network of the
// context, the purpose and the message, each but the purpose in hexadecimal;
// one signature a line on the standard output, in hexadecimal. ML-DSA in its
// deterministic mode and ECDSA with the nonce of RFC 6979: the same request
// gives the same signature, which is what lets this program rebuild that half.
func signRequests() {
	in := bufio.NewScanner(os.Stdin)
	in.Buffer(make([]byte, 1<<20), 1<<26)
	out := bufio.NewWriter(os.Stdout)
	for in.Scan() {
		fields := strings.Fields(in.Text())
		if len(fields) != 5 {
			panic("a request is five fields: seed, network of the key, network of the context, purpose, message")
		}
		seed, keyNetwork, contextNetwork, message := unhex(fields[0]), unhex(fields[1]), unhex(fields[2]),
			unhex(fields[4])
		signature := compositeSign(seed, keyNetwork, message, signingContext(fields[3], contextNetwork))
		fmt.Fprintln(out, hex.EncodeToString(signature))
		if err := out.Flush(); err != nil {
			panic(err)
		}
	}
	if err := in.Err(); err != nil {
		panic(err)
	}
}

// objectRules are the rules of section 9.31 that an object of an emergency
// can break in a block: the last one in a block of an emergency alone.
var objectRules = []string{"outside_the_validators", "not_this_crisis", "after_the_exit", "silenced", "wrong_sequence",
	"no_backup_key", "backup_key_spent", "declared_already", "wrong_backup_signature", "in_emergency",
	"withdrawals_full", "withdrawn_already", "known_backup_key", "wrong_withdrawal_signature", "not_its_backup_key",
	"silenced_already", "known_emergency_key", "evidence_too_old", "not_in_the_exit"}

// signedFamilies are the lists of signed.json that hold vectors, in the
// order the file gives them.
var signedFamilies = []string{"blocks", "headers", "proposals", "votes", "certificates", "final_blocks", "state_before",
	"kept", "draws", "quorums", "backup_keys", "batches"}

// valueAt is what stands at a path of a file: names and positions,
// separated by dots.
func valueAt(v any, path string) any {
	for _, step := range strings.Split(path, ".") {
		switch t := v.(type) {
		case []any:
			i, err := strconv.Atoi(step)
			if err != nil || i < 0 || i >= len(t) {
				return nil
			}
			v = t[i]
		case map[string]any:
			v = t[step]
		default:
			return nil
		}
	}
	return v
}

// withItsTexts is a value of signed.json with its long texts in their
// places: the file holds a long text that it repeats, a key or a signature,
// once, in the list `texts`, and names it by `@` and its place there. A place
// the list does not have is a mistake of the file.
func withItsTexts(v any, texts []any) any {
	switch t := v.(type) {
	case map[string]any:
		whole := map[string]any{}
		for name, item := range t {
			whole[name] = withItsTexts(item, texts)
		}
		return whole
	case []any:
		whole := make([]any, len(t))
		for i, item := range t {
			whole[i] = withItsTexts(item, texts)
		}
		return whole
	case string:
		if strings.HasPrefix(t, "@") {
			place, err := strconv.Atoi(t[1:])
			if err != nil || place < 0 || place >= len(texts) {
				panic("a text that the file does not hold: " + t)
			}
			return texts[place]
		}
	}
	return v
}

// checkSigned reads signed.json and computes every verdict again with the
// tables of this program, every signature verified with the key of its
// level, then checks every signature of the file against its record.
func checkSigned(path string) {
	raw, err := os.ReadFile(path)
	if err != nil {
		panic(err)
	}
	short := mustParse(raw).(map[string]any)
	file := withItsTexts(short, listAt(short, "texts")).(map[string]any)
	schemaNetwork = unhex(textAt(file, "network_id"))
	other := unhex(textAt(file, "other_network_id"))
	check("signed: another network", len(other) == 32 && !bytes.Equal(other, schemaNetwork))
	states, floor := mapAt(file, "states"), mapAt(file, "fee_floor")
	for _, name := range sortedNames(states) {
		state, parameters := states[name].(map[string]any), mapAt(states[name].(map[string]any), "parameters")
		verdict, breaks := judge("state", state)
		check("signed, state "+name+": a state that keeps every rule", verdict == "" && len(breaks) == 0)
		check("signed, state "+name+": the fee floor of the file, on", parameters["fee_floor_enabled"] == true &&
			number(parameters["fee_floor_base"]) == number(floor["fee_floor_base"]) &&
			number(parameters["fee_floor_per_byte"]) == number(floor["fee_floor_per_byte"]))
	}
	stateOf := func(name string) map[string]any {
		state, known := states[name].(map[string]any)
		if !known {
			panic("a state the file does not hold: " + name)
		}
		return state
	}
	expected := func(v map[string]any) string { rule, _ := v["rule"].(string); return rule }
	// A vector of level 1 names the genesis of its state: its parent is the block of level 0 of that genesis.
	parentOf := func(why string, v map[string]any) map[string]any {
		parent := mapAt(v, "parent")
		if hasMember(v, "genesis_timestamp") {
			state := stateOf(textAt(v, "state"))
			fields, _ := firstHeader(map[string]any{"network_id": textAt(file, "network_id"),
				"timestamp": v["genesis_timestamp"], "state": state})
			mine, _ := canonicalJSON(parent)
			check(why+": its parent, the block of level 0 of the genesis of its state", levelAt(state, "level") == 0 &&
				bytes.Equal(mine, fields))
		} else {
			form, _ := judge("header", parent)
			check(why+": the header of its parent", form == "")
		}
		return parent
	}
	named := func(why, rule string, rules ...string) {
		check(why+": "+rule+", a rule of this program", rule == "" || has(rules, rule))
	}
	// An object that breaks two rules names both, in the order of section 9.6: its verdict is the first.
	twice := func(why string, v map[string]any, rule string) {
		if breaks := listAt(v, "breaks"); hasMember(v, "breaks") {
			check(why+": the first of the two rules it breaks", len(breaks) == 2 && breaks[0] == any(rule))
		}
	}

	blockRulesHere := append([]string{"wrong_level", "too_many_executions", "contracts_grow_too_much",
		"wrong_state_root", "block_too_large",
		"fee_under_floor", "wrong_chain", "wrong_nonce", "unpaid_fee", "sent_by_treasury", "wrong_signature", "not_in_this_regime"},
		append(append(append([]string{}, objectRules...), exitVoteRules...), keyRules...)...)
	for _, v := range objectsOf(listAt(file, "blocks")) {
		why := "signed, whole block, " + textAt(v, "why")
		before, block := stateOf(textAt(v, "from")), mapAt(v, "block")
		// The schema of the block: that of normal operation where the vector names none, that of an emergency, or
		// none at all, for a transaction that no schema holds.
		schema := any("block")
		if hasMember(v, "form") {
			schema = v["form"]
		}
		form, _ := judge("block", block)
		check(why+": a block of its form alone", (form == "") == (schema == "block") &&
			(emergencySchemas["emergency block"](block) == "") == (schema == "emergency block"))
		// A block has the schema of its regime. One that has another, or none, is invalid for the rule that this schema
		// names, before anything else is looked at.
		if mine := map[bool]string{true: "block", false: "emergency block"}[lastRegime(before) == "normal"]; schema != any(mine) {
			rule, place := form, int64(-1)
			if mine != "block" {
				rule = emergencySchemas[mine](block)
			}
			if hasMember(v, "at") {
				place = number(v["at"])
				kind := map[bool]func(any) string{true: aTransaction, false: anEmergencyTransaction}[mine == "block"]
				check(why+": the transaction that has not the schema of its regime", mine != "block" &&
					kind(listAt(block, "transactions")[place]) == rule)
			}
			check(why+": "+rule+", expected "+expected(v), rule != "" && rule == expected(v) && !hasMember(v, "then") && !hasMember(v, "object"))
			continue
		}
		verified := &verifying{reports: map[string]any{}}
		after, failed, rule, at := applyBlock(before, block, speaking(map[string]any{}), verified)
		root := ""
		if rule == "" {
			root = hex.EncodeToString(h("kern.state", schemaNetwork, hashedState(schemaNetwork, after)))
			if root != textAt(mapAt(block, "header"), "state_root") {
				rule = "wrong_state_root"
			}
		}
		check(why+": "+rule+", expected "+expected(v), rule == expected(v))
		named(why, rule, blockRulesHere...)
		if rule != "" {
			place := v["at"]
			if hasMember(v, "object") {
				place = v["object"]
			}
			check(why+": the transaction or the object that breaks the rule", place != nil && int(number(place)) == at &&
				hasMember(v, "at") != hasMember(v, "object") && hasMember(v, "object") ==
				(has(objectRules, rule) || has(exitVoteRules, rule)))
			check(why+": an invalid block leads to no state", !hasMember(v, "then"))
			// One change away from a valid block: read without its signatures, it breaks no rule.
			_, _, unsigned, _ := applyBlock(before, block, speaking(map[string]any{}), nil)
			check(why+": no other rule broken", rule != "wrong_signature" || unsigned == "")
			continue
		}
		then := mapAt(v, "then")
		mine, _ := canonicalJSON(after)
		theirs, _ := canonicalJSON(stateOf(textAt(then, "state")))
		check(why+": the state it leads to", bytes.Equal(mine, theirs))
		check(why+": the root of its header", root == textAt(then, "state_root"))
		mine, _ = canonicalJSON(failed)
		theirs, _ = canonicalJSON(then["failed"])
		check(why+": the operations that failed", bytes.Equal(mine, theirs))
		did, _ := then["did"].(map[string]any)
		if did == nil {
			did = map[string]any{}
		}
		mine, _ = canonicalJSON(verified.reports)
		theirs, _ = canonicalJSON(did)
		check(why+": what each report did, "+string(mine), bytes.Equal(mine, theirs))
		for _, outcome := range verified.reports {
			named(why, outcome.(string), append([]string{"reported", "votes_not_signed"}, slashRules...)...)
		}
	}
	// blockOf is what the block a vector is judged with lifts, a whole block of
	// the file on the same state, by its place in `blocks`; or nobody.
	blockOf := func(why string, v map[string]any) lifting {
		if !hasMember(v, "with_block") {
			return lifting{}
		}
		whole := objectsOf(listAt(file, "blocks"))[number(v["with_block"])]
		check(why+": the state of its block", whole["from"] == v["state"])
		return liftedBy(stateOf(textAt(v, "state")), mapAt(whole, "block"))
	}
	for _, v := range objectsOf(listAt(file, "headers")) {
		why := "signed, header, " + textAt(v, "why")
		header := mapAt(v, "header")
		form, _ := judge("header", header)
		check(why+": a header", form == "")
		rule := headerRule(stateOf(textAt(v, "state")), parentOf(why, v), header, blockOf(why, v))
		check(why+": "+rule+", expected "+expected(v), rule == expected(v))
		named(why, rule, consensusRules...)
		twice(why, v, rule)
	}
	for _, v := range objectsOf(listAt(file, "proposals")) {
		why := "signed, propose message, " + textAt(v, "why")
		message := mapAt(v, "message")
		form, _ := judge("propose message", message)
		check(why+": a propose message", form == "")
		rule := proposeRule(stateOf(textAt(v, "state")), parentOf(why, v), message, blockOf(why, v))
		check(why+": "+rule+", expected "+expected(v), rule == expected(v))
		named(why, rule, consensusRules...)
		twice(why, v, rule)
	}
	for _, v := range objectsOf(listAt(file, "votes")) {
		why := "signed, vote, " + textAt(v, "why")
		vote := mapAt(v, "vote")
		form, _ := judge("vote", vote)
		check(why+": a vote", form == "")
		rule := voteRule(stateOf(textAt(v, "state")), vote, blockOf(why, v))
		check(why+": "+rule+", expected "+expected(v), rule == expected(v))
		named(why, rule, consensusRules...)
		twice(why, v, rule)
	}
	for _, v := range objectsOf(listAt(file, "certificates")) {
		why := "signed, certificate, " + textAt(v, "why")
		certificate := mapAt(v, "certificate")
		form, _ := judge("certificate", certificate)
		check(why+": a certificate", form == "")
		rule := certificateRule(stateOf(textAt(v, "state")), certificate, blockOf(why, v))
		check(why+": "+rule+", expected "+expected(v), rule == expected(v))
		named(why, rule, consensusRules...)
		twice(why, v, rule)
	}
	for _, v := range objectsOf(listAt(file, "final_blocks")) {
		why := "signed, final block, " + textAt(v, "why")
		finalBlock := mapAt(v, "final_block")
		block, certificate := mapAt(finalBlock, "block"), mapAt(finalBlock, "certificate")
		blockForm, _ := judge("block", block)
		certificateForm, _ := judge("certificate", certificate)
		check(why+": a block and a certificate", blockForm == "" && certificateForm == "")
		rule := finalBlockRule(stateOf(textAt(v, "state")), parentOf(why, v), finalBlock)
		check(why+": "+rule+", expected "+expected(v), rule == expected(v))
		named(why, rule, append([]string{"too_soon"}, consensusRules...)...)
		twice(why, v, rule)
		// The form of a final block holds the four points of the first rule (section 9.7).
		form, _ := judge("final block", finalBlock)
		check(why+": the form of a final block", (form == "") == (rule != "not_the_certificate_of_the_block"))
	}
	for _, v := range objectsOf(listAt(file, "state_before")) {
		why := "signed, state before the block, " + textAt(v, "why")
		before, after := stateOf(textAt(v, "before")), stateOf(textAt(v, "after"))
		block, certificate := mapAt(v, "block"), mapAt(v, "certificate")
		led, _, applied, _ := applyBlock(before, block, speaking(map[string]any{}),
			&verifying{reports: map[string]any{}})
		mine, _ := canonicalJSON(led)
		theirs, _ := canonicalJSON(after)
		check(why+": the block leads from the one state to the other", applied == "" && bytes.Equal(mine, theirs))
		header := mapAt(block, "header")
		check(why+": a certificate of that block", textAt(certificate, "kind") == "endorse" &&
			textAt(certificate, "block_hash") == blockHash(header) &&
			levelAt(certificate, "level") == levelAt(header, "level"))
		rule := certificateRule(before, certificate, lifting{})
		check(why+": "+rule+", expected "+expected(v), rule == expected(v))
		holdsAfter := holdsQuorum(after, sortedNames(mapAt(certificate, "signatures")))
		check(why+": what the weights of the state after it say, the other reading",
			holdsAfter == (v["holds_after"] == true) && holdsAfter != (rule == ""))
	}
	for _, v := range objectsOf(listAt(file, "kept")) {
		why := "signed, kept certificate, " + textAt(v, "why")
		state, given, kept := stateOf(textAt(v, "state")), mapAt(v, "certificate"), mapAt(v, "kept")
		check(why+": the certificate it is made from holds", certificateRule(state, given, lifting{}) == "")
		check(why+": a certificate that holds", certificateRule(state, kept, lifting{}) == "")
		fields := len(kept) == 5
		for _, name := range []string{"kind", "level", "round", "block_hash"} {
			mine, _ := canonicalJSON(kept[name])
			theirs, _ := canonicalJSON(given[name])
			fields = fields && bytes.Equal(mine, theirs)
		}
		check(why+": the fields of the certificate it is made from", fields)
		signers, ofGiven := sortedNames(mapAt(kept, "signatures")), mapAt(given, "signatures")
		for _, address := range signers {
			check(why+": a signature of the certificate it is made from, "+address,
				textAt(mapAt(kept, "signatures"), address) == textAt(ofGiven, address))
		}
		for i := range signers {
			fewer := append(append([]string{}, signers[:i]...), signers[i+1:]...)
			check(why+": no signature taken away keeps the quorum, "+signers[i], !holdsQuorum(state, fewer))
		}
	}
	for i, v := range objectsOf(listAt(file, "draws")) {
		entry := drawEntry(unhex(textAt(v, "draw_seed")), uint64(levelAt(v, "level")))
		round := uint32(levelAt(v, "round"))
		check(fmt.Sprintf("signed, draw %d: its entry, the seed and the level", i),
			hex.EncodeToString(entry) == textAt(v, "entry"))
		check(fmt.Sprintf("signed, draw %d: its number", i),
			strconv.FormatUint(proposerDraw(schemaNetwork, entry, round), 10) == textAt(v, "number"))
		check(fmt.Sprintf("signed, draw %d: the validator it names", i),
			proposerOf(v, entry, round) == textAt(v, "proposer"))
	}
	for _, v := range objectsOf(listAt(file, "quorums")) {
		var signers []string
		for _, signer := range listAt(v, "signers") {
			signers = append(signers, signer.(string))
		}
		check("signed, quorum, "+textAt(v, "why"), holdsQuorum(v, signers) == (v["holds"] == true))
	}
	for _, v := range objectsOf(listAt(file, "backup_keys")) {
		key, written := currentBackupKey(stateOf(textAt(v, "state")), textAt(v, "address"), levelAt(v, "level")), ""
		if key != nil {
			written = textOf("kbk1.", key)
		}
		check(fmt.Sprintf("signed, backup key of %s at level %d", textAt(v, "address"), levelAt(v, "level")),
			written == textAt(v, "backup_key") && (key == nil) == (v["backup_key"] == nil))
	}
	// A rollup batch (section 9.20) is verified with the key a signature of its sequencer verifies with at the
	// level of the vector, on a state, in the context kern.batch: a batch carries no key. What is signed, and
	// what is hashed, is the batch without its signature.
	for _, v := range objectsOf(listAt(file, "batches")) {
		why := "signed, rollup batch, " + textAt(v, "why")
		batch := mapAt(v, "batch")
		form, _ := judge("rollup batch", batch)
		check(why+": a rollup batch", form == "")
		check(why+": its hash", same(h("kern.batch", schemaNetwork, without(batch, "signature")), textAt(v, "hash")))
		at := levelAt(v, "level")
		key := signingKey(stateOf(textAt(v, "state")), textAt(batch, "sequencer"), at, at, false)
		valid := textVerifies(key, without(batch, "signature"), batch["signature"], "kern.batch")
		check(fmt.Sprintf("%s: signed by its sequencer %t, expected %t", why, valid, v["valid"] == true),
			valid == (v["valid"] == true))
	}

	// The identities, from their seeds; then every signature, against its record.
	seeds := map[int64][]byte{}
	for _, v := range objectsOf(listAt(file, "identities")) {
		n, seed := number(v["number"]), unhex(textAt(v, "seed"))
		public, backup := compositePublicKey(seed, schemaNetwork), slhPublicKey(1, seed, schemaNetwork)
		address, _ := accountAddress(schemaNetwork, public, backup)
		check(fmt.Sprintf("signed, identity %d: its seed is its number", n),
			bytes.Equal(seed, binary.BigEndian.AppendUint64(make([]byte, 24), uint64(n))))
		check(fmt.Sprintf("signed, identity %d: its keys and its address", n),
			textOf("kpk1.", public) == textAt(v, "public_key") && textOf("kbk1.", backup) == textAt(v, "backup_key") &&
				address == textAt(v, "address"))
		seeds[n] = seed
	}
	standing := map[string]bool{}
	var walk func(v any, path string)
	walk = func(v any, path string) {
		switch t := v.(type) {
		case map[string]any:
			for _, name := range sortedNames(t) {
				walk(t[name], joinPath(path, name))
			}
		case []any:
			for i, item := range t {
				walk(item, joinPath(path, strconv.Itoa(i)))
			}
		case string:
			if strings.HasPrefix(t, "ksig1.") {
				standing[path] = true
			}
		}
	}
	for _, family := range signedFamilies {
		walk(file[family], family)
	}
	by := map[string]int{}
	for _, record := range objectsOf(listAt(file, "signatures")) {
		at := textAt(record, "at")
		why := "signed, the signature at " + at
		check(why+": a signature of the vectors, recorded once", standing[at])
		delete(standing, at)
		seed, known := seeds[number(record["signer"])]
		text, _ := valueAt(file, at).(string)
		signature, err := decodeSignatureText(text)
		if !known || err != nil {
			check(why+": a signature of an identity of the file", false)
			continue
		}
		network := schemaNetwork
		if textAt(record, "network") == "other" {
			network = other
		}
		key, message := compositePublicKey(seed, schemaNetwork), unhex(textAt(record, "message"))
		context := signingContext(textAt(record, "purpose"), network)
		check(why+": a purpose and a network", has(purposes, textAt(record, "purpose")) &&
			(textAt(record, "network") == "this" || textAt(record, "network") == "other"))
		if hasMember(record, "changed") {
			undamaged := append([]byte{}, signature...)
			undamaged[number(record["changed"])] ^= 1
			check(why+": damaged on purpose, it verifies once its byte is turned back",
				!compositeVerify(key, message, signature, context) && compositeVerify(key, message, undamaged, context))
			signature = undamaged
		} else {
			check(why+": it verifies with the key of the identity that made it",
				compositeVerify(key, message, signature, context))
		}
		switch textAt(record, "by") {
		case "go":
			again := compositeSign(seed, schemaNetwork, message, context)
			check(why+": made again here, byte for byte", bytes.Equal(signature, again))
		case "python":
		default:
			check(why+": made by one of the two programs", false)
		}
		by[textAt(record, "by")]++
	}
	check(fmt.Sprintf("signed: every signature of the vectors has its record, %d without", len(standing)),
		len(standing) == 0)
	if failures == 0 {
		fmt.Printf("signed: %d states, %d whole blocks, %d headers, %d propose messages, %d votes, %d certificates, "+
			"%d final blocks, %d certificates on the state before their block, %d kept certificates and "+
			"%d rollup batches, "+
			"every signature verified, as the Python reference\n",
			len(states), len(listAt(file, "blocks")), len(listAt(file, "headers")), len(listAt(file, "proposals")),
			len(listAt(file, "votes")), len(listAt(file, "certificates")), len(listAt(file, "final_blocks")),
			len(listAt(file, "state_before")), len(listAt(file, "kept")), len(listAt(file, "batches")))
		fmt.Printf("signed: %d draws, %d quorums, %d backup keys of a level; %d identities from their seeds; "+
			"%d signatures made in Python verified, %d made here made again byte for byte\n",
			len(listAt(file, "draws")), len(listAt(file, "quorums")), len(listAt(file, "backup_keys")), len(seeds),
			by["python"], by["go"])
	}
}

// ---------------------------------------------------------------- the check

type vectors struct {
	NetworkID     string `json:"network_id"`
	CanonicalJSON []struct {
		Value    json.RawMessage `json:"value"`
		Encoding string          `json:"encoding"`
	} `json:"canonical_json"`
	NotCanonical []struct {
		Why   string `json:"why"`
		Bytes string `json:"bytes"`
	} `json:"not_canonical"`
	Hash []struct {
		Domain    string `json:"domain"`
		NetworkID string `json:"network_id"`
		Data      string `json:"data"`
		Digest    string `json:"digest"`
	} `json:"hash"`
	Merkle []struct {
		Items []string `json:"items"`
		Root  string   `json:"root"`
	} `json:"merkle"`
	Derivation []struct {
		Seed       string `json:"seed"`
		NetworkID  string `json:"network_id"`
		Salt       string `json:"salt"`
		PRK        string `json:"prk"`
		Components []struct {
			Name   string `json:"name"`
			Info   string `json:"info"`
			Output string `json:"output"`
		} `json:"components"`
		Composite         string `json:"composite_private"`
		Scalar            string `json:"ecdsap384_scalar"`
		ECDSAKey          string `json:"ecdsap384_public_key"`
		Ed25519Standalone string `json:"ed25519_standalone_public_key"`
		BackupKey         string `json:"backup_public_key"`
		EmergencyKeys     []struct {
			Scheme       int    `json:"scheme"`
			ParameterSet string `json:"parameter_set"`
			Components   []struct {
				Name   string `json:"name"`
				Info   string `json:"info"`
				Output string `json:"output"`
			} `json:"components"`
			PublicKey string `json:"public_key"`
		} `json:"emergency_keys"`
		MLDSADigest     string `json:"mldsa65_public_key_sha3_384"`
		CompositeDigest string `json:"composite_public_key_sha3_384"`
		Address         string `json:"address"`
	} `json:"derivation"`
	Contexts []struct {
		Purpose string `json:"purpose"`
		Context string `json:"context"`
	} `json:"contexts"`
	Address struct {
		Address      string `json:"address"`
		OtherNetwork string `json:"address_other_network"`
		Hash         string `json:"hash"`
	} `json:"address"`
	Witness struct {
		TransactionID string            `json:"transaction_id"`
		Leaves        map[string]string `json:"leaves_by_flags"`
	} `json:"witness"`
	ContractAddress struct {
		TransactionID string `json:"transaction_id"`
		Hash          string `json:"hash"`
		Address       string `json:"address"`
	} `json:"contract_address"`
	Proposer []struct {
		ParentHash string `json:"parent_hash"`
		Round      uint32 `json:"round"`
		Data       string `json:"data"`
		Draw       string `json:"draw"`
	} `json:"proposer"`
	EVM struct {
		Creator      string `json:"creator"`
		Nonce        uint64 `json:"nonce"`
		Salt         string `json:"salt"`
		CreationCode string `json:"creation_code"`
		CodeHash     string `json:"code_hash"`
		Create       string `json:"create"`
		Create2      string `json:"create2"`
		SignerKey    string `json:"signer_public_key"`
		Signer       string `json:"signer"`
	} `json:"evm"`
	Objects []struct {
		Domain   string          `json:"domain"`
		Object   json.RawMessage `json:"object"`
		Encoding string          `json:"encoding"`
		Digest   string          `json:"digest"`
	} `json:"objects"`
	Trie struct {
		Accounts []struct {
			Address string          `json:"address"`
			Key     string          `json:"position"`
			Object  json.RawMessage `json:"object"`
			Value   string          `json:"value"`
		} `json:"accounts"`
		Leaves []struct {
			Depth  int    `json:"depth"`
			Digest string `json:"digest"`
		} `json:"leaves"`
		Branch struct {
			Left   string `json:"left"`
			Right  string `json:"right"`
			Digest string `json:"digest"`
		} `json:"branch"`
		Roots []struct {
			Accounts int    `json:"accounts"`
			Root     string `json:"root"`
		} `json:"roots"`
	} `json:"trie"`
	State []struct {
		What   string          `json:"what"`
		State  json.RawMessage `json:"state"`
		Hashed string          `json:"hashed"`
		Root   string          `json:"root"`
	} `json:"state"`
	TextForms struct {
		Accepted []struct {
			Kind   string `json:"kind"`
			Factor int    `json:"factor"`
			Offset int    `json:"offset"`
			Bytes  int    `json:"bytes"`
			Text   string `json:"text"`
		} `json:"accepted"`
		Refused []struct {
			Kind string `json:"kind"`
			Why  string `json:"why"`
			Text string `json:"text"`
		} `json:"refused"`
	} `json:"text_forms"`
}

var failures int

func check(what string, ok bool) {
	if !ok {
		failures++
		fmt.Println("DIFFERENT:", what)
	}
}

func unhex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

func same(got []byte, want string) bool { return hex.EncodeToString(got) == want }

func mustParse(data []byte) any {
	v, err := parse(data)
	if err != nil {
		panic(err)
	}
	return v
}

func main() {
	if len(os.Args) == 2 && os.Args[1] == "-signer" {
		signRequests()
		return
	}
	if len(os.Args) == 3 && os.Args[1] == "-sign" {
		out, err := json.MarshalIndent(ownSignatures(readSignatures(os.Args[2])), "", " ")
		if err != nil {
			panic(err)
		}
		fmt.Println(string(out))
		return
	}
	if len(os.Args) == 3 && os.Args[1] == "-official" {
		checkOfficial(os.Args[2])
		if failures > 0 {
			fmt.Println(failures, "differences")
			os.Exit(1)
		}
		fmt.Println("same verdicts as the Python tests")
		return
	}
	if len(os.Args) == 3 && os.Args[1] == "-schemas" {
		checkSchemas(os.Args[2])
		if failures > 0 {
			fmt.Println(failures, "differences")
			os.Exit(1)
		}
		return
	}
	if len(os.Args) == 3 && os.Args[1] == "-signed" {
		checkSigned(os.Args[2])
		if failures > 0 {
			fmt.Println(failures, "differences")
			os.Exit(1)
		}
		return
	}
	if len(os.Args) != 4 {
		fmt.Println("usage: go run profile_check.go profile.json ed25519_edge_cases.json composite_signatures.json")
		fmt.Println("       go run profile_check.go -official directory-of-the-vectors")
		fmt.Println("       go run profile_check.go -schemas schemas.json")
		fmt.Println("       go run profile_check.go -sign composite_signatures.json")
		fmt.Println("       go run profile_check.go -signed signed.json")
		fmt.Println("       go run profile_check.go -signer")
		os.Exit(2)
	}
	raw, err := os.ReadFile(os.Args[1])
	if err != nil {
		panic(err)
	}
	var v vectors
	if err := json.Unmarshal(raw, &v); err != nil {
		panic(err)
	}
	network := unhex(v.NetworkID)
	other := make([]byte, 32)
	for i := range other {
		other[i] = byte(0xC0 + i)
	}

	for i, c := range v.CanonicalJSON {
		enc, err := canonicalJSON(mustParse(c.Value))
		check(fmt.Sprintf("canonical encoding %d", i), err == nil && same(enc, c.Encoding))
		_, err = decodeCanonical(unhex(c.Encoding))
		check(fmt.Sprintf("canonical encoding %d decodes", i), err == nil)
	}
	for _, c := range v.NotCanonical {
		_, err := decodeCanonical(unhex(c.Bytes))
		check("refused: "+c.Why, err != nil)
	}
	for _, c := range v.Hash {
		net := network
		if c.NetworkID != "" {
			net = unhex(c.NetworkID)
		}
		check("hash "+c.Domain, same(h(c.Domain, net, unhex(c.Data)), c.Digest))
	}
	for _, c := range v.Merkle {
		items := make([][]byte, len(c.Items))
		for i, item := range c.Items {
			items[i] = unhex(item)
		}
		check(fmt.Sprintf("Merkle root of %d items", len(items)), same(merkleRoot(network, items), c.Root))
	}
	for _, d := range v.Derivation {
		seed, net := unhex(d.Seed), unhex(d.NetworkID)
		check("salt", d.Salt == hex.EncodeToString(make([]byte, 64)))
		check("PRK", same(extract(seed), d.PRK))
		names := make([]string, len(d.Components))
		for i, c := range d.Components {
			names[i] = c.Name
			check("info "+c.Name, same(info(net, c.Name), c.Info))
			check("output "+c.Name, same(derive(seed, net, c.Name), c.Output))
		}
		check("the six components of scheme 1", strings.Join(names, " ") ==
			"mldsa65 ecdsap384 ed25519-standalone "+strings.Join(slhKeysOf[1].components, " "))
		// The scalar of P-384 from its 56 bytes, then the ECPrivateKey after the seed of ML-DSA.
		scalar := p384Scalar(derive(seed, net, "ecdsap384"))
		check("scalar of P-384", same(scalar.FillBytes(make([]byte, p384Size)), d.Scalar))
		check("composite private key", same(join(derive(seed, net, "mldsa65"), ecPrivateKey(scalar)), d.Composite))
		check("public key of P-384", same(p384PublicKey(scalar), d.ECDSAKey) && p384PublicKeyIsValid(unhex(d.ECDSAKey)))
		contractKey := ed25519.NewKeyFromSeed(derive(seed, net, "ed25519-standalone")).Public().(ed25519.PublicKey)
		check("public key ed25519-standalone", same(contractKey, d.Ed25519Standalone))
		// The values that need slh_keygen_internal, with the key generation of this program:
		// the backup key, and the two keys of an emergency, under their scheme numbers.
		backup := slhPublicKey(1, seed, net)
		check("backup key", len(backup) == backupKeySize && same(backup, d.BackupKey))
		check("two keys of an emergency", len(d.EmergencyKeys) == 2 && d.EmergencyKeys[0].Scheme == 2 && d.EmergencyKeys[1].Scheme == 3)
		for _, e := range d.EmergencyKeys {
			of, known := slhKeysOf[byte(e.Scheme)]
			if !known || e.Scheme == 1 || len(e.Components) != 3 {
				check(fmt.Sprintf("a key of an emergency under scheme %d", e.Scheme), false)
				continue
			}
			for i, c := range e.Components {
				what := fmt.Sprintf("%s of scheme %d", c.Name, e.Scheme)
				check("info "+what, c.Name == of.components[i] && same(infoOf(byte(e.Scheme), net, c.Name), c.Info))
				check("output "+what, same(deriveOf(byte(e.Scheme), seed, net, c.Name), c.Output))
			}
			check(fmt.Sprintf("emergency key of scheme %d", e.Scheme),
				e.ParameterSet == of.name && same(slhPublicKey(byte(e.Scheme), seed, net), e.PublicKey) && e.PublicKey != d.BackupKey)
		}
		// The three values that need ML-DSA.KeyGen_internal, with crypto/mldsa. The address
		// needs the backup key too.
		public := compositePublicKey(seed, net)
		mldsaDigest, compositeDigest := sha3.Sum384(public[:mldsaPublicKeySize]), sha3.Sum384(public)
		address, _ := accountAddress(net, public, backup)
		check("ML-DSA public key", len(public) == publicKeySize && same(mldsaDigest[:], d.MLDSADigest))
		check("composite public key", same(compositeDigest[:], d.CompositeDigest) && same(public[mldsaPublicKeySize:], d.ECDSAKey))
		check("address of the derived key", address == d.Address)
	}
	check("twelve contexts: seven of a hybrid key, three of a backup key, two of the key of a validator",
		len(v.Contexts) == len(every))
	for i, c := range v.Contexts {
		check("context "+c.Purpose, i < len(every) && c.Purpose == every[i] && same(signingContext(c.Purpose, network), c.Context))
	}
	key, backup := pattern(publicKeySize, 7, 3), pattern(backupKeySize, 11, 5)
	address, digest := accountAddress(network, key, backup)
	check("address", address == v.Address.Address && same(digest, v.Address.Hash))
	addressOther, _ := accountAddress(other, key, backup)
	check("address on another network", addressOther == v.Address.OtherNetwork)
	sixth, _ := accountAddress(network, key, nil)
	check("the address of the public key alone is another address", sixth != address && len(sixth) == len(address))
	// The longest signature, then the shortest, framed as section 6.3 says: each tells its length.
	id, sig, second := unhex(v.Witness.TransactionID), framedPattern(signatureMaxSize, 5, 1), framedPattern(signatureMinSize, 3, 2)
	check("witness: the two signatures are framed", isFramed(sig) && isFramed(second))
	check("transaction identifier", same(h("kern.tx", network, []byte("a transaction")), v.Witness.TransactionID))
	check("witness: signature", same(witnessLeaf(network, id, sig, nil, nil, nil), v.Witness.Leaves["0"]))
	check("witness: two keys and signature", same(witnessLeaf(network, id, sig, key, backup, nil), v.Witness.Leaves["1"]))
	check("witness: two signatures", same(witnessLeaf(network, id, sig, nil, nil, second), v.Witness.Leaves["2"]))
	check("witness: two keys and two signatures", same(witnessLeaf(network, id, sig, key, backup, second), v.Witness.Leaves["3"]))

	contractHash := h("kern.addr.contract", network, unhex(v.ContractAddress.TransactionID))
	check("contract address", same(contractHash, v.ContractAddress.Hash) && addressFromHash(network, contractHash) == v.ContractAddress.Address)
	for _, c := range v.Proposer {
		parent := unhex(c.ParentHash)
		check(fmt.Sprintf("proposer draw of round %d", c.Round),
			same(binary.BigEndian.AppendUint32(append([]byte{}, parent...), c.Round), c.Data) &&
				strconv.FormatUint(proposerDraw(network, parent, c.Round), 10) == c.Draw)
	}
	creator, code := unhex(v.EVM.Creator), unhex(v.EVM.CreationCode)
	check("Mini-EVM code hash", same(h("kern.evm.code", network, code), v.EVM.CodeHash))
	check("Mini-EVM CREATE", same(evmCreate(network, creator, v.EVM.Nonce), v.EVM.Create))
	check("Mini-EVM CREATE2", same(evmCreate2(network, creator, unhex(v.EVM.Salt), code), v.EVM.Create2))
	check("Mini-EVM precompile 0x01", same(evmSigner(network, unhex(v.EVM.SignerKey)), v.EVM.Signer) &&
		v.EVM.SignerKey == v.Derivation[0].Ed25519Standalone)
	for _, c := range v.Objects {
		enc, err := canonicalJSON(mustParse(c.Object))
		check("object hashed under "+c.Domain, err == nil && same(enc, c.Encoding) && same(h(c.Domain, network, enc), c.Digest))
	}

	entries := make([]entry, len(v.Trie.Accounts))
	for i, a := range v.Trie.Accounts {
		value, err := canonicalJSON(mustParse(a.Object))
		check("trie key and value of "+a.Address, err == nil && same(value, a.Value) && same(h("kern.trie.key", network, []byte(a.Address)), a.Key))
		entries[i] = entry{unhex(a.Key), unhex(a.Value)}
	}
	for _, c := range v.Trie.Leaves {
		check(fmt.Sprintf("trie leaf at depth %d", c.Depth), same(trieLeaf(network, entries[0].key, c.Depth, entries[0].value), c.Digest))
	}
	check("trie branch", same(h("kern.trie.branch", network, join(unhex(v.Trie.Branch.Left), unhex(v.Trie.Branch.Right))), v.Trie.Branch.Digest))
	for _, c := range v.Trie.Roots {
		check(fmt.Sprintf("trie root of %d accounts", c.Accounts), same(trieNode(network, entries[:c.Accounts], 0), c.Root))
	}
	for _, c := range v.State {
		state := mustParse(c.State).(map[string]any)
		hashed := hashedState(network, state)
		// The states that hold a key registry give their root only.
		check("state root, "+c.What, (c.Hashed == "" || same(hashed, c.Hashed)) && same(h("kern.state", network, hashed), c.Root))
	}

	// Section 5: one text per value.
	decoders := map[string]func(string) ([]byte, error){
		"public_key": func(text string) ([]byte, error) { return decodeText("kpk1.", publicKeySize, text) },
		"signature":  decodeSignatureText,
		"backup_key": func(text string) ([]byte, error) { return decodeText("kbk1.", backupKeySize, text) },
	}
	prefixes := map[string]string{"public_key": "kpk1.", "signature": "ksig1.", "backup_key": "kbk1."}
	for _, c := range v.TextForms.Accepted {
		decode, known := decoders[c.Kind]
		data := pattern(c.Bytes, c.Factor, c.Offset)
		if c.Kind == "signature" {
			data = framedPattern(c.Bytes, c.Factor, c.Offset)
		}
		decoded, err := decode(c.Text)
		check(fmt.Sprintf("text of a %s, %d bytes (%d, %d)", c.Kind, c.Bytes, c.Factor, c.Offset),
			known && textOf(prefixes[c.Kind], data) == c.Text && err == nil && bytes.Equal(decoded, data))
	}
	for _, c := range v.TextForms.Refused {
		for kind, decode := range decoders { // by the decoder of its kind, and by the two others
			_, err := decode(c.Text)
			check("refused as a "+kind+": "+c.Kind+", "+c.Why, err != nil)
		}
	}
	check("text forms are in the vectors", len(v.TextForms.Accepted) > 0 && len(v.TextForms.Refused) > 0)
	verified, changed, verdicts := checkEmergency(raw, network, other)
	exitVerified, signingCases := checkExit(raw, network, other)

	raw, err = os.ReadFile(os.Args[2])
	if err != nil {
		panic(err)
	}
	var edge struct {
		Cases []struct {
			Name      string `json:"name"`
			PublicKey string `json:"public_key"`
			Message   string `json:"message"`
			Signature string `json:"signature"`
			Valid     bool   `json:"valid"`
			Lenient   bool   `json:"lenient"`
		} `json:"cases"`
		PublicKeys []struct {
			Name      string `json:"name"`
			PublicKey string `json:"public_key"`
			Valid     bool   `json:"valid"`
		} `json:"public_keys"`
	}
	if err := json.Unmarshal(raw, &edge); err != nil {
		panic(err)
	}
	lenientOnly := 0
	for _, c := range edge.Cases {
		pk, msg, sig := unhex(c.PublicKey), unhex(c.Message), unhex(c.Signature)
		check("Ed25519 rule: "+c.Name, strictVerify(pk, msg, sig) == c.Valid)
		check("Ed25519 standard library alone: "+c.Name, lenientVerify(pk, msg, sig) == c.Lenient)
		if c.Lenient && !c.Valid {
			lenientOnly++
		}
	}
	keysRefused := 0
	for _, c := range edge.PublicKeys { // rule 2 alone, the check made when a key is recorded
		check("Ed25519 public key: "+c.Name, isAKey(unhex(c.PublicKey)) == c.Valid)
		if !c.Valid {
			keysRefused++
		}
	}
	check("public keys are in the vectors", len(edge.PublicKeys) > 0)

	// What precompile 0x01 answers, read next to those cases: the twin of each case its input can hold, with
	// the two verdicts of that case, and inputs of another length.
	raw, err = os.ReadFile(filepath.Join(filepath.Dir(os.Args[2]), "precompile_0x01.json"))
	if err != nil {
		panic(err)
	}
	var precompile struct {
		NetworkID string `json:"network_id"`
		Twins     []struct {
			Name      string `json:"name"`
			PublicKey string `json:"public_key"`
			Message   string `json:"message"`
			Signature string `json:"signature"`
			Valid     bool   `json:"valid"`
			Lenient   bool   `json:"lenient"`
			Answer    string `json:"answer"`
		} `json:"twins"`
		Lengths []struct {
			Name   string `json:"name"`
			Input  string `json:"input"`
			Answer string `json:"answer"`
		} `json:"lengths"`
	}
	if err := json.Unmarshal(raw, &precompile); err != nil {
		panic(err)
	}
	check("precompile 0x01: the network of the profile", precompile.NetworkID == v.NetworkID)
	twinsLenientOnly, twinsAnswered, held := 0, 0, 0
	for _, c := range edge.Cases {
		if len(unhex(c.PublicKey)) != 32 || len(unhex(c.Signature)) != 64 {
			continue
		}
		if held < len(precompile.Twins) {
			twin := precompile.Twins[held]
			check("twin of "+c.Name, twin.Name == c.Name && twin.PublicKey == c.PublicKey &&
				twin.Valid == c.Valid && twin.Lenient == c.Lenient)
		}
		held++
	}
	check("a twin for each case the input can hold", held > 0 && held == len(precompile.Twins))
	refusal := strings.Repeat("0", 64) // 32 zero bytes
	for _, c := range precompile.Twins {
		pk, msg, sig := unhex(c.PublicKey), unhex(c.Message), unhex(c.Signature)
		check("Ed25519 rule, twin: "+c.Name, len(msg) == 32 && strictVerify(pk, msg, sig) == c.Valid)
		check("Ed25519 standard library alone, twin: "+c.Name, lenientVerify(pk, msg, sig) == c.Lenient)
		check("precompile 0x01, twin: "+c.Name, same(precompile01(network, join(msg, pk, sig)), c.Answer))
		if c.Lenient && !c.Valid {
			twinsLenientOnly++
		}
		if c.Answer != refusal {
			twinsAnswered++
		}
	}
	for _, c := range precompile.Lengths {
		input := unhex(c.Input)
		check("precompile 0x01, "+c.Name,
			len(input) != 128 && c.Answer == refusal && same(precompile01(network, input), c.Answer))
	}
	check("inputs of another length are in the vectors", len(precompile.Lengths) > 0)

	// The cases of the rule of section 2.6, read next to those of Ed25519.
	raw, err = os.ReadFile(filepath.Join(filepath.Dir(os.Args[2]), "p384_edge_cases.json"))
	if err != nil {
		panic(err)
	}
	var p384Edge struct {
		Curve string `json:"curve"`
		Hash  string `json:"hash"`
		Cases []struct {
			Name      string `json:"name"`
			PublicKey string `json:"public_key"`
			Message   string `json:"message"`
			Signature string `json:"signature"`
			Valid     bool   `json:"valid"`
			RFC       bool   `json:"rfc"`
			Rules     bool   `json:"rules_1_to_4"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &p384Edge); err != nil {
		panic(err)
	}
	p384Valid, p384RFC, p384Rules := 0, 0, 0
	for _, c := range p384Edge.Cases {
		pk, msg, sig := unhex(c.PublicKey), unhex(c.Message), unhex(c.Signature)
		check("P-384 rule: "+c.Name, p384Verify(pk, msg, sig) == c.Valid)
		check("P-384 as the RFC reads it: "+c.Name, p384VerifyAsTheRFC(pk, msg, sig) == c.RFC)
		// Rules 1 to 4 alone, before the equation: what the library would be
		// asked about at all. A library that accepts r and s both 0 is never asked.
		_, _, read := signatureValues(sig, p384HalfN)
		check("P-384 rules 1 to 4 alone: "+c.Name, (p384PublicKeyIsValid(pk) && read) == c.Rules)
		if c.Rules {
			p384Rules++
		}
		if c.Valid {
			p384Valid++
		}
		if c.RFC {
			p384RFC++
		}
	}
	check("the cases of P-384: 31, 3 valid under the rule, 5 for the RFC, 6 through rules 1 to 4",
		p384Edge.Curve == "P-384" && p384Edge.Hash == "SHA-384" && len(p384Edge.Cases) == 31 && p384Valid == 3 && p384RFC == 5 &&
			p384Rules == 6)

	s := readSignatures(os.Args[3])
	checkSignatures(s)

	fmt.Printf("%d canonical encodings, %d refusals, %d hashes, %d Merkle roots, %d derivations with their ML-DSA and SLH-DSA keys, %d contexts, 2 addresses, 4 witness leaves\n",
		len(v.CanonicalJSON), len(v.NotCanonical), len(v.Hash), len(v.Merkle), len(v.Derivation), len(v.Contexts))
	fmt.Printf("1 contract address, %d proposer draws, 3 Mini-EVM addresses, %d objects, %d trie leaves, %d trie roots, %d state roots\n",
		len(v.Proposer), len(v.Objects), len(v.Trie.Leaves), len(v.Trie.Roots), len(v.State))
	fmt.Printf("%d Ed25519 cases, %d of them accepted by the standard library alone and refused by the rule\n", len(edge.Cases), lenientOnly)
	fmt.Printf("%d twins of these cases through precompile 0x01: %d answered with an address, %d refused that the "+
		"standard library alone accepts; %d inputs of another length refused\n",
		len(precompile.Twins), twinsAnswered, twinsLenientOnly, len(precompile.Lengths))
	fmt.Printf("%d Ed25519 public keys under rule 2 alone, %d of them refused; %d text forms accepted, %d spellings refused\n",
		len(edge.PublicKeys), keysRefused, len(v.TextForms.Accepted), len(v.TextForms.Refused))
	fmt.Printf("%d cases of the rule of P-384: %d valid, %d more valid for the RFC, which accepts a high s, %d through rules 1 to 4\n",
		len(p384Edge.Cases), p384Valid, p384RFC-p384Valid, p384Rules)
	fmt.Printf("%d composite signatures made in Python and %d made in Go verified, %d invalid cases refused\n",
		len(s.Python), len(s.Go), len(s.Invalid))
	fmt.Printf("an emergency: %d signatures and objects verified with SLH-DSA, %d changed signatures refused, "+
		"%d verdicts of a form and of a state\n", verified, changed, verdicts)
	fmt.Printf("an exit: %d signatures verified in their purpose alone or refused in every one, "+
		"%d keys of a level, votes and counts of votes\n",
		exitVerified, signingCases)
	if failures > 0 {
		fmt.Println(failures, "differences")
		os.Exit(1)
	}
	fmt.Println("same values as the Python reference")
}

// ---------------------------------------------------------------- the verification of FIPS 205
//
// slh_verify, the pure mode with a context, and slh_verify_internal under it
// (FIPS 205, algorithms 20 and 24), for the two parameter sets of Kern,
// written with the standard library: the digest of the message by SHAKE256,
// cut into the indices of the FORS trees and of the hypertree, the public key
// of FORS drawn from its signature, then each layer of the hypertree, each
// WOTS+ public key drawn from its signature and each XMSS tree climbed by
// its path, up to the root of the public key. It signs nothing. With
// -official it reaches the verdicts of NIST and verifies its signatures; the
// signatures of the objects of an emergency are verified with it as well.

// What a verification needs of a parameter set, beside n, d and hp: h, the
// height of the hypertree; a, the height of one of the k trees of FORS; m,
// the bytes of the digest of a message.
type slhVerifySet struct{ n, h, d, hp, a, k, m int }

var slhVerifySets = map[string]slhVerifySet{
	"SLH-DSA-SHAKE-192s": {24, 63, 7, 9, 14, 17, 39},
	"SLH-DSA-SHAKE-192f": {24, 66, 22, 3, 8, 33, 42},
}

// The two types of an address that only a verification uses.
const (
	slhForsTree  = 3
	slhForsRoots = 4
)

// slhSignatureSize is the size of a signature of a set: the randomizer, the
// k trees of FORS with their paths, the hypertree.
func slhSignatureSize(set slhVerifySet) int {
	return (1 + set.k*(1+set.a) + set.h + set.d*(2*set.n+3)) * set.n
}

// slhAddress is the 32 bytes of an address: its layer, its tree on 12 bytes,
// of which the first 4 are zero here since a tree of the hypertree is below
// 2^64, its type, and its three last words.
func slhAddress(layer int, tree uint64, kind int, keypair, third, fourth uint32) []byte {
	address := slhWord(layer)
	address = append(address, 0, 0, 0, 0)
	address = binary.BigEndian.AppendUint64(address, tree)
	address = append(address, slhWord(kind)...)
	address = binary.BigEndian.AppendUint32(address, keypair)
	address = binary.BigEndian.AppendUint32(address, third)
	return binary.BigEndian.AppendUint32(address, fourth)
}

// slhBase2b is base_2b: the first `count` numbers of b bits that the bytes
// hold, the most significant first.
func slhBase2b(data []byte, b, count int) []uint32 {
	out := make([]uint32, count)
	in, bits, total := 0, 0, uint64(0)
	for i := range out {
		for bits < b {
			total = total<<8 | uint64(data[in])
			in++
			bits += 8
		}
		bits -= b
		out[i] = uint32(total>>uint(bits)) & (1<<uint(b) - 1)
	}
	return out
}

// slhWotsFromSignature is wots_pkFromSig: each chain is walked from its
// value in the signature to its end, as far as the digit of the message
// leaves; the ends are compressed to one hash value.
func slhWotsFromSignature(n int, signature, message, pkSeed []byte, layer int, tree uint64, keypair uint32) []byte {
	digits := slhBase2b(message, 4, 2*n)
	checksum := uint32(0)
	for _, digit := range digits {
		checksum += 15 - digit
	}
	checksum <<= 4 // the 12 bits of three digits of base 16, on two bytes
	digits = append(digits, slhBase2b(binary.BigEndian.AppendUint16(nil, uint16(checksum)), 4, 3)...)
	ends := make([]byte, 0, len(digits)*n)
	for chain, digit := range digits {
		value := signature[chain*n : (chain+1)*n]
		for position := digit; position < 15; position++ {
			value = slhShake(n, pkSeed, slhAddress(layer, tree, slhWotsHash, keypair, uint32(chain), position), value)
		}
		ends = append(ends, value...)
	}
	return slhShake(n, pkSeed, slhAddress(layer, tree, slhWotsPK, keypair, 0, 0), ends)
}

// slhClimb is the path of one tree from a leaf to its root: at each height
// the node is hashed with its neighbour, on the side the index gives.
func slhClimb(n, height int, node []byte, leaf uint32, path, pkSeed []byte, layer int, tree uint64, kind int,
	keypair uint32) []byte {
	index := leaf
	for level := 0; level < height; level++ {
		neighbour := path[level*n : (level+1)*n]
		address := slhAddress(layer, tree, kind, keypair, uint32(level+1), index/2)
		if index%2 == 0 {
			node = slhShake(n, pkSeed, address, node, neighbour)
		} else {
			node = slhShake(n, pkSeed, address, neighbour, node)
		}
		index /= 2
	}
	return node
}

// slhVerifyInternal is slh_verify_internal: whether a signature is the one
// of a message under a public key. A signature or a key of another length,
// or an unknown set, is refused.
func slhVerifyInternal(name string, message, signature, public []byte) bool {
	set, known := slhVerifySets[name]
	if !known || len(signature) != slhSignatureSize(set) || len(public) != 2*set.n {
		return false
	}
	n, a, k, hp := set.n, set.a, set.k, set.hp
	pkSeed, pkRoot := public[:n], public[n:]
	randomizer := signature[:n]
	digest := make([]byte, set.m)
	hash := sha3.NewSHAKE256()
	hash.Write(randomizer)
	hash.Write(pkSeed)
	hash.Write(pkRoot)
	hash.Write(message)
	hash.Read(digest)
	first, second, third := (k*a+7)/8, (set.h-hp+7)/8, (hp+7)/8
	var tree uint64
	for _, b := range digest[first : first+second] {
		tree = tree<<8 | uint64(b)
	}
	tree &= 1<<uint(set.h-hp) - 1
	var leaf uint32
	for _, b := range digest[first+second : first+second+third] {
		leaf = leaf<<8 | uint32(b)
	}
	leaf &= 1<<uint(hp) - 1
	// FORS: k trees of height a, each a secret value and its path.
	indices := slhBase2b(digest[:first], a, k)
	roots := make([]byte, 0, k*n)
	fors := signature[n : (1+k*(1+a))*n]
	for i, index := range indices {
		part := fors[i*(1+a)*n : (i+1)*(1+a)*n]
		offset := uint32(i) << uint(a)
		node := slhShake(n, pkSeed, slhAddress(0, tree, slhForsTree, leaf, 0, offset+index), part[:n])
		position := offset + index
		for level := 0; level < a; level++ {
			neighbour := part[(1+level)*n : (2+level)*n]
			address := slhAddress(0, tree, slhForsTree, leaf, uint32(level+1), position/2)
			if position%2 == 0 {
				node = slhShake(n, pkSeed, address, node, neighbour)
			} else {
				node = slhShake(n, pkSeed, address, neighbour, node)
			}
			position /= 2
		}
		roots = append(roots, node...)
	}
	node := slhShake(n, pkSeed, slhAddress(0, tree, slhForsRoots, leaf, 0, 0), roots)
	// The hypertree: d layers of XMSS trees of height hp, from the bottom.
	layerBytes := (2*n + 3 + hp) * n
	hypertree := signature[(1+k*(1+a))*n:]
	for layer := 0; layer < set.d; layer++ {
		part := hypertree[layer*layerBytes : (layer+1)*layerBytes]
		wots := slhWotsFromSignature(n, part[:(2*n+3)*n], node, pkSeed, layer, tree, leaf)
		node = slhClimb(n, hp, wots, leaf, part[(2*n+3)*n:], pkSeed, layer, tree, slhTree, 0)
		leaf = uint32(tree & (1<<uint(hp) - 1))
		tree >>= uint(hp)
	}
	return bytes.Equal(node, pkRoot)
}

// slhVerify is slh_verify, the pure mode: a byte 0, the length of the
// context, the context and the message are what the internal function is
// given. A context of more than 255 bytes is refused.
func slhVerify(name string, message, context, signature, public []byte) bool {
	if len(context) > 255 {
		return false
	}
	return slhVerifyInternal(name, join([]byte{0, byte(len(context))}, context, message), signature, public)
}

// checkSlhVerification runs the verdicts of NIST for the two sets of Kern, in
// both interfaces, and verifies every signature NIST made for them: the files
// are extracts, the test groups of these two sets.
func checkSlhVerification(load func(name string, into any)) {
	type slhTest struct {
		TcID       int    `json:"tcId"`
		TestPassed bool   `json:"testPassed"`
		SK         string `json:"sk"`
		PK         string `json:"pk"`
		Message    string `json:"message"`
		Context    string `json:"context"`
		Signature  string `json:"signature"`
		Reason     string `json:"reason"`
	}
	type slhFile struct {
		TestGroups []struct {
			ParameterSet       string    `json:"parameterSet"`
			SignatureInterface string    `json:"signatureInterface"`
			PreHash            string    `json:"preHash"`
			Tests              []slhTest `json:"tests"`
		} `json:"testGroups"`
	}
	verdict := func(name, face string, t slhTest, context []byte) bool {
		if face == "external" {
			return slhVerify(name, unhex(t.Message), context, unhex(t.Signature), unhex(t.PK))
		}
		return slhVerifyInternal(name, unhex(t.Message), unhex(t.Signature), unhex(t.PK))
	}
	var sigVer slhFile
	load("nist-acvp/SLH-DSA-sigVer-FIPS205.json", &sigVer)
	verdicts := map[string]int{}
	for _, g := range sigVer.TestGroups {
		external := g.SignatureInterface == "external"
		check(fmt.Sprintf("NIST SLH-DSA verification: %s, %s", g.ParameterSet, g.SignatureInterface),
			(external && g.PreHash == "pure" || !external && g.PreHash == "none") && len(g.Tests) == 14)
		for _, t := range g.Tests {
			check(fmt.Sprintf("NIST SLH-DSA verification %d, %s", t.TcID, t.Reason),
				verdict(g.ParameterSet, g.SignatureInterface, t, unhex(t.Context)) == t.TestPassed)
			verdicts[fmt.Sprint(t.TestPassed, " ", t.Reason)]++
		}
	}
	eight := len(sigVer.TestGroups) == 4
	for _, kind := range []string{"true valid signature and message - signature should verify successfully",
		"false modified message", "false modified signature - R", "false modified signature - SIGFORS",
		"false modified signature - SIGHT", "false invalid signature - too small",
		"false invalid signature - too large"} {
		eight = eight && verdicts[kind] == 8
	}
	check("NIST: four groups of 14 verdicts, 8 valid and 48 refused, eight of each kind of change", eight)
	var sigGen slhFile
	load("nist-acvp/SLH-DSA-sigGen-FIPS205.json", &sigGen)
	verified := 0
	for _, g := range sigGen.TestGroups {
		for _, t := range g.Tests {
			context := unhex(t.Context)
			ok := len(unhex(t.SK)) == 96 && bytes.Equal(unhex(t.SK)[48:], unhex(t.PK)) &&
				verdict(g.ParameterSet, g.SignatureInterface, t, context)
			// And it verifies in no other way: under a context of one more byte, or through the other interface.
			message, signature, public := unhex(t.Message), unhex(t.Signature), unhex(t.PK)
			if g.SignatureInterface == "external" {
				longer := append(append([]byte{}, context...), 0)
				ok = ok && (len(context) == 255 || !slhVerify(g.ParameterSet, message, longer, signature, public)) &&
					!slhVerifyInternal(g.ParameterSet, message, signature, public)
			} else {
				ok = ok && !slhVerify(g.ParameterSet, message, nil, signature, public)
			}
			check(fmt.Sprintf("NIST SLH-DSA signature %d verifies, and in no other way", t.TcID), ok)
			verified++
		}
	}
	check("NIST: eight groups of 7 signatures, 56 in all", len(sigGen.TestGroups) == 8 && verified == 56)
	fmt.Printf("NIST: %d SLH-DSA verdicts reached and %d SLH-DSA signatures verified, "+
		"with the verification of this program\n", len(sigVer.TestGroups)*14, verified)
}

// ---------------------------------------------------------------- the objects of an emergency
//
// The member "emergency" of profile.json (docs/api-stability.md, sections
// 9.24 to 9.33), read with the tables of this program, written from the
// document: the text forms of an emergency, every signature verified in its
// context alone with the verification above, the signatures drawn at random
// and their changes, every object of its schema with what it signs, the
// roots, the hash and the short fingerprint of the first emergency block,
// the proposers of the instance, the forms that are refused, and the rules
// of a state on the objects judged.

var (
	aCrisis   = integer(1, 1<<32-1)
	aSequence = integer(0, 1<<32-1)
)

// aHashText is the text form of a key or a signature of FIPS 205: one
// prefix, one size, one text per value.
func aHashText(prefix string, size int, rule string) schema {
	return func(v any) string {
		s, ok := v.(string)
		if !ok {
			return "wrong_type"
		}
		if _, err := decodeText(prefix, size, s); err != nil {
			return rule
		}
		return ""
	}
}

var (
	aValidatorEmergencyKey = aHashText("kpk3.", 48, "bad_key")
	aHashSignature         = aHashText("ksig2.", 16224, "bad_signature")
	aValidatorSignature    = aHashText("ksig3.", 35664, "bad_signature")
)

var anAnchor = object(map[string]field{"level": required(aLevel), "round": required(aRound),
	"block_hash": required(aHash)})

var aDeclaration = object(map[string]field{
	"kind": required(oneOf("declaration")), "validator": required(anAddress), "crisis": required(aCrisis),
	"sequence": required(aSequence), "anchor": required(anAnchor), "emergency_key": required(aValidatorEmergencyKey),
	"signature": required(aHashSignature),
})

// aBareDeclaration is a declaration without its signature.
var aBareDeclaration = object(map[string]field{
	"kind": required(oneOf("declaration")), "validator": required(anAddress), "crisis": required(aCrisis),
	"sequence": required(aSequence), "anchor": required(anAnchor), "emergency_key": required(aValidatorEmergencyKey),
})

func sameValue(a, b any) bool {
	x, errX := canonicalJSON(a)
	y, errY := canonicalJSON(b)
	return errX == nil && errY == nil && bytes.Equal(x, y)
}

var aWithdrawal = object(map[string]field{
	"kind": required(oneOf("withdrawal")), "validator": required(anAddress), "crisis": required(aCrisis),
	"sequence": required(aSequence), "new_backup_key": required(aBackupKey), "declaration": required(aDeclaration),
	"signature": required(aValidatorSignature),
}, func(o map[string]any) string {
	declaration := o["declaration"].(map[string]any)
	for _, name := range []string{"validator", "crisis", "sequence"} {
		if !sameValue(declaration[name], o[name]) {
			return "inconsistent"
		}
	}
	return ""
})

// aJoinedDeclaration is a declaration as a D holds it and as an evidence
// carries it: with the withdrawal that names the key which signs it, when
// the state after P does not hold that withdrawal.
var aJoinedDeclaration = object(map[string]field{
	"kind": required(oneOf("declaration")), "validator": required(anAddress), "crisis": required(aCrisis),
	"sequence": required(aSequence), "anchor": required(anAnchor), "emergency_key": required(aValidatorEmergencyKey),
	"signature": required(aHashSignature), "withdrawal": optional(aWithdrawal),
}, func(o map[string]any) string {
	if hasMember(o, "withdrawal") && mapAt(o, "withdrawal")["validator"] != o["validator"] {
		return "inconsistent"
	}
	return ""
})

// A declaration that a validator makes after the exit (section 9.38).
var anExitDeclaration = object(map[string]field{
	"kind": required(oneOf("late_declaration")), "validator": required(anAddress),
	"emergency_key": required(aValidatorEmergencyKey), "signature": required(aHashSignature),
})

func eitherDeclaration(v any) string {
	if o, isObject := v.(map[string]any); isObject && o["kind"] == "late_declaration" {
		return anExitDeclaration(v)
	}
	return aDeclaration(v)
}

var aDeclarationPair = object(map[string]field{
	"kind": required(oneOf("declaration_pair")), "backup_key": required(aBackupKey),
	"first": required(eitherDeclaration), "second": required(eitherDeclaration),
}, func(o map[string]any) string {
	first, second := o["first"].(map[string]any), o["second"].(map[string]any)
	if first["kind"] != second["kind"] || first["validator"] != second["validator"] ||
		bytes.Compare(without(first, "signature"), without(second, "signature")) >= 0 {
		return "inconsistent"
	}
	return ""
})

var anInstanceVote = object(map[string]field{
	"kind": required(oneOf("preendorse", "endorse")), "crisis": required(aCrisis), "round": required(aRound),
	"block_hash": required(aHash), "validator": required(anAddress), "valid_round": optional(aRound),
	"signature": required(aValidatorSignature),
}, validRound)

var anInstanceProposal = object(map[string]field{
	"kind": required(oneOf("propose")), "crisis": required(aCrisis), "round": required(aRound),
	"block_hash": required(aHash), "validator": required(anAddress), "valid_round": optional(aRound),
	"signature": required(aValidatorSignature),
}, validRound)

var anInstanceCertificate = object(map[string]field{
	"kind": required(oneOf("preendorse", "endorse")), "crisis": required(aCrisis), "round": required(aRound),
	"block_hash": required(aHash), "valid_round": optional(aRound),
	"signatures": required(mapOf(anAddress, aValidatorSignature, 1, 1024)),
}, validRound)

var aHeaderBody = object(map[string]field{
	"version": required(integer(1, 1)), "level": required(aLevel), "payload_round": required(aRound),
	"timestamp": required(integer(0, maxInt)), "parent_hash": required(aHash), "state_root": required(aHash),
	"txs_root": required(aHash), "witness_root": required(aHash), "draw_salt": required(hexOf(32)),
	"proposer":       required(anAddress),
	"emergency_root": optional(aHash),
})

var aWeightsReference = object(map[string]field{"levels": required(listOf(aLevel, 1, 64)), "root": required(aHash)},
	func(o map[string]any) string {
		levels := o["levels"].([]any)
		for i := 1; i < len(levels); i++ {
			if number(levels[i]) <= number(levels[i-1]) {
				return "inconsistent"
			}
		}
		return ""
	})

var aFirstHeader = object(map[string]field{
	"version": required(integer(1, 1)), "profile": required(integer(8, 8)), "network_id": required(hexOf(64)),
	"crisis": required(aCrisis), "previous_checkpoint": required(aHash), "level": required(integer(1, maxInt)),
	"payload_round": required(aRound), "timestamp": required(integer(0, maxInt)), "parent_hash": required(aHash),
	"state_root": required(aHash), "declarations_root": required(aHash), "headers_root": required(aHash),
	"weights": required(aWeightsReference), "proposer": required(anAddress), "signature": required(aValidatorSignature),
}, func(o map[string]any) string {
	if o["network_id"] != hex.EncodeToString(schemaNetwork) {
		return "inconsistent"
	}
	return ""
})

// rootOf is the root of section 4.4 over the canonical JSON of each object.
func rootOf(objects []any) string {
	items := make([][]byte, len(objects))
	for i, item := range objects {
		encoding, err := canonicalJSON(item)
		if err != nil {
			panic(err)
		}
		items[i] = encoding
	}
	return hex.EncodeToString(merkleRoot(schemaNetwork, items))
}

var aFirstBlock = object(map[string]field{
	"header": required(aFirstHeader), "declarations": required(listOf(aJoinedDeclaration, 1, 1024)),
	"headers": required(listOf(aHeaderBody, 0, 16384)),
}, func(o map[string]any) string {
	header, declarations, headers := o["header"].(map[string]any), o["declarations"].([]any), o["headers"].([]any)
	for i, item := range declarations {
		declaration := item.(map[string]any)
		if !sameValue(declaration["crisis"], header["crisis"]) {
			return "inconsistent"
		}
		if i > 0 && declarations[i-1].(map[string]any)["validator"].(string) >= declaration["validator"].(string) {
			return "inconsistent"
		}
	}
	for i := 1; i < len(headers); i++ {
		before, after := headers[i-1].(map[string]any), headers[i].(map[string]any)
		if number(before["level"]) > number(after["level"]) ||
			number(before["level"]) == number(after["level"]) && blockHash(before) >= blockHash(after) {
			return "inconsistent"
		}
	}
	if header["declarations_root"] != rootOf(declarations) || header["headers_root"] != rootOf(headers) {
		return "inconsistent"
	}
	return ""
})

// certifies is whether a certificate of the instance is the one of a first
// emergency block: endorsements, of its crisis and its hash, at its payload
// round or after it.
func certifiesFirst(certificate, header map[string]any) bool {
	return certificate["kind"] == "endorse" && sameValue(certificate["crisis"], header["crisis"]) &&
		number(certificate["round"]) >= number(header["payload_round"]) &&
		certificate["block_hash"] == blockHash(header)
}

var aFinalFirstBlock = object(map[string]field{"block": required(aFirstBlock),
	"certificate": required(anInstanceCertificate)}, func(o map[string]any) string {
	header := o["block"].(map[string]any)["header"].(map[string]any)
	if !certifiesFirst(o["certificate"].(map[string]any), header) {
		return "inconsistent"
	}
	return ""
})

// aVoteOfAnEmergency is a vote of the instance, or a vote of a block of an
// emergency after the first when it names a level (section 9.33).
func aVoteOfAnEmergency(v any) string {
	if o, ok := v.(map[string]any); ok && hasMember(o, "level") {
		return anEmergencyVote(v)
	}
	return anInstanceVote(v)
}

var anEmergencyEvidence = object(map[string]field{
	"kind": required(oneOf("emergency_evidence")), "vote_a": required(aVoteOfAnEmergency),
	"vote_b": required(aVoteOfAnEmergency),
}, func(o map[string]any) string {
	a, b := o["vote_a"].(map[string]any), o["vote_b"].(map[string]any)
	ofABlock := hasMember(a, "level")
	if ofABlock != hasMember(b, "level") {
		return "inconsistent"
	}
	shared := []string{"validator", "kind", "crisis", "round"}
	if ofABlock {
		shared[2] = "level"
	}
	for _, name := range shared {
		if !sameValue(a[name], b[name]) {
			return "inconsistent"
		}
	}
	if a["block_hash"].(string) >= b["block_hash"].(string) {
		return "inconsistent"
	}
	return ""
})

var anIncludedDeclaration = object(map[string]field{"level": required(aLevel), "backup_key": required(aBackupKey),
	"declaration": required(aKeptDeclaration)})

// aKeptDeclaration is a declaration as the record keeps it: its signature
// leaves with the withdrawal that withdraws it, which aRecord looks at.
func aKeptDeclaration(v any) string {
	d, isObject := v.(map[string]any)
	if isObject && !hasMember(d, "signature") {
		return aBareDeclaration(v)
	}
	return aDeclaration(v)
}

var anIncludedWithdrawal = object(map[string]field{"level": required(aLevel), "crisis": required(aCrisis),
	"sequence": required(aSequence), "backup_key": required(aBackupKey),
	"emergency_key": required(aValidatorEmergencyKey), "new_backup_key": required(aBackupKey)})
var aBackupKeyLine = object(map[string]field{"level": required(aLevel), "backup_key": required(aBackupKey),
	"role": required(oneOf("signed", "named"))})
var aSilence = object(map[string]field{"validator": required(anAddress), "crisis": required(aCrisis)})
var anOffence = object(map[string]field{"validator": required(anAddress),
	"kind": required(oneOf("preendorse", "endorse")), "crisis": optional(aCrisis), "level": optional(aLevel),
	"round": required(aRound)}, func(o map[string]any) string {
	if hasMember(o, "crisis") == hasMember(o, "level") {
		return "inconsistent"
	}
	return ""
})

var aRecord = object(map[string]field{
	"crisis": required(aCrisis), "checkpoint": required(aHash),
	"declarations": required(mapOf(anAddress, listOf(anIncludedDeclaration, 1, 65), 0, 1024)),
	"withdrawals":  required(mapOf(anAddress, listOf(anIncludedWithdrawal, 1, 64), 0, 1024)),
	"backup_keys":  required(mapOf(anAddress, listOf(aBackupKeyLine, 1, 256), 0, 1024)),
	"silenced":     required(listOf(aSilence, 0, 1024)),
	"punished":     required(listOf(anOffence, 0, 16384)),
	"exit_votes":   required(mapOf(anAddress, aLevel, 0, 1024)), "exit_level": optional(aLevel),
}, func(o map[string]any) string {
	if votes := o["exit_votes"].(map[string]any); hasMember(o, "exit_level") {
		if len(votes) == 0 {
			return "inconsistent" // no exit starts without a vote
		}
		for _, at := range votes {
			if number(at) >= number(o["exit_level"]) {
				return "inconsistent"
			}
		}
	}
	for holder, entries := range o["declarations"].(map[string]any) {
		for _, entry := range entries.([]any) {
			if entry.(map[string]any)["declaration"].(map[string]any)["validator"] != holder {
				return "inconsistent"
			}
		}
	}
	seen := map[string]bool{}
	for _, item := range o["silenced"].([]any) {
		silence := item.(map[string]any)
		kept := fmt.Sprintf("%s %s", silence["validator"], silence["crisis"])
		if seen[kept] {
			return "inconsistent"
		}
		seen[kept] = true
	}
	if !tracesHold(o) || !numbersHold(o) {
		return "inconsistent"
	}
	return ""
})

// linesOf are the lines of the table of backup keys of an address in a
// record: the keys that signed a declaration a block took, and those that a
// withdrawal named, in the order of the blocks that wrote them, in every
// crisis.
func linesOf(record map[string]any, holder string) []map[string]any {
	table, _ := record["backup_keys"].(map[string]any)
	lines, _ := table[holder].([]any)
	return objectsOf(lines)
}

// tracesHold is what the traces of a record, its declarations and its
// withdrawals, and its table of backup keys hold: the traces are of the
// crisis of the record; a declaration has its signature until it is
// withdrawn, and one at most of a validator stands; the lines of an address
// are in the order of their blocks, the key that signed before the key named.
func tracesHold(record map[string]any) bool {
	for holder := range record["backup_keys"].(map[string]any) {
		lines := linesOf(record, holder)
		named, closed := false, false // whether the level has its named line, and the line that comes after it
		for i := 1; i < len(lines); i++ {
			before, after := lines[i-1], lines[i]
			if number(after["level"]) > number(before["level"]) {
				named, closed = false, false
				continue
			}
			named = named || before["role"] == "named"
			switch {
			case number(after["level"]) < number(before["level"]) || closed:
				return false
			case after["role"] == "named" && named, after["role"] == "signed" && !named:
				return false
			case after["role"] == "signed" && after["backup_key"] != before["backup_key"]:
				return false
			}
			closed = after["role"] == "signed"
		}
	}
	withdrawn := map[string]bool{}
	for holder, entries := range record["withdrawals"].(map[string]any) {
		for _, w := range objectsOf(entries.([]any)) {
			withdrawn[holder+" "+fmt.Sprint(w["sequence"])] = true
			if number(w["crisis"]) != number(record["crisis"]) {
				return false
			}
		}
	}
	for holder, entries := range record["declarations"].(map[string]any) {
		standing := 0
		for _, entry := range objectsOf(entries.([]any)) {
			d := entry["declaration"].(map[string]any)
			if hasMember(d, "signature") {
				standing++
			}
			if number(d["crisis"]) != number(record["crisis"]) || standing > 1 ||
				hasMember(d, "signature") == withdrawn[holder+" "+fmt.Sprint(d["sequence"])] {
				return false
			}
		}
	}
	return true
}

// numbersHold is what the declarations and the withdrawals of a validator say
// of their numbers: the withdrawals are those of 0, 1, 2 and so on, at levels
// that grow; the declarations are of numbers that grow, each at a level that
// is not below the withdrawal of the number before it nor above its own.
func numbersHold(record map[string]any) bool {
	closed := map[string][]int64{}
	for holder, entries := range record["withdrawals"].(map[string]any) {
		for i, w := range objectsOf(entries.([]any)) {
			level := number(w["level"])
			if number(w["sequence"]) != int64(i) || i > 0 && level <= closed[holder][i-1] {
				return false
			}
			closed[holder] = append(closed[holder], level)
		}
	}
	for holder, entries := range record["declarations"].(map[string]any) {
		last := int64(-1)
		for _, entry := range objectsOf(entries.([]any)) {
			n, level := number(entry["declaration"].(map[string]any)["sequence"]), number(entry["level"])
			known := int64(len(closed[holder]))
			if n <= last || n > known || n > 0 && level < closed[holder][n-1] || n < known && level > closed[holder][n] {
				return false
			}
			last = n
		}
	}
	return true
}

// tracesHaveLines is whether each trace of a record has its lines in the
// table of backup keys (section 9.12): what the rules of the keys read there
// is what the declarations and the withdrawals of the crisis did.
func tracesHaveLines(record map[string]any) bool {
	written := func(holder string, role string, key any, holds func(level int64) bool) bool {
		for _, line := range linesOf(record, holder) {
			if line["role"] == role && line["backup_key"] == key && holds(number(line["level"])) {
				return true
			}
		}
		return false
	}
	for holder, entries := range record["declarations"].(map[string]any) {
		for _, entry := range objectsOf(entries.([]any)) {
			at := number(entry["level"])
			if !written(holder, "signed", entry["backup_key"], func(level int64) bool { return level == at }) {
				return false
			}
		}
	}
	for holder, entries := range record["withdrawals"].(map[string]any) {
		for _, w := range objectsOf(entries.([]any)) {
			at := number(w["level"])
			if !written(holder, "signed", w["backup_key"], func(level int64) bool { return level <= at }) ||
				!written(holder, "named", w["new_backup_key"], func(level int64) bool { return level == at }) {
				return false
			}
		}
	}
	return true
}

// oneOfTwoTexts is the form of a key or of a signature of scheme 2 or of
// scheme 3, by its prefix.
func oneOfTwoTexts(second, third schema, prefix string) schema {
	return func(v any) string {
		if written, isText := v.(string); isText && strings.HasPrefix(written, prefix) {
			return third(v)
		}
		return second(v)
	}
}

var (
	anEmergencyKey       = oneOfTwoTexts(aHashText("kpk2.", 48, "bad_key"), aValidatorEmergencyKey, "kpk3.")
	anEmergencySignature = oneOfTwoTexts(aHashSignature, aValidatorSignature, "ksig3.")
)

// emergencyKinds are the kinds of a transaction that a key of an emergency
// signs: those of normal operation, whose rotation goes to a key of scheme
// 2 or 3.
var emergencyKinds = func() map[string]map[string]schema {
	out := map[string]map[string]schema{}
	for name, fields := range kinds {
		out[name] = fields
	}
	out["rescue_key"] = map[string]schema{"params": object(map[string]field{
		"emergency_key": required(aHashText("kpk2.", 48, "bad_key"))})}
	out["rotate_key"] = map[string]schema{"params": object(map[string]field{"new_public_key": required(anEmergencyKey),
		"new_backup_key": required(aBackupKey)})}
	return out
}()

func anEmergencyTransaction(v any) string {
	tx, isObject := v.(map[string]any)
	if !isObject {
		return "wrong_type"
	}
	// Two members are no member of a transaction of normal operation: the signature of a new backup key, and a first
	// public key of scheme 2. They are judged here, and the rest is judged with neither.
	bare := map[string]any{}
	for name, value := range tx {
		bare[name] = value
	}
	proof, proved := tx["backup_signature"]
	delete(bare, "backup_signature")
	opens := false
	if first, isText := tx["public_key"].(string); isText && strings.HasPrefix(first, "kpk2.") && tx["kind"] != "rescue_key" {
		opens = true
		if _, err := decodeText("kpk2.", 48, first); err != nil {
			return "bad_key"
		}
		delete(bare, "public_key")
		delete(bare, "backup_key")
		if !hasMember(tx, "backup_key") {
			return "inconsistent"
		}
		if broken := aBackupKey(tx["backup_key"]); broken != "" {
			return broken
		}
	}
	if broken := transactionOf(bare, emergencyKinds, anEmergencySignature); broken != "" {
		return broken
	}
	if tx["kind"] == "rotate_key" && proved {
		if broken := aHashSignature(proof); broken != "" {
			return broken
		}
	}
	if (proved || opens) && transactionSize(tx) > maxTransactionBytes {
		return "too_long"
	}
	if tx["kind"] == "rescue_key" && !strings.HasPrefix(textAt(tx, "signature"), "ksig2.") {
		return "bad_signature" // a backup key signs it
	}
	if tx["kind"] != "rotate_key" {
		return map[bool]string{true: "unknown_field"}[proved]
	}
	scheme := textAt(mapAt(tx, "params"), "new_public_key")[3]
	if textAt(tx, "signature")[4] != scheme || textAt(tx, "second_signature")[4] != scheme {
		return "inconsistent"
	}
	if validator := scheme == '3'; validator != proved {
		return map[bool]string{true: "missing_field", false: "unknown_field"}[validator]
	}
	return ""
}

// inAnEmergencyBlock is an object that a block of an emergency carries
// beside its transactions, by its kind: a withdrawal comes joined to a
// declaration, and never alone.
func inAnEmergencyBlock(v any) string {
	o, isObject := v.(map[string]any)
	switch {
	case !isObject:
		return "wrong_type"
	case o["kind"] == "declaration":
		return aJoinedDeclaration(v)
	case o["kind"] == "declaration_pair":
		return aDeclarationPair(v)
	case o["kind"] == "emergency_evidence":
		return anEmergencyEvidence(v)
	case o["kind"] == "exit_vote":
		return anExitVote(v)
	case o["kind"] == "late_declaration":
		return anExitDeclaration(v)
	case o["kind"] == nil:
		return "missing_field"
	}
	if _, isText := o["kind"].(string); !isText {
		return "wrong_type"
	}
	return "bad_text"
}

var anEmergencyBlock = object(map[string]field{
	"header": required(anEmergencyHeader), "transactions": required(listOf(anEmergencyTransaction, 0, -1)),
	"emergency": optional(listOf(inAnEmergencyBlock, 1, -1)),
}, func(o map[string]any) string {
	header := mapAt(o, "header")
	var ids, leaves [][]byte
	size := 0
	for _, tx := range objectsOf(listAt(o, "transactions")) {
		ids, leaves = append(ids, transactionID(tx)), append(leaves, emergencyWitnessLeaf(tx))
		size += transactionSize(tx)
	}
	if hex.EncodeToString(merkleRoot(schemaNetwork, leaves)) != header["witness_root"] ||
		hex.EncodeToString(merkleRoot(schemaNetwork, ids)) != header["txs_root"] {
		return "inconsistent"
	}
	if size > maxBlockBytes {
		return "too_long"
	}
	accused := map[string]bool{}
	if hasMember(o, "emergency") {
		for _, item := range objectsOf(listAt(o, "emergency")) {
			if item["kind"] != "emergency_evidence" {
				continue
			}
			holder := textAt(mapAt(item, "vote_a"), "validator")
			if accused[holder] {
				return "inconsistent"
			}
			accused[holder] = true
		}
	}
	return emergencyCarried(o, header, size)
})

// emergencyWitnessLeaf is the witness leaf of a transaction that a key of
// FIPS 205 signs in an emergency (section 9.33): bit 0 of the flags says
// that it carries the two keys of its sender, bit 2 that its signature is
// one of SLH-DSA-SHAKE-192s, bit 3 one of SLH-DSA-SHAKE-192f, bit 4 that the
// new backup key of a validator signs too, bit 5 that the public key carried
// is of scheme 2.
func emergencyWitnessLeaf(tx map[string]any) []byte {
	written := tx["signature"].(string)
	flags, prefix, size := byte(4), "ksig2.", 16224
	if strings.HasPrefix(written, "ksig3.") {
		flags, prefix, size = 8, "ksig3.", 35664
	}
	signature, err := decodeText(prefix, size, written)
	if err != nil {
		panic(err)
	}
	first, publicKey := schemeOf(textAt(tx, "public_key"))
	if publicKey != nil {
		flags |= map[int]byte{1: 1, 2: 1 | 32}[first]
	}
	second := bytesOf(tx, "second_signature", prefix, size)
	if second != nil {
		flags |= 2
	}
	proof := bytesOf(tx, "backup_signature", "ksig2.", 16224)
	if proof != nil {
		flags |= 16
	}
	return h("kern.witness", schemaNetwork, join(transactionID(tx), []byte{flags}, publicKey,
		bytesOf(tx, "backup_key", "kbk1.", backupKeySize), signature, second, proof))
}

// The header, the proposals, the votes and the certificates of a block of an
// emergency after the first (section 9.33): the members of sections 9.6 and
// 9.7, with a signature of scheme 3.
var anEmergencyHeader = object(map[string]field{
	"version": required(integer(1, 1)), "level": required(aLevel), "payload_round": required(aRound),
	"timestamp": required(integer(0, maxInt)), "parent_hash": required(aHash), "state_root": required(aHash),
	"txs_root": required(aHash), "witness_root": required(aHash), "draw_salt": required(hexOf(32)),
	"proposer":       required(anAddress),
	"emergency_root": optional(aHash), "signature": required(aValidatorSignature),
})

var anEmergencyProposal = object(map[string]field{
	"kind": required(oneOf("propose")), "level": required(aLevel), "round": required(aRound),
	"block_hash": required(aHash), "validator": required(anAddress), "valid_round": optional(aRound),
	"signature": required(aValidatorSignature),
}, validRound)

var anEmergencyVote = object(map[string]field{
	"kind": required(oneOf("preendorse", "endorse")), "level": required(aLevel), "round": required(aRound),
	"block_hash": required(aHash), "validator": required(anAddress), "valid_round": optional(aRound),
	"signature": required(aValidatorSignature),
}, validRound)

var anEmergencyCertificate = object(map[string]field{
	"kind": required(oneOf("preendorse", "endorse")), "level": required(aLevel), "round": required(aRound),
	"block_hash": required(aHash), "valid_round": optional(aRound),
	"signatures": required(mapOf(anAddress, aValidatorSignature, 1, 1024)),
}, validRound)

// A vote for the exit from an emergency (section 9.37).
var anExitVote = object(map[string]field{
	"kind": required(oneOf("exit_vote")), "validator": required(anAddress), "crisis": required(aCrisis),
	"exit_rules": required(integer(1, 1<<32-1)), "fingerprint": required(aHash),
	"signature": required(aValidatorSignature),
})

var emergencySchemas = map[string]schema{
	"exit declaration": anExitDeclaration,
	"exit vote":        anExitVote,
	"declaration":      aDeclaration, "withdrawal": aWithdrawal, "declaration pair": aDeclarationPair,
	"instance vote": anInstanceVote, "instance propose message": anInstanceProposal,
	"instance certificate": anInstanceCertificate, "emergency evidence": anEmergencyEvidence,
	"first emergency header": aFirstHeader, "first emergency block": aFirstBlock,
	"final first emergency block": aFinalFirstBlock, "emergency record": aRecord,
	"emergency header": anEmergencyHeader, "emergency propose message": anEmergencyProposal,
	"emergency vote": anEmergencyVote, "emergency certificate": anEmergencyCertificate,
	"emergency transaction": anEmergencyTransaction, "emergency block": anEmergencyBlock,
}

// What each kind of signed object is signed in, and what it leaves out of what it signs.
var emergencyPurposes = map[string]string{"declaration": "kern.emergency", "withdrawal": "kern.withdraw",
	"propose": "kern.propose", "preendorse": "kern.preendorse", "endorse": "kern.endorse", "header": "kern.header"}

// hashVerifies verifies a signature of FIPS 205 written as a text, with a
// key written as a text, for a purpose: the parameter set is the one the
// prefix of the key says, and a key of an emergency signs in its purposes
// alone, a backup key in its own.
func hashVerifies(key, signature string, message []byte, purpose string, network []byte) bool {
	var name, sigPrefix string
	var allowed []string
	switch {
	case strings.HasPrefix(key, "kbk1."):
		name, sigPrefix, allowed = "SLH-DSA-SHAKE-192s", "ksig2.", backupPurposes
	case strings.HasPrefix(key, "kpk2."):
		name, sigPrefix, allowed = "SLH-DSA-SHAKE-192s", "ksig2.", purposes
	case strings.HasPrefix(key, "kpk3."):
		name, sigPrefix, allowed = "SLH-DSA-SHAKE-192f", "ksig3.", append(append([]string{}, purposes...),
			validatorPurposes...)
	default:
		return false
	}
	public, err := decodeText(key[:5], 48, key)
	if err != nil || !has(allowed, purpose) {
		return false
	}
	size := map[string]int{"ksig2.": 16224, "ksig3.": 35664}[sigPrefix]
	raw, err := decodeText(sigPrefix, size, signature)
	return err == nil && slhVerify(name, message, signingContext(purpose, network), raw, public)
}

// resolved is a value of the vectors with each text "@name" replaced by
// the object of that name, itself resolved.
func resolved(v any, objects map[string]any) any {
	switch t := v.(type) {
	case string:
		if strings.HasPrefix(t, "@") {
			return resolved(objects[t[1:]].(map[string]any)["object"], objects)
		}
		return t
	case []any:
		out := make([]any, len(t))
		for i, item := range t {
			out[i] = resolved(item, objects)
		}
		return out
	case map[string]any:
		out := map[string]any{}
		for name, item := range t {
			out[name] = resolved(item, objects)
		}
		return out
	}
	return v
}

// madeOf is the object of a case: its object, with each of its changes.
func madeOf(c map[string]any, objects map[string]any) any {
	value := resolved(c["object"], objects)
	for _, item := range c["changes"].([]any) {
		change := item.(map[string]any)
		at := change["at"].([]any)
		place := value.(map[string]any)
		for _, step := range at[:len(at)-1] {
			place = place[step.(string)].(map[string]any)
		}
		last := at[len(at)-1].(string)
		if gone, _ := change["gone"].(bool); gone {
			delete(place, last)
		} else {
			place[last] = resolved(change["value"], objects)
		}
	}
	return value
}

// withRegistry is a state where the key registry of each address given is
// the one given, the state of a case of `judged`.
func withRegistry(state map[string]any, given map[string]any) map[string]any {
	registry := map[string]any{}
	for holder, entries := range state["keys"].(map[string]any) {
		registry[holder] = entries
	}
	for holder, entries := range given {
		registry[holder] = entries
	}
	return withMember(state, "keys", registry)
}

// withMember is a state with a value in place of one of its members.
func withMember(state map[string]any, member string, given any) map[string]any {
	out := map[string]any{}
	for name, value := range state {
		out[name] = value
	}
	out[member] = given
	return out
}

// The rules of a state, written from section 9.31.

func validatorsAt(state map[string]any) map[string]bool {
	out := map[string]bool{}
	for _, entry := range state["validators"].([]any) {
		out[entry.(map[string]any)["address"].(string)] = true
	}
	return out
}

// silencedIn is whether a pair has silenced a validator in the crisis of
// the record: a silence holds for the crisis of its pair alone.
func silencedIn(record map[string]any, holder string) bool {
	for _, item := range record["silenced"].([]any) {
		silence := item.(map[string]any)
		if silence["validator"] == holder && number(silence["crisis"]) == number(record["crisis"]) {
			return true
		}
	}
	return false
}

func listedIn(list any, name string) bool {
	for _, item := range list.([]any) {
		if item == name {
			return true
		}
	}
	return false
}

// countingKey is a key that can count for an address, from a level, and the
// moment it was recorded, the level of a block and its step: the first step,
// 0, for a key that a withdrawal names; for an entry of the registry, 1, the
// transactions of the block before its `from`. The first entry of an address,
// which its block or the genesis records with its own level, is given the
// same moment as the others: it comes before what the address records after
// it. No two keys of a record have one moment (section 9.31). A wait that
// ends above the highest level there is still fits 64 bits without a sign.
type countingKey struct {
	start uint64
	block int64
	step  int
	key   string
}

// after is whether a key was recorded after another one.
func (k countingKey) after(other countingKey) bool {
	return k.block > other.block || k.block == other.block && k.step > other.step
}

// countingKeys are the keys that can count for an address: the keys of the
// registry, from the end of their wait for those that wait, but a key that
// waited when the scheme which authorized it was retired, or in a block that
// took a declaration of the address; and the keys that withdrawals named,
// from the level after their block. The table of the record says both, in
// every crisis. An entry without a backup key counts as the others do, with
// no key.
func countingKeys(state, record map[string]any, holder string) []countingKey {
	delay := uint64(number(state["constants"].(map[string]any)["backup_key_delay_blocks"]))
	out := []countingKey{}
	declaredAfter := []uint64{}
	for _, line := range linesOf(record, holder) {
		if line["role"] == "signed" {
			declaredAfter = append(declaredAfter, uint64(number(line["level"]))+1)
		}
	}
	registry, _ := state["keys"].(map[string]any)[holder].([]any)
	entries := objectsOf(registry)
	for position, entry := range entries {
		from, start := uint64(number(entry["from"])), uint64(number(entry["from"]))
		killed := false
		if scheme := waitedFor(entries, position); scheme != 0 {
			start += delay
			cuts := declaredAfter
			for _, status := range objectsOf(state["schemes"].([]any)) {
				if number(status["scheme"]) == int64(scheme) && status["status"] == "retired" {
					cuts = append(cuts[:len(cuts):len(cuts)], uint64(number(status["retired_at"])))
				}
			}
			for _, cut := range cuts {
				killed = killed || from <= cut && cut <= start
			}
		}
		if !killed {
			key, _ := entry["backup_key"].(string)
			out = append(out, countingKey{start, int64(from) - 1, 1, key})
		}
	}
	for _, line := range linesOf(record, holder) {
		if level := number(line["level"]); line["role"] == "named" {
			out = append(out, countingKey{uint64(level) + 1, level, 0, line["backup_key"].(string)})
		}
	}
	return out
}

// emergencyBackupKey is the backup key of an address at a level: of the keys
// that count at that level, the one recorded last, or none, as when the
// entry recorded last has no backup key.
func emergencyBackupKey(state, record map[string]any, holder string, level int64) string {
	best, found := countingKey{}, false
	for _, c := range countingKeys(state, record, holder) {
		if c.start <= uint64(level) && (!found || c.after(best)) {
			best, found = c, true
		}
	}
	return best.key
}

func withdrawnIn(record map[string]any, holder string, crisis int64) int64 {
	count := int64(0)
	withdrawals, _ := record["withdrawals"].(map[string]any)[holder].([]any)
	for _, item := range withdrawals {
		if number(item.(map[string]any)["crisis"]) == crisis {
			count++
		}
	}
	return count
}

// hadBackupKey is whether a backup key has counted for an address at a
// level at most `level`: one of the keys that can count, from that level
// or before, or one that has signed.
func hadBackupKey(state, record map[string]any, holder, key string, level int64) bool {
	if hasSigned(record, holder, key) {
		return true
	}
	for _, c := range countingKeys(state, record, holder) {
		if c.start <= uint64(level) && c.key == key {
			return true
		}
	}
	return false
}

// hasSigned is whether a backup key signed a declaration of an address that
// a block took, in any crisis: it authorizes nothing new.
func hasSigned(record map[string]any, holder, key string) bool {
	for _, line := range linesOf(record, holder) {
		if line["role"] == "signed" && line["backup_key"] == key {
			return true
		}
	}
	return false
}

// lastRegime is the regime a state is in.
func lastRegime(state map[string]any) any {
	history := objectsOf(state["regimes"].([]any))
	return history[len(history)-1]["regime"]
}

func emergencyDeclarationRule(state, record, d map[string]any, level int64) string {
	return declarationSignedBy(state, record, d, func() string {
		return emergencyBackupKey(state, record, d["validator"].(string), level)
	})
}

// entryOfDRule judges an entry of D on the state after P: the withdrawal
// joined to it first, then the declaration, on a record in which the
// withdrawal is recorded, with the backup key that the withdrawal names. It
// gives the rule that is broken, and the member of the entry.
func entryOfDRule(state, record, entry map[string]any) (string, string) {
	return declarationWithItsWithdrawalRule(state, record, entry, levelOfD(state, record, entry),
		levelAt(state, "level")+1)
}

// lateDeclarationRule judges a declaration in the block of a level, of an
// emergency after its first block (section 9.36): that of a validator whose
// last key of the registry is an emergency key is refused, then the rules are
// those of an entry of D.
func lateDeclarationRule(state, record, entry map[string]any, level uint64) string {
	entries := objectsOf(listAt(mapAt(state, "keys"), textAt(entry, "validator")))
	if lastRegime(state) == "emergency" && len(entries) > 0 &&
		strings.HasPrefix(textAt(entries[len(entries)-1], "public_key"), "kpk3.") {
		return "declared_already"
	}
	broken, _ := declarationWithItsWithdrawalRule(state, record, entry, int64(level), level)
	return broken
}

// declarationWithItsWithdrawalRule judges a declaration that may join a
// withdrawal: `level` is the one at which its backup key is read, `block` that
// of the block that takes it.
func declarationWithItsWithdrawalRule(state, record, entry map[string]any, level int64, block uint64) (string, string) {
	if !hasMember(entry, "withdrawal") {
		return emergencyDeclarationRule(state, record, entry, level), ""
	}
	withdrawal, holder := mapAt(entry, "withdrawal"), textAt(entry, "validator")
	if broken := withdrawalRule(state, record, withdrawal, level, true); broken != "" {
		return broken, ".withdrawal"
	}
	after := map[string]any{}
	for name, value := range record {
		after[name] = value
	}
	for _, name := range []string{"declarations", "withdrawals", "backup_keys"} {
		mine := map[string]any{}
		if entries, given := mapAt(record, name)[holder]; given {
			mine[holder] = deepCopy(entries)
		}
		after[name] = mine
	}
	recordWithdrawal(after, withdrawal, block, emergencyBackupKey(state, record, holder, level))
	return declarationSignedBy(state, after, entry, func() string { return textAt(withdrawal, "new_backup_key") }), ""
}

// declarationSignedBy gives the first rule of a declaration that is broken,
// the key that signs it being the one a function gives, or none.
func declarationSignedBy(state, record, d map[string]any, signer func() string) string {
	holder := d["validator"].(string)
	crisis := number(record["crisis"])
	switch {
	case !validatorsAt(state)[holder]:
		return "outside_the_validators"
	case number(d["crisis"]) != crisis:
		return "not_this_crisis"
	case lastRegime(state) == "exit":
		return "after_the_exit"
	case silencedIn(record, holder):
		return "silenced"
	case number(d["sequence"]) != withdrawnIn(record, holder, crisis):
		return "wrong_sequence"
	}
	signed := without(d, "signature", "withdrawal")
	included, _ := record["declarations"].(map[string]any)[holder].([]any)
	stands, kept := false, false
	for _, item := range included {
		declaration := item.(map[string]any)["declaration"].(map[string]any)
		kept = kept || bytes.Equal(without(declaration, "signature"), signed)
		stands = stands || hasMember(declaration, "signature") && number(declaration["crisis"]) == crisis
	}
	key := signer()
	if key == "" {
		return "no_backup_key"
	}
	if !kept && hasSigned(record, holder, key) {
		return "backup_key_spent"
	}
	if !kept && stands {
		return "declared_already"
	}
	if !hashVerifies(key, d["signature"].(string), signed, "kern.emergency", schemaNetwork) {
		return "wrong_backup_signature"
	}
	return ""
}

func emergencyWithdrawalRule(state, record, w map[string]any, level int64) string {
	return withdrawalRule(state, record, w, level, false)
}

// withdrawalRule judges a withdrawal, alone or joined to a declaration: an
// emergency takes no withdrawal alone.
func withdrawalRule(state, record, w map[string]any, level int64, joined bool) string {
	holder, crisis := w["validator"].(string), number(w["crisis"])
	if !validatorsAt(state)[holder] {
		return "outside_the_validators"
	}
	if crisis != number(record["crisis"]) {
		return "not_this_crisis"
	}
	if lastRegime(state) != "normal" && !joined {
		return "in_emergency"
	}
	withdrawals, _ := record["withdrawals"].(map[string]any)[holder].([]any)
	if withdrawnIn(record, holder, crisis) >= 64 {
		return "withdrawals_full"
	}
	for _, item := range withdrawals {
		earlier := item.(map[string]any)
		if number(earlier["crisis"]) == crisis && number(earlier["sequence"]) == number(w["sequence"]) {
			return "withdrawn_already"
		}
	}
	if number(w["sequence"]) != withdrawnIn(record, holder, crisis) {
		return "wrong_sequence"
	}
	if hadBackupKey(state, record, holder, w["new_backup_key"].(string), level) {
		return "known_backup_key"
	}
	declaration := w["declaration"].(map[string]any)
	if broken := emergencyDeclarationRule(state, record, declaration, level); broken != "" {
		return broken
	}
	if !hashVerifies(declaration["emergency_key"].(string), w["signature"].(string),
		without(w, "signature", "declaration"), "kern.withdraw", schemaNetwork) {
		return "wrong_withdrawal_signature"
	}
	return ""
}

// declaredWith is whether the record holds, of its crisis, a declaration
// that a backup key signed: one a block included, or one that a withdrawal
// withdrew.
func declaredWith(record map[string]any, holder, key string) bool {
	crisis := number(record["crisis"])
	included, _ := record["declarations"].(map[string]any)[holder].([]any)
	for _, item := range included {
		entry := item.(map[string]any)
		if entry["backup_key"] == key && number(entry["declaration"].(map[string]any)["crisis"]) == crisis {
			return true
		}
	}
	withdrawals, _ := record["withdrawals"].(map[string]any)[holder].([]any)
	for _, item := range withdrawals {
		w := item.(map[string]any)
		if number(w["crisis"]) == crisis && w["backup_key"] == key {
			return true
		}
	}
	return false
}

func emergencyPairRule(state, record, pair map[string]any, level int64) string {
	first, second := pair["first"].(map[string]any), pair["second"].(map[string]any)
	holder, key := first["validator"].(string), pair["backup_key"].(string)
	if first["kind"] == "late_declaration" { // two declarations made after the exit
		return exitPairRule(state, record, holder, key, first, second, level)
	}
	switch {
	case !validatorsAt(state)[holder]:
		return "outside_the_validators"
	case number(first["crisis"]) != number(record["crisis"]) || number(second["crisis"]) != number(record["crisis"]):
		return "not_this_crisis"
	case !hadBackupKey(state, record, holder, key, level):
		return "not_its_backup_key"
	case emergencyBackupKey(state, record, holder, level) != key && !declaredWith(record, holder, key):
		return "not_its_backup_key"
	case broughtByTheExit(state, holder, key):
		return "not_its_backup_key"
	case leftTooLongAgo(state, holder, level):
		return "evidence_too_old"
	case silencedIn(record, holder):
		return "silenced_already"
	}
	for _, d := range []map[string]any{first, second} {
		if !hashVerifies(key, d["signature"].(string), without(d, "signature"), "kern.emergency", schemaNetwork) {
			return "wrong_backup_signature"
		}
	}
	return ""
}

// turnedSince lists the entries of the key registry that a validator gained by
// a rotation since its network left the emergency: those that hold a backup
// key and start above the first level of the exit. There is none in another
// regime.
func turnedSince(state map[string]any, holder string) []map[string]any {
	history, turned := objectsOf(listAt(state, "regimes")), []map[string]any{}
	last := history[len(history)-1]
	entries, known := mapAt(state, "keys")[holder]
	if !known || last["regime"] != "exit" {
		return turned
	}
	for _, entry := range objectsOf(entries.([]any)) {
		if hasMember(entry, "backup_key") && levelAt(entry, "from") > levelAt(last, "level") {
			turned = append(turned, entry)
		}
	}
	return turned
}

// broughtByTheExit says whether one of those rotations brought a backup key,
// which has nothing to declare in this crisis.
func broughtByTheExit(state map[string]any, holder, key string) bool {
	for _, entry := range turnedSince(state, holder) {
		if entry["backup_key"] == key {
			return true
		}
	}
	return false
}

// leftTooLongAgo says whether the window of a report has passed since the
// block of the first of them, one level below the first level of its key.
func leftTooLongAgo(state map[string]any, holder string, level int64) bool {
	turned := turnedSince(state, holder)
	return len(turned) > 0 &&
		uint64(level) >= levelAt(turned[0], "from")+levelAt(mapAt(state, "constants"), "report_window_blocks")
}

// exitDeclarationRules and exitPairRules are the rules of a declaration that
// a validator makes after the exit, and of a pair of them, in the order of
// section 9.38.
var exitDeclarationRules = []string{"outside_the_validators", "not_in_the_exit", "silenced", "declared_already",
	"no_backup_key", "backup_key_spent", "known_emergency_key", "wrong_backup_signature"}
var exitPairRules = []string{"outside_the_validators", "not_in_the_exit", "not_its_backup_key", "evidence_too_old",
	"silenced_already", "wrong_backup_signature"}

// exitDeclarationRule gives the first rule that a declaration made after the
// exit breaks, in the block of a level.
func exitDeclarationRule(state, record, d map[string]any, level uint64) string {
	holder := textAt(d, "validator")
	held, key := []map[string]any{}, emergencyBackupKey(state, record, holder, int64(level))
	if entries, known := mapAt(state, "keys")[holder]; known {
		held = objectsOf(entries.([]any))
	}
	breaks := map[string]bool{
		"outside_the_validators": !validatorsAt(state)[holder],
		"not_in_the_exit":        lastRegime(state) != "exit",
		"silenced":               silencedIn(record, holder),
		"declared_already":       len(held) > 0 && strings.HasPrefix(textAt(held[len(held)-1], "public_key"), "kpk3."),
		"no_backup_key":          key == "",
		"known_emergency_key":    hasHad(mapAt(state, "keys"), holder, textAt(d, "emergency_key")),
	}
	statements := 0
	for _, line := range linesOf(record, holder) {
		if line["role"] == "signed" && line["backup_key"] == key {
			statements++
		}
	}
	// The one statement of the key may be a declaration of this crisis, which the first emergency block left out: the
	// same emergency key is then named again.
	again := false
	included, _ := mapAt(record, "declarations")[holder].([]any)
	for _, entry := range objectsOf(included) {
		one := mapAt(entry, "declaration")
		again = again || entry["backup_key"] == key && hasMember(one, "signature") &&
			number(one["crisis"]) == number(record["crisis"]) && one["emergency_key"] == d["emergency_key"]
	}
	breaks["backup_key_spent"] = statements > 1 || statements == 1 && !again
	if rule := firstOf(exitDeclarationRules, breaks); rule != "" {
		return rule
	}
	if !hashVerifies(key, textAt(d, "signature"), without(d, "signature"), "kern.emergency", schemaNetwork) {
		return "wrong_backup_signature"
	}
	return ""
}

// exitPairRule gives that of two of them by one backup key: the one of their
// validator, or one that signed a declaration a block of this exit took.
func exitPairRule(state, record map[string]any, holder, key string, first, second map[string]any, level int64) string {
	its := emergencyBackupKey(state, record, holder, level) == key
	history := objectsOf(listAt(state, "regimes"))
	since := number(history[len(history)-1]["level"])
	for _, line := range linesOf(record, holder) {
		its = its || line["role"] == "signed" && line["backup_key"] == key && number(line["level"]) >= since
	}
	breaks := map[string]bool{"outside_the_validators": !validatorsAt(state)[holder],
		"not_in_the_exit": lastRegime(state) != "exit", "not_its_backup_key": !its || broughtByTheExit(state, holder, key),
		"evidence_too_old": leftTooLongAgo(state, holder, level), "silenced_already": silencedIn(record, holder)}
	for _, d := range []map[string]any{first, second} {
		breaks["wrong_backup_signature"] = breaks["wrong_backup_signature"] ||
			!hashVerifies(key, textAt(d, "signature"), without(d, "signature"), "kern.emergency", schemaNetwork)
	}
	return firstOf(exitPairRules, breaks)
}

func instanceProposerOf(state map[string]any, crisis, round int64) string {
	validators := state["validators"].([]any)
	return validators[(crisis-1+round)%int64(len(validators))].(map[string]any)["address"].(string)
}

func keyInD(declarations []any, holder string) string {
	for _, item := range declarations {
		if d := item.(map[string]any); d["validator"] == holder {
			return d["emergency_key"].(string)
		}
	}
	return ""
}

func instanceMessageRule(state, record, block, m map[string]any) string {
	declarations := block["declarations"].([]any)
	holder := m["validator"].(string)
	switch {
	case number(m["crisis"]) != number(record["crisis"]):
		return "not_this_crisis"
	case m["block_hash"] != blockHash(block["header"].(map[string]any)):
		return "not_its_block"
	case silencedIn(record, holder):
		return "silenced"
	case m["kind"] == "propose" && holder != instanceProposerOf(state, number(m["crisis"]), number(m["round"])):
		return "not_its_turn"
	}
	key := keyInD(declarations, holder)
	if key == "" {
		return "not_in_d"
	}
	if !hashVerifies(key, m["signature"].(string), without(m, "signature"), emergencyPurposes[m["kind"].(string)],
		schemaNetwork) {
		return "wrong_instance_signature"
	}
	return ""
}

// shownUntil is the last level at which a block takes the evidence of a fault,
// once the network has left the emergency (section 9.38): a window after the
// level of the fault, or after the first level of the exit for one that is
// older. In an emergency there is none.
func shownUntil(state, fault map[string]any) (uint64, bool) {
	history := objectsOf(listAt(state, "regimes"))
	last := history[len(history)-1]
	if last["regime"] != "exit" {
		return 0, false
	}
	from := levelAt(last, "level")
	if hasMember(fault, "level") && levelAt(fault, "level") > from {
		from = levelAt(fault, "level")
	}
	return from + levelAt(mapAt(state, "constants"), "report_window_blocks"), true
}

func emergencyEvidenceRule(state, record, evidence map[string]any, level uint64) string {
	vote, place := mapAt(evidence, "vote_a"), "crisis"
	if lastRegime(state) == "normal" {
		return "not_this_crisis"
	}
	at := lastDeparture(state) + 1 // where a vote of the instance is read: at the level after the first emergency block
	if hasMember(vote, "level") {
		place = "level" // two votes of a block of the emergency after the first
		if levelAt(vote, "level") < at || levelAt(vote, "level") > level {
			return "not_this_crisis"
		}
		at = levelAt(vote, "level")
	} else if number(vote["crisis"]) != number(record["crisis"]) {
		return "not_this_crisis"
	}
	if until, ends := shownUntil(state, vote); ends && level > until {
		return "evidence_too_old"
	}
	punished := objectsOf(listAt(record, "punished"))
	faults := 0 // those of this validator: each has 16 of the crisis at most
	for _, offence := range punished {
		if offence["validator"] == vote["validator"] {
			faults++
		}
		same := hasMember(offence, place)
		for _, name := range []string{"validator", "kind", place, "round"} {
			same = same && sameValue(offence[name], vote[name])
		}
		if same {
			return "punished_already"
		}
	}
	if faults >= 16 {
		return "faults_full"
	}
	key := currentText(state, textAt(vote, "validator"), at) // the one key that a vote of that level counts by
	for _, name := range []string{"vote_a", "vote_b"} {
		each := mapAt(evidence, name)
		if !strings.HasPrefix(key, "kpk3.") || !hashVerifies(key, textAt(each, "signature"), without(each, "signature"),
			emergencyPurposes[textAt(each, "kind")], schemaNetwork) {
			return "wrong_instance_signature"
		}
	}
	return ""
}

// levelOfD is the level at which the backup key of a declaration of D is
// read: the level of P, or the level after it for a validator whose
// withdrawal block P included, whose new backup key counts from there.
func levelOfD(state, record map[string]any, item any) int64 {
	level := number(state["level"])
	withdrawals, _ := record["withdrawals"].(map[string]any)[item.(map[string]any)["validator"].(string)].([]any)
	for _, withdrawal := range withdrawals {
		if number(withdrawal.(map[string]any)["level"]) == level {
			return level + 1
		}
	}
	return level
}

func firstBlockRule(state, parent, record, block map[string]any) (string, string) {
	header, declarations := block["header"].(map[string]any), block["declarations"].([]any)
	switch {
	case number(header["level"]) != number(state["level"])+1:
		return "not_after_p", "header.level"
	case header["parent_hash"] != blockHash(parent):
		return "not_on_p", "header.parent_hash"
	case number(header["crisis"]) != number(record["crisis"]):
		return "not_this_crisis", "header.crisis"
	case header["previous_checkpoint"] != record["checkpoint"]:
		return "wrong_checkpoint", "header.previous_checkpoint"
	}
	minimum := number(state["constants"].(map[string]any)["min_block_seconds"])
	if number(header["timestamp"]) < number(parent["timestamp"])+minimum {
		return "too_close_to_p", "header.timestamp"
	}
	proposer := header["proposer"].(string)
	if proposer != instanceProposerOf(state, number(header["crisis"]), number(header["payload_round"])) {
		return "not_its_turn", "header.proposer"
	}
	key := keyInD(declarations, proposer)
	if key == "" {
		return "not_in_d", "header.proposer"
	}
	// The entry of the proposer, its header, then the others: a block it did not sign costs four signatures at most.
	order := []int{}
	for position, item := range declarations {
		if textAt(item.(map[string]any), "validator") == proposer {
			order = append([]int{position}, order...)
		} else {
			order = append(order, position)
		}
	}
	for rank, position := range order {
		d := declarations[position].(map[string]any)
		if broken, member := entryOfDRule(state, record, d); broken != "" {
			return broken, fmt.Sprintf("declarations.%d%s", position, member)
		}
		if hasHad(mapAt(state, "keys"), textAt(d, "validator"), textAt(d, "emergency_key")) {
			return "known_emergency_key", fmt.Sprintf("declarations.%d", position)
		}
		if rank == 0 && !hashVerifies(key, header["signature"].(string), without(header, "signature"), "kern.header",
			schemaNetwork) {
			return "wrong_first_header_signature", "header.signature"
		}
	}
	return "", ""
}

func finalFirstBlockRule(state, parent, record, final map[string]any) (string, string) {
	block, certificate := final["block"].(map[string]any), final["certificate"].(map[string]any)
	if !certifiesFirst(certificate, block["header"].(map[string]any)) {
		return "not_its_certificate", "certificate"
	}
	if rule, where := firstBlockRule(state, parent, record, block); rule != "" {
		return rule, where
	}
	signatures := certificate["signatures"].(map[string]any)
	declarations := block["declarations"].([]any)
	for _, holder := range sortedNames(signatures) {
		if silencedIn(record, holder) {
			return "silenced", "certificate.signatures." + holder
		}
		if keyInD(declarations, holder) == "" {
			return "not_in_d", "certificate.signatures." + holder
		}
	}
	for _, holder := range sortedNames(signatures) {
		vote := map[string]any{"kind": certificate["kind"], "crisis": certificate["crisis"],
			"round": certificate["round"], "block_hash": certificate["block_hash"], "validator": holder}
		if !hashVerifies(keyInD(declarations, holder), signatures[holder].(string), without(vote), "kern.endorse",
			schemaNetwork) {
			return "wrong_instance_signature", "certificate.signatures." + holder
		}
	}
	return "", ""
}

// checkEmergency reads the member "emergency" of the vectors of the profile.
func checkEmergency(raw []byte, network, other []byte) (int, int, int) {
	var whole map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&whole); err != nil {
		panic(err)
	}
	e := whole["emergency"].(map[string]any)
	reader := schemaNetwork
	schemaNetwork = network
	defer func() { schemaNetwork = reader }()
	message := unhex(e["message"].(string))

	// The text forms.
	decoders := map[string]func(string) error{
		"account_emergency_key":   func(t string) error { _, err := decodeText("kpk2.", 48, t); return err },
		"validator_emergency_key": func(t string) error { _, err := decodeText("kpk3.", 48, t); return err },
		"account_signature":       func(t string) error { _, err := decodeText("ksig2.", 16224, t); return err },
		"validator_signature":     func(t string) error { _, err := decodeText("ksig3.", 35664, t); return err },
	}
	forms := e["text_forms"].(map[string]any)
	for _, item := range forms["accepted"].([]any) {
		c := item.(map[string]any)
		size := int(number(c["bytes"]))
		data := pattern(size, int(number(c["factor"])), int(number(c["offset"])))
		prefix := map[string]string{"account_emergency_key": "kpk2.", "validator_emergency_key": "kpk3.",
			"account_signature": "ksig2.", "validator_signature": "ksig3."}[c["kind"].(string)]
		check("text of an emergency, "+c["kind"].(string), textOf(prefix, data) == c["text"] &&
			decoders[c["kind"].(string)](c["text"].(string)) == nil)
	}
	for _, item := range forms["refused"].([]any) {
		c := item.(map[string]any)
		check("refused, the text of an emergency: "+c["kind"].(string)+", "+c["why"].(string),
			decoders[c["kind"].(string)](c["text"].(string)) != nil)
	}

	// The signatures, each in its purpose alone, on one network.
	signatures := e["signatures"].([]any)
	for _, item := range signatures {
		c := item.(map[string]any)
		for _, purpose := range every {
			check(fmt.Sprintf("signature of a %s key, verified for %s", c["key"], purpose),
				hashVerifies(c["public_key"].(string), c["signature"].(string), message, purpose, network) ==
					(purpose == c["purpose"]))
		}
		check(fmt.Sprintf("signature of a %s key, on another network", c["key"]),
			!hashVerifies(c["public_key"].(string), c["signature"].(string), message, c["purpose"].(string), other))
	}

	// Signatures drawn at random, and each of them changed by one byte.
	drawn := e["random"].(map[string]any)
	key, _ := decodeText("kpk3.", 48, drawn["public_key"].(string))
	otherKey, _ := decodeText("kpk3.", 48, drawn["other_key"].(string))
	samples := drawn["signatures"].([]any)
	for i, item := range samples {
		c := item.(map[string]any)
		raw, _ := decodeText("ksig3.", 35664, c["signature"].(string))
		check(fmt.Sprintf("signature drawn at random %d", i),
			slhVerify("SLH-DSA-SHAKE-192f", unhex(c["message"].(string)), unhex(c["context"].(string)), raw, key))
	}
	long := drawn["long_context"].(map[string]any)
	longContext, longMessage := unhex(long["context"].(string)), unhex(long["message"].(string))
	longSignature, _ := decodeText("ksig3.", 35664, long["signature"].(string))
	check("a signature over a context of 256 bytes and a message, with no context",
		slhVerify("SLH-DSA-SHAKE-192f", join(longContext, longMessage), nil, longSignature, key))
	check("the same signature over the message with that context of 256 bytes, refused",
		!slhVerify("SLH-DSA-SHAKE-192f", longMessage, longContext, longSignature, key))
	changes := drawn["changed"].([]any)
	for _, item := range changes {
		c := item.(map[string]any)
		sample := samples[number(c["of"])].(map[string]any)
		msg, ctx := unhex(sample["message"].(string)), unhex(sample["context"].(string))
		raw, _ := decodeText("ksig3.", 35664, sample["signature"].(string))
		verifying, at := key, number(c["byte"])
		switch c["what"] {
		case "randomizer", "fors", "hypertree":
			raw[at] ^= 1
		case "message":
			msg[at] ^= 1
		case "context":
			ctx[at] ^= 1
		default:
			verifying = otherKey
		}
		check(fmt.Sprintf("signature drawn at random %d, changed in its %s", number(c["of"]), c["what"]),
			!slhVerify("SLH-DSA-SHAKE-192f", msg, ctx, raw, verifying))
	}

	// The objects: of their schema, with what they sign, verified in their purpose alone.
	objects := e["objects"].(map[string]any)
	for _, name := range sortedNames(objects) {
		entry := objects[name].(map[string]any)
		value := resolved(entry["object"], objects)
		schemaName := entry["schema"].(string)
		check("object of an emergency of its schema: "+name, emergencySchemas[schemaName](value) == "")
		if signs, signed := entry["signs"].(string); signed {
			o := value.(map[string]any)
			part, leftOut, signature := o, []string{"signature"}, ""
			if schemaName == "first emergency block" {
				part = o["header"].(map[string]any)
			}
			if schemaName == "withdrawal" {
				leftOut = append(leftOut, "declaration")
			}
			if schemaName == "emergency transaction" {
				leftOut = witnessFields
			}
			signature = part["signature"].(string)
			check("what is signed in "+name, same(without(part, leftOut...), signs))
			for _, purpose := range every {
				verified := hashVerifies(entry["key"].(string), signature, unhex(signs), purpose, network)
				check(fmt.Sprintf("the signature of %s, verified for %s", name, purpose),
					verified == (purpose == entry["purpose"]))
			}
		}
	}

	// The first emergency block: its roots, its hash and its short fingerprint; the proposers of the instance.
	block := resolved(objects["first block"].(map[string]any)["object"], objects).(map[string]any)
	header := block["header"].(map[string]any)
	values := e["first_block"].(map[string]any)
	written := strings.ToLower(base32.StdEncoding.EncodeToString(unhex(blockHash(header))[:20]))
	groups := []string{}
	for i := 0; i < 32; i += 4 {
		groups = append(groups, written[i:i+4])
	}
	check("the hash of the first emergency block", blockHash(header) == values["hash"])
	check("the short fingerprint of the first emergency block", strings.Join(groups, " ") == values["fingerprint"])
	check("the root of D", rootOf(block["declarations"].([]any)) == values["declarations_root"])
	check("the root of the headers", rootOf(block["headers"].([]any)) == values["headers_root"])
	// A block of an emergency after the first: the hash of section 9.7, which its messages and its certificate
	// name, each vote of the certificate verified with the key of its validator in D.
	later := resolved(objects["emergency header"].(map[string]any)["object"], objects).(map[string]any)
	laterHash := blockHash(later)
	check("the hash of a block of an emergency after the first", laterHash == e["later_block"].(map[string]any)["hash"])
	check("a block of an emergency after the first, on the first block", later["parent_hash"] == blockHash(header))
	laterCertificate := resolved(objects["emergency certificate"].(map[string]any)["object"], objects).(map[string]any)
	check("the certificate of a block of an emergency after the first names it",
		laterCertificate["block_hash"] == laterHash)
	for _, holder := range sortedNames(laterCertificate["signatures"].(map[string]any)) {
		vote := map[string]any{"kind": laterCertificate["kind"], "level": laterCertificate["level"],
			"round": laterCertificate["round"], "block_hash": laterHash, "validator": holder}
		signature := laterCertificate["signatures"].(map[string]any)[holder].(string)
		check("the vote under "+holder+" in the certificate of a block of an emergency",
			hashVerifies(keyInD(block["declarations"].([]any), holder), signature, without(vote), "kern.endorse", network))
	}
	// The pre endorsements of a block proposed again, in the instance and after it: the vote under an address has the
	// valid round of the certificate, and without it nothing verifies.
	for _, name := range []string{"certificate of a block proposed again", "emergency certificate of a block proposed again"} {
		lock := resolved(objects[name].(map[string]any)["object"], objects).(map[string]any)
		for _, holder := range sortedNames(lock["signatures"].(map[string]any)) {
			vote := map[string]any{"validator": holder}
			for member, value := range lock {
				if member != "signatures" {
					vote[member] = value
				}
			}
			key, signature := keyInD(block["declarations"].([]any), holder), lock["signatures"].(map[string]any)[holder].(string)
			check("the vote under "+holder+" in the "+name,
				hashVerifies(key, signature, without(vote), "kern.preendorse", network) &&
					!hashVerifies(key, signature, without(vote, "valid_round"), "kern.preendorse", network))
		}
	}
	// Transactions that a key of an emergency signs: what each signs, in its purpose alone, the second signature
	// of a rotation, by its new key, its witness leaf, and the root of those leaves.
	witnesses := e["witnesses"].(map[string]any)
	leaves := [][]byte{}
	for _, item := range witnesses["transactions"].([]any) {
		c := item.(map[string]any)
		tx := c["transaction"].(map[string]any)
		check("what a transaction of an emergency signs: "+c["why"].(string), same(without(tx, witnessFields...),
			c["signs"].(string)))
		for _, purpose := range every {
			check(fmt.Sprintf("the signature of a transaction of an emergency, verified for %s: %s", purpose,
				c["why"]), hashVerifies(c["key"].(string), tx["signature"].(string), unhex(c["signs"].(string)),
				purpose, network) == (purpose == c["purpose"]))
			if second, turns := tx["second_signature"].(string); turns {
				check(fmt.Sprintf("the second signature of a transaction of an emergency, verified for %s: %s", purpose,
					c["why"]), hashVerifies(textAt(mapAt(tx, "params"), "new_public_key"), second,
					unhex(c["signs"].(string)), purpose, network) == (purpose == "kern.rotate"))
			}
			if proof, given := tx["backup_signature"].(string); given {
				check(fmt.Sprintf("the signature of a new backup key, verified for %s: %s", purpose, c["why"]),
					hashVerifies(textAt(mapAt(tx, "params"), "new_backup_key"), proof, unhex(c["signs"].(string)), purpose,
						network) == (purpose == "kern.possess"))
			}
		}
		leaf := emergencyWitnessLeaf(tx)
		check("the witness leaf of a transaction of an emergency: "+c["why"].(string), same(leaf, c["leaf"].(string)))
		leaves = append(leaves, leaf)
	}
	check("the root of the witness leaves of an emergency", same(merkleRoot(network, leaves), witnesses["root"].(string)))
	world := e["world"].(map[string]any)
	state, parent := world["state"].(map[string]any), world["parent"].(map[string]any)
	for _, item := range e["proposers"].([]any) {
		c := item.(map[string]any)
		check(fmt.Sprintf("the proposer of round %s of crisis %s", c["round"], c["crisis"]),
			instanceProposerOf(state, number(c["crisis"]), number(c["round"])) == c["proposer"])
	}

	// The forms that are refused, and the objects judged on the state after P.
	refused := e["refused"].([]any)
	for _, item := range refused {
		c := item.(map[string]any)
		check("refused, an object of an emergency: "+c["why"].(string),
			emergencySchemas[c["schema"].(string)](madeOf(c, objects)) == c["rule"])
	}
	judged := e["judged"].([]any)
	for _, item := range judged {
		c := item.(map[string]any)
		state := state
		if given, ok := c["keys"].(map[string]any); ok {
			state = withRegistry(state, given)
		}
		for _, member := range []string{"regimes", "schemes"} {
			if given, ok := c[member].([]any); ok {
				state = withMember(state, member, given)
			}
		}
		kept := map[string]any{}
		for name, value := range world["record"].(map[string]any) {
			kept[name] = value
		}
		for name, value := range resolved(c["record"], objects).(map[string]any) {
			kept[name] = value
		}
		value := madeOf(c, objects).(map[string]any)
		rule, where := "", ""
		switch c["rule_of"] {
		case "declaration":
			rule = emergencyDeclarationRule(state, kept, value, number(c["level"]))
		case "withdrawal":
			rule = emergencyWithdrawalRule(state, kept, value, number(c["level"]))
		case "pair":
			rule = emergencyPairRule(state, kept, value, number(c["level"]))
		case "instance message":
			rule = instanceMessageRule(state, kept, block, value)
		case "evidence":
			at := uint64(number(state["level"])) + 1
			if hasMember(c, "level") {
				at = levelAt(c, "level")
			}
			rule = emergencyEvidenceRule(state, kept, value, at)
		case "first block":
			rule, where = firstBlockRule(state, parent, kept, value)
		case "final first block":
			rule, where = finalFirstBlockRule(state, parent, kept, value)
		}
		expected, _ := c["rule"].(string)
		wantWhere, _ := c["where"].(string)
		check("judged on the state after P: "+c["why"].(string), rule == expected && where == wantWhere)
	}
	// The validators whose hybrid signature a block that carries withdrawals counts.
	lifts := e["lifting"].([]any)
	for _, item := range lifts {
		c := item.(map[string]any)
		kept := map[string]any{}
		for name, value := range world["record"].(map[string]any) {
			kept[name] = value
		}
		for name, value := range resolved(c["record"], objects).(map[string]any) {
			kept[name] = value
		}
		found := liftedBy(withMember(state, "emergency", kept), madeOf(c, objects).(map[string]any))
		names := []any{}
		for _, name := range sortedNames(asSet(found.holders)) {
			names = append(names, name)
		}
		mine, _ := canonicalJSON(names)
		theirs, _ := canonicalJSON(c["lifts"])
		check("lifted by a block: "+c["why"].(string), bytes.Equal(mine, theirs) && found.block == c["block_hash"])
	}
	return len(signatures) + len(samples) + len(objects) + len(leaves), len(changes),
		len(refused) + len(judged) + len(lifts)
}

// asSet is a set of names as the map whose names it is.
func asSet(names map[string]bool) map[string]any {
	out := map[string]any{}
	for name := range names {
		out[name] = true
	}
	return out
}

// ---------------------------------------------------------------- the passages between the regimes
//
// The closed table of section 9.34: from which regime to which, whether it
// comes after a crisis (-1: before any, 1: after one, 0: either way), what
// authorizes it, nothing for a line that is reserved, and whether it retires
// the scheme of every day.

var passageTable = []struct {
	name, from, to string
	when           int
	authority      string
	retires        bool
}{
	{"departure", "normal", "emergency", -1, "final_first_block", true},
	{"exit", "emergency", "exit", 0, "exit_votes", false},
	{"renewal", "exit", "normal", 0, "", false},
	{"replacement", "normal", "normal", 0, "", true},
	{"later_departure", "normal", "emergency", 1, "final_first_block", true},
}

var passageRules = []string{"retired_scheme", "not_in_the_table", "reserved", "history_full"}

// admittedPassage is the line of the table that admits a passage asked of a
// state, or the first rule the passage breaks.
func admittedPassage(state, asks map[string]any) (string, string) {
	history := objectsOf(listAt(state, "regimes"))
	last := history[len(history)-1]
	for _, scheme := range listAt(asks, "activates") {
		for _, entry := range objectsOf(listAt(state, "schemes")) {
			if number(entry["scheme"]) == number(scheme) && entry["status"] == "retired" {
				return "", "retired_scheme"
			}
		}
	}
	authority, _ := asks["authority"].(string)
	crises := number(last["crisis"])
	for _, line := range passageTable {
		fits := line.from == last["regime"] && line.to == asks["regime"] && line.authority == authority &&
			(line.when == 0 || (line.when > 0) == (crises > 0))
		for _, scheme := range listAt(asks, "retires") {
			fits = fits && line.retires && number(scheme) == 1
		}
		switch {
		case !fits:
		case line.authority == "":
			return "", "reserved"
		case len(history) >= 3073:
			return "", "history_full"
		default:
			return line.name, ""
		}
	}
	return "", "not_in_the_table"
}

// wholeCycles is a history of whole cycles, one passage at each level.
func wholeCycles(count int) []any {
	history := []any{}
	for level := 0; level <= 3*count; level++ {
		history = append(history, map[string]any{"regime": []string{"normal", "emergency", "exit"}[level%3],
			"level": levelOf(uint64(level)), "crisis": levelOf(uint64((level + 2) / 3))})
	}
	return history
}

func orNothing(text *string) string {
	if text == nil {
		return ""
	}
	return *text
}

// ---------------------------------------------------------------- what outlives an emergency
//
// The member "exit" of profile.json, written from docs/api-stability.md,
// section 9, and from the note: the contexts of an exit.

func checkExit(raw []byte, network, other []byte) (int, int) {
	var whole map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&whole); err != nil {
		panic(err)
	}
	e := whole["exit"].(map[string]any)
	message := unhex(e["message"].(string))
	signatures, outside := e["signatures"].([]any), e["out_of_purpose"].([]any)
	for i, item := range append(append([]any{}, signatures...), outside...) {
		c := item.(map[string]any)
		for _, purpose := range every {
			check(fmt.Sprintf("a signature of an exit, of a %s key for %s, verified for %s", c["key"], c["purpose"], purpose),
				hashVerifies(c["public_key"].(string), c["signature"].(string), message, purpose, network) ==
					(i < len(signatures) && purpose == c["purpose"]))
		}
		check(fmt.Sprintf("a signature of an exit, of a %s key for %s, on another network", c["key"], c["purpose"]),
			!hashVerifies(c["public_key"].(string), c["signature"].(string), message, c["purpose"].(string), other))
	}
	// The address of an account whose first pair is of scheme 2.
	address := e["address"].(map[string]any)
	first, backup := pattern(48, 13, 7), pattern(48, 11, 5)
	written, digest := addressOfPair(network, 0x02, first, backup)
	elsewhere, _ := addressOfPair(other, 0x02, first, backup)
	check("the address of a first pair of scheme 2", written == address["address"] &&
		same(digest, address["hash"].(string)))
	check("the address of a first pair of scheme 2 on another network", elsewhere == address["address_other_network"])
	// Which backup key an address has at a level, through two crises. Where the record holds nothing of the
	// address, and no key waited at a departure, the registry alone gives the same one.
	backups := mapAt(e, "backup_keys")
	for _, c := range objectsOf(listAt(backups, "cases")) {
		state := mapAt(backups, "state")
		for _, member := range []string{"regimes", "schemes", "keys"} {
			state = withMember(state, member, c[member])
		}
		key, _ := c["key"].(string)
		check("the backup key: "+textAt(c, "why"),
			emergencyBackupKey(state, mapAt(c, "record"), textAt(c, "holder"), int64(levelAt(c, "level"))) == key)
		if c["of_the_registry"] == true {
			written := ""
			if found := currentBackupKey(state, textAt(c, "holder"), levelAt(c, "level")); found != nil {
				written = textOf("kbk1.", found)
			}
			check("the backup key that the registry alone gives: "+textAt(c, "why"), written == key)
		}
	}
	// Which key signs for an address at a level.
	signing := e["signing"].(map[string]any)
	cases := objectsOf(signing["cases"].([]any))
	for _, c := range cases {
		state := signing["state"].(map[string]any)
		for _, member := range []string{"regimes", "schemes", "keys", "emergency"} {
			if given, ok := c[member]; ok {
				state = withMember(state, member, given)
			}
		}
		at := levelAt(c, "level")
		if hasMember(c, "authorizes_at") {
			at = levelAt(c, "authorizes_at")
		}
		key := signingKey(state, textAt(c, "holder"), levelAt(c, "level"), at, c["lifted"] == true)
		prefix, _ := c["key"].(string)
		check("the key that signs: "+textAt(c, "why"), strings.HasPrefix(key, prefix) && (prefix == "") == (key == ""))
	}
	// The votes for the exit, each judged by the rules of section 9.37 on a state in an emergency; then the count of
	// those a record holds.
	votes := mapAt(e, "votes")
	reader := schemaNetwork
	schemaNetwork = network
	defer func() { schemaNetwork = reader }()
	check("the number and the fingerprint of the rules of the exit",
		number(votes["exit_rules"]) == exitRules && votes["fingerprint"] == exitFingerprint())
	brokenByAVote := map[string]bool{}
	for _, c := range objectsOf(listAt(votes, "cases")) {
		state, record := mapAt(votes, "state"), mapAt(votes, "record")
		for _, member := range []string{"regimes", "schemes", "keys"} {
			if given, ok := c[member]; ok {
				state = withMember(state, member, given)
			}
		}
		if given, ok := c["record"].(map[string]any); ok {
			for name, value := range given {
				record = withMember(record, name, value)
			}
		}
		vote := mapAt(c, "vote")
		rule, _ := c["rule"].(string)
		brokenByAVote[rule] = true
		check("the form of a vote for the exit: "+textAt(c, "why"), anExitVote(vote) == "")
		check("a vote for the exit: "+textAt(c, "why"), exitVoteRule(state, record, vote, levelAt(c, "level")) == rule)
	}
	for _, rule := range exitVoteRules {
		check("a vote for the exit that breaks "+rule, brokenByAVote[rule])
	}
	for _, c := range objectsOf(listAt(votes, "counts")) {
		record := withMember(mapAt(votes, "record"), "exit_votes", c["exit_votes"])
		if hasMember(c, "exit_level") {
			record = withMember(record, "exit_level", c["exit_level"])
		}
		state := map[string]any{"consensus_set": c["consensus_set"], "constants": c["constants"], "emergency": record}
		countExitVotes(state, levelAt(c, "level"))
		// Two numbers, or nothing twice.
		check("the count of the votes for the exit: "+textAt(c, "why"), record["exit_level"] == c["starts"])
	}
	// What validators declare once the network has left the emergency, and the pairs of two such declarations, by the
	// rules of section 9.38.
	late := mapAt(e, "declarations")
	broken, brokenByAPair := map[string]bool{}, map[string]bool{}
	for _, c := range objectsOf(listAt(late, "cases")) {
		state, record := mapAt(late, "state"), mapAt(late, "record")
		for _, member := range []string{"regimes", "schemes", "keys"} {
			if given, ok := c[member]; ok {
				state = withMember(state, member, given)
			}
		}
		for name, value := range mapAt(c, "record") {
			record = withMember(record, name, value)
		}
		judged, why := mapAt(c, "object"), textAt(c, "why")
		rule, _ := c["rule"].(string)
		if judged["kind"] == "declaration_pair" {
			brokenByAPair[rule] = true
			check("the form of a pair after the exit: "+why, aDeclarationPair(judged) == "")
			check("a pair after the exit: "+why,
				emergencyPairRule(state, record, judged, int64(levelAt(c, "level"))) == rule)
			continue
		}
		broken[rule] = true
		check("the form of a declaration after the exit: "+why, anExitDeclaration(judged) == "")
		check("a declaration after the exit: "+why, exitDeclarationRule(state, record, judged, levelAt(c, "level")) == rule)
	}
	for _, rule := range exitDeclarationRules {
		check("a declaration after the exit that breaks "+rule, broken[rule])
	}
	for _, rule := range exitPairRules {
		check("a pair after the exit that breaks "+rule, brokenByAPair[rule])
	}
	return len(signatures) + len(outside), len(cases) + len(listAt(backups, "cases")) + len(listAt(votes, "cases")) +
		len(listAt(votes, "counts")) + len(listAt(late, "cases"))
}
