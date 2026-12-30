# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""No value a visitor gives reshapes the URL the explorer sends to the
interface of the node.

Every value placed in the path of a request is one of the text forms of
structure version 1, and nothing else (docs/api-stability.md, section
9.2, and docs/hybrid-signatures.md, section 5): an address as kern/keys.py
writes it, 75 characters of base 58 that hold the prefix of an address;
a hash as kern/schemas.py writes it, 96 hexadecimal digits in lower case;
a level, a whole number from 0 to 2^63 - 1, written in decimal digits.

An address is of one network: the explorer reads its checksum itself, with
the identifier of the network, and says of every text what kern/keys.py
says of it."""

import asyncio
import random
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import pytest

import chain_v1
import identities_v1
from kern import keys
from kern_explorer import client as explorer_client
from kern_explorer.client import KernRpcClient

NETWORK = identities_v1.NETWORK


class _Recorder:
    def __init__(self):
        self.paths = []


def _client_recording():
    c = KernRpcClient("http://127.0.0.1:1")
    rec = _Recorder()

    async def fake_get(path):
        rec.paths.append(path)
        return {}
    c._get = fake_get  # type: ignore[method-assign]
    return c, rec


def _text_of(number: int) -> str:
    """A number written in the 58 characters of an address, most
    significant first."""
    digits = []
    while number:
        number, remainder = divmod(number, 58)
        digits.append(keys._BASE58[remainder])
    return "".join(reversed(digits))


def _edges() -> tuple[str, str]:
    """The lowest and the highest texts that hold the prefix of an
    address: the prefix, then 52 bytes all zero, or all one."""
    low = int.from_bytes(keys.ADDRESS_PREFIX + bytes(52), "big")
    high = int.from_bytes(keys.ADDRESS_PREFIX + b"\xff" * 52, "big")
    return _text_of(low), _text_of(high)


ACCOUNT = chain_v1.address("an account the explorer is asked about")
CONTRACT = keys.contract_address(NETWORK, bytes(range(48)))
BLOCK_HASH = "0123456789abcdef" * 6


@pytest.mark.parametrize("bad", [
    "../admin", "kn1abc/../../x", "kn1x?y=1", "kn1x#frag", "%2e%2e%2f",
    "http://evil", "", "kn1" + "0" * 34, 42, None,
    "kn1QzHmgDwWiCHQaVof4mHVK7qgSmGioGond",                   # the form of the devnet: 36 characters
    ACCOUNT[:-1], ACCOUNT + "1", ACCOUNT[:-1] + "0", ACCOUNT[:-1] + "l",
    ACCOUNT[:40] + "/" + ACCOUNT[41:], ACCOUNT[:40] + "%" + ACCOUNT[41:], ACCOUNT + "\n", " " + ACCOUNT[1:],
    "kn2" + ACCOUNT[3:], "KN1" + ACCOUNT[3:],
    "kn1" + "1" * 72, "kn1" + "z" * 72,                       # 75 characters of the alphabet, outside the prefix
])
def test_address_outside_allowlist_is_refused(bad):
    c, rec = _client_recording()
    for call in (c.balance, c.nonce, c.contract):
        with pytest.raises(ValueError):
            asyncio.run(call(bad))
    assert rec.paths == []
    asyncio.run(c.close())


@pytest.mark.parametrize("address", [ACCOUNT, CONTRACT, *_edges()])
def test_real_address_passes_unchanged(address):
    c, rec = _client_recording()
    asyncio.run(c.balance(address))
    asyncio.run(c.nonce(address))
    asyncio.run(c.contract(address))
    assert rec.paths == [f"/chain/balance/{address}", f"/chain/nonce/{address}", f"/chain/contract/{address}"]
    asyncio.run(c.close())


def test_the_edges_of_the_prefix_are_the_edges_of_the_form():
    """One step outside the lowest and the highest text that hold the
    prefix of an address is no address any more."""
    low, high = _edges()
    below = _text_of(int.from_bytes(keys.ADDRESS_PREFIX + bytes(52), "big") - 1)
    above = _text_of(int.from_bytes(keys.ADDRESS_PREFIX + b"\xff" * 52, "big") + 1)
    assert len(below) == len(above) == keys.ADDRESS_CHARACTERS
    assert explorer_client.is_address(low) and explorer_client.is_address(high)
    assert not explorer_client.is_address(below) and not explorer_client.is_address(above)


def test_the_form_of_an_address_is_the_one_kern_keys_writes():
    """The explorer imports nothing of the node: it keeps the alphabet, the
    length and the prefix of an address, which are those of kern/keys.py."""
    assert explorer_client.ADDRESS_ALPHABET == keys._BASE58
    assert explorer_client.ADDRESS_CHARACTERS == keys.ADDRESS_CHARACTERS == 75
    assert explorer_client.ADDRESS_PREFIX == keys.ADDRESS_PREFIX
    assert explorer_client.HASH_DIGITS == 2 * keys.HASH_BYTES == 96
    assert explorer_client.LEVEL_MAX == 2**63 - 1


def _of_the_network(address: str, network_id: bytes) -> bool:
    """What kern/keys.py says: whether a text is an address of a network."""
    try:
        keys.hash_from_address(network_id, address)
    except ValueError:
        return False
    return True


def test_the_checksum_of_an_address_is_read_as_kern_keys_reads_it():
    """Addresses drawn on networks drawn, each as it is written, then with
    one character changed for another of the alphabet, at a place drawn and
    at its end, and as it reads on another network: the explorer and
    kern/keys.py say the same of each."""
    draw = random.Random(20261229)
    said = []
    for _ in range(200):
        network, another = draw.randbytes(32), draw.randbytes(32)
        address = keys.address_from_hash(network, draw.randbytes(48))
        assert explorer_client.is_address_of(address, network.hex())
        texts = [address]
        for place in (draw.randrange(len(address)), len(address) - 1):
            changed = draw.choice(keys._BASE58.replace(address[place], ""))
            texts.append(address[:place] + changed + address[place + 1:])
        for text in texts:
            for read_on in (network, another):
                verdict = _of_the_network(text, read_on)
                assert explorer_client.is_address_of(text, read_on.hex()) is verdict, (text, read_on.hex())
                said.append(verdict)
    assert said.count(True) == 200                             # the address as it is written, on its network


@pytest.mark.parametrize("address, network", [
    (CONTRACT, NETWORK.hex()[:-1]), (CONTRACT, NETWORK.hex().upper()), (CONTRACT, NETWORK), (CONTRACT, None),
    (CONTRACT[:-1], NETWORK.hex()), (None, NETWORK.hex()), ("", NETWORK.hex())])
def test_what_is_no_address_or_no_network_is_no_address_of_a_network(address, network):
    assert explorer_client.is_address_of(CONTRACT, NETWORK.hex())
    assert not explorer_client.is_address_of(address, network)


@pytest.mark.parametrize("bad", [-1, True, False, "3", 1.0, None, 2**63, 10**19])
def test_block_level_must_be_a_level(bad):
    c, rec = _client_recording()
    with pytest.raises(ValueError):
        asyncio.run(c.block(bad))
    assert rec.paths == []
    asyncio.run(c.close())


@pytest.mark.parametrize("level", [0, 1, 2**63 - 1])
def test_a_level_is_written_in_digits(level):
    c, rec = _client_recording()
    asyncio.run(c.block(level))
    assert rec.paths == [f"/chain/block/{level}"]
    asyncio.run(c.close())


@pytest.mark.parametrize("bad", [
    "../" + "a" * 93, "ab" * 32, BLOCK_HASH[:-1], BLOCK_HASH + "0", BLOCK_HASH.upper(),
    BLOCK_HASH[:-1] + "g", "0x" + BLOCK_HASH[2:], BLOCK_HASH[:95] + "/", 7, None,
])
def test_block_hash_must_be_96_hex_digits(bad):
    c, rec = _client_recording()
    with pytest.raises(ValueError):
        asyncio.run(c.block_by_hash(bad))
    assert rec.paths == []
    asyncio.run(c.close())


def test_a_block_hash_passes_unchanged():
    c, rec = _client_recording()
    asyncio.run(c.block_by_hash(BLOCK_HASH))
    assert rec.paths == ["/chain/block/by_hash/" + BLOCK_HASH]
    asyncio.run(c.close())
