# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""
kern_explorer.client
====================

Async HTTP client for the Kern node RPC.

The indexer uses this to tail the chain. The web app uses this for what
the index does not hold: the balance and the nonce of an account, the
validators, the state of governance.

Design choices:
- httpx for async (mature, well-tested; aiohttp would also work but
  httpx has a nicer API for this size of client)
- All endpoints return parsed JSON; on an HTTP error, and on an answer
  that is not JSON, we raise KernRpcError with the status code, the body
  and the delay the node joins to a refusal: callers decide whether to
  retry, log, or surface
- Reasonable per-request timeout (10s) so a stuck node doesn't freeze
  the indexer; the indexer's loop has its own retry logic
"""

from __future__ import annotations

import hashlib
import re
from typing import Any, Optional
from urllib.parse import quote

import httpx


# Every value placed in the path of a request to the node is one of the text
# forms of structure version 1, and nothing else (docs/api-stability.md,
# section 9.2; docs/hybrid-signatures.md, section 5), then is
# percent-encoded with no safe characters: no "../", "?", "#" or "%2F" can
# steer the request to another path or query of the node.
#
# An address is 75 characters of base 58 whose value holds the prefix of an
# address, then a hash of 48 bytes and a checksum of 4, as kern/keys.py
# writes it. The checksum is of one network: is_address_of reads it, with
# the identifier of the network the index holds. The explorer imports
# nothing of the node.
ADDRESS_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
ADDRESS_CHARACTERS = 75
ADDRESS_PREFIX = bytes.fromhex("7b0339")
_ADDRESS_CHECKSUM_BYTES = 4
_ADDRESS_TAIL_BYTES = 48 + _ADDRESS_CHECKSUM_BYTES
_ADDRESS_LOWEST = int.from_bytes(ADDRESS_PREFIX + bytes(_ADDRESS_TAIL_BYTES), "big")
_ADDRESS_HIGHEST = int.from_bytes(ADDRESS_PREFIX + b"\xff" * _ADDRESS_TAIL_BYTES, "big")
_ADDRESS_VALUES = {character: value for value, character in enumerate(ADDRESS_ALPHABET)}
_ADDRESS_RE = re.compile(r"kn1[%s]{%d}" % (ADDRESS_ALPHABET, ADDRESS_CHARACTERS - 3))
# A hash is 48 bytes in lower-case hexadecimal (section 9.2): the hash of a
# block, the identifier of a transaction, of a proposal, of an attestation.
HASH_DIGITS = 96
HASH_RE = re.compile(r"[0-9a-f]{%d}" % HASH_DIGITS)
# A level is a whole number from 0 to 2^63 - 1 (section 9.2), and a round one from 0 to 2^32 - 1.
LEVEL_MAX = 2**63 - 1
ROUND_MAX = 2**32 - 1
# The identifier of a network is 32 bytes in lower-case hexadecimal (section 9.2).
NETWORK_RE = re.compile(r"[0-9a-f]{64}")
# The delay a node joins to a refusal (`Retry-After`), in whole seconds.
RETRY_AFTER_RE = re.compile(r"[0-9]{1,9}")
# The domain of the checksum of an address (docs/hybrid-signatures.md, section 4.1).
_CHECKSUM_DOMAIN = b"kern.checksum"


def _address_value(value: Any) -> Optional[int]:
    """The number an address writes in base 58, or None for what is not of
    the form of an address."""
    if not isinstance(value, str) or _ADDRESS_RE.fullmatch(value) is None:
        return None
    number = 0
    for character in value:
        number = number * 58 + _ADDRESS_VALUES[character]
    return number if _ADDRESS_LOWEST <= number <= _ADDRESS_HIGHEST else None


def is_address(value: Any) -> bool:
    """Whether a value is an address of structure version 1 in its text
    form: 75 characters of base 58, beginning with `kn1`, whose value
    holds the prefix of an address. Never raises."""
    return _address_value(value) is not None


def is_address_of(value: Any, network: Any) -> bool:
    """Whether a value is an address of a network, given by its identifier
    in hexadecimal: the form of an address, and the checksum of that
    network, the first four bytes of SHA3-384 over the length of the name
    of its domain, that name, the network, and the prefix and the hash the
    address holds (docs/hybrid-signatures.md, sections 4.1 and 5). A
    damaged address is one of no network. Never raises."""
    number = _address_value(value)
    if number is None or not is_network(network):
        return False
    raw = number.to_bytes(len(ADDRESS_PREFIX) + _ADDRESS_TAIL_BYTES, "big")
    body, checksum = raw[:-_ADDRESS_CHECKSUM_BYTES], raw[-_ADDRESS_CHECKSUM_BYTES:]
    named = bytes([len(_CHECKSUM_DOMAIN)]) + _CHECKSUM_DOMAIN + bytes.fromhex(network)
    return hashlib.sha3_384(named + body).digest()[:_ADDRESS_CHECKSUM_BYTES] == checksum


def is_hash(value: Any) -> bool:
    """Whether a value is a hash of structure version 1: 96 hexadecimal
    digits in lower case. Never raises."""
    return isinstance(value, str) and HASH_RE.fullmatch(value) is not None


def is_level(value: Any, highest: int = LEVEL_MAX) -> bool:
    """Whether a value is a level: an integer from 0 to 2^63 - 1, and not
    a boolean; or from 0 to `highest`. Never raises."""
    return not isinstance(value, bool) and isinstance(value, int) and 0 <= value <= highest


def is_network(value: Any) -> bool:
    """Whether a value is the identifier of a network: 64 hexadecimal
    digits in lower case. Never raises."""
    return isinstance(value, str) and NETWORK_RE.fullmatch(value) is not None


def _safe_address(value: Any) -> str:
    if not is_address(value):
        raise ValueError("invalid address")
    return quote(value, safe="")


def _safe_hash(value: Any, what: str) -> str:
    if not is_hash(value):
        raise ValueError(f"invalid {what}")
    return quote(value, safe="")


def _safe_level(level: Any) -> str:
    """A level, written in decimal digits."""
    if not is_level(level):
        raise ValueError("invalid block level")
    return str(level)


class KernRpcError(Exception):
    """Raised when the Kern RPC returns a non-success status, answers
    something that is not JSON, or is unreachable (status 0), an address
    that leads nowhere included.
    `retry_after` is the delay the node joins to its refusal, in seconds,
    or None."""

    def __init__(self, status: int, body: str, url: str, retry_after: Optional[float] = None) -> None:
        super().__init__(f"RPC {status} from {url}: {body[:200]}")
        self.status = status
        self.body = body
        self.url = url
        self.retry_after = retry_after


def _answer(r: httpx.Response, url: str) -> Any:
    """The JSON of an answer of the node."""
    if r.status_code >= 400:
        delay = r.headers.get("Retry-After", "")
        raise KernRpcError(r.status_code, r.text, url,
                           float(delay) if RETRY_AFTER_RE.fullmatch(delay) is not None else None)
    try:
        return r.json()
    except (ValueError, RecursionError):
        raise KernRpcError(r.status_code, "an answer that is not JSON", url) from None


class KernRpcClient:
    """Async client wrapping the Kern node RPC.

    Use as an async context manager OR call .close() explicitly when done."""

    def __init__(self, base_url: str = "http://127.0.0.1:8732", timeout: float = 10.0) -> None:
        self.base_url = base_url.rstrip("/")
        self._client = httpx.AsyncClient(timeout=timeout)

    async def __aenter__(self) -> "KernRpcClient":
        return self

    async def __aexit__(self, *exc_info: Any) -> None:
        await self.close()

    async def close(self) -> None:
        await self._client.aclose()

    # --- low-level ---------------------------------------------------------

    async def _get(self, path: str) -> Any:
        url = f"{self.base_url}{path}"
        try:
            r = await self._client.get(url)
        except Exception as e:              # not httpx.HTTPError alone: a port that is none, or no URL, raises others
            raise KernRpcError(0, str(e), url) from e
        return _answer(r, url)

    async def _post(self, path: str, body: bytes) -> Any:
        url = f"{self.base_url}{path}"
        try:
            r = await self._client.post(url, content=body, headers={"Content-Type": "application/json"})
        except Exception as e:              # as for `_get`
            raise KernRpcError(0, str(e), url) from e
        return _answer(r, url)

    # --- chain ------------------------------------------------------------
    # The answers are those of kern/rpc.py, on the objects of structure
    # version 1 (docs/api-stability.md, section 9).

    async def head(self) -> dict:
        """The head: {level, hash, timestamp, proposer, txs, header}."""
        return await self._get("/chain/head")

    async def block(self, level: int) -> dict:
        """What the node holds at a level: the final block, {block,
        certificate}, with its hash, `hash`, and the identifier of each of
        its transactions, `transaction_ids`, in their order; at level 0,
        the genesis and the hash of the block of level 0."""
        return await self._get(f"/chain/block/{_safe_level(level)}")

    async def block_by_hash(self, block_hash: str) -> dict:
        """The same, by the hash of the block."""
        return await self._get(f"/chain/block/by_hash/{_safe_hash(block_hash, 'block hash')}")

    async def balance(self, address: str) -> dict:
        """{address, balance}, the balance in mukrn."""
        return await self._get(f"/chain/balance/{_safe_address(address)}")

    async def nonce(self, address: str) -> dict:
        """{address, nonce, has_key}: whether the registry holds a key of
        the address at the next level."""
        return await self._get(f"/chain/nonce/{_safe_address(address)}")

    async def contract(self, address: str) -> Optional[dict]:
        """{address, code, storage}, or None when the address holds no contract."""
        try:
            return await self._get(f"/chain/contract/{_safe_address(address)}")
        except KernRpcError as e:
            if e.status == 404:
                return None
            raise

    async def mempool(self) -> dict:
        """{size, returned, hashes}: how many transactions wait, and the
        identifiers of at most a thousand of them."""
        return await self._get("/chain/mempool")

    async def validators(self) -> list[dict]:
        """The validators of the next level, each {address, stake}."""
        return await self._get("/chain/validators")

    async def health(self) -> dict:
        """{ok, chain_id, network_id, level, peers, mempool}."""
        return await self._get("/chain/health")

    async def governance(self) -> dict:
        return await self._get("/chain/governance")

    async def inject_transaction(self, body: bytes) -> dict:
        """Sends a transaction, the bytes of its canonical JSON as its
        sender encoded them (section 9.4): the node reads those bytes and
        nothing else. Answers {hash}, the identifier of the transaction."""
        return await self._post("/chain/inject_transaction", body)
