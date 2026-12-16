"""Resolve the current manifest through two caller-supplied Base transports."""
from dataclasses import dataclass
from types import MappingProxyType
from typing import Callable, Mapping
import re

from eth_hash.auto import keccak

POINTER = "0x73aea738b6842acd9d14fae4ccac34e7263fb34b"
RUNTIME = "0xdcf0218291205f8d4727304ed5417c0ce13424290157d6776cbffa9c22710b70"
ROLES = ("kernel", "eligibilityVerifier", "beneficiaryVerifier", "escrow", "promises",
         "projectPool", "bonds", "court", "recoursePool", "settlement",
         "ownerAuthorization", "ownershipRegistry", "claimValidation")


class VerificationError(ValueError):
    """The readers could not establish a current, consistent deployment."""


@dataclass(frozen=True)
class Provider:
    operator: str
    request: Callable[[str, list], object]


@dataclass(frozen=True)
class Deployment:
    revision: int
    block: int
    block_hash: str
    manifest_hash: str
    addresses: Mapping[str, str]


def _check(ok, reason):
    if not ok:
        raise VerificationError(reason)


def _bytes(value, size=None):
    _check(isinstance(value, str) and re.fullmatch(r"0x(?:[a-fA-F0-9]{2})*", value), "invalid data")
    result = bytes.fromhex(value[2:])
    _check(size is None or len(result) == size, "invalid length")
    return result


def _quantity(value):
    _check(isinstance(value, str) and re.fullmatch(r"0x(?:0|[1-9a-fA-F][0-9a-fA-F]*)", value), "invalid quantity")
    return int(value, 16)


def _word(number):
    return number.to_bytes(32, "big")


def _call(address, signature, args=b""):
    return {"to": address, "data": "0x" + (keccak(signature.encode("ascii"))[:4] + args).hex()}


def _resolve(first, second, owner=None):
    readers = first, second
    names = [r.operator.strip().casefold() for r in readers]
    _check(all(names) and names[0] != names[1] and first.request != second.request, "independent operators required")

    def agree(method, params):
        from copy import deepcopy
        a, b = (_bytes(r.request(method, deepcopy(params))) for r in readers)
        _check(a == b, "provider disagreement")
        return a

    heads = []
    for r in readers:
        _check(_quantity(r.request("eth_chainId", [])) == 8453, "wrong chain")
        heads.append(_quantity(r.request("eth_blockNumber", [])))
    height = min(heads)

    def header():
        hashes = []
        for r in readers:
            row = r.request("eth_getBlockByNumber", [hex(height), False])
            _check(isinstance(row, dict) and _quantity(row.get("number")) == height, "wrong block")
            hashes.append(_bytes(row.get("hash"), 32))
        _check(hashes[0] == hashes[1] and any(hashes[0]), "block disagreement")
        return "0x" + hashes[0].hex()

    block_hash = header()
    at = {"blockHash": block_hash, "requireCanonical": True}
    runtime = agree("eth_getCode", [POINTER, at])
    _check(runtime and keccak(runtime) == _bytes(RUNTIME, 32), "pointer runtime mismatch")
    current = _call(POINTER, "current()")
    raw = agree("eth_call", [current, at])
    _check(len(raw) == 28 * 32, "wrong manifest length")
    words = [raw[i:i + 32] for i in range(0, len(raw), 32)]
    revision = int.from_bytes(words[0], "big")
    _check(revision > 0, "unpublished")
    encoded = _word(8453) + _bytes(POINTER, 20).rjust(32, b'\0') + words[0] + raw[64:]
    _check(keccak(encoded) == words[1], "manifest mismatch")
    addresses, hashes = words[2:15], words[15:]
    _check(len(set(addresses)) == len(ROLES), "duplicate role")
    targets = ["0x" + word[12:].hex() for word in addresses]
    for i, word in enumerate(addresses):
        if i == 2 and not any(word) and not any(hashes[i]):
            continue
        _check(not any(word[:12]) and any(word), "invalid component")
        code = agree("eth_getCode", [targets[i], at])
        _check(code and keccak(code) == hashes[i], "component runtime mismatch")
        require = _call(POINTER, "requireCurrent(uint256,uint256,address)", words[0] + _word(i) + word)
        _check(agree("eth_call", [require, at]) == b"", "invalid current role")

    links = [(1, "KERNEL", 0), (8, "token", 0), (8, "settlement", 9), (9, "kernel", 0),
             (9, "pool", 8), (0, "ownerAuthorization", 10), (0, "registryOperator", 11),
             (0, "claimValidation", 12), (10, "kernel", 0)]
    links.extend((i, getter, 0) for i in range(3, 8) for getter in ("pvt", "epochClock"))
    links.extend((i, "pointer" if i else "protocolPointer", None) for i in (0, 8, 9, 11))
    for i, getter, expected in links:
        value = agree("eth_call", [_call(targets[i], getter + "()"), at])
        target = addresses[expected] if expected is not None else _bytes(POINTER, 20).rjust(32, b"\0")
        _check(value == target, "component wiring mismatch")
    balance = None
    if owner is not None:
        payload = _call(targets[0], "balanceOf(address)", owner.rjust(32, b"\0"))
        result = agree("eth_call", [payload, at])
        _check(len(result) == 32, "invalid balance")
        balance = int.from_bytes(result, "big")
    _check(agree("eth_call", [current, "latest"]) == raw and header() == block_hash, "deployment changed")
    return Deployment(revision, height, block_hash, "0x" + words[1].hex(),
                      MappingProxyType(dict(zip(ROLES, targets)))), balance


def current_deployment(first: Provider, second: Provider) -> Deployment:
    """Verify Pointer V2 and its components at the lower common block."""
    return _resolve(first, second)[0]


def balance_of(first: Provider, second: Provider, owner: str) -> int:
    """Read atomic PVT at the same verified block. Raises on uncertainty."""
    return _resolve(first, second, _bytes(owner, 20))[1]
