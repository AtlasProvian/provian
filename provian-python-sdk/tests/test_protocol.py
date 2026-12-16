import json
from pathlib import Path

import pytest
from eth_hash.auto import keccak
from provian import Provider, current_deployment, balance_of, VerificationError
from provian.protocol import POINTER, RUNTIME, _call, _word


def test_repository_pin():
    pin = Path(__file__).resolve().parents[2] / "config/protocol-pointer.json"
    assert json.loads(pin.read_text()) == dict(chainId=8453, address=POINTER, runtimeHash=RUNTIME)


def fixture(monkeypatch, fault=None):
    monkeypatch.setattr("provian.protocol.RUNTIME", "0x" + keccak(b"pointer").hex())
    slots = [_word(n + 10) if n != 2 else _word(0) for n in range(13)]
    hashes = [keccak(b"component") if i != 2 else _word(0) for i in range(13)]
    revision = _word(1)
    body = b"".join(slots + hashes)
    ptr = bytes.fromhex(POINTER[2:]).rjust(32, b"\0")
    digest = keccak(_word(8453) + ptr + revision + body)
    manifest = "0x" + (revision + digest + body).hex()
    links = {"KERNEL": 0, "token": 0, "settlement": 9, "kernel": 0, "pool": 8,
             "ownerAuthorization": 10, "registryOperator": 11, "claimValidation": 12,
             "pvt": 0, "epochClock": 0, "pointer": None, "protocolPointer": None}
    values = {_call("", k + "()")["data"]: (ptr if v is None else slots[v]) for k, v in links.items()}

    def query(method, params):
        if method == "eth_chainId":
            return "0x1" if fault == "chain" else "0x2105"
        if method == "eth_blockNumber":
            return "0x100"
        if method == "eth_getBlockByNumber":
            return {"number": "0x100", "hash": "0x" + "01" * 32}
        if method == "eth_getCode":
            if params[0] == POINTER:
                return "0x" + b"pointer".hex()
            return "0x" if fault == "code" else "0x" + b"component".hex()
        assert method == "eth_call"
        data = params[0]["data"]
        if data == _call("", "current()")["data"]:
            if fault == "manifest" or (fault == "changed" and params[1] == "latest"):
                return manifest[:-2] + "11"
            return manifest
        if data.startswith(_call("", "requireCurrent(uint256,uint256,address)")["data"]):
            return "0x"
        if data.startswith("0x70a08231"):
            return "0x" + _word(150).hex()
        return "0x" + (_word(0) if fault == "link" else values[data]).hex()

    return Provider("one", query), Provider("two", lambda m, p: query(m, p))


def test_manifest_and_balance(monkeypatch):
    a, b = fixture(monkeypatch)
    assert len(current_deployment(a, b).addresses) == 13
    assert balance_of(a, b, "0x" + "ff" * 20) == 150
    with pytest.raises(VerificationError):
        current_deployment(a, a)


@pytest.mark.parametrize("fault", ["chain", "code", "manifest", "link", "changed"])
def test_refuses_unknown_state(monkeypatch, fault):
    with pytest.raises(VerificationError):
        current_deployment(*fixture(monkeypatch, fault))
