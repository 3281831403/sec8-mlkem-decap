"""Public smoke tests for ML-KEM decapsulation."""

from __future__ import annotations

import pytest

from mlkemdec import (
    Q,
    decode_ek,
    decapsulate,
    encapsulate,
    implicit_secret,
    keygen,
    open_kem_session,
    parameters,
)

SEED = bytes(range(32))
MESSAGE = b"\x5a" * 32


def pack12(values):
    """Twelve bit packing, least significant bit first, for crafted keys."""
    out = bytearray()
    acc = 0
    have = 0
    for value in values:
        acc |= int(value) << have
        have += 12
        while have >= 8:
            out.append(acc & 0xFF)
            acc >>= 8
            have -= 8
    if have:
        out.append(acc & 0xFF)
    return bytes(out)


def raw_ek(rows, rho=b"\x07" * 32):
    return b"".join(pack12(row) for row in rows) + rho


def test_parameters_report_one_size_table_per_set() -> None:
    small = parameters()
    assert small["name"] == "ML-KEM-512"
    assert (small["k"], small["du"]) == (2, 10)
    assert (small["ek_len"], small["ct_len"], small["dk_len"]) == (800, 704, 1632)
    middle = parameters("ML-KEM-768")
    assert (middle["k"], middle["du"]) == (3, 10)
    assert (middle["ek_len"], middle["ct_len"], middle["dk_len"]) == (1184, 1024, 2400)
    large = parameters("ML-KEM-1024")
    assert (large["k"], large["du"]) == (4, 11)
    assert (large["ek_len"], large["ct_len"], large["dk_len"]) == (1568, 1472, 3168)
    with pytest.raises(ValueError):
        parameters("ML-KEM-9999")


def test_keygen_is_deterministic_and_canonical() -> None:
    first = keygen(SEED)
    second = keygen(SEED)
    assert first["dk"] == second["dk"]
    assert len(first["dk"]) == 1632
    assert first["dk"][:800] == first["ek"]
    decoded = decode_ek(first["ek"])
    assert decoded["k"] == 2
    assert len(decoded["t"]) == 2
    assert all(len(row) == 256 for row in decoded["t"])
    assert all(0 <= value < Q for row in decoded["t"] for value in row)


def test_encapsulate_and_decapsulate_agree() -> None:
    keys = keygen(SEED)
    sealed = encapsulate(keys["ek"], MESSAGE)
    assert len(sealed["ciphertext"]) == 704
    opened = decapsulate(keys["dk"], sealed["ciphertext"])
    assert opened["state"] == "accepted"
    assert opened["stage"] == "settle"
    assert opened["implicit"] is False
    assert opened["shared_secret"] == sealed["shared_secret"]
    assert len(opened["shared_secret"]) == 32


def test_ciphertext_length_is_exact() -> None:
    keys = keygen(SEED)
    sealed = encapsulate(keys["ek"], MESSAGE)
    trailing = decapsulate(keys["dk"], sealed["ciphertext"] + b"\x00")
    assert trailing["state"] == "rejected"
    assert trailing["stage"] == "shape"
    assert trailing["reason"] == "malformed_ciphertext"
    short = decapsulate(keys["dk"], sealed["ciphertext"][:-1])
    assert short["reason"] == "malformed_ciphertext"


def test_implicit_rejection_is_pseudorandom_and_policy_driven() -> None:
    keys = keygen(SEED)
    sealed = encapsulate(keys["ek"], MESSAGE)
    broken = bytearray(sealed["ciphertext"])
    broken[-1] ^= 0x01
    tampered = bytes(broken)
    opened = decapsulate(keys["dk"], tampered)
    assert opened["state"] == "implicit_rejected"
    assert opened["implicit"] is True
    assert opened["shared_secret"] != bytes(32)
    assert opened["shared_secret"] == implicit_secret(keys["dk"], tampered)
    assert decapsulate(keys["dk"], tampered)["shared_secret"] == opened["shared_secret"]
    refused = open_kem_session(keys["dk"], tampered, policy="reject_implicit")
    assert refused["state"] == "rejected"
    assert refused["stage"] == "policy"
    assert refused["shared_secret"] is None