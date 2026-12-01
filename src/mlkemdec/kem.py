"""ML-KEM decapsulation over a small parameter set.

The encapsulation key is a run of twelve bit packed ring coefficients followed
by a 32 byte rho seed; a coefficient is canonical only when it is smaller than
the modulus q.  A ciphertext carries a 32 byte nonce, the ten bit encoded u
part and a 32 byte masked message.  Decapsulation walks the stages parse,
shape, canonical, recover, reencrypt and settle, and a ciphertext that does not
re-encrypt to itself ends in implicit rejection, where the secret comes from
the rejection seed at the tail of the private key instead of an error.
"""

from __future__ import annotations

import hashlib

Q = 3329
COEFFICIENT_BITS = 12
ERROR = "invalid kem object"

PARAMETER_SETS = {
    "ML-KEM-512": {"k": 2, "du": 10},
    "ML-KEM-768": {"k": 3, "du": 10},
    "ML-KEM-1024": {"k": 4, "du": 11},
}
DEFAULT_SET = "ML-KEM-512"


def _xof(label, data, size):
    return hashlib.shake_128(label + b"|" + data).digest(size)


def _h(data):
    return hashlib.sha3_256(data).digest()


def _g(data):
    return hashlib.sha3_512(data).digest()


def _pack_bits(values, bits):
    out = bytearray()
    acc = 0
    have = 0
    for value in values:
        number = int(value)
        if not 0 <= number < (1 << bits):
            raise ValueError(ERROR)
        acc |= number << have
        have += bits
        while have >= 8:
            out.append(acc & 0xFF)
            acc >>= 8
            have -= 8
    if have:
        out.append(acc & 0xFF)
    return bytes(out)


def _unpack_bits(data, bits, count):
    values = []
    acc = 0
    have = 0
    pos = 0
    mask = (1 << bits) - 1
    for _ in range(count):
        while have < bits:
            if pos >= len(data):
                raise ValueError(ERROR)
            acc |= int(data[pos]) << have
            pos += 1
            have += 8
        values.append(acc & mask)
        acc >>= bits
        have -= bits
    return values


def _sizes(k, du):
    ek_len = 384 * k + 32
    u_len = 32 * du * k
    return ek_len, 64 + u_len, u_len


def _set_for_ek(length):
    for name, entry in PARAMETER_SETS.items():
        if _sizes(entry["k"], entry["du"])[0] == length:
            return name, dict(entry)
    raise ValueError(ERROR)


def _set_for_ct(length):
    for name, entry in PARAMETER_SETS.items():
        if _sizes(entry["k"], entry["du"])[1] == length:
            return name, dict(entry)
    raise ValueError(ERROR)


def _set_for_dk(length):
    for name, entry in PARAMETER_SETS.items():
        ek_len = _sizes(entry["k"], entry["du"])[0]
        if 2 * ek_len + 32 == length:
            return name, dict(entry)
    raise ValueError(ERROR)


def parameters(name=DEFAULT_SET):
    """Return the parameter set and the three object sizes it implies."""
    if name not in PARAMETER_SETS:
        raise ValueError(ERROR)
    entry = PARAMETER_SETS[name]
    k = entry["k"]
    du = entry["du"]
    ek_len, ct_len, u_len = _sizes(k, du)
    return {
        "name": name,
        "k": k,
        "du": du,
        "ek_len": ek_len,
        "dk_len": 2 * ek_len + 32,
        "ct_len": ct_len,
        "u_len": u_len,
    }


def encode_ek(coefficients, rho):
    """Encode canonical t coefficients plus a rho seed into an ek."""
    rows = [list(row) for row in coefficients]
    if not rows or len({len(row) for row in rows}) != 1:
        raise ValueError(ERROR)
    if len(rows[0]) != 256:
        raise ValueError(ERROR)
    blob = b""
    for row in rows:
        for value in row:
            number = int(value)
            if not 0 <= number < Q:
                raise ValueError(ERROR)
        blob += _pack_bits(row, COEFFICIENT_BITS)
    seed = bytes(rho)
    if len(seed) != 32:
        raise ValueError(ERROR)
    return blob + seed


def decode_ek(ek):
    """Decode an ek, refusing any coefficient at or above the modulus."""
    data = bytes(ek)
    name, entry = _set_for_ek(len(data))
    rows = []
    pos = 0
    for _ in range(entry["k"]):
        row = _unpack_bits(data[pos : pos + 384], COEFFICIENT_BITS, 256)
        pos += 384
        for value in row:
            if not 0 <= value < Q:
                raise ValueError(ERROR)
        rows.append(row)
    return {"name": name, "k": entry["k"], "t": rows, "rho": data[-32:]}


def decode_ciphertext(ciphertext):
    """Split a ciphertext into nonce, u coefficients and the masked message."""
    data = bytes(ciphertext)
    name, entry = _set_for_ct(len(data))
    du = entry["du"]
    u = []
    pos = 32
    for _ in range(entry["k"]):
        u.append(_unpack_bits(data[pos : pos + 32 * du], du, 256))
        pos += 32 * du
    return {"name": name, "k": entry["k"], "du": du, "nonce": data[:32], "u": u, "masked": data[pos : pos + 32]}


def keygen(seed, name=DEFAULT_SET):
    """Derive a deterministic (dk, ek) pair from a 32 byte seed."""
    raw = bytes(seed)
    if len(raw) != 32:
        raise ValueError(ERROR)
    if name not in PARAMETER_SETS:
        raise ValueError(ERROR)
    k = PARAMETER_SETS[name]["k"]
    rows = []
    for index in range(k):
        stream = _xof(b"mlkem-t" + bytes([index]), raw, 512)
        rows.append(
            [int.from_bytes(stream[2 * i : 2 * i + 2], "big") % Q for i in range(256)]
        )
    rho = _xof(b"mlkem-rho", raw, 32)
    ek = encode_ek(rows, rho)
    secret = _xof(b"mlkem-sk", raw, len(ek))
    reject = _xof(b"mlkem-z", raw, 32)
    return {"dk": ek + secret + reject, "ek": ek, "reject": reject}


def implicit_secret(dk, ciphertext):
    """The rejection secret J(z || ciphertext) taken from the tail of dk."""
    data = bytes(dk)
    try:
        _set_for_dk(len(data))
    except ValueError:
        raise ValueError(ERROR) from None
    reject = data[-32:]
    return hashlib.shake_256(b"mlkem-j|" + reject + bytes(ciphertext)).digest(32)


def encapsulate(ek, message, nonce=None):
    """Encapsulate against a canonical ek, returning ciphertext and secret."""
    public = bytes(ek)
    name, entry = _set_for_ek(len(public))
    decode_ek(public)
    k = entry["k"]
    u_len = 32 * entry["du"] * k
    body = bytes(message)
    if len(body) != 32:
        raise ValueError(ERROR)
    digest = _h(public)
    if nonce is None:
        stream = _xof(b"mlkem-nonce", body + digest, 32)
    else:
        stream = bytes(nonce)
        if len(stream) != 32:
            raise ValueError(ERROR)
    mask = _xof(b"mlkem-v", stream + digest, 32)
    masked = bytes(a ^ b for a, b in zip(body, mask))
    r = _xof(b"mlkem-r", stream + digest, 32)
    u = _xof(b"mlkem-u", r + _h(body), u_len)
    return {
        "ciphertext": stream + u + masked,
        "shared_secret": _g(body + digest)[:32],
        "state": "encapsulated",
        "name": name,
    }


def decapsulate(dk, ciphertext):
    """Recover the shared secret, falling back to implicit rejection."""
    result = {
        "state": "rejected",
        "stage": "parse",
        "reason": "",
        "shared_secret": None,
        "implicit": False,
    }
    key = bytes(dk)
    try:
        _, entry = _set_for_dk(len(key))
    except ValueError:
        result["reason"] = "malformed_dk"
        return result
    ek_len, ct_len, u_len = _sizes(entry["k"], entry["du"])
    ek = key[:ek_len]
    result["stage"] = "shape"
    data = bytes(ciphertext)
    if len(data) != ct_len:
        result["reason"] = "malformed_ciphertext"
        return result
    result["stage"] = "canonical"
    try:
        decode_ek(ek)
    except ValueError:
        result["reason"] = "noncanonical_key"
        return result
    result["stage"] = "recover"
    digest = _h(ek)
    nonce = data[:32]
    mask = _xof(b"mlkem-v", nonce + digest, 32)
    body = bytes(a ^ b for a, b in zip(data[32 + u_len : 32 + u_len + 32], mask))
    r = _xof(b"mlkem-r", nonce + digest, 32)
    recomputed = _xof(b"mlkem-u", r + _h(body), u_len)
    result["stage"] = "reencrypt"
    if recomputed != data[32 : 32 + u_len]:
        result["state"] = "implicit_rejected"
        result["stage"] = "settle"
        result["reason"] = "reencrypt_mismatch"
        result["shared_secret"] = implicit_secret(key, data)
        result["implicit"] = True
        return result
    result["state"] = "accepted"
    result["stage"] = "settle"
    result["shared_secret"] = _g(body + digest)[:32]
    return result


def open_kem_session(dk, ciphertext, policy="allow_implicit"):
    """Run the full pipeline, honouring the implicit rejection policy."""
    if policy not in ("allow_implicit", "reject_implicit"):
        raise ValueError(ERROR)
    result = decapsulate(dk, ciphertext)
    stages = ["parse", "shape", "canonical", "recover", "reencrypt", "settle"]
    if result["state"] == "rejected":
        return {
            "state": "rejected",
            "stage": result["stage"],
            "reason": result["reason"],
            "shared_secret": None,
            "implicit": False,
            "stages": stages[: stages.index(result["stage"]) + 1],
        }
    if result["implicit"]:
        if policy == "reject_implicit":
            return {
                "state": "rejected",
                "stage": "policy",
                "reason": "implicit_rejection",
                "shared_secret": None,
                "implicit": True,
                "stages": stages[:5],
            }
        return {
            "state": "accepted",
            "stage": "settle",
            "reason": result["reason"],
            "shared_secret": result["shared_secret"],
            "implicit": True,
            "stages": stages,
        }
    return {
        "state": "accepted",
        "stage": "settle",
        "reason": "",
        "shared_secret": result["shared_secret"],
        "implicit": False,
        "stages": stages,
    }