"""Public research vectors for framed calibration context and HKDF.

Not a production key derivation API. No real secrets or randomness.
The inputs below are synthetic fixtures, not a general-purpose encoder.
"""
import hashlib
import hmac
import struct


def field(value):
    return struct.pack(">I", len(value)) + value


def context(org, normalized_note):
    return hashlib.sha256(b"Aunsorm/calibration/v2/research"
                          + field(org) + field(normalized_note)).digest()


def coordinate(seed, context_id, salts):
    framed = b"".join(field(v) for v in (context_id, *salts))
    salt = hashlib.sha256(b"Aunsorm/calibration/v2/research/coord"
                          + framed).digest()
    prk = hmac.digest(salt, seed, "sha256")
    return hmac.digest(prk, b"Aunsorm/calibration/v2/research/coord32\x01", "sha256")


def verify():
    assert b"12345678" + b"ab" == b"12345678a" + b"b"
    first = (b"12345678", b"abcdefghX", b"coord-salt")
    second = (b"12345678a", b"bcdefghX", b"coord-salt")
    assert b"".join(first) == b"".join(second)
    ctx = context(b"12345678", b"ab")
    assert ctx.hex() == "61a03c2df9ec71b88aef23b6562875bcc7eea7006696638f2895e44e0d15b6b2"
    assert ctx != context(b"12345678a", b"b")
    seed = bytes(range(64))
    salts = (b"calib-salt", b"chain-salt", b"coord-salt")
    value = coordinate(seed, ctx, salts)
    assert value.hex() == "78bd83e8272197789493d748dd6ed2c1b1545f91ed581ed5e0d451d583f52a2a"
    assert coordinate(seed, ctx, first) != coordinate(seed, ctx, second)
    print("Public calibration V2 research vectors verified.")


if __name__ == "__main__":
    verify()
