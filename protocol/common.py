import hashlib

def h(x: bytes) -> bytes:
    return hashlib.sha256(x).digest()

def h16(x: bytes) -> bytes:
    return h(x)[:16]

def xor_bytes(a: bytes, b: bytes) -> bytes:
    assert len(a) == len(b)
    return bytes(x ^ y for x, y in zip(a, b))
