import hashlib
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import serialization

def h(x: bytes) -> bytes:
    return hashlib.sha256(x).digest()

def h16(x: bytes) -> bytes:
    return h(x)[:16]

def xor_bytes(a: bytes, b: bytes) -> bytes:
    assert len(a) == len(b)
    return bytes(x ^ y for x, y in zip(a, b))

# ECDHE Functions for Forward Secrecy
def generate_ephemeral_keypair():
    """
    Generate an ephemeral ECDH key pair using SECP256R1 curve.
    Returns: (private_key, public_key_bytes)
    """
    private_key = ec.generate_private_key(ec.SECP256R1())
    public_key_bytes = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.X962,
        format=serialization.PublicFormat.UncompressedPoint
    )
    return private_key, public_key_bytes

def compute_shared_secret(private_key, peer_public_key_bytes):
    """
    Compute ECDH shared secret from private key and peer's public key.
    Returns: 32-byte shared secret (derived using HKDF)
    """
    # Deserialize peer's public key
    peer_public_key = ec.EllipticCurvePublicKey.from_encoded_point(
        ec.SECP256R1(), 
        peer_public_key_bytes
    )
    
    # Perform ECDH
    shared_key = private_key.exchange(ec.ECDH(), peer_public_key)
    
    # Derive a 32-byte key using HKDF
    derived_key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b'forward_secrecy_session_key',
    ).derive(shared_key)
    
    return derived_key
