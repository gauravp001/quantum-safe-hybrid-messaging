import os
import hashlib
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import serialization

def derive_final_key(ecdh_secret: bytes, kyber_secret: bytes) -> bytes:
    """
    Derives the final session key by concatenating the classical and
    post-quantum shared secrets and hashing the result with SHA-256.
    
    Hash(ECDH_shared_secret || Kyber_shared_secret)
    """
    combined = ecdh_secret + kyber_secret
    return hashlib.sha256(combined).digest()

def aes_gcm_encrypt(key: bytes, plaintext: bytes) -> tuple[bytes, bytes]:
    """
    Encrypts plaintext using AES-256-GCM.
    Returns (nonce, ciphertext).
    Note: key must be exactly 32 bytes for AES-256.
    """
    aesgcm = AESGCM(key)
    nonce = os.urandom(12)  # NIST recommended 96-bit nonce for GCM
    ciphertext = aesgcm.encrypt(nonce, plaintext, None)
    return nonce, ciphertext

def aes_gcm_decrypt(key: bytes, nonce: bytes, ciphertext: bytes) -> bytes:
    """
    Decrypts AES-256-GCM ciphertext.
    """
    aesgcm = AESGCM(key)
    plaintext = aesgcm.decrypt(nonce, ciphertext, None)
    return plaintext

def generate_ecdh_keypair():
    """
    Generates an Elliptic Curve Diffie-Hellman keypair using SECP256R1 (NIST P-256).
    Returns (private_key, public_bytes).
    """
    private_key = ec.generate_private_key(ec.SECP256R1())
    public_key = private_key.public_key()
    
    # Serialize public key to raw bytes for easy transmission over the socket
    public_bytes = public_key.public_bytes(
        encoding=serialization.Encoding.X962,
        format=serialization.PublicFormat.UncompressedPoint
    )
    return private_key, public_bytes

def derive_ecdh_shared_secret(private_key, peer_public_bytes: bytes) -> bytes:
    """
    Derives the shared classical secret given our private key and the peer's raw public bytes.
    """
    peer_public_key = ec.EllipticCurvePublicKey.from_encoded_point(
        ec.SECP256R1(),
        peer_public_bytes
    )
    shared_key = private_key.exchange(ec.ECDH(), peer_public_key)
    return shared_key
