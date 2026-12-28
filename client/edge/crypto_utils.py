"""
FedThreat Cryptographic Utilities (AES-256-GCM + Ephemeral X25519 ECDH).

Standalone client-side mirror of server/crypto_utils.py so client/ can be
deployed independently without cross-importing server/.

Provides:
  - Safe, pickle-free NumPy ndarray serialization (np.savez / allow_pickle=False)
  - Authenticated payload encryption (AES-256-GCM with 96-bit nonce & AAD binding)
  - Ephemeral round-key helpers (Option A: random 256-bit key over TLS)
  - Ephemeral X25519 ECDH + HKDF-SHA256 key derivation (Option B: forward secrecy)
  - PEM file loading helper for TLS certificates
"""

import base64
import io
import os
from typing import List, Tuple

import numpy as np
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

KEY_BYTES = 32       # AES-256
NONCE_BYTES = 12     # 96-bit GCM nonce
GCM_TAG_BYTES = 16   # 128-bit GCM authentication tag
ENC_ALG_NAME = "AES-256-GCM"


def build_aad(server_round: int, client_id: str, model_version: str = "v1") -> bytes:
    """Builds canonical Additional Authenticated Data binding round, client, and model version."""
    return f"{server_round}:{client_id}:{model_version}".encode("utf-8")


def serialize_ndarrays(ndarrays: List[np.ndarray], compressed: bool = False) -> bytes:
    """Serializes a list of NumPy arrays to bytes without using pickle."""
    buf = io.BytesIO()
    if compressed:
        np.savez_compressed(buf, *ndarrays)
    else:
        np.savez(buf, *ndarrays)
    return buf.getvalue()


def deserialize_ndarrays(data: bytes) -> List[np.ndarray]:
    """Deserializes bytes produced by serialize_ndarrays() with allow_pickle=False."""
    buf = io.BytesIO(data)
    with np.load(buf, allow_pickle=False) as npz:
        # Sort numerically (arr_0, arr_1, ..., arr_10) to preserve exact layer ordering.
        keys = sorted(npz.files, key=lambda k: int(k.split("_")[-1]))
        return [np.array(npz[k]) for k in keys]


def encrypt_ndarrays(
    ndarrays: List[np.ndarray],
    key: bytes,
    aad: bytes,
    compressed: bool = False,
) -> List[np.ndarray]:
    """
    Encrypts a list of NumPy arrays using AES-256-GCM.

    Returns a single-element list containing a contiguous 1D uint8 ndarray:
      nonce (12 bytes) || ciphertext || gcm_tag (16 bytes)
    so it fits directly into Flower's Parameters wire format with no gRPC schema changes.
    """
    if len(key) != KEY_BYTES:
        raise ValueError(f"AES-256-GCM requires a {KEY_BYTES}-byte key, got {len(key)} bytes.")

    raw_bytes = serialize_ndarrays(ndarrays, compressed=compressed)
    nonce = os.urandom(NONCE_BYTES)
    ciphertext = AESGCM(key).encrypt(nonce, raw_bytes, aad)
    blob = nonce + ciphertext
    return [np.frombuffer(blob, dtype=np.uint8).copy()]


def decrypt_ndarrays(
    encrypted_ndarrays: List[np.ndarray],
    key: bytes,
    aad: bytes,
) -> List[np.ndarray]:
    """
    Decrypts and authenticates a wrapped uint8 blob produced by encrypt_ndarrays().

    Raises:
      - ValueError: malformed key or payload envelope
      - cryptography.exceptions.InvalidTag: tampered ciphertext, wrong key, or AAD mismatch
    """
    if len(key) != KEY_BYTES:
        raise ValueError(f"AES-256-GCM requires a {KEY_BYTES}-byte key, got {len(key)} bytes.")
    if not encrypted_ndarrays or len(encrypted_ndarrays) != 1:
        raise ValueError(
            f"Expected single encrypted uint8 ndarray envelope, got {len(encrypted_ndarrays) if encrypted_ndarrays else 0}."
        )

    envelope = encrypted_ndarrays[0]
    if envelope.dtype != np.uint8 or envelope.ndim != 1:
        raise ValueError(f"Encrypted envelope must be 1D uint8 ndarray, got shape={envelope.shape}, dtype={envelope.dtype}.")

    blob = envelope.tobytes()
    if len(blob) < NONCE_BYTES + GCM_TAG_BYTES:
        raise ValueError(f"Encrypted blob too short ({len(blob)} bytes).")

    nonce = blob[:NONCE_BYTES]
    ciphertext = blob[NONCE_BYTES:]
    plaintext = AESGCM(key).decrypt(nonce, ciphertext, aad)
    return deserialize_ndarrays(plaintext)


def generate_round_key() -> bytes:
    """Option A: generates a fresh 256-bit ephemeral symmetric key."""
    return os.urandom(KEY_BYTES)


def encode_b64(data: bytes) -> str:
    """Base64-encodes bytes to an ASCII string safe for Flower config dicts."""
    return base64.b64encode(data).decode("ascii")


def decode_b64(data_b64: str) -> bytes:
    """Decodes a base64 ASCII string back into raw bytes."""
    return base64.b64decode(data_b64.encode("ascii"))


def generate_x25519_keypair() -> Tuple[X25519PrivateKey, str]:
    """
    Option B: generates an ephemeral X25519 keypair for per-round ECDH.

    Returns:
      (private_key, public_key_raw_b64)
    """
    private_key = X25519PrivateKey.generate()
    pub_bytes = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return private_key, encode_b64(pub_bytes)


def derive_aes_key(
    private_key: X25519PrivateKey,
    peer_pub_b64: str,
    server_round: int,
    client_id: str = "",
) -> bytes:
    """
    Option B: computes X25519 shared secret and derives a 32-byte AES-256 key
    via HKDF-SHA256 bound to the federated round and client ID.
    """
    peer_pub_bytes = decode_b64(peer_pub_b64)
    if len(peer_pub_bytes) != 32:
        raise ValueError(f"Expected 32-byte X25519 raw public key, got {len(peer_pub_bytes)} bytes.")

    peer_pub = X25519PublicKey.from_public_bytes(peer_pub_bytes)
    shared_secret = private_key.exchange(peer_pub)
    info = f"fedthreat-flora-v1:{server_round}:{client_id}".encode("utf-8")
    return HKDF(
        algorithm=hashes.SHA256(),
        length=KEY_BYTES,
        salt=None,
        info=info,
    ).derive(shared_secret)


def load_pem_bytes(path: str) -> bytes:
    """Reads a PEM certificate or key file as raw bytes."""
    with open(path, "rb") as f:
        return f.read()
