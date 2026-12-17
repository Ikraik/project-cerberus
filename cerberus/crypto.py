"""X25519 + HKDF-SHA256 + dual-AEAD (AES-256-GCM / ChaCha20-Poly1305) session crypto."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import time
from typing import Any, Dict, Mapping, Optional, Tuple

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from cerberus.selector import (
    CIPHER_AES_256_GCM,
    CIPHER_CHACHA20_POLY1305,
    SUPPORTED_CIPHERS,
    _PROTO_REVISION_TAG,
)

# RFC 5869 static HKDF domain-separation salt bound to protocol revision tag
_HKDF_STATIC_SALT: bytes = hashlib.sha256(
    b"cerberus-hkdf-domain-v1:" + _PROTO_REVISION_TAG.to_bytes(4, "big")
).digest()[:16]


class UntrustedAgentError(PermissionError):
    """Raised when an agent's public key fingerprint is not trusted."""


class SessionExpiredError(PermissionError):
    """Raised when an encrypted session bundle has expired."""


def public_key_fingerprint(pub_b64: str) -> str:
    """Return lowercase SHA-256 hex fingerprint of raw X25519 public key bytes."""
    pub_bytes = base64.b64decode(pub_b64)
    return hashlib.sha256(pub_bytes).hexdigest()


def generate_x25519_keypair_b64() -> Tuple[str, str, str]:
    """Generate (priv_b64, pub_b64, sha256_fp_hex) for testing or provisioning."""
    priv = x25519.X25519PrivateKey.generate()
    priv_bytes = priv.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_bytes = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    priv_b64 = base64.b64encode(priv_bytes).decode("ascii")
    pub_b64 = base64.b64encode(pub_bytes).decode("ascii")
    return priv_b64, pub_b64, hashlib.sha256(pub_bytes).hexdigest()


def derive_pub_b64_from_priv_b64(priv_b64: str) -> str:
    priv = x25519.X25519PrivateKey.from_private_bytes(base64.b64decode(priv_b64))
    pub_bytes = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return base64.b64encode(pub_bytes).decode("ascii")


def _normalize_cipher(cipher: str) -> str:
    norm = cipher.strip().lower()
    if norm not in SUPPORTED_CIPHERS:
        raise ValueError(f"Unsupported AEAD cipher '{cipher}'")
    return norm


def _make_aead(cipher: str, key: bytes) -> Any:
    norm = _normalize_cipher(cipher)
    if norm == CIPHER_CHACHA20_POLY1305:
        return ChaCha20Poly1305(key)
    return AESGCM(key)


def _derive_session_key(
    shared_secret: bytes,
    session_id: str,
    agent_id: str,
    cipher: str = CIPHER_AES_256_GCM,
) -> bytes:
    norm_cipher = _normalize_cipher(cipher)
    info = f"cerberus-session-v1:{norm_cipher}:{agent_id}:{session_id}".encode("utf-8")
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=_HKDF_STATIC_SALT,
        info=info,
    ).derive(shared_secret)


def create_batch_session(
    agent_id: str,
    agent_pub_b64: str,
    trusted_fingerprints: Optional[Mapping[str, str]] = None,
    ttl_seconds: int = 60,
    cipher: str = CIPHER_AES_256_GCM,
) -> Dict[str, Any]:
    """Create an ephemeral X25519 + HKDF-SHA256 session with negotiated AEAD cipher."""
    norm_cipher = _normalize_cipher(cipher)
    fp = public_key_fingerprint(agent_pub_b64)
    if trusted_fingerprints is not None:
        expected_fp = trusted_fingerprints.get(agent_id)
        if not expected_fp or not secrets.compare_digest(fp, expected_fp.lower()):
            raise UntrustedAgentError(
                f"Untrusted public key fingerprint for agent '{agent_id}'"
            )

    agent_pub = x25519.X25519PublicKey.from_public_bytes(base64.b64decode(agent_pub_b64))
    ephem_priv = x25519.X25519PrivateKey.generate()
    ephem_pub_bytes = ephem_priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )

    session_id = secrets.token_hex(12)
    shared_secret = ephem_priv.exchange(agent_pub)
    session_key = _derive_session_key(
        shared_secret, session_id, agent_id, cipher=norm_cipher
    )

    return {
        "session_id": session_id,
        "agent_id": agent_id,
        "cipher": norm_cipher,
        "broker_ephem_pub_b64": base64.b64encode(ephem_pub_bytes).decode("ascii"),
        "session_key": session_key,
        "expires_at": int(time.time()) + int(ttl_seconds),
    }


def wrap_with_session(session: Mapping[str, Any], payload: Any) -> Dict[str, Any]:
    """Encrypt a scoped payload using the session's negotiated AEAD cipher (AES-GCM or ChaCha20-Poly1305)."""
    cipher = _normalize_cipher(str(session.get("cipher", CIPHER_AES_256_GCM)))
    nonce = os.urandom(12)
    aad = f"{session['agent_id']}:{session['session_id']}:{cipher}".encode("utf-8")
    plaintext = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode(
        "utf-8"
    )
    aead = _make_aead(cipher, session["session_key"])
    ciphertext = aead.encrypt(nonce, plaintext, aad)

    return {
        "session_id": session["session_id"],
        "agent_id": session["agent_id"],
        "cipher": cipher,
        "broker_ephem_pub_b64": session["broker_ephem_pub_b64"],
        "nonce_b64": base64.b64encode(nonce).decode("ascii"),
        "ciphertext_b64": base64.b64encode(ciphertext).decode("ascii"),
        "aad_b64": base64.b64encode(aad).decode("ascii"),
        "expires_at": session["expires_at"],
    }


def agent_unwrap_session(bundle: Mapping[str, Any], agent_priv_b64: str) -> Any:
    """Decrypt a wrapped session bundle (AES-256-GCM or ChaCha20-Poly1305) via X25519 private key."""
    if int(time.time()) > int(bundle["expires_at"]):
        raise SessionExpiredError("Session bundle has expired")

    cipher = _normalize_cipher(str(bundle.get("cipher", CIPHER_AES_256_GCM)))
    expected_aad = f"{bundle['agent_id']}:{bundle['session_id']}:{cipher}".encode(
        "utf-8"
    )
    aad = base64.b64decode(bundle["aad_b64"])
    if not secrets.compare_digest(aad, expected_aad):
        raise PermissionError("Session AAD cipher-binding mismatch")

    agent_priv = x25519.X25519PrivateKey.from_private_bytes(
        base64.b64decode(agent_priv_b64)
    )
    broker_ephem_pub = x25519.X25519PublicKey.from_public_bytes(
        base64.b64decode(bundle["broker_ephem_pub_b64"])
    )
    shared_secret = agent_priv.exchange(broker_ephem_pub)
    session_key = _derive_session_key(
        shared_secret, bundle["session_id"], bundle["agent_id"], cipher=cipher
    )

    nonce = base64.b64decode(bundle["nonce_b64"])
    ciphertext = base64.b64decode(bundle["ciphertext_b64"])
    aead = _make_aead(cipher, session_key)
    plaintext = aead.decrypt(nonce, ciphertext, aad)
    return json.loads(plaintext.decode("utf-8"))
