"""Project Cerberus core package: deterministic PII sanitizer, selector, routing, and dual-AEAD crypto."""

from cerberus.crypto import (
    SessionExpiredError,
    UntrustedAgentError,
    _derive_session_key,
    _make_aead,
    agent_unwrap_session,
    create_batch_session,
    derive_pub_b64_from_priv_b64,
    generate_x25519_keypair_b64,
    public_key_fingerprint,
    wrap_with_session,
)
from cerberus.interfaces import TrustProvider, VaultBackend
from cerberus.routing import DEFAULT_AGENT_SCOPES, ingest_and_route
from cerberus.sanitizer import (
    CANARY_TRAPS,
    QuarantineError,
    SanitizeResult,
    check_canary_traps,
    sanitize_single_pass,
)
from cerberus.selector import (
    CIPHER_AES_256_GCM,
    CIPHER_CHACHA20_POLY1305,
    SUPPORTED_CIPHERS,
    DeploymentProfile,
    RuntimeSelection,
    select_runtime_profile,
)

__all__ = [
    "CANARY_TRAPS",
    "CIPHER_AES_256_GCM",
    "CIPHER_CHACHA20_POLY1305",
    "DEFAULT_AGENT_SCOPES",
    "DeploymentProfile",
    "QuarantineError",
    "RuntimeSelection",
    "SUPPORTED_CIPHERS",
    "SanitizeResult",
    "SessionExpiredError",
    "TrustProvider",
    "UntrustedAgentError",
    "VaultBackend",
    "_derive_session_key",
    "_make_aead",
    "agent_unwrap_session",
    "check_canary_traps",
    "create_batch_session",
    "derive_pub_b64_from_priv_b64",
    "generate_x25519_keypair_b64",
    "ingest_and_route",
    "public_key_fingerprint",
    "sanitize_single_pass",
    "select_runtime_profile",
    "wrap_with_session",
]
