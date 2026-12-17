"""Backward-compatible root entrypoint re-exporting the Broker microservice."""

from services.broker.app import (
    TTL_SECONDS,
    EnvFingerprintTrustProvider,
    IngestRequest,
    InMemoryTTLVault,
    WrapRequest,
    _DEFAULT_VAULT,
    app,
    create_broker_app,
)

_VAULT = _DEFAULT_VAULT.entries

__all__ = [
    "TTL_SECONDS",
    "EnvFingerprintTrustProvider",
    "IngestRequest",
    "InMemoryTTLVault",
    "WrapRequest",
    "_VAULT",
    "app",
    "create_broker_app",
]
