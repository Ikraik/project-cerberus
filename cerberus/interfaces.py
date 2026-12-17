"""Service abstraction protocols for pluggable broker vault and trust providers."""

from __future__ import annotations

from typing import Any, Dict, Optional, Protocol, Tuple, runtime_checkable


@runtime_checkable
class TrustProvider(Protocol):
    """Validates agent public-key identity and returns optional scope constraints."""

    def verify_agent(
        self, agent_id: str, agent_pub_b64: str
    ) -> Optional[Tuple[str, ...]]:
        """Verify agent public key; raise UntrustedAgentError on failure.

        Returns an optional tuple of allowed token kinds if the provider enforces
        capability-scoped leases, or None to defer to vault default scopes.
        """


@runtime_checkable
class VaultBackend(Protocol):
    """Ephemeral storage and least-privilege view resolver for sanitized payloads."""

    def ingest(self, text: str, ttl_seconds: int) -> Dict[str, Any]:
        """Sanitize and store input text, or raise QuarantineError on canary trigger."""

    def resolve_view(
        self,
        ingest_id: str,
        agent_id: str,
        allowed_kinds_override: Optional[Tuple[str, ...]] = None,
    ) -> Any:
        """Return authorized scoped view for agent_id.

        Raises:
            KeyError: If ingest_id does not exist or has expired.
            LookupError: If agent_id is unknown.
            PermissionError: If integrity verification or agent activation fails.
        """
