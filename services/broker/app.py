"""FastAPI Key-Wrap Broker microservice with profile selector & dual-AEAD cipher negotiation."""

from __future__ import annotations

import os
import secrets
import time
from typing import Any, Dict, Optional, Tuple

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

from cerberus.crypto import (
    UntrustedAgentError,
    create_batch_session,
    public_key_fingerprint,
    wrap_with_session,
)
from cerberus.interfaces import TrustProvider, VaultBackend
from cerberus.routing import ingest_and_route
from cerberus.sanitizer import QuarantineError
from cerberus.selector import RuntimeSelection, select_runtime_profile

TTL_SECONDS = 60


class IngestRequest(BaseModel):
    text: str


class WrapRequest(BaseModel):
    ingest_id: str
    agent_pub_b64: str
    cipher: Optional[str] = None


class EnvFingerprintTrustProvider:
    """Default Phase 1 trust provider reading pinned SHA-256 fingerprints from env."""

    def _trusted_map(self) -> Dict[str, str]:
        fps: Dict[str, str] = {}
        prefix = "TRUSTED_FP_"
        for key, val in os.environ.items():
            if key.startswith(prefix) and val.strip():
                agent_name = key[len(prefix) :].lower()
                fps[agent_name] = val.strip()
        return fps

    def verify_agent(
        self, agent_id: str, agent_pub_b64: str
    ) -> Optional[Tuple[str, ...]]:
        trusted = self._trusted_map()
        require_pinned = os.getenv("CERBERUS_REQUIRE_PINNED_FP", "").strip() == "1"
        if not trusted and not require_pinned:
            return None

        fp = public_key_fingerprint(agent_pub_b64)
        expected_fp = trusted.get(agent_id.lower())
        if not expected_fp or not secrets.compare_digest(fp, expected_fp.lower()):
            raise UntrustedAgentError(
                f"Untrusted public key fingerprint for agent '{agent_id}'"
            )
        return None


class InMemoryTTLVault:
    """Default Phase 1 ephemeral 60s TTL in-memory vault."""

    def __init__(self) -> None:
        self.entries: Dict[str, Dict[str, Any]] = {}

    def purge_expired(self) -> None:
        now = time.time()
        expired_keys = [k for k, v in self.entries.items() if v["expires_at"] <= now]
        for k in expired_keys:
            self.entries.pop(k, None)

    def ingest(self, text: str, ttl_seconds: int = TTL_SECONDS) -> Dict[str, Any]:
        self.purge_expired()
        result = ingest_and_route(text)
        if result["quarantined"]:
            raise QuarantineError(result["reason"] or "Canary trap triggered")

        ingest_id = secrets.token_urlsafe(16)
        self.entries[ingest_id] = {
            "expires_at": time.time() + ttl_seconds,
            "result": result,
        }
        return {
            "ingest_id": ingest_id,
            "run_tag": result["run_tag"],
            "sanitized_text": result["sanitized_text"],
            "ttl_seconds": ttl_seconds,
        }

    def resolve_view(
        self,
        ingest_id: str,
        agent_id: str,
        allowed_kinds_override: Optional[Tuple[str, ...]] = None,
    ) -> Any:
        self.purge_expired()
        entry = self.entries.get(ingest_id)
        if entry is None:
            raise KeyError("Ingest ID not found or expired")

        scoped_views = entry["result"]["scoped_views"]
        if agent_id not in scoped_views:
            raise LookupError(f"Unknown agent '{agent_id}'")
        return scoped_views[agent_id]


def create_broker_app(
    vault: Optional[VaultBackend] = None,
    trust_provider: Optional[TrustProvider] = None,
    ttl_seconds: int = TTL_SECONDS,
    selection: Optional[RuntimeSelection] = None,
) -> FastAPI:
    active_vault: VaultBackend = vault if vault is not None else InMemoryTTLVault()
    active_trust: TrustProvider = (
        trust_provider if trust_provider is not None else EnvFingerprintTrustProvider()
    )
    active_sel: RuntimeSelection = (
        selection if selection is not None else select_runtime_profile()
    )

    service = FastAPI(title="Kryptopyle Key-Wrap Broker", version="0.3.0")
    service.state.vault = active_vault
    service.state.trust_provider = active_trust
    service.state.selection = active_sel

    def _enforce_edge_service_gate() -> None:
        if not active_sel.is_service_enabled("broker"):
            raise HTTPException(
                status_code=503,
                detail=(
                    f"Service 'broker' is disabled by default on '{active_sel.profile.value}' "
                    "to protect mobile CPU/battery; forward to homelab_base or set "
                    "CERBERUS_ALLOW_HEAVY_EDGE=1 to run locally at user's risk."
                ),
            )

    @service.get("/healthz")
    def healthz() -> Dict[str, Any]:
        return {
            "status": "ok",
            "service": "broker",
            "profile": active_sel.profile.value,
            "default_cipher": active_sel.default_cipher,
            "capability_tag": active_sel.capability_tag,
        }

    @service.get("/profile")
    def profile_info() -> Dict[str, object]:
        return active_sel.to_public_dict()

    @service.post("/ingest")
    def ingest(req: IngestRequest) -> Dict[str, Any]:
        _enforce_edge_service_gate()
        if len(req.text.encode("utf-8")) > active_sel.max_payload_bytes:
            raise HTTPException(
                status_code=413,
                detail=f"Payload exceeds {active_sel.profile.value} limit ({active_sel.max_payload_bytes} bytes)",
            )
        try:
            return active_vault.ingest(req.text, ttl_seconds=ttl_seconds)
        except QuarantineError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc

    @service.post("/wrap/{agent_id}")
    def wrap_for_agent(agent_id: str, req: WrapRequest) -> Dict[str, Any]:
        _enforce_edge_service_gate()
        try:
            chosen_cipher = active_sel.negotiate_cipher(req.cipher)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc

        try:
            lease_scopes = active_trust.verify_agent(agent_id, req.agent_pub_b64)
        except UntrustedAgentError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc

        try:
            view = active_vault.resolve_view(
                req.ingest_id,
                agent_id,
                allowed_kinds_override=lease_scopes,
            )
        except KeyError as exc:
            raise HTTPException(
                status_code=404, detail="Ingest ID not found or expired"
            ) from exc
        except LookupError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc

        session = create_batch_session(
            agent_id=agent_id,
            agent_pub_b64=req.agent_pub_b64,
            trusted_fingerprints=None,
            ttl_seconds=ttl_seconds,
            cipher=chosen_cipher,
        )
        return wrap_with_session(session, view)

    return service


_DEFAULT_VAULT = InMemoryTTLVault()
_DEFAULT_TRUST = EnvFingerprintTrustProvider()
app = create_broker_app(vault=_DEFAULT_VAULT, trust_provider=_DEFAULT_TRUST)
