"""FastAPI broker for Project Cerberus with 60s TTL in-memory vault."""

from __future__ import annotations

import os
import secrets
import time
from typing import Any, Dict, Optional

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

from cerberus_core import (
    UntrustedAgentError,
    create_batch_session,
    ingest_and_route,
    wrap_with_session,
)

TTL_SECONDS = 60

app = FastAPI(title="Cerberus Broker", version="0.1.0")

# In-memory ephemeral vault: ingest_id -> {"expires_at": float, "result": dict}
_VAULT: Dict[str, Dict[str, Any]] = {}


class IngestRequest(BaseModel):
    text: str


class WrapRequest(BaseModel):
    ingest_id: str
    agent_pub_b64: str


def _purge_expired() -> None:
    now = time.time()
    expired_keys = [k for k, v in _VAULT.items() if v["expires_at"] <= now]
    for k in expired_keys:
        _VAULT.pop(k, None)


def _trusted_fingerprints() -> Dict[str, str]:
    fps: Dict[str, str] = {}
    if fp := os.getenv("TRUSTED_FP_NET_TRIAGE"):
        fps["net_triage"] = fp.strip()
    if fp := os.getenv("TRUSTED_FP_HR_COMPLIANCE"):
        fps["hr_compliance"] = fp.strip()
    return fps


@app.post("/ingest")
def ingest(req: IngestRequest) -> Dict[str, Any]:
    _purge_expired()
    result = ingest_and_route(req.text)
    if result["quarantined"]:
        raise HTTPException(status_code=403, detail=result["reason"])

    ingest_id = secrets.token_urlsafe(16)
    _VAULT[ingest_id] = {
        "expires_at": time.time() + TTL_SECONDS,
        "result": result,
    }
    return {
        "ingest_id": ingest_id,
        "run_tag": result["run_tag"],
        "sanitized_text": result["sanitized_text"],
        "ttl_seconds": TTL_SECONDS,
    }


@app.post("/wrap/{agent_id}")
def wrap_for_agent(agent_id: str, req: WrapRequest) -> Dict[str, Any]:
    _purge_expired()
    entry: Optional[Dict[str, Any]] = _VAULT.get(req.ingest_id)
    if entry is None:
        raise HTTPException(status_code=404, detail="Ingest ID not found or expired")

    scoped_views = entry["result"]["scoped_views"]
    if agent_id not in scoped_views:
        raise HTTPException(status_code=404, detail=f"Unknown agent '{agent_id}'")

    trusted = _trusted_fingerprints()
    try:
        session = create_batch_session(
            agent_id=agent_id,
            agent_pub_b64=req.agent_pub_b64,
            trusted_fingerprints=trusted if trusted else None,
            ttl_seconds=TTL_SECONDS,
        )
    except UntrustedAgentError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc

    return wrap_with_session(session, scoped_views[agent_id])
