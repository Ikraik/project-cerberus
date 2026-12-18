"""Standalone zero-leak PII sanitizer HTTP microservice with runtime profile awareness."""

from __future__ import annotations

from typing import Any, Dict, Optional

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

from cerberus.sanitizer import sanitize_single_pass
from cerberus.selector import RuntimeSelection, select_runtime_profile


class SanitizeRequest(BaseModel):
    text: str
    run_tag: Optional[str] = None


def create_sanitizer_app(selection: Optional[RuntimeSelection] = None) -> FastAPI:
    active_sel = selection if selection is not None else select_runtime_profile()
    service = FastAPI(title="Kryptopyle Sanitizer Service", version="0.3.0")
    service.state.selection = active_sel

    @service.get("/healthz")
    def healthz() -> Dict[str, Any]:
        return {
            "status": "ok",
            "service": "sanitizer",
            "profile": active_sel.profile.value,
            "default_cipher": active_sel.default_cipher,
            "capability_tag": active_sel.capability_tag,
        }

    @service.get("/profile")
    def profile_info() -> Dict[str, object]:
        return active_sel.to_public_dict()

    @service.post("/sanitize")
    def sanitize(req: SanitizeRequest) -> Dict[str, Any]:
        if len(req.text.encode("utf-8")) > active_sel.max_payload_bytes:
            raise HTTPException(
                status_code=413,
                detail=f"Payload exceeds {active_sel.profile.value} limit ({active_sel.max_payload_bytes} bytes)",
            )
        res = sanitize_single_pass(req.text, run_tag=req.run_tag)
        if res.quarantined:
            raise HTTPException(status_code=403, detail=res.quarantine_reason)
        return {
            "run_tag": res.run_tag,
            "sanitized_text": res.sanitized_text,
            "token_count": len(res.vault),
            "kinds": res.kinds,
        }

    return service


app = create_sanitizer_app()
