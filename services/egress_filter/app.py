"""Standalone post-LLM output sink validator microservice (OWASP LLM05)."""

from __future__ import annotations

from typing import Any, Dict, Optional

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

from cerberus.egress_filter import OutputEgressFilter
from cerberus.selector import RuntimeSelection, select_runtime_profile


class ValidateOutputRequest(BaseModel):
    output_text: str
    target_sink: str = "generic"


def create_egress_filter_app(
    selection: Optional[RuntimeSelection] = None,
    block_private_ssrf_ips: bool = True,
) -> FastAPI:
    active_sel = selection if selection is not None else select_runtime_profile()
    egress_filter = OutputEgressFilter(block_private_ssrf_ips=block_private_ssrf_ips)

    service = FastAPI(title="Kryptopyle Output Egress Filter Service", version="0.3.0")
    service.state.selection = active_sel
    service.state.egress_filter = egress_filter

    @service.get("/healthz")
    def healthz() -> Dict[str, Any]:
        return {
            "status": "ok",
            "service": "egress_filter",
            "profile": active_sel.profile.value,
            "capability_tag": active_sel.capability_tag,
        }

    @service.get("/profile")
    def profile_info() -> Dict[str, object]:
        return active_sel.to_public_dict()

    @service.post("/validate-output")
    def validate_output(req: ValidateOutputRequest) -> Dict[str, object]:
        if len(req.output_text.encode("utf-8")) > active_sel.max_payload_bytes:
            raise HTTPException(
                status_code=413,
                detail=(
                    f"Output exceeds {active_sel.profile.value} limit "
                    f"({active_sel.max_payload_bytes} bytes)"
                ),
            )
        try:
            res = egress_filter.validate(
                output_text=req.output_text,
                target_sink=req.target_sink,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return res.to_dict()

    return service


app = create_egress_filter_app()
