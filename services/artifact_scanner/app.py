"""Standalone zero-execution model artifact format scanner & AI-BOM microservice (OWASP LLM03)."""

from __future__ import annotations

import base64
from typing import Any, Dict, List, Optional

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

from cerberus.artifact_scanner import ArtifactFormatScanner, ModelArtifactReport
from cerberus.selector import RuntimeSelection, select_runtime_profile


class ArtifactScanItem(BaseModel):
    name: str
    content_b64: str
    expected_sha256: Optional[str] = None


class GenerateBomRequest(BaseModel):
    system_name: str
    artifacts: List[ArtifactScanItem]
    plugins: Dict[str, List[str]] = Field(default_factory=dict)
    license_id: str = "PolyForm-Noncommercial-1.0.0"


def create_artifact_scanner_app(
    selection: Optional[RuntimeSelection] = None,
    allow_pickle_formats: bool = False,
) -> FastAPI:
    active_sel = selection if selection is not None else select_runtime_profile()
    scanner = ArtifactFormatScanner(allow_pickle_formats=allow_pickle_formats)

    service = FastAPI(title="Kryptopyle Artifact Scanner Service", version="0.3.0")
    service.state.selection = active_sel
    service.state.scanner = scanner

    def _decode_bounded(b64_data: str) -> bytes:
        try:
            raw = base64.b64decode(b64_data, validate=True)
        except Exception as exc:
            raise HTTPException(
                status_code=400, detail="Invalid base64 artifact payload"
            ) from exc
        if len(raw) > active_sel.max_payload_bytes:
            raise HTTPException(
                status_code=413,
                detail=(
                    f"Artifact slice exceeds {active_sel.profile.value} limit "
                    f"({active_sel.max_payload_bytes} bytes)"
                ),
            )
        return raw

    @service.get("/healthz")
    def healthz() -> Dict[str, Any]:
        return {
            "status": "ok",
            "service": "artifact_scanner",
            "profile": active_sel.profile.value,
            "capability_tag": active_sel.capability_tag,
        }

    @service.get("/profile")
    def profile_info() -> Dict[str, object]:
        return active_sel.to_public_dict()

    @service.post("/scan-artifact")
    def scan_artifact(req: ArtifactScanItem) -> Dict[str, Any]:
        raw = _decode_bounded(req.content_b64)
        report = scanner.scan_bytes(
            name=req.name,
            raw_bytes=raw,
            expected_sha256=req.expected_sha256,
        )
        return report.to_dict()

    @service.post("/generate-bom")
    def generate_bom(req: GenerateBomRequest) -> Dict[str, Any]:
        reports: List[ModelArtifactReport] = []
        for item in req.artifacts:
            raw = _decode_bounded(item.content_b64)
            reports.append(
                scanner.scan_bytes(
                    name=item.name,
                    raw_bytes=raw,
                    expected_sha256=item.expected_sha256,
                )
            )
        return scanner.build_ai_bom(
            system_name=req.system_name,
            artifacts=reports,
            plugins=req.plugins,
            license_id=req.license_id,
        )

    return service


app = create_artifact_scanner_app()
