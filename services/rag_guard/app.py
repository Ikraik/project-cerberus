"""Standalone retrieval-time RAG tenant isolation, RBAC & PII scrub microservice (OWASP LLM08)."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

from cerberus.rag_guard import RagChunkGuard, RetrievalChunk
from cerberus.selector import RuntimeSelection, select_runtime_profile


class ChunkItemModel(BaseModel):
    chunk_id: str
    tenant_id: str
    allowed_roles: List[str] = Field(default_factory=list)
    text: str
    source_uri: str = ""


class FilterChunksRequest(BaseModel):
    requesting_tenant_id: str
    requesting_roles: List[str] = Field(default_factory=list)
    chunks: List[ChunkItemModel]
    run_tag: Optional[str] = None


def create_rag_guard_app(selection: Optional[RuntimeSelection] = None) -> FastAPI:
    active_sel = selection if selection is not None else select_runtime_profile()
    guard = RagChunkGuard()

    service = FastAPI(title="Kryptopyle RAG Chunk Guard Service", version="0.3.0")
    service.state.selection = active_sel
    service.state.guard = guard

    @service.get("/healthz")
    def healthz() -> Dict[str, Any]:
        return {
            "status": "ok",
            "service": "rag_guard",
            "profile": active_sel.profile.value,
            "capability_tag": active_sel.capability_tag,
        }

    @service.get("/profile")
    def profile_info() -> Dict[str, object]:
        return active_sel.to_public_dict()

    @service.post("/filter-chunks")
    def filter_chunks(req: FilterChunksRequest) -> Dict[str, Any]:
        total_bytes = sum(len(c.text.encode("utf-8")) for c in req.chunks)
        if total_bytes > active_sel.max_payload_bytes:
            raise HTTPException(
                status_code=413,
                detail=(
                    f"Total chunk payload exceeds {active_sel.profile.value} limit "
                    f"({active_sel.max_payload_bytes} bytes)"
                ),
            )
        domain_chunks = [
            RetrievalChunk(
                chunk_id=c.chunk_id,
                tenant_id=c.tenant_id,
                allowed_roles=frozenset(c.allowed_roles),
                text=c.text,
                source_uri=c.source_uri,
            )
            for c in req.chunks
        ]
        approved, rejected = guard.filter_chunks(
            requesting_tenant_id=req.requesting_tenant_id,
            requesting_roles=req.requesting_roles,
            chunks=domain_chunks,
            run_tag=req.run_tag,
        )
        return {
            "approved_chunks": approved,
            "rejected_reasons": rejected,
            "approved_count": len(approved),
            "rejected_count": len(rejected),
            "owasp_llm_id": "LLM08:2025" if rejected else "NONE",
        }

    return service


app = create_rag_guard_app()
