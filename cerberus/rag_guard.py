"""Stateless retrieval-time RAG tenant isolation, RBAC & PII redaction guard (OWASP LLM08)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, FrozenSet, Iterable, List, Optional, Sequence, Tuple

from cerberus.sanitizer import sanitize_single_pass


@dataclass(frozen=True)
class RetrievalChunk:
    chunk_id: str
    tenant_id: str
    allowed_roles: FrozenSet[str]
    text: str
    source_uri: str = ""


class RagChunkGuard:
    """Filters retrieved vector chunks by strict tenant equality, role intersection, and PII scrubbing."""

    def filter_chunks(
        self,
        requesting_tenant_id: str,
        requesting_roles: Iterable[str],
        chunks: Sequence[RetrievalChunk],
        run_tag: Optional[str] = None,
    ) -> Tuple[List[Dict[str, str]], List[str]]:
        caller_roles = {r.strip().lower() for r in requesting_roles if r.strip()}
        approved: List[Dict[str, str]] = []
        rejected_reasons: List[str] = []

        for chunk in chunks:
            if chunk.tenant_id != requesting_tenant_id:
                rejected_reasons.append(
                    f"Cross-tenant chunk '{chunk.chunk_id}' blocked "
                    f"({chunk.tenant_id} != {requesting_tenant_id})"
                )
                continue

            doc_roles = {r.strip().lower() for r in chunk.allowed_roles if r.strip()}
            if doc_roles and not caller_roles.intersection(doc_roles):
                rejected_reasons.append(
                    f"RBAC denied chunk '{chunk.chunk_id}' for caller roles {sorted(caller_roles)}"
                )
                continue

            san = sanitize_single_pass(chunk.text, run_tag=run_tag)
            if san.quarantined:
                rejected_reasons.append(
                    f"Canary-flagged chunk '{chunk.chunk_id}' quarantined ({san.quarantine_reason})"
                )
                continue

            approved.append(
                {
                    "chunk_id": chunk.chunk_id,
                    "tenant_id": chunk.tenant_id,
                    "source_uri": chunk.source_uri,
                    "sanitized_text": san.sanitized_text,
                    "run_tag": san.run_tag,
                }
            )

        return approved, rejected_reasons
