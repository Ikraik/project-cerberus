"""Least-privilege per-agent token routing and scoped view builders."""

from __future__ import annotations

from typing import Any, Dict, Mapping, Optional, Tuple

from cerberus.sanitizer import sanitize_single_pass

# Default per-agent least-privilege token visibility policy.
DEFAULT_AGENT_SCOPES: Dict[str, Tuple[str, ...]] = {
    "net_triage": ("IP", "IP_PORT"),
    "hr_compliance": ("EMAIL", "SSN", "PHONE"),
}


def ingest_and_route(
    text: str,
    agent_scopes: Optional[Mapping[str, Tuple[str, ...]]] = None,
    run_tag: Optional[str] = None,
) -> Dict[str, Any]:
    """Sanitize input text and build least-privilege per-agent scoped views."""
    res = sanitize_single_pass(text, run_tag=run_tag)
    if res.quarantined:
        return {
            "quarantined": True,
            "reason": res.quarantine_reason,
            "run_tag": res.run_tag,
            "sanitized_text": "[QUARANTINED]",
            "vault": {},
            "scoped_views": {},
        }

    scopes = dict(DEFAULT_AGENT_SCOPES if agent_scopes is None else agent_scopes)
    scoped_views: Dict[str, Dict[str, Any]] = {}

    for agent_id, allowed_kinds in scopes.items():
        allowed_set = set(allowed_kinds)
        revealed_tokens: Dict[str, str] = {}
        agent_text = res.sanitized_text
        for placeholder, original in res.vault.items():
            if res.kinds.get(placeholder) in allowed_set:
                revealed_tokens[placeholder] = original
                agent_text = agent_text.replace(placeholder, original)
        scoped_views[agent_id] = {
            "agent_id": agent_id,
            "run_tag": res.run_tag,
            "allowed_kinds": sorted(allowed_set),
            "text": agent_text,
            "revealed_tokens": revealed_tokens,
        }

    return {
        "quarantined": False,
        "reason": None,
        "run_tag": res.run_tag,
        "sanitized_text": res.sanitized_text,
        "vault": res.vault,
        "kinds": res.kinds,
        "scoped_views": scoped_views,
    }
