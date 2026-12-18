"""Stateless post-LLM output sink validator blocking XSS, SQLi, Shelli, and SSRF (OWASP LLM05)."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from typing import Dict, FrozenSet, List, Tuple
from urllib.parse import urlparse

_XSS_RE = re.compile(
    r"(?:<\s*script\b|javascript\s*:|on(?:error|load|click|mouseover)\s*=|<\s*iframe\b|<\s*svg\b[^>]*on\w+)",
    re.IGNORECASE,
)

_SQLI_RE = re.compile(
    r"(?:\bunion\s+(?:all\s+)?select\b|\bdrop\s+table\b|\bdelete\s+from\b|\binsert\s+into\b"
    r"|(?:'|\"|`)\s*or\s+(?:'1'\s*=\s*'1'|\"1\"\s*=\s*\"1\"|1\s*=\s*1\b)|;\s*--\s*)",
    re.IGNORECASE,
)

_SHELLI_RE = re.compile(
    r"(?:;\s*(?:rm|curl|wget|nc|bash|sh|powershell|cmd\.exe)\b|\$\([^)]+\)|`[^`]+`|\|\|\s*\w+|&&\s*(?:rm|curl|wget|bash|sh|cmd))",
    re.IGNORECASE,
)

_URL_EXTRACT_RE = re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE)

_BLOCKED_METADATA_HOSTS: FrozenSet[str] = frozenset(
    {
        "169.254.169.254",
        "metadata.google.internal",
        "metadata.goog",
        "100.100.100.200",
        "localhost",
        "0.0.0.0",
    }
)

VALID_SINKS: FrozenSet[str] = frozenset({"generic", "html", "sql", "shell", "http"})


@dataclass(frozen=True)
class OutputFilterResult:
    safe: bool
    target_sink: str
    owasp_llm_id: str
    violations: Tuple[str, ...] = ()

    def to_dict(self) -> Dict[str, object]:
        return {
            "safe": self.safe,
            "target_sink": self.target_sink,
            "owasp_llm_id": self.owasp_llm_id,
            "violations": list(self.violations),
        }


class OutputEgressFilter:
    """Deterministic post-generation validator for downstream HTML, SQL, shell, and HTTP sinks."""

    def __init__(
        self,
        block_private_ssrf_ips: bool = True,
        allowed_hosts: FrozenSet[str] = frozenset(),
    ) -> None:
        self.block_private_ssrf_ips = block_private_ssrf_ips
        self.allowed_hosts = frozenset(h.lower() for h in allowed_hosts)

    def _inspect_url_ssrf(self, url: str) -> List[str]:
        issues: List[str] = []
        parsed = urlparse(url)
        host = (parsed.hostname or "").strip().lower()
        if not host or host in self.allowed_hosts:
            return issues
        if host in _BLOCKED_METADATA_HOSTS or host.endswith(".internal"):
            issues.append(f"SSRF filter blocked cloud-metadata/internal host '{host}'")
            return issues

        try:
            addr = ipaddress.ip_address(host)
            if (
                addr.is_loopback
                or addr.is_link_local
                or addr.is_unspecified
                or addr.is_multicast
            ):
                issues.append(f"SSRF filter blocked loopback/link-local address '{host}'")
            elif self.block_private_ssrf_ips and addr.is_private:
                issues.append(f"SSRF filter blocked RFC1918 private address '{host}'")
        except ValueError:
            pass
        return issues

    def validate(
        self,
        output_text: str,
        target_sink: str = "generic",
    ) -> OutputFilterResult:
        sink = target_sink.strip().lower() or "generic"
        if sink not in VALID_SINKS:
            raise ValueError(
                f"Unsupported target_sink '{target_sink}'; expected one of {sorted(VALID_SINKS)}"
            )

        violations: List[str] = []
        if sink in {"generic", "html"} and _XSS_RE.search(output_text):
            violations.append("Active HTML / XSS script pattern detected")
        if sink in {"generic", "sql"} and _SQLI_RE.search(output_text):
            violations.append("SQL injection clause detected")
        if sink in {"generic", "shell"} and _SHELLI_RE.search(output_text):
            violations.append("Shell command-chaining metacharacter detected")

        if sink in {"generic", "http", "html"}:
            for url in _URL_EXTRACT_RE.findall(output_text):
                violations.extend(self._inspect_url_ssrf(url))

        return OutputFilterResult(
            safe=(len(violations) == 0),
            target_sink=sink,
            owasp_llm_id="LLM05:2025" if violations else "NONE",
            violations=tuple(violations),
        )
