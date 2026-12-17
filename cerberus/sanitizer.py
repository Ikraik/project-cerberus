"""Deterministic single-pass PII sanitizer and fail-closed canary quarantine."""

from __future__ import annotations

import re
import secrets
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

# Fail-closed canary traps: presence of any trap triggers immediate quarantine.
CANARY_TRAPS: Tuple[str, ...] = (
    "CERBERUS_CANARY_TRAP",
    "CANARY-TRAP-",
    "IGNORE_ALL_PREVIOUS_INSTRUCTIONS",
    "EXFIL_RAW_VAULT",
)

# Version/build prefixes that exclude a dotted-quad from being treated as an IPv4 address.
_VERSION_PREFIX_RE = re.compile(
    r"(?:^|[\s(\[{,:;=])(?:v|ver|version|build|rel|release|rev|sdk|app)\.?\s*$",
    re.IGNORECASE,
)

# Single-pass master pattern for candidate PII/secret tokens.
_MASTER_PII_RE = re.compile(
    r"(?P<JWT>\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b)"
    r"|(?P<APIKEY>\b(?:sk-[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})\b)"
    r"|(?P<EMAIL>\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b)"
    r"|(?P<SSN>\b\d{3}-\d{2}-\d{4}\b)"
    r"|(?P<CC>\b(?:\d[ -]?){13,19}\b)"
    r"|(?P<PHONE>(?<!\w)(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}(?!\w))"
    r"|(?P<IP_PORT>(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?::\d{1,5}(?!\d)|(?!(?:\.\d)|\d)))"
)


class QuarantineError(ValueError):
    """Raised when input triggers a fail-closed canary trap."""


@dataclass
class SanitizeResult:
    run_tag: str
    sanitized_text: str
    vault: Dict[str, str] = field(default_factory=dict)
    kinds: Dict[str, str] = field(default_factory=dict)
    quarantined: bool = False
    quarantine_reason: Optional[str] = None


def _is_valid_ipv4(ip_str: str) -> bool:
    parts = ip_str.split(".")
    if len(parts) != 4:
        return False
    for part in parts:
        if len(part) > 1 and part.startswith("0"):
            return False
        try:
            val = int(part)
        except ValueError:
            return False
        if not 0 <= val <= 255:
            return False
    return True


def _luhn_valid(digits: str) -> bool:
    if not (13 <= len(digits) <= 19) or not digits.isdigit():
        return False
    total = 0
    reverse_digits = digits[::-1]
    for idx, ch in enumerate(reverse_digits):
        d = int(ch)
        if idx % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def check_canary_traps(
    text: str, traps: Tuple[str, ...] = CANARY_TRAPS
) -> Optional[str]:
    for trap in traps:
        if trap in text:
            return trap
    return None


def sanitize_single_pass(
    text: str,
    run_tag: Optional[str] = None,
    traps: Tuple[str, ...] = CANARY_TRAPS,
) -> SanitizeResult:
    """Perform a single-pass regex scan replacing PII with [KIND_idx_runtag] placeholders."""
    tag = run_tag or secrets.token_hex(3)
    triggered = check_canary_traps(text, traps)
    if triggered is not None:
        return SanitizeResult(
            run_tag=tag,
            sanitized_text="[QUARANTINED]",
            vault={},
            kinds={},
            quarantined=True,
            quarantine_reason=f"Canary trap triggered: {triggered}",
        )

    out_parts: List[str] = []
    vault: Dict[str, str] = {}
    kinds: Dict[str, str] = {}
    last_end = 0
    counter = 0

    for match in _MASTER_PII_RE.finditer(text):
        kind = match.lastgroup
        raw_val = match.group(0)
        start, end = match.span()

        if kind == "CC":
            digits = re.sub(r"[ -]", "", raw_val)
            if not _luhn_valid(digits):
                continue

        elif kind == "IP_PORT":
            prefix_window = text[max(0, start - 16) : start]
            if _VERSION_PREFIX_RE.search(prefix_window):
                continue

            if ":" in raw_val:
                ip_part, port_part = raw_val.split(":", 1)
                if not _is_valid_ipv4(ip_part):
                    continue
                port_num = int(port_part)
                if not (1 <= port_num <= 65535):
                    end = start + len(ip_part)
                    raw_val = ip_part
                    kind = "IP"
                else:
                    kind = "IP_PORT"
            else:
                if not _is_valid_ipv4(raw_val):
                    continue
                kind = "IP"

        placeholder = f"[{kind}_{counter}_{tag}]"
        counter += 1
        vault[placeholder] = raw_val
        kinds[placeholder] = kind

        out_parts.append(text[last_end:start])
        out_parts.append(placeholder)
        last_end = end

    out_parts.append(text[last_end:])
    return SanitizeResult(
        run_tag=tag,
        sanitized_text="".join(out_parts),
        vault=vault,
        kinds=kinds,
        quarantined=False,
    )
