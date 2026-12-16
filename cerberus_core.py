"""Project Cerberus core sanitizer, fail-closed canary quarantine, and X25519 session crypto."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import secrets
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Mapping, Optional, Tuple

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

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

# Default per-agent least-privilege token visibility policy.
DEFAULT_AGENT_SCOPES: Dict[str, Tuple[str, ...]] = {
    "net_triage": ("IP", "IP_PORT"),
    "hr_compliance": ("EMAIL", "SSN", "PHONE"),
}


class QuarantineError(ValueError):
    """Raised when input triggers a fail-closed canary trap."""


class UntrustedAgentError(PermissionError):
    """Raised when an agent's public key fingerprint is not trusted."""


class SessionExpiredError(PermissionError):
    """Raised when an encrypted session bundle has expired."""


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


def check_canary_traps(text: str, traps: Tuple[str, ...] = CANARY_TRAPS) -> Optional[str]:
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
            # Exclude version/build prefixes like "v1.2.3.4", "version 1.2.3.4", "build 10.0.1.2"
            prefix_window = text[max(0, start - 16) : start]
            if _VERSION_PREFIX_RE.search(prefix_window):
                continue

            if ":" in raw_val:
                ip_part, port_part = raw_val.split(":", 1)
                if not _is_valid_ipv4(ip_part):
                    continue
                port_num = int(port_part)
                if not (1 <= port_num <= 65535):
                    # Keep invalid port out of the IP_PORT token; redact only the valid IP.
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


def public_key_fingerprint(pub_b64: str) -> str:
    """Return lowercase SHA-256 hex fingerprint of raw X25519 public key bytes."""
    pub_bytes = base64.b64decode(pub_b64)
    return hashlib.sha256(pub_bytes).hexdigest()


def generate_x25519_keypair_b64() -> Tuple[str, str, str]:
    """Generate (priv_b64, pub_b64, sha256_fp_hex) for testing or provisioning."""
    priv = x25519.X25519PrivateKey.generate()
    priv_bytes = priv.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_bytes = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    priv_b64 = base64.b64encode(priv_bytes).decode("ascii")
    pub_b64 = base64.b64encode(pub_bytes).decode("ascii")
    return priv_b64, pub_b64, hashlib.sha256(pub_bytes).hexdigest()


def derive_pub_b64_from_priv_b64(priv_b64: str) -> str:
    priv = x25519.X25519PrivateKey.from_private_bytes(base64.b64decode(priv_b64))
    pub_bytes = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return base64.b64encode(pub_bytes).decode("ascii")


def _derive_session_key(shared_secret: bytes, session_id: str, agent_id: str) -> bytes:
    info = f"cerberus-session-v1:{agent_id}:{session_id}".encode("utf-8")
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=info,
    ).derive(shared_secret)


def create_batch_session(
    agent_id: str,
    agent_pub_b64: str,
    trusted_fingerprints: Optional[Mapping[str, str]] = None,
    ttl_seconds: int = 60,
) -> Dict[str, Any]:
    """Create an ephemeral X25519 + HKDF-SHA256 session for an authenticated agent."""
    fp = public_key_fingerprint(agent_pub_b64)
    if trusted_fingerprints is not None:
        expected_fp = trusted_fingerprints.get(agent_id)
        if not expected_fp or not secrets.compare_digest(fp, expected_fp.lower()):
            raise UntrustedAgentError(
                f"Untrusted public key fingerprint for agent '{agent_id}'"
            )

    agent_pub = x25519.X25519PublicKey.from_public_bytes(base64.b64decode(agent_pub_b64))
    ephem_priv = x25519.X25519PrivateKey.generate()
    ephem_pub_bytes = ephem_priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )

    session_id = secrets.token_hex(12)
    shared_secret = ephem_priv.exchange(agent_pub)
    session_key = _derive_session_key(shared_secret, session_id, agent_id)

    return {
        "session_id": session_id,
        "agent_id": agent_id,
        "broker_ephem_pub_b64": base64.b64encode(ephem_pub_bytes).decode("ascii"),
        "session_key": session_key,
        "expires_at": int(time.time()) + int(ttl_seconds),
    }


def wrap_with_session(session: Mapping[str, Any], payload: Any) -> Dict[str, Any]:
    """Encrypt a scoped payload for the target agent using AES-256-GCM."""
    nonce = os.urandom(12)
    aad = f"{session['agent_id']}:{session['session_id']}".encode("utf-8")
    plaintext = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    ciphertext = AESGCM(session["session_key"]).encrypt(nonce, plaintext, aad)

    return {
        "session_id": session["session_id"],
        "agent_id": session["agent_id"],
        "broker_ephem_pub_b64": session["broker_ephem_pub_b64"],
        "nonce_b64": base64.b64encode(nonce).decode("ascii"),
        "ciphertext_b64": base64.b64encode(ciphertext).decode("ascii"),
        "aad_b64": base64.b64encode(aad).decode("ascii"),
        "expires_at": session["expires_at"],
    }


def agent_unwrap_session(bundle: Mapping[str, Any], agent_priv_b64: str) -> Any:
    """Decrypt a wrapped session bundle using the agent's X25519 private key."""
    if int(time.time()) > int(bundle["expires_at"]):
        raise SessionExpiredError("Session bundle has expired")

    agent_priv = x25519.X25519PrivateKey.from_private_bytes(
        base64.b64decode(agent_priv_b64)
    )
    broker_ephem_pub = x25519.X25519PublicKey.from_public_bytes(
        base64.b64decode(bundle["broker_ephem_pub_b64"])
    )
    shared_secret = agent_priv.exchange(broker_ephem_pub)
    session_key = _derive_session_key(
        shared_secret, bundle["session_id"], bundle["agent_id"]
    )

    nonce = base64.b64decode(bundle["nonce_b64"])
    ciphertext = base64.b64decode(bundle["ciphertext_b64"])
    aad = base64.b64decode(bundle["aad_b64"])
    plaintext = AESGCM(session_key).decrypt(nonce, ciphertext, aad)
    return json.loads(plaintext.decode("utf-8"))


def run_tests() -> None:
    # 1. Single-pass PII & per-run tagged placeholders
    sample = (
        "User alice@example.com (SSN 123-45-6789, phone 415-555-0199) "
        "connected from 10.20.30.40:8443."
    )
    res = sanitize_single_pass(sample, run_tag="test01")
    assert not res.quarantined
    assert "alice@example.com" not in res.sanitized_text
    assert "123-45-6789" not in res.sanitized_text
    assert "415-555-0199" not in res.sanitized_text
    assert "10.20.30.40:8443" not in res.sanitized_text
    assert "[EMAIL_0_test01]" in res.sanitized_text
    assert "[SSN_1_test01]" in res.sanitized_text
    assert "[PHONE_2_test01]" in res.sanitized_text
    assert "[IP_PORT_3_test01]" in res.sanitized_text

    # 2. IP:port range-checked 1-65535 parsing
    port_text = "Good 192.168.1.10:65535, badport 192.168.1.10:70000, zero 192.168.1.10:0, badip 999.1.2.3:80"
    port_res = sanitize_single_pass(port_text, run_tag="port01")
    assert "192.168.1.10:65535" not in port_res.sanitized_text
    assert "[IP_PORT_0_port01]" in port_res.sanitized_text
    assert ":70000" in port_res.sanitized_text  # invalid port not swallowed into IP_PORT
    assert ":0" in port_res.sanitized_text
    assert "999.1.2.3:80" in port_res.sanitized_text  # invalid IPv4 untouched

    # 3. Version/build prefix exclusion
    ver_text = "Upgraded v1.2.3.4 and version 2.4.1.0 (build 10.0.1.24) on host 10.0.1.24."
    ver_res = sanitize_single_pass(ver_text, run_tag="ver01")
    assert "v1.2.3.4" in ver_res.sanitized_text
    assert "version 2.4.1.0" in ver_res.sanitized_text
    assert "build 10.0.1.24" in ver_res.sanitized_text
    assert "[IP_0_ver01]" in ver_res.sanitized_text
    assert ver_res.vault["[IP_0_ver01]"] == "10.0.1.24"

    # 4. CANARY_TRAPS fail-closed quarantine
    trap_res = ingest_and_route("Hello CERBERUS_CANARY_TRAP 10.0.0.1")
    assert trap_res["quarantined"] is True
    assert trap_res["sanitized_text"] == "[QUARANTINED]"
    assert trap_res["vault"] == {}
    assert trap_res["scoped_views"] == {}

    # 5. ingest_and_route least-privilege scoping
    routed = ingest_and_route(sample, run_tag="route1")
    net_view = routed["scoped_views"]["net_triage"]
    hr_view = routed["scoped_views"]["hr_compliance"]
    assert "10.20.30.40:8443" in net_view["text"]
    assert "123-45-6789" not in net_view["text"]
    assert "123-45-6789" in hr_view["text"]
    assert "10.20.30.40:8443" not in hr_view["text"]

    # 6. X25519 + HKDF + AES-GCM session wrap/unwrap round-trip
    priv_b64, pub_b64, fp_hex = generate_x25519_keypair_b64()
    trusted = {"net_triage": fp_hex}
    session = create_batch_session("net_triage", pub_b64, trusted_fingerprints=trusted)
    bundle = wrap_with_session(session, net_view)
    unwrapped = agent_unwrap_session(bundle, priv_b64)
    assert unwrapped == net_view

    # Untrusted fingerprint must fail closed
    try:
        create_batch_session("net_triage", pub_b64, trusted_fingerprints={"net_triage": "00" * 32})
        raise AssertionError("Expected UntrustedAgentError")
    except UntrustedAgentError:
        pass

    print("All cerberus_core tests passed!")


def run_benchmark(iterations: int = 500) -> None:
    payload = (
        "2026-12-16T10:00:00Z service=auth-gw version 3.14.1.5 "
        "src=10.42.0.19:51422 dst=172.16.4.8:443 user=j.doe@corp.internal "
        "ssn=123-45-6789 phone=(415) 555-0142 token=sk-AbCdEfGhIjKlMnOpQrStUvWx\n"
    ) * 10
    total_bytes = len(payload.encode("utf-8")) * iterations

    t0 = time.perf_counter()
    for _ in range(iterations):
        sanitize_single_pass(payload)
    elapsed = time.perf_counter() - t0
    mb_per_sec = (total_bytes / (1024 * 1024)) / elapsed
    docs_per_sec = iterations / elapsed
    print(
        f"Benchmark: {iterations} docs ({total_bytes / 1024:.1f} KiB) "
        f"in {elapsed:.3f}s -> {mb_per_sec:.2f} MiB/s ({docs_per_sec:.0f} docs/s)"
    )


if __name__ == "__main__":
    run_tests()
    run_benchmark()
