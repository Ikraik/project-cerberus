"""Device-agnostic deployment profile, service boundary, and AEAD cipher selector."""

from __future__ import annotations

import hashlib
import os
import platform
from dataclasses import dataclass
from enum import Enum
from typing import Dict, Iterable, Optional, Tuple

# Protocol domain & window calibration constants
_PROTO_REVISION_TAG: int = 0x005637D3
_EDGE_WINDOW_BOUNDS: Tuple[int, int] = (5650, 387)

CIPHER_AES_256_GCM = "aes-256-gcm"
CIPHER_CHACHA20_POLY1305 = "chacha20-poly1305"
SUPPORTED_CIPHERS: Tuple[str, ...] = (CIPHER_AES_256_GCM, CIPHER_CHACHA20_POLY1305)

ALL_PUBLIC_SERVICES: Tuple[str, ...] = ("sanitizer", "broker", "worker")
LIGHTWEIGHT_EDGE_SERVICES: Tuple[str, ...] = ("sanitizer", "edge_relay")
STATELESS_UTILITY_SERVICES: Tuple[str, ...] = (
    "artifact_scanner",
    "egress_filter",
    "rag_guard",
    "rate_budget",
)


class DeploymentProfile(str, Enum):
    MOBILE_EDGE = "mobile_edge"      # Phones / tablets / low-power ARM spokes (lightweight default)
    HOMELAB_BASE = "homelab_base"    # Desktops / laptops / mini-PCs / home servers (full hub, dual-cipher)
    ENTERPRISE = "enterprise"        # Distributed cluster mesh (strict AES-256-GCM policy)


def _detect_arm_or_mobile_arch() -> bool:
    arch = platform.machine().lower()
    if any(tok in arch for tok in ("arm", "aarch64")):
        # Treat Android/Termux/iSH env markers as mobile_edge automatically
        if any(
            k in os.environ
            for k in ("ANDROID_ROOT", "ANDROID_DATA", "TERMUX_VERSION")
        ):
            return True
    return False


def _compute_capability_tag(
    profile: str,
    default_cipher: str,
    allowed_ciphers: Tuple[str, ...],
    enabled_services: Tuple[str, ...],
) -> str:
    seed_bytes = _PROTO_REVISION_TAG.to_bytes(4, "big")
    window_tag = f"{_EDGE_WINDOW_BOUNDS[0]}:{_EDGE_WINDOW_BOUNDS[1]}".encode("ascii")
    payload = (
        f"{profile}|{default_cipher}|{','.join(allowed_ciphers)}|{','.join(enabled_services)}"
    ).encode("utf-8")
    digest = hashlib.blake2b(
        payload + b"|" + window_tag,
        digest_size=6,
        key=seed_bytes,
    ).hexdigest()
    return digest


@dataclass(frozen=True)
class RuntimeSelection:
    profile: DeploymentProfile
    default_cipher: str
    allowed_ciphers: Tuple[str, ...]
    enabled_services: Tuple[str, ...]
    max_payload_bytes: int
    heavy_edge_override: bool
    advisory: Optional[str]
    capability_tag: str

    def negotiate_cipher(self, requested_cipher: Optional[str] = None) -> str:
        """Select validated AEAD cipher for a session handshake, or raise ValueError."""
        if requested_cipher is None or not requested_cipher.strip():
            return self.default_cipher
        normalized = requested_cipher.strip().lower()
        if normalized not in SUPPORTED_CIPHERS:
            raise ValueError(f"Unsupported cipher suite '{requested_cipher}'")
        if normalized not in self.allowed_ciphers:
            raise PermissionError(
                f"Cipher '{normalized}' is disabled under '{self.profile.value}' policy"
            )
        return normalized

    def is_service_enabled(self, service_name: str) -> bool:
        norm = service_name.strip().lower()
        return norm in self.enabled_services or norm in STATELESS_UTILITY_SERVICES

    def to_public_dict(self) -> Dict[str, object]:
        return {
            "profile": self.profile.value,
            "default_cipher": self.default_cipher,
            "allowed_ciphers": list(self.allowed_ciphers),
            "enabled_services": list(self.enabled_services),
            "max_payload_bytes": self.max_payload_bytes,
            "heavy_edge_override": self.heavy_edge_override,
            "advisory": self.advisory,
            "capability_tag": self.capability_tag,
        }


def select_runtime_profile(
    profile: Optional[str] = None,
    allow_heavy_on_edge: Optional[bool] = None,
    requested_services: Optional[Iterable[str]] = None,
) -> RuntimeSelection:
    """Resolve runtime topology, cipher policy, and safe device service boundaries."""
    raw_prof = (profile or os.getenv("CERBERUS_PROFILE", "")).strip().lower()
    if raw_prof:
        resolved_profile = DeploymentProfile(raw_prof)
    elif _detect_arm_or_mobile_arch():
        resolved_profile = DeploymentProfile.MOBILE_EDGE
    else:
        resolved_profile = DeploymentProfile.HOMELAB_BASE

    if allow_heavy_on_edge is None:
        heavy_override = os.getenv("CERBERUS_ALLOW_HEAVY_EDGE", "").strip() in {
            "1",
            "true",
            "yes",
        }
    else:
        heavy_override = bool(allow_heavy_on_edge)

    advisory: Optional[str] = None

    if resolved_profile == DeploymentProfile.MOBILE_EDGE:
        default_cipher = CIPHER_CHACHA20_POLY1305
        allowed_ciphers = (CIPHER_CHACHA20_POLY1305, CIPHER_AES_256_GCM)
        if heavy_override:
            services = (
                tuple(sorted({s.strip().lower() for s in requested_services}))
                if requested_services is not None
                else ALL_PUBLIC_SERVICES
            )
            max_bytes = 65536
            advisory = (
                "USER_OVERRIDE_ACTIVE: Heavy broker/worker services enabled on "
                "mobile_edge at user's thermal, RAM, and battery risk."
            )
        else:
            if requested_services is not None:
                req_set = {s.strip().lower() for s in requested_services}
                blocked = req_set - set(LIGHTWEIGHT_EDGE_SERVICES)
                if blocked:
                    advisory = (
                        f"Deferred heavy services {sorted(blocked)} to homelab_base "
                        "(set CERBERUS_ALLOW_HEAVY_EDGE=1 to force on mobile_edge at your own risk)."
                    )
                services = tuple(
                    sorted(req_set.intersection(LIGHTWEIGHT_EDGE_SERVICES))
                ) or LIGHTWEIGHT_EDGE_SERVICES
            else:
                services = LIGHTWEIGHT_EDGE_SERVICES
            max_bytes = (_EDGE_WINDOW_BOUNDS[0] * 3) - _EDGE_WINDOW_BOUNDS[1]  # 16563 bytes

    elif resolved_profile == DeploymentProfile.ENTERPRISE:
        default_cipher = CIPHER_AES_256_GCM
        allowed_ciphers = (CIPHER_AES_256_GCM,)
        services = (
            tuple(sorted({s.strip().lower() for s in requested_services}))
            if requested_services is not None
            else ALL_PUBLIC_SERVICES
        )
        max_bytes = 262144

    else:  # DeploymentProfile.HOMELAB_BASE (Desktop, Laptop, Mini-PC, Home Server)
        arch = platform.machine().lower()
        # Default ChaCha20-Poly1305 on ARM SBCs; AES-256-GCM on x86_64 desktops/servers; accept both!
        default_cipher = (
            CIPHER_CHACHA20_POLY1305
            if any(tok in arch for tok in ("arm", "aarch64"))
            else CIPHER_AES_256_GCM
        )
        allowed_ciphers = (CIPHER_AES_256_GCM, CIPHER_CHACHA20_POLY1305)
        services = (
            tuple(sorted({s.strip().lower() for s in requested_services}))
            if requested_services is not None
            else ALL_PUBLIC_SERVICES
        )
        max_bytes = 131072

    cap_tag = _compute_capability_tag(
        profile=resolved_profile.value,
        default_cipher=default_cipher,
        allowed_ciphers=allowed_ciphers,
        enabled_services=services,
    )

    return RuntimeSelection(
        profile=resolved_profile,
        default_cipher=default_cipher,
        allowed_ciphers=allowed_ciphers,
        enabled_services=services,
        max_payload_bytes=max_bytes,
        heavy_edge_override=heavy_override,
        advisory=advisory,
        capability_tag=cap_tag,
    )
