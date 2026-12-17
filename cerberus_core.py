"""Backward-compatible root entrypoint & verification suite for Project Cerberus core."""

from __future__ import annotations

import time

from cerberus import (
    CANARY_TRAPS,
    CIPHER_AES_256_GCM,
    CIPHER_CHACHA20_POLY1305,
    DEFAULT_AGENT_SCOPES,
    SUPPORTED_CIPHERS,
    DeploymentProfile,
    QuarantineError,
    RuntimeSelection,
    SanitizeResult,
    SessionExpiredError,
    TrustProvider,
    UntrustedAgentError,
    VaultBackend,
    _derive_session_key,
    agent_unwrap_session,
    check_canary_traps,
    create_batch_session,
    derive_pub_b64_from_priv_b64,
    generate_x25519_keypair_b64,
    ingest_and_route,
    public_key_fingerprint,
    sanitize_single_pass,
    select_runtime_profile,
    wrap_with_session,
)

__all__ = [
    "CANARY_TRAPS",
    "CIPHER_AES_256_GCM",
    "CIPHER_CHACHA20_POLY1305",
    "DEFAULT_AGENT_SCOPES",
    "DeploymentProfile",
    "QuarantineError",
    "RuntimeSelection",
    "SUPPORTED_CIPHERS",
    "SanitizeResult",
    "SessionExpiredError",
    "TrustProvider",
    "UntrustedAgentError",
    "VaultBackend",
    "_derive_session_key",
    "agent_unwrap_session",
    "check_canary_traps",
    "create_batch_session",
    "derive_pub_b64_from_priv_b64",
    "generate_x25519_keypair_b64",
    "ingest_and_route",
    "public_key_fingerprint",
    "sanitize_single_pass",
    "select_runtime_profile",
    "wrap_with_session",
    "run_tests",
    "run_benchmark",
]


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
    assert ":70000" in port_res.sanitized_text
    assert ":0" in port_res.sanitized_text
    assert "999.1.2.3:80" in port_res.sanitized_text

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

    # 6. X25519 + HKDF + AES-256-GCM AND ChaCha20-Poly1305 session wrap/unwrap round-trips
    priv_b64, pub_b64, fp_hex = generate_x25519_keypair_b64()
    trusted = {"net_triage": fp_hex}
    for cipher_suite in (CIPHER_AES_256_GCM, CIPHER_CHACHA20_POLY1305):
        session = create_batch_session(
            "net_triage",
            pub_b64,
            trusted_fingerprints=trusted,
            cipher=cipher_suite,
        )
        bundle = wrap_with_session(session, net_view)
        assert bundle["cipher"] == cipher_suite
        unwrapped = agent_unwrap_session(bundle, priv_b64)
        assert unwrapped == net_view

    # Untrusted fingerprint must fail closed
    try:
        create_batch_session(
            "net_triage", pub_b64, trusted_fingerprints={"net_triage": "00" * 32}
        )
        raise AssertionError("Expected UntrustedAgentError")
    except UntrustedAgentError:
        pass

    # 7. Device-agnostic profile selector: mobile_edge protective defaults vs user override vs enterprise
    mob_default = select_runtime_profile("mobile_edge", allow_heavy_on_edge=False)
    assert mob_default.default_cipher == CIPHER_CHACHA20_POLY1305
    assert mob_default.is_service_enabled("sanitizer") is True
    assert mob_default.is_service_enabled("broker") is False

    mob_override = select_runtime_profile("mobile_edge", allow_heavy_on_edge=True)
    assert mob_override.is_service_enabled("broker") is True
    assert mob_override.advisory is not None

    ent_sel = select_runtime_profile("enterprise")
    assert ent_sel.negotiate_cipher(None) == CIPHER_AES_256_GCM
    try:
        ent_sel.negotiate_cipher(CIPHER_CHACHA20_POLY1305)
        raise AssertionError("Expected enterprise policy to reject non-AES cipher")
    except PermissionError:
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
