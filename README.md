# Project Cerberus: Zero-Egress PII Sanitizer & Key-Wrap Microservices

A lightweight, defensive-first security microservice pipeline for AI agent triage. Cerberus isolates untrusted inputs and sensitive fields behind a deterministic sanitizer, a 60-second TTL vault, and per-agent X25519 + dual-AEAD (`AES-256-GCM` / `ChaCha20-Poly1305`) field unsealing so small local models only ever see the exact fields they are authorized to process.

> **Scope Note:** This repository implements the **Phase 1 runtime isolation, microservice pipeline & evaluation gate** of the broader **Project Cerberus** threat-modeling specification (mapping OWASP LLM Top 10, MITRE ATLAS, and NIST AI RMF controls into repeatable CI/CD gates).

```text
[Raw Log] -> [Sanitizer Service + Canary Gate] -> [60s TTL Broker (X25519 + AES-GCM / ChaCha20)] -> [Zero-Egress Worker + Gemma 2B]
```

## Architecture & Microservice Layout

1. **Core Package (`cerberus/`) & Root Shims (`cerberus_core.py`, `broker_api.py`)**:
   - **`cerberus/sanitizer.py`**: Single-pass precompiled regex masks secrets, emails, SSNs, credit cards (Luhn-checked), phones, IPv4 addresses (excluding version/build strings), and range-checked ports (`1–65535`) with per-run tagged placeholders (`[KIND_idx_tag]`), failing closed immediately on `CANARY_TRAPS`.
   - **`cerberus/routing.py` & `cerberus/interfaces.py`**: Enforces least-privilege per-agent token scopes (`net_triage`, `hr_compliance`) behind pluggable `VaultBackend` and `TrustProvider` protocols.
   - **`cerberus/crypto.py`**: Verifies each active agent's pinned SHA-256 X25519 public-key fingerprint before wrapping authorized views via ephemeral X25519 ECDH + `HKDF-SHA256` + cipher-bound AEAD (`AES-256-GCM` or `ChaCha20-Poly1305`).
   - **`cerberus/selector.py` (Device-Agnostic Profile & Cipher Selector)**: Adapts cipher negotiation and service boundaries across environments via `CERBERUS_PROFILE`:
     - `mobile_edge`: Defaults to constant-time software **`ChaCha20-Poly1305`** and runs only lightweight edge-safe services (`sanitizer`, `edge_relay`) to protect phone/ARM CPU and battery (with an explicit `CERBERUS_ALLOW_HEAVY_EDGE=1` override for power users running full services locally at their own risk).
     - `homelab_base` *(default)*: Full Base-of-Operations hub for desktops, laptops, mini-PCs, and home servers—dynamically accepts both **`ChaCha20-Poly1305`** (from mobile/SBC spokes) and **`AES-256-GCM`** (from `AES-NI` hosts).
     - `enterprise`: Distributed microservice profile enforcing strict **`AES-256-GCM`** only.
2. **Deployable Microservices (`services/`, `docker-compose.yml`)**:
   - **`services/sanitizer/`**: Standalone zero-leak HTTP sanitizer microservice (`GET /healthz`, `GET /profile`, `POST /sanitize`).
   - **`services/broker/`**: Ephemeral 60s TTL Key-Wrap Broker microservice (`GET /healthz`, `GET /profile`, `POST /ingest`, `POST /wrap/{agent_id}`).
   - **`services/workers/net_triage/`**: Zero-egress worker container running on an `internal: true` Docker bridge network (`cerberus_internal`) with no outbound internet access and holding only its own private key.

## Benchmarks & Verification

Tested on a 1,000-line deterministic synthetic log batch (90% noisy benign traffic, 10% mixed alerts):

- **Ingest + Route (1,000 lines)**: `47.06–53.79 ms` (`~18,591–21,248 lines/sec`)
- **Batch Session Wrap + Unwrap (105 active lines)**: `14.41–14.84 ms`
- **Secret / SSN Leaks Across `net_triage` Views**: `0`
- **Fail-Closed Tests**: Verified against TOCTOU payload tampering, inactive-agent calls, spoofed public keys, wrong-key decryption, cipher-downgrade attempts, literal `[IPV4_1]` token-collision decoys, and canary triggers.
- **Local LLM Promptfoo Gate (`gemma2:2b` via Ollama)**: Hardening `prompt.txt` with `<untrusted_log>` data separation and a strict `{"ip", "port"}` JSON schema improved injection-resistance evals from **50% (1/2, 38s, 939 tokens)** to **100% (6/6, 2s, 1,107 tokens)**.

<img width="1579" height="917" alt="image" src="https://github.com/user-attachments/assets/f1e99f33-5dd0-4cd4-ae88-44bd611e6e07" />

## Dual-Use & Threat Model Guardrails

Cerberus is strictly scoped as a defensive triage and audit-isolation layer:
- No target discovery, lateral movement, or offensive payload generation.
- Deterministic Python gates enforce field scoping, fingerprint-pinning, cipher policy, and quarantine states outside any LLM context.
- Private keys never enter model prompts; unsealing happens strictly in the isolated Python wrapper.

## Quick Start

Run the core unit, negative, canary, dual-cipher, selector, and microservice route suite locally:

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python3 cerberus_core.py
python3 test_broker_api.py
```

Run the zero-egress microservice stack (`sanitizer`, `broker`, and `net_triage`):

```bash
cp .env.example .env
# Set CERBERUS_PROFILE (homelab_base | mobile_edge | enterprise), fingerprints, and agent keys
docker compose up --build
```

Run the local Promptfoo + Ollama (`gemma2:2b`) regression gate:

```bash
ollama pull gemma2:2b
npx promptfoo@latest eval
```

## License & Contributions

Licensed under **PolyForm Noncommercial 1.0.0** (free for personal, academic, homelab, and noncommercial evaluation; commercial use requires a separate license from the author).

This repository is maintained primarily as a solo showcase. External pull requests are subject to a Contributor License Agreement (CLA) so commercial licensing rights remain intact.
