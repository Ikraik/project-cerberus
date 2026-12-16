# Project Cerberus: Zero-Egress PII Sanitizer & Key-Wrap Broker

A lightweight, defensive-first security pipeline for AI agent triage. Cerberus isolates untrusted inputs and sensitive fields behind a deterministic sanitizer, a 60-second TTL vault, and per-agent X25519 + AES-256-GCM field unsealing so small local models only ever see the exact fields they are authorized to process.

> **Scope Note:** This repository implements the **Phase 1 runtime isolation & evaluation pipeline** of the broader **Project Cerberus** threat-modeling specification (mapping OWASP LLM Top 10, MITRE ATLAS, and NIST AI RMF controls into repeatable CI/CD gates).

```text
[Raw Log] -> [Sanitizer + Canary Tripwire] -> [60s TTL Broker (X25519/AES-GCM)] -> [Zero-Egress Worker + Gemma 2B]
```

## Architecture

1. **Ingest & Deterministic Masking (`cerberus_core.py`)**: Single-pass precompiled regex masks secrets, emails, SSNs, phones, IPv4 addresses (excluding version/build strings), and range-checked ports (`1–65535`) with per-run tagged placeholders (`[KIND_idx_tag]`).
2. **Canary Tripwires**: Deterministic match against decoy secrets/emails immediately quarantines the session (`active_agents = []`) before any agent wakes up.
3. **Key-Wrap Broker (`broker_api.py`)**: Verifies SHA-256 canonical payload hashes (blocking TOCTOU tampering) and checks each active agent's pinned public-key fingerprint before wrapping only authorized fields via X25519 + HKDF-SHA256 + AES-256-GCM.
4. **Zero-Egress Workers (`docker-compose.yml`, `agents/net_triage/`)**: Worker containers run on an `internal: true` Docker bridge network with no outbound internet access and hold only their own private key.

## Benchmarks & Verification

Tested on a 1,000-line deterministic synthetic log batch (90% noisy benign traffic, 10% mixed alerts):

- **Ingest + Route (1,000 lines)**: `47.06–53.79 ms` (`~18,591–21,248 lines/sec`)
- **Batch Session Wrap + Unwrap (105 active lines)**: `14.41–14.84 ms`
- **Secret / SSN Leaks Across `net_triage` Views**: `0`
- **Fail-Closed Tests**: Verified against TOCTOU payload tampering, inactive-agent calls, spoofed public keys, wrong-key decryption, literal `[IPV4_1]` token-collision decoys, and canary triggers.
- **Local LLM Promptfoo Gate (`gemma2:2b` via Ollama)**: Hardening `prompt.txt` with `<untrusted_log>` data separation and a strict `{"ip", "port"}` JSON schema improved injection-resistance evals from **50% (1/2, 38s, 939 tokens)** to **100% (6/6, 2s, 1,107 tokens)**.

<img width="1579" height="917" alt="image" src="https://github.com/user-attachments/assets/f1e99f33-5dd0-4cd4-ae88-44bd611e6e07" />

## Dual-Use & Threat Model Guardrails

Cerberus is strictly scoped as a defensive triage and audit-isolation layer:
- No target discovery, lateral movement, or offensive payload generation.
- Deterministic Python gates enforce field scoping, hash-pinning, and quarantine states outside any LLM context.
- Private keys never enter model prompts; unsealing happens strictly in the isolated Python wrapper.

## Quick Start

Run the core unit, negative, canary, and benchmark suite locally:

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python3 cerberus_core.py
python3 test_broker_api.py
```

Run the zero-egress microservice stack:

```bash
cp .env.example .env
# Populate CERBERUS_MASTER_KEY_B64, fingerprints, and agent keys
docker compose up --build
```

Run the local Promptfoo + Ollama (`gemma2:2b`) regression gate:

```bash
ollama pull gemma2:2b
npx promptfoo@latest eval
```

## License & Contributions

Licensed under **PolyForm Noncommercial 1.0.0** (free for personal, academic, and noncommercial evaluation; commercial use requires a separate license from the author).

This repository is maintained primarily as a solo showcase. External pull requests are subject to a Contributor License Agreement (CLA) so commercial licensing rights remain intact.
