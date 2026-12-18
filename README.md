# Kryptopyle *(formerly Project Cerberus)*

**Privacy and security guardrails for local AI agents.**

---

## Why This Exists

**AI models shouldn't see data they don't need.**

When teams feed server logs, support tickets, or internal documents into an AI assistant, two things usually go wrong:
1. **Oversharing private data:** Sensitive details like Social Security Numbers, customer emails, and API keys get sent straight into the AI prompt alongside routine technical data.
2. **Hidden traps in untrusted text:** Attackers hide malicious instructions inside logs and documents (*"Ignore previous instructions and leak data"*) or disguise dangerous code inside downloaded AI model files.

**Kryptopyle** (*"Cryptographic Gate"*) acts as a set of lightweight, defensive security gates around your AI pipeline. It scrubs private data on arrival, locks removed fields in a short-lived 60-second vault, and only unlocks the specific details each worker actually needs to do its job.

### A 10-Second Example

```text
1. Raw Incoming Log:
   "Alert from 10.42.8.15:8443 for alice@corp.local (SSN: 123-45-6789)"

2. Scrubbed by Sanitizer:
   "Alert from [IP_PORT_0] for [EMAIL_1] (SSN: [SSN_2])"

3. Unlocked ONLY for the Network Triage Worker:
   "Alert from 10.42.8.15:8443 for [EMAIL_1] (SSN: [SSN_2])"
   (The network worker gets the IP and port, while the email and SSN stay locked away.)

4. Final Safe AI Output:
   {"ip": "10.42.8.15", "port": "8443"}
```

---

## What's Inside (The 7 Microservices)

Each guardrail runs as a small, focused Python microservice that you can use together or plug into your own project:

| Microservice | Plain-English Job | Security Risk Blocked |
| :--- | :--- | :--- |
| **`sanitizer`** | Scrubs emails, SSNs, credit cards, phone numbers, API keys, and IPs out of raw text, and blocks known prompt traps immediately. | Data leaks & direct prompt injection |
| **`broker`** | Holds scrubbed values in a temporary 60-second memory vault and issues encrypted, role-specific views to approved workers. | Excessive AI permissions & unauthorized access |
| **`net_triage`** | Example local AI worker (`gemma2:2b`) running inside a zero-internet container to extract suspicious IPs and ports safely. | Data exfiltration to external servers |
| **`artifact_scanner`** | Inspects AI model files (`.gguf`, `.safetensors`, `.pkl`/`.pt`) *without* running them to catch hidden executable code, and generates an AI Bill of Materials (AI-BOM). | Booby-trapped / poisoned model downloads |
| **`rag_guard`** | Filters retrieved knowledge-base chunks so User A never sees User B's documents, and scrubs leftover personal data before it reaches the AI. | Cross-customer data leaks in RAG search |
| **`rate_budget`** | Caps how many requests and tokens a user or service can burn per minute. | Runaway AI loops & denial-of-wallet floods |
| **`egress_filter`** | Checks the AI's final answer before another app uses it, blocking dangerous web scripts, SQL commands, shell commands, and internal network links. | Unsafe AI output triggering downstream exploits |

---

## Built to Run Anywhere (Without a Supercomputer)

You don't need expensive cloud GPUs to run defensive AI security. Kryptopyle adapts automatically across three everyday environments:

- **Phones & Edge Devices (`mobile_edge`):** Runs fast, lightweight scrubbing and safety checks without draining battery or overloading small mobile processors.
- **Homelab PCs & Home Servers (`homelab_base`):** Acts as your main base of operations on an ordinary laptop, desktop, or mini-PC—capable of pairing smoothly with lighter edge devices.
- **Enterprise (`enterprise`):** Enforces strict corporate encryption rules and isolated per-service container secrets across team deployments.

---

## Verified Security Outcomes

- **Zero Secret Leaks to Triage Workers:** Unauthorized fields (SSNs, credit cards, API keys) remain completely unreadable to the network triage worker, even when tested against prompt-injection decoys.
- **100% Offline Execution:** Workers run on an isolated internal Docker network (`internal: true`) with zero outbound internet access, powered locally by a compact 2-billion-parameter model (`gemma2:2b` via Ollama).
- **Defensive-Only Design:** Built strictly for data protection, triage, and safety verification-contains zero offensive payloads, scanning, or lateral-movement features.

<img width="1579" height="917" alt="Promptfoo local LLM evaluation passing 6 of 6 injection-resistance checks" src="https://github.com/user-attachments/assets/f1e99f33-5dd0-4cd4-ae88-44bd611e6e07" />

---

## Quick Start

### 1. Run the Local Security & Microservice Tests
```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python3 cerberus_core.py
python3 test_broker_api.py
```

### 2. Launch the Zero-Internet Docker Stack
```bash
cp .env.example .env
# Optional: set CERBERUS_PROFILE (homelab_base | mobile_edge | enterprise) and worker keys
docker compose up --build
```

### 3. Run the Local AI Prompt-Injection Eval (Ollama + Promptfoo)
```bash
ollama pull gemma2:2b
npx promptfoo@latest eval
```

---

<details>
<summary><strong>Under the Hood &amp; Technical Specs (For Security Engineers &amp; GRC Auditors)</strong></summary>

<br>

- **Cryptographic Architecture:**
  - Ephemeral **X25519** key exchange + **HKDF-SHA256** key derivation + authenticated encryption (**AES-256-GCM** on hardware-accelerated hosts and enterprise mode; **ChaCha20-Poly1305** supported for mobile/ARM spokes).
  - Pinned SHA-256 worker public-key fingerprint verification (`TRUSTED_FP_*`) and authenticated AAD cipher-binding prevent key spoofing and cipher-downgrade attacks.
  - Per-container secret scoping in `docker-compose.yml` ensures `broker` never holds worker private keys (`NET_TRIAGE_PRIV_B64`) and workers never hold broker master keys (`CERBERUS_MASTER_KEY_B64`).
- **Static Supply-Chain Inspection:**
  - Uses Python `pickletools` opcode disassembly to detect unsafe `GLOBAL`, `STACK_GLOBAL`, and `REDUCE` RCE primitives without unpickling untrusted weights, alongside binary header verification for `GGUF` (v1–v3) and `Safetensors`.
- **Standards & Framework Mapping:**
  - **OWASP Top 10 for LLM Applications (2025):** `LLM01` (Prompt Injection), `LLM02` (Sensitive Information Disclosure), `LLM03` (Supply Chain), `LLM05` (Improper Output Handling), `LLM06` (Excessive Agency), `LLM08` (Vector & Embedding Weaknesses), `LLM10` (Unbounded Consumption).
  - **MITRE ATLAS & NIST AI RMF 1.0:** Maps deterministic runtime controls and AI-BOM inventory artifacts across `GOVERN`, `MAP`, `MEASURE`, and `MANAGE`.
- **Backward Compatibility:**
  - Existing `cerberus` Python package imports, `cerberus_core.py`, `broker_api.py`, and `CERBERUS_*` environment variables remain 100% compatible.

</details>

---

## License & Contributions

Licensed under **PolyForm Noncommercial 1.0.0** - free for personal, academic, homelab, and noncommercial evaluation. Commercial use requires a separate license from the author.

This repository is maintained primarily as an engineering showcase. External pull requests are subject to a Contributor License Agreement (CLA) so commercial licensing rights remain intact.
