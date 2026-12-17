"""Zero-egress net_triage microservice client for least-privilege field unwrapping."""

from __future__ import annotations

import os
from typing import Any

import httpx

from cerberus.crypto import agent_unwrap_session, derive_pub_b64_from_priv_b64

SAMPLE_LOG = (
    "Alert from 10.24.8.15:8443 (build 2.4.1.0) user alice@corp.local "
    "SSN 123-45-6789 reported auth failure."
)


def fetch_and_unwrap(
    log_text: str,
    priv_b64: str,
    broker_url: str = "http://broker:8000",
    agent_id: str = "net_triage",
) -> Any:
    pub_b64 = derive_pub_b64_from_priv_b64(priv_b64)
    with httpx.Client(base_url=broker_url, timeout=10.0) as client:
        ingest_resp = client.post("/ingest", json={"text": log_text})
        ingest_resp.raise_for_status()
        ingest_id = ingest_resp.json()["ingest_id"]

        wrap_resp = client.post(
            f"/wrap/{agent_id}",
            json={"ingest_id": ingest_id, "agent_pub_b64": pub_b64},
        )
        wrap_resp.raise_for_status()
        bundle = wrap_resp.json()

    return agent_unwrap_session(bundle, priv_b64)


def main() -> None:
    broker_url = os.getenv("BROKER_URL", "http://broker:8000")
    priv_b64 = os.environ["NET_TRIAGE_PRIV_B64"]
    scoped_view = fetch_and_unwrap(SAMPLE_LOG, priv_b64=priv_b64, broker_url=broker_url)
    print("Unwrapped scoped view:", scoped_view)


if __name__ == "__main__":
    main()
