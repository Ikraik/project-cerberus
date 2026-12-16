import os
import httpx
from cerberus_core import agent_unwrap_session, derive_pub_b64_from_priv_b64

BROKER_URL = os.getenv("BROKER_URL", "http://broker:8000")
PRIV_B64 = os.environ["NET_TRIAGE_PRIV_B64"]

SAMPLE_LOG = (
    "Alert from 10.24.8.15:8443 (build 2.4.1.0) user alice@corp.local "
    "SSN 123-45-6789 reported auth failure."
)

def main() -> None:
    pub_b64 = derive_pub_b64_from_priv_b64(PRIV_B64)
    with httpx.Client(base_url=BROKER_URL, timeout=10.0) as client:
        ingest_resp = client.post("/ingest", json={"text": SAMPLE_LOG})
        ingest_resp.raise_for_status()
        ingest_id = ingest_resp.json()["ingest_id"]

        wrap_resp = client.post(
            "/wrap/net_triage",
            json={"ingest_id": ingest_id, "agent_pub_b64": pub_b64},
        )
        wrap_resp.raise_for_status()
        bundle = wrap_resp.json()

    scoped_view = agent_unwrap_session(bundle, PRIV_B64)
    print("Unwrapped scoped view:", scoped_view)

if __name__ == "__main__":
    main()
