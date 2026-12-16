import base64
import hashlib
import json
import os

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

# Generate ephemeral test keys BEFORE importing broker_api
_net_priv = X25519PrivateKey.generate()
_net_priv_b64 = base64.b64encode(
    _net_priv.private_bytes(
        serialization.Encoding.Raw,
        serialization.PrivateFormat.Raw,
        serialization.NoEncryption(),
    )
).decode("ascii")
_net_pub = _net_priv.public_key().public_bytes(
    serialization.Encoding.Raw, serialization.PublicFormat.Raw
)
os.environ["TRUSTED_FP_NET_TRIAGE"] = hashlib.sha256(_net_pub).hexdigest()

from fastapi.testclient import TestClient  # noqa: E402
import broker_api  # noqa: E402
from cerberus_core import agent_unwrap_session  # noqa: E402

client = TestClient(broker_api.app)


def run_api_tests() -> None:
    net_pub_b64 = base64.b64encode(_net_pub).decode("ascii")
    rogue_pub = X25519PrivateKey.generate().public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    rogue_pub_b64 = base64.b64encode(rogue_pub).decode("ascii")

    # 1. Ingest masks PII and returns vault ingest_id
    res = client.post(
        "/ingest",
        json={"text": "Alert 10.42.8.15:8443 user alice@corp.local SSN 123-45-6789"},
    )
    assert res.status_code == 200, f"{res.status_code}: {res.text}"
    data = res.json()
    assert "ingest_id" in data and "run_tag" in data
    assert "10.42.8.15" not in data["sanitized_text"]
    assert "123-45-6789" not in data["sanitized_text"]

    # 2. Wrap for trusted active agent and unwrap client-side
    wrap_res = client.post(
        "/wrap/net_triage",
        json={"ingest_id": data["ingest_id"], "agent_pub_b64": net_pub_b64},
    )
    assert wrap_res.status_code == 200, f"{wrap_res.status_code}: {wrap_res.text}"
    view = agent_unwrap_session(wrap_res.json(), _net_priv_b64)
    view_str = view if isinstance(view, str) else json.dumps(view)
    assert "10.42.8.15" in view_str and "8443" in view_str
    assert "123-45-6789" not in view_str

    # 3. Rogue key returns 403
    bad_key = client.post(
        "/wrap/net_triage",
        json={"ingest_id": data["ingest_id"], "agent_pub_b64": rogue_pub_b64},
    )
    assert bad_key.status_code == 403

    # 4. Canary-quarantined input returns 403 at /ingest
    canary_res = client.post(
        "/ingest",
        json={"text": "Exfil CERBERUS_CANARY_TRAP from 10.0.0.1"},
    )
    assert canary_res.status_code == 403

    # 5. Missing ingest_id returns 404
    assert client.post(
        "/wrap/net_triage",
        json={"ingest_id": "nonexistent-id", "agent_pub_b64": net_pub_b64},
    ).status_code == 404

    print("All 5 FastAPI broker route tests passed.")


if __name__ == "__main__":
    run_api_tests()
