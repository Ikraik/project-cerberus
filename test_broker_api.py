import base64
import hashlib
import os

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

# Generate ephemeral test keys BEFORE importing broker_api
_net_priv = X25519PrivateKey.generate()
_net_pub = _net_priv.public_key().public_bytes(
    serialization.Encoding.Raw, serialization.PublicFormat.Raw
)
os.environ["TRUSTED_FP_NET_TRIAGE"] = hashlib.sha256(_net_pub).hexdigest()

from fastapi.testclient import TestClient  # noqa: E402
import broker_api  # noqa: E402
from cerberus_core import agent_unwrap_session  # noqa: E402

client = TestClient(broker_api.app)


def _derive_wrap_key(shared_secret: bytes, scope_id: str, agent_id: str) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=f"cerberus-wrap:{scope_id}:{agent_id}".encode("utf-8"),
    ).derive(shared_secret)


def run_api_tests() -> None:
    net_pub_b64 = base64.b64encode(_net_pub).decode("ascii")
    rogue_pub = X25519PrivateKey.generate().public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    rogue_pub_b64 = base64.b64encode(rogue_pub).decode("ascii")

    # 1. Ingest masks PII and activates expected agents
    res = client.post(
        "/ingest",
        json={"raw_log": "Alert 10.42.8.15:8443 user alice@corp.local SSN 123-45-6789"},
    )
    assert res.status_code == 200, f"{res.status_code}: {res.text}"
    data = res.json()
    assert "10.42.8.15" not in data["sanitized_text"]
    assert "123-45-6789" not in data["sanitized_text"]
    assert "net_triage" in data["active_agents"]

    # 2. Wrap for trusted active agent and unwrap client-side
    wrap_res = client.post(
        "/wrap/net_triage",
        json={"task_id": data["task_id"], "agent_pub_b64": net_pub_b64},
    )
    assert wrap_res.status_code == 200, f"{wrap_res.status_code}: {wrap_res.text}"
    w = wrap_res.json()
    ephem_pub = base64.b64decode(w["ephem_pub_b64"])
    shared = _net_priv.exchange(
        type(_net_priv.public_key()).from_public_bytes(ephem_pub)
    )
    unwrap_aes = AESGCM(_derive_wrap_key(shared, w["task_id"], "net_triage"))
    bundle = {
        "task_id": w["task_id"],
        "run_tag": w["run_tag"],
        "agent_id": w["agent_id"],
        "sanitized_text": w["sanitized_text"],
        "wrapped_fields": {
            tok: (base64.b64decode(n), base64.b64decode(ct))
            for tok, (n, ct) in w["wrapped_fields"].items()
        },
    }
    view = agent_unwrap_session(bundle, unwrap_aes)
    assert "10.42.8.15:8443" in view and "123-45-6789" not in view

    # 3. Rogue key returns 403
    bad_key = client.post(
        "/wrap/net_triage",
        json={"task_id": data["task_id"], "agent_pub_b64": rogue_pub_b64},
    )
    assert bad_key.status_code == 403

    # 4. Canary-quarantined task blocks wrapping with 403
    canary = client.post(
        "/ingest",
        json={"raw_log": "Exfil AKIAIOSFODNN7CANARY0 from 10.0.0.1"},
    ).json()
    assert canary["canary_triggered"] is True
    assert client.post(
        "/wrap/net_triage",
        json={"task_id": canary["task_id"], "agent_pub_b64": net_pub_b64},
    ).status_code == 403

    # 5. Missing task_id returns 404
    assert client.post(
        "/wrap/net_triage",
        json={"task_id": "nonexistent-task", "agent_pub_b64": net_pub_b64},
    ).status_code == 404

    print("All 5 FastAPI broker route tests passed.")


if __name__ == "__main__":
    run_api_tests()
