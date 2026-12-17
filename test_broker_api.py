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
from cerberus.selector import select_runtime_profile  # noqa: E402
from cerberus_core import agent_unwrap_session  # noqa: E402
from services.broker.app import create_broker_app  # noqa: E402
from services.sanitizer.app import app as sanitizer_app  # noqa: E402

client = TestClient(broker_api.app)
sanitizer_client = TestClient(sanitizer_app)


def run_api_tests() -> None:
    net_pub_b64 = base64.b64encode(_net_pub).decode("ascii")
    rogue_pub = X25519PrivateKey.generate().public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    rogue_pub_b64 = base64.b64encode(rogue_pub).decode("ascii")

    # 0. Health & profile checks on repackaged broker and standalone sanitizer microservices
    hz = client.get("/healthz")
    assert hz.status_code == 200
    assert "capability_tag" in hz.json() and len(hz.json()["capability_tag"]) == 12
    assert client.get("/profile").status_code == 200
    assert sanitizer_client.get("/healthz").status_code == 200
    san_res = sanitizer_client.post(
        "/sanitize",
        json={"text": "Peer 10.42.8.15:8443 SSN 123-45-6789"},
    )
    assert san_res.status_code == 200
    assert "vault" not in san_res.json()
    assert "123-45-6789" not in san_res.json()["sanitized_text"]
    assert (
        sanitizer_client.post(
            "/sanitize", json={"text": "Trap CERBERUS_CANARY_TRAP"}
        ).status_code
        == 403
    )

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

    # 2. Wrap for trusted active agent (default AES-256-GCM) and unwrap client-side
    wrap_res = client.post(
        "/wrap/net_triage",
        json={"ingest_id": data["ingest_id"], "agent_pub_b64": net_pub_b64},
    )
    assert wrap_res.status_code == 200, f"{wrap_res.status_code}: {wrap_res.text}"
    view = agent_unwrap_session(wrap_res.json(), _net_priv_b64)
    view_str = view if isinstance(view, str) else json.dumps(view)
    assert "10.42.8.15" in view_str and "8443" in view_str
    assert "123-45-6789" not in view_str

    # 2b. Mobile spoke negotiates ChaCha20-Poly1305 with Homelab Base broker
    chacha_res = client.post(
        "/wrap/net_triage",
        json={
            "ingest_id": data["ingest_id"],
            "agent_pub_b64": net_pub_b64,
            "cipher": "chacha20-poly1305",
        },
    )
    assert chacha_res.status_code == 200, chacha_res.text
    assert chacha_res.json()["cipher"] == "chacha20-poly1305"
    chacha_view = agent_unwrap_session(chacha_res.json(), _net_priv_b64)
    assert "10.42.8.15" in json.dumps(chacha_view)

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

    # 6. Mobile edge protective service gate (503 by default, 200 when overridden at user's risk)
    mob_locked = TestClient(
        create_broker_app(selection=select_runtime_profile("mobile_edge", allow_heavy_on_edge=False))
    )
    assert mob_locked.post("/ingest", json={"text": "10.0.0.1"}).status_code == 503

    mob_forced = TestClient(
        create_broker_app(selection=select_runtime_profile("mobile_edge", allow_heavy_on_edge=True))
    )
    assert mob_forced.post("/ingest", json={"text": "10.0.0.1"}).status_code == 200

    # 7. Enterprise profile enforces AES-256-GCM and blocks ChaCha20-Poly1305 with 403
    ent_client = TestClient(
        create_broker_app(selection=select_runtime_profile("enterprise"))
    )
    ent_ing = ent_client.post("/ingest", json={"text": "Alert 10.0.0.9:443"}).json()
    assert (
        ent_client.post(
            "/wrap/net_triage",
            json={
                "ingest_id": ent_ing["ingest_id"],
                "agent_pub_b64": net_pub_b64,
                "cipher": "chacha20-poly1305",
            },
        ).status_code
        == 403
    )

    print("All FastAPI broker, selector, and dual-cipher route tests passed.")


if __name__ == "__main__":
    run_api_tests()
