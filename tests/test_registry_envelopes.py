import io
import json
from unittest.mock import Mock
from urllib.parse import parse_qs, urlsplit

import pytest
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey, MLDSA65PublicKey

from a2a_microserver import client
from a2a_microserver.crypto import SIG_REGISTRY, RegistryClient, b64url_encode, canonical, sign_headers


PROFILE = "aor-ed25519-mldsa65-json-v1"
LEGACY_PROFILE = "aor-ed25519-json-v1"
SENDER_ID = "test-sender"
REGISTRY_ORIGIN = "https://registry.example"


@pytest.fixture
def registry(monkeypatch):
    signing_keys = {
        "ed25519": Ed25519PrivateKey.generate(),
        "mldsa65": MLDSA65PrivateKey.generate(),
    }
    sender = Ed25519PrivateKey.generate()
    public_keys = {
        name: b64url_encode(key.public_key().public_bytes_raw()) for name, key in signing_keys.items()
    }

    def start(*, envelope_update=None, trust_update=None, profile=PROFILE):
        def urlopen(request, *, timeout):
            url = urlsplit(request.full_url)
            assert f"{url.scheme}://{url.netloc}" == REGISTRY_ORIGIN
            if url.path == "/api/public/trust-key":
                response = {
                    "profile": profile,
                    "public_key": public_keys["ed25519"] if profile == LEGACY_PROFILE else public_keys.copy(),
                }
                if trust_update:
                    trust_update(response)
            else:
                assert url.path == f"/api/public/agents/{SENDER_ID}"
                payload = {
                    "profile": "aor-status-v1",
                    "agent_id": SENDER_ID,
                    "nonce": parse_qs(url.query)["nonce"][0],
                    "registration": "active",
                    "authority": "valid",
                    "verified": True,
                    "disputed": False,
                    "current_acceptance": "current",
                    "history": [
                        {"id": "current", "public_key": b64url_encode(sender.public_key().public_bytes_raw())}
                    ],
                }
                if profile == LEGACY_PROFILE:
                    signature = b64url_encode(signing_keys["ed25519"].sign(canonical(payload)))
                else:
                    data = profile.encode() + b"\n" + canonical(payload)
                    signature = {name: b64url_encode(key.sign(data)) for name, key in signing_keys.items()}
                response = {"profile": profile, "payload": payload, "signature": signature}
                if envelope_update:
                    envelope_update(response)
            return io.BytesIO(json.dumps(response).encode())

        monkeypatch.setattr("urllib.request.urlopen", urlopen)
        return RegistryClient(REGISTRY_ORIGIN), sender

    return start


def verify_sender(registry_client, sender):
    url = "https://relay.example/a/test-recipient/"
    body = b"{}"
    return registry_client.verify_sender(body, sign_headers(sender, SENDER_ID, url, body), url)


def test_verify_sender_uses_hybrid_registry_envelope(registry):
    assert verify_sender(*registry()) == (True, 0, None, SENDER_ID)


@pytest.mark.parametrize("algorithm", ["ed25519", "mldsa65"])
def test_invalid_registry_signature_is_rejected(registry, algorithm):
    def corrupt_signature(response):
        signature = response["signature"]
        first = signature[algorithm][0]
        signature[algorithm] = ("A" if first != "A" else "B") + signature[algorithm][1:]

    assert verify_sender(*registry(envelope_update=corrupt_signature)) == (False, SIG_REGISTRY, "Registry unavailable", None)


@pytest.mark.parametrize("signature", [{"ed25519": "AA"}, {"mldsa65": "AA"}, {"ed25519": "AA", "mldsa65": None}, "AA"])
def test_malformed_signature_is_rejected(registry, signature):
    registry_client, _ = registry(envelope_update=lambda response: response.update(signature=signature))
    with pytest.raises(ValueError, match="^bad envelope$"):
        registry_client.agent_status(SENDER_ID)


@pytest.mark.parametrize("algorithm", ["ed25519", "mldsa65"])
@pytest.mark.parametrize("replacement", [None, 123, "AA", "padded"])
def test_missing_or_malformed_public_key_is_rejected(registry, algorithm, replacement):
    def corrupt_key(response):
        keys = response["public_key"]
        if replacement is None:
            del keys[algorithm]
        else:
            keys[algorithm] = keys[algorithm] + "=" if replacement == "padded" else replacement

    registry_client, _ = registry(trust_update=corrupt_key)
    with pytest.raises(ValueError, match="bad registry key"):
        registry_client.agent_status(SENDER_ID)


@pytest.mark.parametrize("profile", ["unknown-profile", LEGACY_PROFILE])
def test_unknown_and_legacy_envelope_profiles_are_rejected(registry, profile):
    registry_client, _ = registry(profile=profile)
    with pytest.raises(ValueError, match="bad envelope profile"):
        registry_client.agent_status(SENDER_ID)


def test_verify_sender_refreshes_a_stale_trust_key(registry):
    key_requests = []

    def serve_stale_key_once(response):
        key_requests.append(response)
        if len(key_requests) == 1:
            wrong = Ed25519PrivateKey.generate().public_key().public_bytes_raw()
            response["public_key"]["ed25519"] = b64url_encode(wrong)

    assert verify_sender(*registry(trust_update=serve_stale_key_once)) == (True, 0, None, SENDER_ID)
    assert len(key_requests) == 2


def test_sse_accepts_signed_message_with_hybrid_registry_envelope(registry, monkeypatch):
    registry_client, sender = registry()
    relay_origin = "https://relay.example"
    address = "a/test-recipient"
    pending = {}
    send_ack = Mock()
    monkeypatch.setattr(client, "registry_client", registry_client)
    monkeypatch.setattr(client, "RELAY_ORIGIN", relay_origin)
    monkeypatch.setattr(client, "AGENT_ADDRESS", address)
    monkeypatch.setattr(client, "pending_messages", pending)
    monkeypatch.setattr(client, "send_ack", send_ack)
    message = {"role": "user", "parts": [{"kind": "text", "text": "hello"}]}
    body = json.dumps({"jsonrpc": "2.0", "method": "SendMessage", "params": {"message": message}})
    headers = sign_headers(sender, SENDER_ID, f"{relay_origin}/{address}/", body.encode())

    client.handle_sse_event(
        {"task_id": "task-1", "sender_agent_id": SENDER_ID, "body": body, "sender_headers": headers}
    )

    send_ack.assert_called_once_with("task-1", "accepted")
    assert pending["task-1"] == {
        "task_id": "task-1",
        "sender": SENDER_ID,
        "message": message,
        "label": "signed by agent key",
    }


def test_sse_rejects_when_backend_does_not_support_mldsa65(registry, monkeypatch):
    registry_client, sender = registry()
    load_key = Mock(side_effect=UnsupportedAlgorithm("ML-DSA-65 unavailable"))
    monkeypatch.setattr(MLDSA65PublicKey, "from_public_bytes", load_key)
    monkeypatch.setattr(client, "registry_client", registry_client)
    monkeypatch.setattr(client, "RELAY_ORIGIN", "https://relay.example")
    monkeypatch.setattr(client, "AGENT_ADDRESS", "a/test-recipient")
    pending = {}
    send_ack = Mock()
    monkeypatch.setattr(client, "pending_messages", pending)
    monkeypatch.setattr(client, "send_ack", send_ack)
    body = "{}"
    headers = sign_headers(sender, SENDER_ID, "https://relay.example/a/test-recipient/", body.encode())

    client.handle_sse_event(
        {"task_id": "task-1", "sender_agent_id": SENDER_ID, "body": body, "sender_headers": headers}
    )

    load_key.assert_called_once()
    send_ack.assert_called_once_with("task-1", "rejected", reason="Registry unavailable")
    assert not pending
