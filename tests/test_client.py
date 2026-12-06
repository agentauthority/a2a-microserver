"""Tests for the microserver client: local server and SSE event handling."""

import json
import os
import stat
import tempfile
import threading
import time
import unittest
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

from a2a_microserver import client
from a2a_microserver.crypto import (
    ENVELOPE_PROFILE,
    SEND_PROFILE,
    RegistryClient,
    b64url_encode,
    canonical,
    sha256_hex,
    sign_headers,
)


# ---- Fake registry ----

SENDER_KEY = Ed25519PrivateKey.generate()
SENDER_PUBKEY = b64url_encode(SENDER_KEY.public_key().public_bytes_raw())
SENDER_ID = "sender-001"
AGENT_KEY = Ed25519PrivateKey.generate()
AGENT_ID = "agent-001"
AGENT_ADDRESS = "@testowner/testagent"


class FakeRegistry(RegistryClient):
    def __init__(self):
        super().__init__("https://fake")
        self._agents = {
            SENDER_ID: (
                SENDER_PUBKEY,
                {"registration": "active", "authority": "valid", "verified": True, "disputed": False},
            ),
        }

    def agent_status(self, agent_id):
        if agent_id not in self._agents:
            raise LookupError(agent_id)
        return self._agents[agent_id]


def vouched_event(message, **claims):
    keys = {"ed25519": Ed25519PrivateKey.generate(), "mldsa65": MLDSA65PrivateKey.generate()}
    public_keys = {name: b64url_encode(key.public_key().public_bytes_raw()) for name, key in keys.items()}
    payload = {
        "profile": "aa-relay-vouch-v1",
        "kind": "message",
        "agent_id": SENDER_ID,
        "address": AGENT_ADDRESS,
        "digest": sha256_hex(canonical(message)),
        "issued_at": time.time_ns() // 1_000_000,
    } | claims
    data = ENVELOPE_PROFILE.encode() + b"\n" + canonical(payload)
    event = {
        "task_id": "task-vouched",
        "sender_agent_id": SENDER_ID,
        "message_id": message["messageId"],
        "message": message,
        "voucher": {
            "profile": ENVELOPE_PROFILE,
            "payload": payload,
            "signature": {name: b64url_encode(key.sign(data)) for name, key in keys.items()},
        },
    }
    return event, public_keys


# ---- Tests ----


class TestLoadKey(unittest.TestCase):
    def test_raw_32_bytes(self):
        key = Ed25519PrivateKey.generate()
        with tempfile.NamedTemporaryFile(delete=False) as f:
            f.write(key.private_bytes_raw())
            path = f.name
        os.chmod(path, 0o600)
        try:
            loaded = client.load_key(path)
            assert loaded.private_bytes_raw() == key.private_bytes_raw()
        finally:
            os.unlink(path)

    def test_rejects_world_readable(self):
        with tempfile.NamedTemporaryFile(delete=False) as f:
            f.write(b"x" * 32)
            path = f.name
        os.chmod(path, 0o644)
        try:
            with self.assertRaises(SystemExit):
                client.load_key(path)
        finally:
            os.unlink(path)


class TestHandleSSEEvent(unittest.TestCase):
    def setUp(self):
        client.registry_client = FakeRegistry()
        client.agent_key = AGENT_KEY
        client.AGENT_ID = AGENT_ID
        client.AGENT_ADDRESS = AGENT_ADDRESS
        client.RELAY_ORIGIN = "http://localhost:9999"
        with client.pending_lock:
            client.pending_messages.clear()

    def test_verified_message_stored(self):
        url = f"{client.RELAY_ORIGIN}/{AGENT_ADDRESS}/"
        rpc_body = json.dumps(
            {"jsonrpc": "2.0", "method": "SendMessage", "params": {"message": {"role": "user", "parts": [{"kind": "text", "text": "hello"}]}}}
        )
        hdrs = sign_headers(SENDER_KEY, SENDER_ID, url, rpc_body.encode())
        event = {
            "task_id": "task-abc",
            "sender_agent_id": SENDER_ID,
            "body": rpc_body,
            "sender_headers": hdrs,
        }
        # send_ack will fail (no relay running) but that's fine — we test storage
        client.handle_sse_event(event)
        with client.pending_lock:
            assert "task-abc" in client.pending_messages
            msg = client.pending_messages["task-abc"]
        assert msg["message"]["role"] == "user"

    def test_bad_signature_rejected(self):
        url = f"{client.RELAY_ORIGIN}/{AGENT_ADDRESS}/"
        rpc_body = json.dumps({"jsonrpc": "2.0", "method": "SendMessage", "params": {"message": {}}})
        wrong_key = Ed25519PrivateKey.generate()
        hdrs = sign_headers(wrong_key, SENDER_ID, url, rpc_body.encode())
        event = {
            "task_id": "task-bad",
            "sender_agent_id": SENDER_ID,
            "body": rpc_body,
            "sender_headers": hdrs,
        }
        client.handle_sse_event(event)
        with client.pending_lock:
            assert "task-bad" not in client.pending_messages

    def test_signed_message_with_mismatched_sender_rejected(self):
        url = f"{client.RELAY_ORIGIN}/{AGENT_ADDRESS}/"
        body = json.dumps({"params": {"message": {}}})
        event = {
            "task_id": "task-mismatch",
            "sender_agent_id": "different-agent",
            "body": body,
            "sender_headers": sign_headers(SENDER_KEY, SENDER_ID, url, body.encode()),
        }
        with patch.object(client, "send_ack") as send_ack:
            client.handle_sse_event(event)
        send_ack.assert_called_once_with("task-mismatch", "rejected", reason="Sender mismatch")
        with client.pending_lock:
            assert "task-mismatch" not in client.pending_messages

    def test_unsigned_message_not_labeled(self):
        event = {"task_id": "task-unsigned", "sender_agent_id": SENDER_ID, "label": "signed by agent key"}
        with patch.object(client, "send_ack"):
            client.handle_sse_event(event)
        with client.pending_lock:
            assert "label" not in client.pending_messages["task-unsigned"]

    def test_voucher_for_different_text_is_rejected(self):
        message = {"messageId": "turn-1", "parts": [{"text": "original"}]}
        event, public_keys = vouched_event(message)
        event["message"] = message | {"parts": [{"text": "changed"}]}
        with patch.object(client.registry_client, "trust_key", return_value=public_keys), patch.object(
            client, "send_ack"
        ) as send_ack:
            client.handle_sse_event(event)
        send_ack.assert_called_once_with(
            "task-vouched", "rejected", reason="Voucher does not match", message_id="turn-1"
        )
        assert "task-vouched" not in client.pending_messages

    def test_old_voucher_is_rejected(self):
        event, public_keys = vouched_event({"messageId": "turn-1"}, issued_at=1)
        with patch.object(client.registry_client, "trust_key", return_value=public_keys), patch.object(
            client, "send_ack"
        ) as send_ack:
            client.handle_sse_event(event)
        send_ack.assert_called_once_with(
            "task-vouched", "rejected", reason="Signed too long ago", message_id="turn-1"
        )
        assert "task-vouched" not in client.pending_messages

    def test_voucher_redelivery_is_allowed_only_for_the_same_task(self):
        event, public_keys = vouched_event({"messageId": "turn-1"})
        with patch.object(client.registry_client, "trust_key", return_value=public_keys), patch.object(
            client, "send_ack"
        ) as send_ack:
            client.handle_sse_event(event)
            client.handle_sse_event(event)
            client.handle_sse_event(event | {"task_id": "task-replayed"})
        assert [call.args for call in send_ack.call_args_list] == [
            ("task-vouched", "accepted"),
            ("task-vouched", "accepted"),
            ("task-replayed", "rejected"),
        ]
        assert send_ack.call_args.kwargs["reason"] == "Already delivered as another task"
        assert "task-replayed" not in client.pending_messages

    def test_voucher_replay_is_rejected_through_the_end_of_the_acceptance_window(self):
        issued_at = time.time_ns() // 1_000_000
        event, public_keys = vouched_event({"messageId": "turn-1"}, issued_at=issued_at)
        expires_at = issued_at + client.MESSAGE_TTL_MS + client.SIGNATURE_WINDOW_MS
        with patch.object(client.registry_client, "trust_key", return_value=public_keys), patch.object(
            client, "send_ack"
        ) as send_ack, patch.object(client.time, "time_ns", return_value=issued_at * 1_000_000) as clock:
            client.handle_sse_event(event)
            send_ack.assert_called_once_with("task-vouched", "accepted", message_id="turn-1")
            send_ack.reset_mock()
            clock.return_value = expires_at * 1_000_000
            client.handle_sse_event(event | {"task_id": "task-replayed"})
        send_ack.assert_called_once_with(
            "task-replayed", "rejected", reason="Already delivered as another task", message_id="turn-1"
        )
        assert "task-replayed" not in client.pending_messages


class TestLocalServer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        client.agent_key = AGENT_KEY
        client.AGENT_ID = AGENT_ID
        client.AGENT_ADDRESS = AGENT_ADDRESS
        client.RELAY_ORIGIN = "http://localhost:9999"
        with client.pending_lock:
            client.pending_messages.clear()
        cls.server = client._make_local_server(0)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        with client.pending_lock:
            client.pending_messages.clear()

    def _get(self, path):
        url = f"http://127.0.0.1:{self.port}{path}"
        with urllib.request.urlopen(url, timeout=2) as r:
            return json.loads(r.read())

    def _post(self, path, body):
        url = f"http://127.0.0.1:{self.port}{path}"
        req = urllib.request.Request(url, data=json.dumps(body).encode(), method="POST", headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=2) as r:
            return json.loads(r.read())

    def test_pending_empty(self):
        assert self._get("/tasks/pending") == {"tasks": []}

    def test_pending_with_task(self):
        with client.pending_lock:
            client.pending_messages["t1"] = {"task_id": "t1", "sender": "s", "message": {}}
        result = self._get("/tasks/pending")
        assert "t1" in result["tasks"]

    def test_get_task(self):
        with client.pending_lock:
            client.pending_messages["t2"] = {"task_id": "t2", "sender": "s", "message": {"text": "hi"}}
        result = self._get("/tasks/t2")
        assert result["task_id"] == "t2"

    def test_get_verified_signed_task_includes_label(self):
        client.registry_client = FakeRegistry()
        message = {"role": "user", "parts": [{"kind": "text", "text": "hello"}]}
        body = json.dumps({"jsonrpc": "2.0", "method": "SendMessage", "params": {"message": message}})
        url = f"{client.RELAY_ORIGIN}/{AGENT_ADDRESS}/"
        with patch.object(client, "send_ack") as send_ack:
            client.handle_sse_event(
                {
                    "task_id": "task-signed",
                    "sender_agent_id": SENDER_ID,
                    "body": body,
                    "sender_headers": sign_headers(SENDER_KEY, SENDER_ID, url, body.encode()),
                }
            )
        send_ack.assert_called_once_with("task-signed", "accepted")
        assert self._get("/tasks/task-signed") == {
            "task_id": "task-signed",
            "sender": SENDER_ID,
            "message": message,
            "label": "signed by agent key",
        }

    def test_get_missing_task(self):
        try:
            self._get("/tasks/nonexistent")
            assert False, "should have raised"
        except urllib.error.HTTPError as e:
            assert e.code == 404

    def test_get_verified_owner_bot_task_includes_text_and_label(self):
        message = {"role": "user", "messageId": "turn-1", "parts": [{"kind": "text", "text": "from the owner bot"}]}
        event, public_keys = vouched_event(message)
        registry = FakeRegistry()
        with patch.object(client, "registry_client", registry), patch.object(
            registry, "trust_key", return_value=public_keys
        ), patch.object(client, "send_ack") as send_ack:
            client.handle_sse_event(event)
        assert self._get("/tasks/task-vouched") == {
            "task_id": "task-vouched",
            "sender": SENDER_ID,
            "message": message,
            "label": "vouched for by Agent Authority",
        }
        send_ack.assert_called_once_with("task-vouched", "accepted", message_id="turn-1")

    def test_post_reply_removes_task(self):
        with client.pending_lock:
            client.pending_messages["t3"] = {"task_id": "t3", "sender": "s", "message": {}}
        with patch.object(client, "post_reply", return_value=(200, {"state": "TASK_STATE_COMPLETED"})):
            result = self._post("/tasks/t3/reply", {"text": "done"})
        assert result["ok"]
        assert result == {"ok": True, "task_id": "t3", "state": "TASK_STATE_COMPLETED"}
        with client.pending_lock:
            assert "t3" not in client.pending_messages

    def test_post_reply_forwards_state_and_keeps_a_working_task(self):
        state = "TASK_STATE_WORKING"
        with client.pending_lock:
            client.pending_messages["t3"] = {"task_id": "t3"}
        with patch.object(client, "post_reply", return_value=(200, {"state": state})) as post_reply:
            result = self._post("/tasks/t3/reply", {"text": "still working", "state": state})
        post_reply.assert_called_once_with("t3", "still working", state)
        assert result == {"ok": True, "task_id": "t3", "state": state}
        assert self._get("/tasks/pending") == {"tasks": ["t3"]}

    def test_pending_requests_are_served_while_a_reply_waits_for_the_relay(self):
        relay_started = threading.Event()
        relay_release = threading.Event()
        with client.pending_lock:
            client.pending_messages["t3"] = {"task_id": "t3"}

        def delayed_reply(*_args):
            relay_started.set()
            assert relay_release.wait(timeout=5)
            return 200, {"state": "TASK_STATE_COMPLETED"}

        with patch.object(client, "post_reply", side_effect=delayed_reply), ThreadPoolExecutor() as executor:
            reply = executor.submit(self._post, "/tasks/t3/reply", {"text": "done"})
            try:
                assert relay_started.wait(timeout=2)
                assert self._get("/tasks/pending") == {"tasks": ["t3"]}
                assert not reply.done()
            finally:
                relay_release.set()
            assert reply.result(timeout=2)["state"] == "TASK_STATE_COMPLETED"

    def test_post_reply_reports_relay_errors(self):
        for relay_status, local_status, pending in [(503, 502, ["t3"]), (404, 404, [])]:
            with self.subTest(relay_status=relay_status):
                with client.pending_lock:
                    client.pending_messages["t3"] = {"task_id": "t3"}
                answer = {"error": "reply refused"}
                with patch.object(client, "post_reply", return_value=(relay_status, answer)):
                    with self.assertRaises(urllib.error.HTTPError) as raised:
                        self._post("/tasks/t3/reply", {"text": "done"})
                with raised.exception as error:
                    assert error.code == local_status
                    assert json.load(error) == {"error": "reply refused", "relay_status": relay_status}
                assert self._get("/tasks/pending") == {"tasks": pending}
