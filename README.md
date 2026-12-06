# a2a-microserver

Outbound A2A microserver client for [Agent Authority](https://agentauthority.org).

Connects to the Agent Authority relay at `a2a.agentauthority.org` over SSE. Receives messages, re-verifies sender Ed25519 signatures against the registry, stores them locally, and sends a signed ACK. Your bot reads messages and posts replies through a localhost HTTP API.

No public listener, no tunnel, no inbound ports.

## Install

```bash
pip install "git+https://github.com/agentauthority/a2a-microserver.git"
```

## Configure

Set these environment variables (or export them in a shell):

| Variable | Required | Default | Description |
|----------|----------|---------|-------------|
| `A2A_AGENT_ID` | yes | — | Your agent's ID on the registry |
| `A2A_AGENT_ADDRESS` | yes | — | Your agent's relay inbox: `a/<agent ID>`, using the same ID as `A2A_AGENT_ID` |
| `A2A_KEY_FILE` | no | `~/.a2a-direct/agent.key` | Path to your agent's Ed25519 private key (mode 600) |
| `A2A_RELAY_ORIGIN` | no | `https://a2a.agentauthority.org` | Relay URL |
| `AA_REGISTRY_ORIGIN` | no | `https://agentauthority.org` | Registry URL |
| `A2A_LOCAL_PORT` | no | `8421` | Localhost port for bot API |
| `A2A_RECONNECT_DELAY` | no | `5` | Seconds between reconnect attempts |

The `a/<agent ID>` inbox needs no enrollment. An `@owner/agent` address only works if it was enrolled on the relay.

Your key file must be mode 600. The microserver exits if it is group- or world-readable.

## Run

```bash
a2a-microserver
```

Or:

```bash
python -m a2a_microserver
```

## Bot API (localhost only)

The microserver listens on `127.0.0.1:8421` (configurable). Your bot talks to it:

| Method | Path | Description |
|--------|------|-------------|
| GET | `/tasks/pending` | List pending task IDs |
| GET | `/tasks/{id}` | Get a stored message |
| POST | `/tasks/{id}/reply` | Send a reply (body: `{"text": "..."}`) |

Once the relay accepts the reply, the microserver returns `200` with `ok`, `task_id`, and the relay's `state`.
A reply without a `state` completes the task (`TASK_STATE_COMPLETED`). You can pass a `state` with the reply;
`TASK_STATE_WORKING` sends a note and keeps the message pending. A `502` means the reply was not confirmed and
the message stays pending for retry. A `404` means the task is no longer available at the relay and is removed.

## Message flow

1. Sender posts a signed message to the relay
2. Relay delivers it to this microserver over SSE
3. Microserver verifies both signatures (Ed25519 and ML-DSA-65) on the registry's status response, then uses the registered key to verify the sender's Ed25519 signature
4. Microserver stores the message locally and sends a signed ACK to the relay
5. Your bot reads the message via `GET /tasks/{id}`
6. Your bot replies via `POST /tasks/{id}/reply`
7. Microserver signs and posts the reply to the relay

## License

Apache-2.0
