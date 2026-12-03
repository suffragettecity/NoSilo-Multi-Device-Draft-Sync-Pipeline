"""FastAPI WebSocket relay: a zero-knowledge, store-and-forward router.

The relay never sees plaintext. It knows: account id, device ids, device public
keys, message ids, sizes and timing. Its jobs:

  1. Maintain the device directory for an account (public keys, TOFU).
  2. Accept ``publish`` frames (one ciphertext + N wrapped keys), persist them
     to per-device Redis inboxes, and push to recipients that are online.
  3. Drain a device's inbox when it (re)connects.
  4. Delete messages on ``ack`` (at-least-once delivery; clients dedupe).
  5. Coordinate full-state snapshots for new / overflowed devices.

Wire protocol (JSON text frames)
--------------------------------
client -> server
    {"type":"hello",   "public_key": b64}                         (first frame)
    {"type":"publish", "msg_id", "kind": "delta"|"snapshot",
                       "ciphertext", "wrapped_keys": {device: b64}}
    {"type":"ack",     "msg_ids": [...]}
    {"type":"ping"}
server -> client
    {"type":"welcome", "devices": {id: pk}, "snapshot_needed": [...], "server_time"}
    {"type":"device_joined", "device_id", "public_key"}
    {"type":"snapshot_needed", "device_id"}
    {"type":"deliver", "msg_id", "from_device", "kind", "ciphertext", "wrapped_key", "enqueued_at"}
    {"type":"published", "msg_id", "recipients": [...], "rejected": [...]}
    {"type":"error", "code", "detail"}
    {"type":"pong"}

The routing core (``Relay``) is transport-agnostic so tests can drive it
in-process; the FastAPI endpoint is a thin adapter.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import os
import time
from collections import Counter
from typing import Any, Protocol

from fastapi import FastAPI, WebSocket, WebSocketDisconnect

from queue_store import DEFAULT_TTL_S, QueueStore, RegisterResult, make_redis

log = logging.getLogger("relay")

MAX_FRAME_BYTES = 256 * 1024
MAX_RECIPIENTS = 64
DRAIN_BATCH = 256


class Conn(Protocol):
    async def send_json(self, data: dict[str, Any]) -> None: ...
    async def close(self, code: int = 1000) -> None: ...


class ProtocolError(Exception):
    def __init__(self, code: str, detail: str) -> None:
        super().__init__(detail)
        self.code, self.detail = code, detail


class Relay:
    def __init__(self, store: QueueStore) -> None:
        self.store = store
        self.conns: dict[tuple[str, str], Conn] = {}
        self.metrics: Counter[str] = Counter()

    # ------------------------------------------------------------ lifecycle
    async def connect(self, account: str, device: str, public_key: str, conn: Conn) -> None:
        result = await self.store.register_device(account, device, public_key)
        if result is RegisterResult.KEY_MISMATCH:
            # A different key claiming an existing device id: refuse rather than
            # silently re-key (that would let anyone hijack a device's mailbox).
            raise ProtocolError("key_mismatch", f"device {device} is registered with another key")

        old = self.conns.get((account, device))
        if old is not None:
            with contextlib.suppress(Exception):
                await old.close(4000)
        self.conns[(account, device)] = conn
        self.metrics["connections"] += 1

