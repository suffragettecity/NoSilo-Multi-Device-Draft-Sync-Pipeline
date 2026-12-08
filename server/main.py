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

        devices = await self.store.devices(account)
        snap = await self.store.snapshot_requests(account)
        await conn.send_json(
            {
                "type": "welcome",
                "devices": devices,
                "snapshot_needed": sorted(snap - {device}),
                "server_time": int(time.time() * 1000)
            }
        )
        if result is RegisterResult.NEW:
            self.metrics["devices_registered"] += 1
            await self._broadcast(
                account,
                {"type": "device_joined", "device_id": device, "public_key": public_key},
                exclude=device,
            )
        elif device in snap:
            await self._broadcast(account, {"type": "snapshot_needed", "device_id": device}, exclude=device)
        await self.drain(account, device)

    async def disconnect(self, account: str, device: str, conn: Conn) -> None:
        if self.conns.get((account, device)) is conn:
            del self.conns[(account, device)]

    def is_online(self, account: str, device: str) -> bool:
        return (account, device) in self.conns

    # ----------------------------------------- dispatch
    async def handle(self, account: str, device: str, frame: dict[str, Any]) -> None:
        msg_id = frame.get("msg_id")
        ciphertext = frame.get("ciphertext")
        wrapped: dict[str, str] = frame.get("wrapped_keys") or {}
        msg_kind = frame.get("kind", "delta")
        if not isinstance(msg_id, str) or not isinstance(ciphertext, str) or not wrapped:
            raise ProtocolError("bad_publish", "msg_id, ciphertext and wrapped_keys required")
        if len(wrapped) > MAX_RECIPIENTS:
            raise ProtocolError("too_many_recipients", f"max {MAX_RECIPIENTS}")
        if msg_kind not in ("delta", "snapshot"):
            raise ProtocolError("bad_publish", "kind must be delta|snapshot")

        # Only route to registered sibling devices of the same account.
        known = await self.store.devices(account)
        accepted = {d: wk for d, wk in wrapped.items() if d in known and d != sender}
        rejected = sorted(set(wrapped) - set(accepted))

        if accepted:
            trimmed = await self.store.enqueue(
                account,
                from_device=sender,
                msg_id=msg_id,
                kind=msg_kind,
                ciphertext=ciphertext,
                wrapped_keys=accepted,
            )
            self.metrics["published"] += 1
            self.metrics["fanout_total"] += len(accepted)
            self.metrics["ciphertext_bytes"] += len(ciphertext)
            for d in trimmed:
                self.metrics["inbox_overflow"] += 1
                # Only the first overflow raises the flag; peers answer when the
                # device reconnects (answering now would just overflow again).
                if await self.store.request_snapshot(account, d) and self.is_online(account, d):
                    await self._broadcast(account, {"type": "snapshot_needed", "device_id": d}, exclude=d)

            # Fast path: push to online recipients now (they will still ACK).
            enq = int(time.time() * 1000)
            for d, wk in accepted.items():
                if self.is_online(account, d):
                    await self._send(
                        account,
                        d,
                        {
                            "type": "deliver",
                            "msg_id": msg_id,
                            "from_device": sender,
                            "kind": msg_kind,
                            "ciphertext": ciphertext,
                            "wrapped_key": wk,
                            "enqueued_at": enq,
                        },
                    )
                    self.metrics["delivered_live"] += 1

        await self._send(
            account,
            sender,
            {"type": "published", "msg_id": msg_id, "recipients": sorted(accepted), "rejected": rejected},
        )

    async def drain(self, account: str, device: str) -> None:
        """Push every pending message once. Unacked ones are redelivered on the
        next connect (at-least-once)."""
        deliveries, expired = await self.store.pending(account, device, limit=DRAIN_BATCH * 40)
        self.metrics["expired_on_read"] += expired
        for d in deliveries:
            await self._send(account, device, d.to_frame())
            self.metrics["delivered_drain"] += 1

    # -------------------------------------------------------------- helpers
    async def _send(self, account: str, device: str, frame: dict[str, Any]) -> None:
        conn = self.conns.get((account, device))
        if conn is None:
            return
        try:
            await conn.send_json(frame)
        except Exception:  # dead socket; message stays queued in Redis
            log.info("send to %s/%s failed; dropping connection", account, device)
            await self.disconnect(account, device, conn)

    async def _broadcast(self, account: str, frame: dict[str, Any], *, exclude: str) -> None:
        for (a, d) in list(self.conns):
            if a == account and d != exclude:
                await self._send(a, d, frame)


# ----------------------------------------------- FastAPI


class _WSConn:
    def __init__(self, ws: WebSocket) -> None:
        self.ws = ws
        self._lock = asyncio.Lock()

    async def send_json(self, data: dict[str, Any]) -> None:
        async with self._lock:
            await self.ws.send_json(data)

    async def close(self, code: int = 1000) -> None:
        await self.ws.close(code)

def create_app(redis_url: str | None = None, *, ttl_s: int | None = None, sweep_every_s: float = 60.0) -> FastAPI:
    redis_url = redis_url or os.environ.get("REDIS_URL", "redis://localhost:6379/0")
    ttl_s = ttl_s or int(os.environ.get("QUEUE_TTL_S", DEFAULT_TTL_S))

    @contextlib.asynccontextmanager
    async def lifespan(app: FastAPI):
        redis = make_redis(redis_url)
        relay = Relay(QueueStore(redis, ttl_s=ttl_s))
        app.state.relay = relay

        async def sweeper() -> None:
            while True:
                await asyncio.sleep(sweep_every_s)
                with contextlib.suppress(Exception):
                    relay.metrics["swept"] += await relay.store.sweep()

        task = asyncio.create_task(sweeper())
        try:
            yield
        finally:
            task.cancel()
            with contextlib.suppress(Exception):
                await redis.aclose()

    app = FastAPI(title="e2ee-draft-sync relay", lifespan=lifespan)

    @app.get("/healthz")
    async def healthz() -> dict[str, Any]:
        await app.state.relay.store.r.ping()
        return {"ok": True}

    @app.get("/metrics")
    async def metrics() -> dict[str, Any]:
        relay: Relay = app.state.relay
        return {"online": len(relay.conns), **relay.metrics}

    @app.websocket("/ws/{account_id}/{device_id}")
    async def ws_endpoint(ws: WebSocket, account_id: str, device_id: str) -> None:
        # NOTE: production would authenticate here. See docs/ARCHITECTURE.md.
        relay: Relay = app.state.relay
        await ws.accept()
        conn = _WSConn(ws)
        try:
            hello = await asyncio.wait_for(ws.receive_json(), timeout=10)
            if hello.get("type") != "hello" or not isinstance(hello.get("public_key"), str):
                await ws.send_json({"type": "error", "code": "bad_hello", "detail": "expected hello"})
                await ws.close(4002)
                return
            await relay.connect(account_id, device_id, hello["public_key"], conn)
            while True:
                raw = await ws.receive_text()
                if len(raw) > MAX_FRAME_BYTES:
                    raise ProtocolError("frame_too_large", f"max {MAX_FRAME_BYTES} bytes")
                try:
                    await relay.handle(account_id, device_id, json.loads(raw))
                except ProtocolError as e:
                    if e.code == "frame_too_large":
                        raise
                    await conn.send_json({"type": "error", "code": e.code, "detail": e.detail})
        except ProtocolError as e:
            with contextlib.suppress(Exception):
                await conn.send_json({"type": "error", "code": e.code, "detail": e.detail})
                await ws.close(4001)
        except (WebSocketDisconnect, asyncio.TimeoutError, RuntimeError):
            pass
        finally:
            await relay.disconnect(account_id, device_id, conn)

    return app


app = create_app()

if __name__ == "__main__":
    import uvicorn

    uvicorn.run("server.main:app", host="0.0.0.0", port=int(os.environ.get("PORT", 8000)))