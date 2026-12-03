from __future__ import annotations

import time
from dataclasses import dataclass
from enum import Enum
from typing import Any, Mapping


DEFAULT_TTL_S = 7 * 24 * 3600
DEFAULT_MAX_INBOX = 10_000


def _now_ms() -> int:
    return time.time_ns() // 1_000_000


class RegisterResult(str, Enum):
    NEW = "new"
    EXISTING = "existing"
    KEY_MISMATCH = "key_mismatch"


@dataclass(frozen=True)
class Delivery:
    msg_id: str
    from_device: str
    kind: str
    ciphertext: str
    wrapped_key: str
    enqueued_at: int

    def to_frame(self) -> dict[str, Any]:
        return {
            "type": "deliver",
            "msg_id": self.msg_id,
            "from_device": self.from_device,
            "kind": self.kind,
            "ciphertext": self.ciphertext,
            "wrapped_key": self.wrapped_key,
            "enqueued_at": self.enqueued_at,
        }


def make_redis(url: str):
    """``memory://`` gives an in-process fakeredis (tests / local demo)."""
    if url.startswith("memory://"):
        import fakeredis

        return fakeredis.FakeAsyncRedis(decode_responses=True)
    import redis.asyncio as aioredis

    return aioredis.from_url(url, decode_responses=True)


class QueueStore:
    def __init__(self, redis, *, ttl_s: int = DEFAULT_TTL_S, max_inbox: int = DEFAULT_MAX_INBOX):
        self.r = redis
        self.ttl_s = ttl_s
        self.max_inbox = max_inbox

    # ----------------------------------------------------------------- keys
    @staticmethod
    def _dev(a: str) -> str:
        return f"dev:{{{a}}}:{d}"

    @staticmethod
    def _inbox(a: str, d: str) -> str:
        return f"blob:{{{a}}}:{d}"

    @staticmethod
    def _blob(a: str, m: str) -> str:
        return f"blob:{{{a}}}:{m}"

    @staticmethod
    def _pend(a: str, m: str) -> str:
        return f"pend:{{{a}}}:{m}"

    @staticmethod
    def _snapreq(a: str) -> str:
        return f"snapreq:{{{a}}}"

    # ------------------------------------------------------ device directory
    async def register_device(self, account: str, device: str, public_key: str) -> RegisterResult:
        if await self.r.hsetnx(self._dev(account), device, public_key):
            await self.r.sadd(self._snapreq(account), device)
            return RegisterResult.NEW
        existing = await self.r.hget(self._dev(account), device)
        return RegisterResult.EXISTING if existing == public_key else RegisterResult.KEY_MISMATCH

    async def devices(self, account: str) -> dict[str, str]:
        return await self.r.hgetall(self._dev(account))

    # ------------------------------------------------------------- snapshots

    async def snapshot_requests(self, account: str) -> set[str]:
        return set(await self.r.smembers(self._snapreq(account)))

    async def request_snapshot(self, account: str, device: str) -> bool:
        """Flag a device as needing full state. True if newly flagged."""
        return bool(await self.r.sadd(self._snapreq(account), device))

    async def clear_snapshot_request(self, account: str, device: str) -> None:
        await self.r.srem(self._snapreq(account), device)

        # ---------------------------------------------------------------- write

    async def enqueue(
            self,
            account: str,
            *,
            from_device: str,
            msg_id: str,
            kind: str,
            ciphertext: str,
            wrapped_keys: Mapping[str, str],
    ) -> dict[str, int]:
        """Atomically store one ciphertext and append it to N inboxes.

        Idempotent per msg_id: a client retrying the same publish rewrites the
        same fields and re-scores the same ZSET members.
        Returns {device: entries_trimmed_by_backpressure}; the caller decides
        whether to flag those devices for a snapshot.
        """
        now = _now_ms()
        blob, pend = self._blob(account, msg_id), self._pend(account, msg_id)
        mapping = {"from": from_device, "kind": kind, "enq": now, "ct": ciphertext}
        mapping.update({f"wk:{d}": wk for d, wk in wrapped_keys.items()})

        async with self.r.pipeline(transaction=True) as p:
            p.hset(blob, mapping=mapping)
            p.expire(blob, self.ttl_s)
            p.sadd(pend, *wrapped_keys.keys())
            p.expire(pend, self.ttl_s)
            for d in wrapped_keys:
                inbox = self._inbox(account, d)
                p.zadd(inbox, {msg_id: now})
                p.expire(inbox, self.ttl_s)
                # Keep only the newest max_inbox entries (rank -max..-1).
                p.zremrangebyrank(inbox, 0, -(self.max_inbox + 1))
            results = await p.execute()

        trimmed: dict[str, int] = {}
        # results layout: 4 header ops, then 3 per device; trim count is the 3rd.
        for i, d in enumerate(wrapped_keys):
            n = results[4 + i * 3 + 2]
            if n:
                trimmed[d] = n
        return trimmed

        # ----------------------------------------------------------------- read
    async def pending(self, account: str, device: str, limit: int = 256) -> tuple[list[Delivery], int]:
        """Oldest-first unacked deliveries for a device. Lazily drops entries
        whose blob TTL'd out. Returns (deliveries, expired_count)."""
        inbox = self._inbox(account, device)
        ids: list[str] = await self.r.zrange(inbox, 0, limit - 1)
        if not ids:
            return [], 0
        async with self.r.pipeline(transaction=False) as p:
            for m in ids:
                p.hmget(self._blob(account, m), "from", "kind", "ct", "enq", f"wk:{device}")
            rows = await p.execute()

        out, expired = [], []
        for m, (frm, kind, ct, enq, wk) in zip(ids, rows):
            if ct is None or wk is None:
                expired.append(m)
                continue
            out.append(Delivery(m, frm, kind, ct, wk, int(enq)))
        if expired:
            await self.r.zrem(inbox, *expired)
        return out, len(expired)

    async def inbox_depth(self, account: str, device: str) -> int:
        return await self.r.zcard(self._inbox(account, device))

    # ------------------------------------------------------------------ ack
    async def ack(self, account: str, device: str, msg_ids: list[str]) -> int:
        """Remove acked entries; delete payloads whose refcount reaches zero.
        ACKing a snapshot clears the device's snapshot request (the request is
        only satisfied once the device actually *has* the state)."""
        if not msg_ids:
            return 0
        inbox = self._inbox(account, device)
        async with self.r.pipeline(transaction=True) as p:
            p.zrem(inbox, *msg_ids)
            for m in msg_ids:
                p.hget(self._blob(account, m), "kind")
                p.srem(self._pend(account, m), device)
                p.hdel(self._blob(account, m), f"wk:{device}")
                p.scard(self._pend(account, m))
            res = await p.execute()
        removed = res[0]
        kinds = [res[1 + i * 4] for i in range(len(msg_ids))]
        if "snapshot" in kinds:
            await self.clear_snapshot_request(account, device)
        # Refcount hit zero -> every recipient has the message; delete payload now
        # instead of waiting for TTL (minimises ciphertext-at-rest window).
        done = [m for i, m in enumerate(msg_ids) if res[1 + i * 4 + 3] == 0]
        if done:
            await self.r.delete(
                *[self._blob(account, m) for m in done], *[self._pend(account, m) for m in done]
            )
        return removed

    # ---------------------------------------------------------------- sweep
    async def sweep(self) -> int:
        """Trim inbox entries older than TTL across all accounts (SCAN-based,
        non-blocking). Blob/pend keys expire on their own via EXPIRE."""
        cutoff = _now_ms() - self.ttl_s * 1000
        trimmed = 0
        async for key in self.r.scan_iter(match="inbox:*", count=500):
            trimmed += await self.r.zremrangebyscore(key, "-inf", cutoff)
        return trimmed
