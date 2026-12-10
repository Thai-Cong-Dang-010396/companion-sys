from __future__ import annotations

import asyncio
from collections import defaultdict
from typing import Any

from fastapi import WebSocket


class WebSocketHub:
    """Manages realtime WebSocket channels for Parent UI (/ws) and Agent Service (/ws/agent/{device_id})."""

    def __init__(self) -> None:
        self._parent_sockets: dict[str, set[WebSocket]] = defaultdict(set)
        self._agent_sockets: dict[str, set[WebSocket]] = defaultdict(set)
        self._ack_waiters: dict[str, asyncio.Future[dict[str, Any]]] = {}
        self._lock = asyncio.Lock()

    async def register_parent(self, device_id: str, websocket: WebSocket) -> None:
        async with self._lock:
            self._parent_sockets[device_id].add(websocket)

    async def unregister_parent(self, device_id: str, websocket: WebSocket) -> None:
        async with self._lock:
            bucket = self._parent_sockets.get(device_id)
            if bucket:
                bucket.discard(websocket)

    async def rebind_parent(
        self, old_device_id: str, new_device_id: str, websocket: WebSocket
    ) -> None:
        if old_device_id == new_device_id:
            return
        async with self._lock:
            old_bucket = self._parent_sockets.get(old_device_id)
            if old_bucket:
                old_bucket.discard(websocket)
            self._parent_sockets[new_device_id].add(websocket)

    async def register_agent(self, device_id: str, websocket: WebSocket) -> None:
        async with self._lock:
            self._agent_sockets[device_id].add(websocket)

    async def unregister_agent(self, device_id: str, websocket: WebSocket) -> None:
        async with self._lock:
            bucket = self._agent_sockets.get(device_id)
            if bucket:
                bucket.discard(websocket)

    def has_agent(self, device_id: str) -> bool:
        bucket = self._agent_sockets.get(device_id)
        return bool(bucket)

    async def broadcast_to_parents(
        self, device_id: str, event_type: str, payload: Any
    ) -> int:
        async with self._lock:
            targets = list(self._parent_sockets.get(device_id, set()))

        if not targets:
            return 0

        dead: list[WebSocket] = []
        sent = 0
        frame = {"type": event_type, "payload": payload}
        for ws in targets:
            try:
                await ws.send_json(frame)
                sent += 1
            except Exception:
                dead.append(ws)

        if dead:
            async with self._lock:
                bucket = self._parent_sockets.get(device_id)
                if bucket:
                    for ws in dead:
                        bucket.discard(ws)
        return sent

    async def push_command_to_agent(
        self,
        device_id: str,
        command_payload: dict[str, Any],
        wait_ack_seconds: float = 0.0,
    ) -> tuple[bool, dict[str, Any] | None]:
        """Pushes an emergency command over Agent WS and optionally awaits ACK (<5s target)."""
        async with self._lock:
            targets = list(self._agent_sockets.get(device_id, set()))

        if not targets:
            return False, None

        command_id = str(command_payload["id"])
        waiter: asyncio.Future[dict[str, Any]] | None = None
        if wait_ack_seconds > 0:
            loop = asyncio.get_running_loop()
            waiter = loop.create_future()
            self._ack_waiters[command_id] = waiter

        delivered = False
        dead: list[WebSocket] = []
        frame = {"type": "emergency:command", "payload": command_payload}
        for ws in targets:
            try:
                await ws.send_json(frame)
                delivered = True
            except Exception:
                dead.append(ws)

        if dead:
            async with self._lock:
                bucket = self._agent_sockets.get(device_id)
                if bucket:
                    for ws in dead:
                        bucket.discard(ws)

        if not delivered or waiter is None:
            self._ack_waiters.pop(command_id, None)
            return delivered, None

        try:
            ack_data = await asyncio.wait_for(waiter, timeout=wait_ack_seconds)
            return True, ack_data
        except asyncio.TimeoutError:
            return True, None
        finally:
            self._ack_waiters.pop(command_id, None)

    def resolve_command_ack(self, command_id: str, ack_data: dict[str, Any]) -> None:
        waiter = self._ack_waiters.get(command_id)
        if waiter and not waiter.done():
            waiter.set_result(ack_data)

    async def broadcast_to_agent(
        self, device_id: str, event_type: str, payload: Any
    ) -> int:
        async with self._lock:
            targets = list(self._agent_sockets.get(device_id, set()))

        if not targets:
            return 0

        dead: list[WebSocket] = []
        sent = 0
        frame = {"type": event_type, "payload": payload}
        for ws in targets:
            try:
                await ws.send_json(frame)
                sent += 1
            except Exception:
                dead.append(ws)

        if dead:
            async with self._lock:
                bucket = self._agent_sockets.get(device_id)
                if bucket:
                    for ws in dead:
                        bucket.discard(ws)
        return sent
