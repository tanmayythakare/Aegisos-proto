"""
aegis/api/sse_manager.py
Server-Sent Events (SSE) Manager broadcasting real-time incident telemetry,
DTPG graph updates, and Blast-Radius Index calculations to connected frontend clients.
"""

import asyncio
from datetime import datetime, timezone
import json
import logging
from typing import Any, AsyncGenerator, Dict, Set

logger = logging.getLogger("aegis.api.sse")


class SSEConnectionManager:
    """Manages active SSE client streams and distributes broadcast payloads."""

    def __init__(self):
        self._active_queues: Set[asyncio.Queue] = set()

    async def connect(self) -> asyncio.Queue:
        """Registers a new SSE client connection queue."""
        queue: asyncio.Queue = asyncio.Queue()
        self._active_queues.add(queue)
        logger.info("[SSE CONNECTED] Active subscribers: %d", len(self._active_queues))
        return queue

    def disconnect(self, queue: asyncio.Queue) -> None:
        """Removes a disconnected client queue."""
        self._active_queues.discard(queue)
        logger.info("[SSE DISCONNECTED] Active subscribers: %d", len(self._active_queues))

    async def broadcast(self, event_type: str, data: Dict[str, Any]) -> None:
        """Publishes an event to all connected subscriber queues."""
        if not self._active_queues:
            return

        payload = {
            "event": event_type,
            "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "data": data,
        }
        message = f"event: {event_type}\ndata: {json.dumps(payload)}\n\n"

        dead_queues = []
        for queue in list(self._active_queues):
            try:
                await queue.put(message)
            except Exception:
                dead_queues.append(queue)

        for dq in dead_queues:
            self._active_queues.discard(dq)

    async def event_generator(self, queue: asyncio.Queue) -> AsyncGenerator[str, None]:
        """Async generator yielding formatted SSE frames to a single client."""
        try:
            # Yield initial heartbeat
            yield ": connected\n\n"
            while True:
                msg = await queue.get()
                yield msg
        finally:
            self.disconnect(queue)


# Global singleton manager
sse_manager = SSEConnectionManager()
