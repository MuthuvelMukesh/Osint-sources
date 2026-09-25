from __future__ import annotations

import asyncio
from collections import defaultdict
from datetime import datetime, timezone
from typing import Any


class StreamBus:
    def __init__(self) -> None:
        self._subscribers: dict[str, set[asyncio.Queue]] = defaultdict(set)

    def subscribe(self, channel_id: str) -> asyncio.Queue:
        q: asyncio.Queue = asyncio.Queue(maxsize=100)
        self._subscribers[channel_id].add(q)
        return q

    def unsubscribe(self, channel_id: str, q: asyncio.Queue) -> None:
        if channel_id in self._subscribers:
            self._subscribers[channel_id].discard(q)
            if not self._subscribers[channel_id]:
                del self._subscribers[channel_id]

    async def broadcast(self, channel_id: str, event_type: str, data: dict[str, Any]) -> None:
        recipients = list(self._subscribers.get(channel_id, set()) | self._subscribers.get("*", set()))
        payload = {
            "event": event_type,
            "data": data,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
        for q in recipients:
            try:
                q.put_nowait(payload)
            except asyncio.QueueFull:
                pass


stream_bus = StreamBus()
