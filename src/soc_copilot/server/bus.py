"""In-process event bus: every pipeline step publishes StreamEvents here (R7).

Why: the dashboard (over SSE), the in-memory DashboardState and the run recorder
(``copilot/events.jsonl``, replayed offline for R7.5) all see the same ordered stream,
so live mode and replay mode use exactly the same dashboard.

* ``publish()`` may be called from the asyncio event loop or from worker threads
  (FastAPI runs plain ``def`` routes in a thread pool; the pipeline may use a thread).
* Listeners (DashboardState.apply, the JSONL recorder) are plain functions called
  synchronously inside ``publish()``, in ``seq`` order.
* Each SSE client gets its own bounded asyncio.Queue. When a slow client's queue is
  full, its OLDEST event is dropped; the dashboard notices the gap in ``seq`` and
  reloads /api/state. So one slow browser can never block the pipeline.
"""

from __future__ import annotations

import asyncio
import logging
import threading
from collections.abc import AsyncIterator, Callable
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from pydantic import BaseModel
from pydantic_core import to_jsonable_python

from soc_copilot.models import EventType, StreamEvent

log = logging.getLogger(__name__)

EventListener = Callable[[StreamEvent], None]


class Subscription:
    """The queue of one subscriber (one SSE client). Create it inside its event loop."""

    def __init__(self, maxsize: int) -> None:
        self.loop = asyncio.get_running_loop()
        self.queue: asyncio.Queue[StreamEvent] = asyncio.Queue(maxsize=maxsize)
        self.dropped = 0  # events lost because this client was too slow

    def deliver(self, event: StreamEvent) -> None:
        """Put one event in the queue; runs in the subscriber's event loop thread."""
        if self.queue.full():
            self.queue.get_nowait()  # drop the oldest event
            self.dropped += 1
        self.queue.put_nowait(event)


class EventBus:
    """Numbers events (``seq`` 1, 2, 3, ...), timestamps them and fans them out.

    ``clock`` gives the timestamp of events published without ``ts`` (default: now, UTC).
    Offline processing passes its simulated clock, so every recorded event - also those
    published by the approval gate's listener - carries the run's own (alert) time and
    replays with the original timing.
    """

    def __init__(
        self,
        recorder: EventListener | None = None,
        max_queue: int = 1000,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self.max_queue = max_queue
        self.clock = clock or (lambda: datetime.now(timezone.utc))
        self._listeners: list[EventListener] = [recorder] if recorder is not None else []
        self._subscriptions: list[Subscription] = []
        self._seq = 0
        # Re-entrant, so a listener that publishes again cannot deadlock the bus.
        self._lock = threading.RLock()

    @property
    def last_seq(self) -> int:
        return self._seq

    @property
    def subscriber_count(self) -> int:
        with self._lock:
            return len(self._subscriptions)

    def add_listener(self, listener: EventListener) -> None:
        """Call ``listener(event)`` for every future event (keep it quick: it runs inside publish)."""
        with self._lock:
            self._listeners.append(listener)

    def publish(
        self, type: EventType, data: dict[str, Any] | BaseModel, ts: datetime | None = None
    ) -> StreamEvent:
        """Publish one event and return it. ``data`` is a dict or a pydantic model.

        ``ts`` defaults to the bus clock (now, UTC); offline replay may pass the recorded time.
        """
        if isinstance(data, BaseModel):
            payload = data.model_dump(mode="json")
        else:
            payload = to_jsonable_python(data)  # datetimes, enums, models -> plain JSON types
        with self._lock:
            # Build (and validate) the event first, so a bad event never leaves a gap in seq.
            event = StreamEvent(seq=self._seq + 1, ts=ts or self.clock(), type=type, data=payload)
            self._seq = event.seq
            for listener in list(self._listeners):
                try:
                    listener(event)
                except Exception:
                    log.exception("event listener failed (event seq=%s)", event.seq)
            # Scheduling inside the lock keeps every client's events in seq order.
            for sub in list(self._subscriptions):
                try:
                    sub.loop.call_soon_threadsafe(sub.deliver, event)
                except RuntimeError:  # that client's event loop is closed
                    self._subscriptions.remove(sub)
        return event

    # ------------------------------------------------------------ subscribers

    def open_subscription(self) -> Subscription:
        """Register a new subscriber. Must be called from inside a running event loop."""
        sub = Subscription(self.max_queue)
        with self._lock:
            self._subscriptions.append(sub)
        return sub

    def close_subscription(self, sub: Subscription) -> None:
        with self._lock:
            if sub in self._subscriptions:
                self._subscriptions.remove(sub)

    async def subscribe(self) -> AsyncIterator[StreamEvent]:
        """Async generator of all events published from now on (until the caller stops)."""
        sub = self.open_subscription()
        try:
            while True:
                yield await sub.queue.get()
        finally:
            self.close_subscription(sub)


class JsonlRecorder:
    """Bus listener that appends every event to a JSON-lines file.

    Used for ``runs/<run_id>/copilot/events.jsonl``, which offline replay plays back
    through the same dashboard (R7.5).
    """

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._file = self.path.open("a", encoding="utf-8", newline="\n")

    def __call__(self, event: StreamEvent) -> None:
        self._file.write(event.model_dump_json() + "\n")
        self._file.flush()

    def close(self) -> None:
        self._file.close()
