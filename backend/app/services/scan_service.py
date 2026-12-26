from __future__ import annotations

import json
import queue
import threading
from collections.abc import Callable, Generator
from dataclasses import dataclass, field
from typing import Any
from uuid import UUID

from sqlalchemy.orm import Session

from app.db.models import Scan
from app.db.session import SessionLocal
from engine.runner import ProgressEvent, run_scan

_MAX_HISTORY = 250


@dataclass
class _ScanRuntime:
    cancel_event: threading.Event = field(default_factory=threading.Event)
    history: list[dict[str, Any]] = field(default_factory=list)
    subscribers: list[queue.Queue[dict[str, Any] | None]] = field(default_factory=list)
    done: bool = False
    lock: threading.Lock = field(default_factory=threading.Lock)


class ScanManager:
    """In-process background scan manager with cancellation and SSE event fan-out."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._runtimes: dict[UUID, _ScanRuntime] = {}

    def _get_or_create_runtime(self, scan_id: UUID) -> _ScanRuntime:
        with self._lock:
            runtime = self._runtimes.get(scan_id)
            if runtime is None:
                runtime = _ScanRuntime()
                self._runtimes[scan_id] = runtime
            return runtime

    def get_runtime(self, scan_id: UUID) -> _ScanRuntime | None:
        with self._lock:
            return self._runtimes.get(scan_id)

    def _publish(self, runtime: _ScanRuntime, payload: dict[str, Any]) -> None:
        with runtime.lock:
            if len(runtime.history) < _MAX_HISTORY:
                runtime.history.append(payload)
            subscribers = list(runtime.subscribers)
        for sub in subscribers:
            sub.put(payload)

    def _finish(self, runtime: _ScanRuntime) -> None:
        with runtime.lock:
            runtime.done = True
            subscribers = list(runtime.subscribers)
        for sub in subscribers:
            sub.put(None)

    def start_scan(
        self,
        scan_id: UUID,
        *,
        session_factory: Callable[[], Session] | None = None,
    ) -> threading.Thread:
        """Launch ``engine.runner.run_scan`` in a daemon background thread."""
        runtime = self._get_or_create_runtime(scan_id)
        factory = session_factory or SessionLocal

        def _on_event(event: ProgressEvent) -> None:
            self._publish(
                runtime,
                {
                    "event_type": event.event_type,
                    "scan_id": str(event.scan_id),
                    "status": event.status,
                    "check_id": event.check_id,
                    "message": event.message,
                    "totals": dict(event.totals),
                    "timestamp": event.timestamp,
                },
            )

        def _worker() -> None:
            db = factory()
            try:
                run_scan(
                    db,
                    scan_id,
                    on_event=_on_event,
                    cancel_event=runtime.cancel_event,
                )
            except Exception as exc:
                self._publish(
                    runtime,
                    {
                        "event_type": "scan_failed",
                        "scan_id": str(scan_id),
                        "status": "failed",
                        "message": str(exc),
                    },
                )
            finally:
                db.close()
                self._finish(runtime)

        thread = threading.Thread(
            target=_worker,
            name=f"marma-scan-{scan_id}",
            daemon=True,
        )
        thread.start()
        return thread

    def request_cancel(self, scan_id: UUID) -> bool:
        """Signal a running scan to cancel. Returns True if an active runtime existed."""
        runtime = self.get_runtime(scan_id)
        if runtime is None:
            return False
        runtime.cancel_event.set()
        return True

    def iter_sse(
        self,
        scan: Scan,
        *,
        heartbeat_s: float = 15.0,
    ) -> Generator[str, None, None]:
        """Yield Server-Sent Events lines for a scan's progress stream."""
        runtime = self.get_runtime(scan.id)
        if runtime is None:
            payload = {
                "event_type": f"scan_{scan.status.value}",
                "scan_id": str(scan.id),
                "status": scan.status.value,
                "totals": dict(scan.totals or {}),
            }
            yield f"event: {payload['event_type']}\ndata: {json.dumps(payload)}\n\n"
            return

        sub_queue: queue.Queue[dict[str, Any] | None] = queue.Queue()
        with runtime.lock:
            snapshot = list(runtime.history)
            already_done = runtime.done
            if not already_done:
                runtime.subscribers.append(sub_queue)

        try:
            for item in snapshot:
                event_name = item.get("event_type", "message")
                yield f"event: {event_name}\ndata: {json.dumps(item)}\n\n"

            if already_done:
                return

            while True:
                try:
                    item = sub_queue.get(timeout=heartbeat_s)
                except queue.Empty:
                    yield ": keepalive\n\n"
                    continue
                if item is None:
                    break
                event_name = item.get("event_type", "message")
                yield f"event: {event_name}\ndata: {json.dumps(item)}\n\n"
        finally:
            with runtime.lock:
                if sub_queue in runtime.subscribers:
                    runtime.subscribers.remove(sub_queue)


scan_manager = ScanManager()
