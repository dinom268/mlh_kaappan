"""Sliding-window limits, kept in memory. The app runs as one process, so this sees every request."""
import threading
import time
from collections import defaultdict, deque


class Limiter:
    def __init__(self, clock=time.monotonic):
        self._clock, self._lock = clock, threading.Lock()
        self._hits: dict[str, deque] = defaultdict(deque)

    def _trim(self, key: str, window: float) -> deque:
        hits, now = self._hits[key], self._clock()
        while hits and hits[0] <= now - window:
            hits.popleft()
        return hits

    def blocked(self, key: str, limit: int, window: float) -> bool:
        with self._lock:
            hits = self._trim(key, window)
            if not hits:
                del self._hits[key]
            return len(hits) >= limit

    def hit(self, key: str, limit: int, window: float) -> bool:
        """Count one use. False if the limit was already reached."""
        with self._lock:
            if len(self._hits) > 20_000:  # forget idle keys rather than grow without end
                cutoff = self._clock() - 3600
                for k in [k for k, h in self._hits.items() if not h or h[-1] < cutoff]:
                    del self._hits[k]
            hits = self._trim(key, window)
            if len(hits) >= limit:
                return False
            hits.append(self._clock())
            return True

    def clear(self, key: str) -> None:
        with self._lock:
            self._hits.pop(key, None)
