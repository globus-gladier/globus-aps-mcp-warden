import time
from collections import deque
from collections.abc import Callable


class SlidingWindow:
    """At most `limit` events in any `per`-second span. Not thread-safe; one event loop only."""

    def __init__(self, limit: int, per: float, clock: Callable[[], float] = time.monotonic) -> None:
        self.limit, self.per, self._clock = limit, per, clock
        self._events: deque[float] = deque()

    def retry_after(self) -> float:
        """Seconds until one more event would be allowed; 0 if it would be allowed now."""
        now = self._clock()
        while self._events and self._events[0] <= now - self.per:
            self._events.popleft()
        if len(self._events) < self.limit:
            return 0.0
        return self._events[0] + self.per - now

    def record(self) -> None:
        self._events.append(self._clock())
