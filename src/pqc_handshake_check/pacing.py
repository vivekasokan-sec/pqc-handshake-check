"""A single-threaded pause between outbound handshakes."""

from __future__ import annotations

import time
from collections.abc import Callable


class Pacer:
    def __init__(
        self,
        delay_s: float,
        *,
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if delay_s < 0:
            raise ValueError("delay must be >= 0")
        self.delay_s = delay_s
        self._sleep = sleep
        self._clock = clock
        self._next = 0.0

    def wait(self) -> None:
        if self.delay_s == 0:
            self._next = self._clock()
            return
        now = self._clock()
        if now < self._next:
            self._sleep(self._next - now)
        self._next = self._clock() + self.delay_s
