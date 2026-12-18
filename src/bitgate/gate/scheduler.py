"""The slot clock.

Outside requests are released only on slot boundaries of the gate's own clock,
never when the sandbox happens to ask. Slot 0 starts when the session starts.
"""

from __future__ import annotations

import asyncio
import time


class SlotClock:
    def __init__(self, slot_seconds: float) -> None:
        if slot_seconds <= 0:
            raise ValueError("slot length must be positive")
        self.slot_seconds = slot_seconds
        self.t0 = time.monotonic()

    def now_slot(self) -> int:
        return int((time.monotonic() - self.t0) / self.slot_seconds)

    async def sleep_until(self, slot: int) -> None:
        delay = self.t0 + slot * self.slot_seconds - time.monotonic()
        if delay > 0:
            await asyncio.sleep(delay)

    async def wait_boundary(self, min_slot: int) -> int:
        """Sleep to the next slot boundary that is >= min_slot; return its index."""
        slot = max(self.now_slot() + 1, min_slot)
        await self.sleep_until(slot)
        return slot
