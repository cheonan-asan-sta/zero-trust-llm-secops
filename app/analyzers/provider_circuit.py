from threading import Lock
from time import monotonic
from typing import NamedTuple


class CallLease(NamedTuple):
    generation: int
    probe: bool


class ProviderCircuit:
    """Pause provider calls briefly after consecutive availability failures."""

    def __init__(self, threshold: int, cooldown_seconds: float) -> None:
        self._threshold = threshold
        self._cooldown_seconds = cooldown_seconds
        self._lock = Lock()
        self._generation = 0
        self._failures = 0
        self._reopen_at: float | None = None
        self._probe_in_flight = False

    def enter(self) -> CallLease | None:
        with self._lock:
            if self._reopen_at is None:
                return CallLease(self._generation, False)
            if monotonic() < self._reopen_at or self._probe_in_flight:
                return None
            self._probe_in_flight = True
            return CallLease(self._generation, True)

    def complete(self, lease: CallLease, unavailable: bool | None) -> None:
        with self._lock:
            if lease.generation != self._generation:
                return
            if lease.probe:
                self._probe_in_flight = False
            if unavailable is None:
                # Cancellation/unknown internal errors release a probe without changing provider health.
                return
            if unavailable:
                self._failures += 1
                if lease.probe or self._failures >= self._threshold:
                    self._generation += 1
                    self._reopen_at = monotonic() + self._cooldown_seconds
                return
            self._failures = 0
            if lease.probe:
                self._generation += 1
                self._reopen_at = None
