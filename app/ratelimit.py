"""Limite de tentativas de autenticação, em memória, com janela e bloqueio temporário.

Regra: após `max_failures` falhas dentro de `window` segundos, a chave fica
bloqueada até passarem `lockout` segundos desde a última falha.
"""

from __future__ import annotations

import threading
import time


class Limiter:
    def __init__(self, max_failures: int = 5, window: int = 900, lockout: int = 900,
                 clock=time.time):
        self.max_failures = max_failures
        self.window = window
        self.lockout = lockout
        self._clock = clock
        self._failures: dict[str, list[float]] = {}
        self._lock = threading.Lock()

    def _recent(self, key: str, now: float) -> list[float]:
        items = [t for t in self._failures.get(key, []) if now - t < self.window]
        if items:
            self._failures[key] = items
        else:
            self._failures.pop(key, None)
        return items

    def is_blocked(self, key: str) -> bool:
        now = self._clock()
        with self._lock:
            items = self._recent(key, now)
            return len(items) >= self.max_failures and now - items[-1] < self.lockout

    def record_failure(self, key: str) -> None:
        now = self._clock()
        with self._lock:
            items = self._recent(key, now)
            items.append(now)
            self._failures[key] = items

    def reset(self, key: str) -> None:
        with self._lock:
            self._failures.pop(key, None)
