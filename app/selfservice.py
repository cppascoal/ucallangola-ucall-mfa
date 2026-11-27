"""Autoatendimento: o próprio utilizador define as suas perguntas de segurança.

Fluxo:
  1. Utilizador autentica-se com a palavra-passe AD + código (TOTP ou SMS).
  2. Recebe um token de sessão curto (10 minutos, só em memória).
  3. Escolhe perguntas da lista fixa DEFAULT_QUESTIONS e define as respostas.
O administrador nunca vê as respostas: são guardadas só como hash.
"""

from __future__ import annotations

import secrets
import threading
import time

SESSION_TTL = 600  # segundos

DEFAULT_QUESTIONS = [
    "Nome da primeira escola?",
    "Cidade onde nasceste?",
    "Nome do primeiro animal de estimação?",
    "Nome de solteira da mãe?",
    "Marca do primeiro carro?",
    "Nome do melhor amigo da infância?",
    "Comida favorita?",
    "Nome da rua onde cresceste?",
]


class SessionStore:
    def __init__(self, clock=time.time, ttl: int = SESSION_TTL):
        self._items: dict[str, tuple[str, float]] = {}
        self._lock = threading.Lock()
        self._clock = clock
        self._ttl = ttl

    def create(self, user_id: str) -> str:
        token = secrets.token_urlsafe(32)
        now = self._clock()
        with self._lock:
            self._items = {k: v for k, v in self._items.items() if v[1] > now}
            self._items[token] = (user_id, now + self._ttl)
        return token

    def get(self, token: str | None) -> str | None:
        if not token:
            return None
        with self._lock:
            item = self._items.get(token)
        if item is None or self._clock() > item[1]:
            return None
        return item[0]

    def drop(self, token: str | None) -> None:
        if token:
            with self._lock:
                self._items.pop(token, None)
