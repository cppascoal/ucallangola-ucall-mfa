import pytest

from app import main
from app.ratelimit import Limiter


@pytest.fixture(autouse=True)
def _limitador_de_chaves_novo(monkeypatch):
    # o IP de teste é sempre o mesmo: cada teste começa com o contador de chaves a zero
    monkeypatch.setattr(main, "_KEY_LIMITER", Limiter(max_failures=10, window=900, lockout=900))
