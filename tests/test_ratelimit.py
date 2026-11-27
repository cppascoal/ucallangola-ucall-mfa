import os

import pyotp
import pytest
from fastapi.testclient import TestClient

from app import main, radius
from app.mfa import MfaService
from app.primary import PrimaryAuthenticator
from app.ratelimit import Limiter
from app.selfservice import SessionStore
from app.sms import SmsGateway

PRIMARY = "Senha-Forte-1"
SECRET = b"segredo-nas"
NAS_IP = "10.0.0.1"


class Clock:
    def __init__(self):
        self.now = 1_000_000.0

    def __call__(self):
        return self.now


class NullGateway(SmsGateway):
    def send(self, to, message):
        pass


class CountingPrimary(PrimaryAuthenticator):
    def __init__(self):
        self.calls = 0

    def verify(self, username, password):
        self.calls += 1
        return username == "cesar" and password == PRIMARY


# ---------- limitador ----------
def test_blocks_after_max_failures_then_releases():
    clock = Clock()
    lim = Limiter(max_failures=3, window=100, lockout=50, clock=clock)
    for _ in range(3):
        lim.record_failure("k")
    assert lim.is_blocked("k")
    clock.now += 49
    assert lim.is_blocked("k")
    clock.now += 2
    assert not lim.is_blocked("k")


def test_failures_outside_window_do_not_count():
    clock = Clock()
    lim = Limiter(max_failures=3, window=100, lockout=50, clock=clock)
    lim.record_failure("k")
    lim.record_failure("k")
    clock.now += 101
    lim.record_failure("k")
    assert not lim.is_blocked("k")


def test_reset_clears_failures():
    lim = Limiter(max_failures=2, window=100, lockout=100)
    lim.record_failure("k")
    lim.record_failure("k")
    assert lim.is_blocked("k")
    lim.reset("k")
    assert not lim.is_blocked("k")


def test_keys_are_independent():
    lim = Limiter(max_failures=1, window=100, lockout=100)
    lim.record_failure("a")
    assert lim.is_blocked("a") and not lim.is_blocked("b")


# ---------- serviço ----------
def test_user_locked_after_five_failures_and_success_resets():
    svc = MfaService(NullGateway(), clock=Clock())
    svc.create_user("u1", "cesar")
    for _ in range(4):
        svc.login_failed("cesar")
    assert not svc.login_locked("cesar")
    svc.login_failed("cesar")
    assert svc.login_locked("cesar")
    assert svc.login_locked("CESAR")  # nomes sem distinção de maiúsculas
    svc.user_limiter.reset("u:cesar")
    assert not svc.login_locked("cesar")


def test_ip_lock_only_applies_when_source_given():
    svc = MfaService(NullGateway(), clock=Clock())
    for _ in range(20):
        svc.login_failed("qualquer", source="1.2.3.4")
    assert svc.login_locked("outro", source="1.2.3.4")
    assert not svc.login_locked("outro")  # sem origem (RADIUS) não há bloqueio por IP


# ---------- página web ----------
@pytest.fixture
def web(monkeypatch):
    primary = CountingPrimary()
    svc = MfaService(NullGateway(), primary=primary, clock=Clock())
    svc.create_user("u1", "cesar")
    d = svc.totp_enroll("u1")
    svc.totp_confirm("u1", pyotp.TOTP(d["secret"]).now())
    main.set_service(svc)
    monkeypatch.setattr(main, "SELF_SESSIONS", SessionStore())
    return svc, primary, TestClient(main.app), d["secret"]


def test_web_login_locked_even_with_right_password_and_no_ad_call(web):
    svc, primary, client, secret = web
    for _ in range(5):
        r = client.post("/self/login", json={"username": "cesar", "password": "errada", "code": "000000"})
        assert r.status_code == 401
    calls_before = primary.calls
    r = client.post("/self/login", json={"username": "cesar", "password": PRIMARY,
                                         "code": pyotp.TOTP(secret).now()})
    assert r.status_code == 429
    assert primary.calls == calls_before  # não chegou a validar no AD


def test_web_success_before_lock_resets_counter(web):
    svc, primary, client, secret = web
    for _ in range(4):
        client.post("/self/login", json={"username": "cesar", "password": "errada", "code": "000000"})
    r = client.post("/self/login", json={"username": "cesar", "password": PRIMARY,
                                         "code": pyotp.TOTP(secret).now()})
    assert r.status_code == 200
    assert not svc.login_locked("cesar")


# ---------- RADIUS ----------
def build_request(username, password, state=None, pid=7):
    auth = os.urandom(16)
    enc = radius.encrypt_password(password.encode(), SECRET, auth)
    attrs = [(radius.ATTR_USER_NAME, username.encode()), (radius.ATTR_USER_PASSWORD, enc)]
    if state is not None:
        attrs.append((radius.ATTR_STATE, state))
    return radius.build_packet(radius.ACCESS_REQUEST, pid, auth, attrs)


def test_radius_locked_user_rejected_without_ad_call():
    primary = CountingPrimary()
    svc = MfaService(NullGateway(), primary=primary, clock=Clock())
    svc.create_user("u1", "cesar", phone="+244900000000")
    clients = {NAS_IP: SECRET}
    store = radius.ChallengeStore()
    for _ in range(5):
        resp = radius.handle_request(build_request("cesar", "errada"), NAS_IP, clients, svc, store)
        assert resp[0] == radius.ACCESS_REJECT
    calls = primary.calls
    resp = radius.handle_request(build_request("cesar", PRIMARY), NAS_IP, clients, svc, store)
    assert resp[0] == radius.ACCESS_REJECT
    assert primary.calls == calls


def test_radius_limit_is_per_user_not_per_nas():
    primary = CountingPrimary()
    svc = MfaService(NullGateway(), primary=primary, clock=Clock())
    svc.create_user("u1", "cesar", phone="+244900000000")
    svc.create_user("u2", "outro", phone="+244911111111")
    clients = {NAS_IP: SECRET}
    store = radius.ChallengeStore()
    for _ in range(5):
        radius.handle_request(build_request("cesar", "errada"), NAS_IP, clients, svc, store)
    # o utilizador "outro" continua a poder entrar pelo mesmo equipamento
    resp = radius.handle_request(build_request("outro", "errada"), NAS_IP, clients, svc, store)
    assert resp[0] == radius.ACCESS_REJECT  # falha normal, mas não bloqueada
    assert not svc.login_locked("outro")
