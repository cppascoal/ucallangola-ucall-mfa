import re

import httpx
import pyotp
import pytest
from fastapi.testclient import TestClient

from app import main
from app.mfa import SMS_MAX_ATTEMPTS, SMS_RESEND_COOLDOWN, SMS_TTL_SECONDS, MfaService
from app.sms import HttpSmsGateway, SmsError, SmsGateway


class FakeGateway(SmsGateway):
    def __init__(self):
        self.sent = []

    def send(self, to, message):
        self.sent.append((to, message))

    def last_code(self):
        return re.search(r"\b(\d{6})\b", self.sent[-1][1]).group(1)


class FailingGateway(SmsGateway):
    def send(self, to, message):
        raise SmsError("gateway em baixo")


class Clock:
    def __init__(self):
        self.now = 1_000_000.0

    def __call__(self):
        return self.now


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def gw():
    return FakeGateway()


@pytest.fixture
def svc(gw, clock):
    s = MfaService(gw, clock=clock)
    s.create_user("u1", "cesar", phone="+244900000000")
    return s


# ---------- TOTP ----------
def test_totp_enroll_confirm_verify(svc):
    data = svc.totp_enroll("u1")
    assert data["otpauth_uri"].startswith("otpauth://totp/")
    code = pyotp.TOTP(data["secret"]).now()
    codes = svc.totp_confirm("u1", code)
    assert len(codes) == 10
    assert svc.get_user("u1").totp_enabled
    assert svc.totp_verify("u1", pyotp.TOTP(data["secret"]).now())
    wrong = "000000" if pyotp.TOTP(data["secret"]).now() != "000000" else "111111"
    assert not svc.totp_verify("u1", wrong)


def test_totp_confirm_rejects_wrong_code(svc):
    svc.totp_enroll("u1")
    with pytest.raises(Exception, match="inválido"):
        svc.totp_confirm("u1", "000000")


def test_totp_verify_requires_enabled(svc):
    with pytest.raises(Exception, match="não está ativo"):
        svc.totp_verify("u1", "123456")


# ---------- recuperação ----------
def test_recovery_code_single_use(svc):
    data = svc.totp_enroll("u1")
    codes = svc.totp_confirm("u1", pyotp.TOTP(data["secret"]).now())
    assert svc.recovery_verify("u1", codes[0].lower())
    assert not svc.recovery_verify("u1", codes[0])  # já consumido
    assert not svc.recovery_verify("u1", "NAOEXISTE")


# ---------- SMS ----------
def test_sms_happy_path_single_use(svc, gw):
    svc.sms_send("u1")
    assert gw.sent[0][0] == "+244900000000"
    code = gw.last_code()
    assert svc.sms_verify("u1", code)
    with pytest.raises(Exception, match="Nenhum código"):
        svc.sms_verify("u1", code)  # já consumido


def test_sms_wrong_code_and_lockout(svc, gw):
    svc.sms_send("u1")
    code = gw.last_code()
    wrong = "000000" if code != "000000" else "111111"
    for _ in range(SMS_MAX_ATTEMPTS):
        assert not svc.sms_verify("u1", wrong)
    with pytest.raises(Exception, match="Demasiadas"):
        svc.sms_verify("u1", code)


def test_sms_expires(svc, gw, clock):
    svc.sms_send("u1")
    code = gw.last_code()
    clock.now += SMS_TTL_SECONDS + 1
    with pytest.raises(Exception, match="expirado"):
        svc.sms_verify("u1", code)


def test_sms_resend_cooldown(svc, clock):
    svc.sms_send("u1")
    with pytest.raises(Exception, match="Aguarde"):
        svc.sms_send("u1")
    clock.now += SMS_RESEND_COOLDOWN
    svc.sms_send("u1")  # agora permitido


def test_sms_gateway_failure_does_not_store_challenge(clock):
    s = MfaService(FailingGateway(), clock=clock)
    s.create_user("u2", "x", phone="+244911111111")
    with pytest.raises(SmsError):
        s.sms_send("u2")
    assert s.get_user("u2").sms_challenge is None


def test_sms_requires_phone(clock):
    s = MfaService(FakeGateway(), clock=clock)
    s.create_user("u3", "sem-telefone")
    with pytest.raises(Exception, match="telemóvel"):
        s.sms_send("u3")


# ---------- adaptador HTTP do gateway ----------
def test_http_gateway_posts_payload_and_auth():
    seen = {}

    def handler(request: httpx.Request):
        seen["url"] = str(request.url)
        seen["auth"] = request.headers.get("Authorization")
        seen["json"] = request.read().decode()
        return httpx.Response(200, json={"ok": True})

    client = httpx.Client(transport=httpx.MockTransport(handler))
    gw = HttpSmsGateway("https://gw.example/send", token="T0K", sender_id="UCALL",
                        client=client)
    gw.send("+244900000000", "123456")
    assert seen["url"] == "https://gw.example/send"
    assert seen["auth"] == "Bearer T0K"
    assert '"sender": "UCALL"' in seen["json"] or '"sender":"UCALL"' in seen["json"]


def test_http_gateway_error_status_raises():
    client = httpx.Client(transport=httpx.MockTransport(
        lambda r: httpx.Response(503, text="indisponível")))
    gw = HttpSmsGateway("https://gw.example/send", client=client)
    with pytest.raises(SmsError, match="503"):
        gw.send("+244900000000", "1")


# ---------- API ----------
KEY = {"X-API-Key": "chave-de-teste"}


@pytest.fixture
def api_key(monkeypatch):
    monkeypatch.setenv("ADMIN_API_KEY", "chave-de-teste")


def test_api_sms_flow(gw, clock, api_key):
    s = MfaService(gw, clock=clock)
    main.set_service(s)
    c = TestClient(main.app)
    assert c.post("/users", headers=KEY,
                  json={"id": "a", "username": "ana", "phone": "+244922000000"}).status_code == 201
    assert c.post("/users/a/sms/send", headers=KEY).status_code == 202
    code = gw.last_code()
    assert c.post("/users/a/sms/verify", headers=KEY, json={"code": code}).json() == {"valid": True}


def test_api_gateway_down_returns_502(clock, api_key):
    s = MfaService(FailingGateway(), clock=clock)
    main.set_service(s)
    c = TestClient(main.app)
    c.post("/users", headers=KEY, json={"id": "b", "username": "bruno", "phone": "+244933000000"})
    assert c.post("/users/b/sms/send", headers=KEY).status_code == 502
