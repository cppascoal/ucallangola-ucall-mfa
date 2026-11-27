import os

import pyotp
import pytest
from fastapi.testclient import TestClient

from app import main, radius
from app.mfa import MfaError, MfaService
from app.primary import PrimaryAuthenticator
from app.sms import SmsGateway

PRIMARY = "Senha-Forte-1"
SECRET = "segredo-ipsec-123456"


class NullGateway(SmsGateway):
    def send(self, to, message):
        pass


class FakePrimary(PrimaryAuthenticator):
    def verify(self, username, password):
        return username == "cesar" and password == PRIMARY


@pytest.fixture
def svc():
    s = MfaService(NullGateway(), primary=FakePrimary())
    s.create_user("u1", "cesar")
    d = s.totp_enroll("u1")
    s.totp_confirm("u1", pyotp.TOTP(d["secret"]).now())
    s._totp_secret = d["secret"]
    return s


def request(username, password):
    auth = os.urandom(16)
    enc = radius.encrypt_password(password.encode(), SECRET.encode(), auth)
    attrs = [(radius.ATTR_USER_NAME, username.encode()), (radius.ATTR_USER_PASSWORD, enc)]
    return radius.build_packet(radius.ACCESS_REQUEST, 3, auth, attrs)


# ---------- serviço ----------
def test_single_accepts_password_plus_totp(svc):
    assert svc.verify_login_single("cesar", PRIMARY + pyotp.TOTP(svc._totp_secret).now())


def test_single_rejects_wrong_code_and_wrong_password(svc):
    code = pyotp.TOTP(svc._totp_secret).now()
    bad = "000000" if code != "000000" else "111111"
    assert not svc.verify_login_single("cesar", PRIMARY + bad)
    assert not svc.verify_login_single("cesar", "errada" + code)


def test_single_rejects_short_password(svc):
    assert not svc.verify_login_single("cesar", "123")


def test_single_accepts_password_plus_recovery_code(svc):
    # os códigos de recuperação têm 16 caracteres (token_hex(8) em maiúsculas);
    # o modo single tem de os aceitar colados à palavra-passe (regressão: antes
    # o parser tirava só 8 e a recuperação nunca funcionava em IPsec)
    codes = svc.totp_confirm("u1", pyotp.TOTP(svc._totp_secret).now())
    assert len(codes[0]) == 16
    assert svc.verify_login_single("cesar", PRIMARY + codes[0])
    assert not svc.verify_login_single("cesar", PRIMARY + codes[0])  # uso único


def test_single_wrong_password_does_not_consume_code(svc):
    code = pyotp.TOTP(svc._totp_secret).now()
    svc.verify_login_single("cesar", "errada" + code)
    assert svc.verify_login_single("cesar", PRIMARY + code)


# ---------- RADIUS ----------
def test_single_mode_nas_accepts_in_one_step(svc):
    svc.add_nas("IPsec", "10.2.0.1", SECRET, mode="single")
    store = radius.ChallengeStore()
    code = pyotp.TOTP(svc._totp_secret).now()
    resp = radius.handle_request(request("cesar", PRIMARY + code), "10.2.0.1", {}, svc, store)
    assert resp[0] == radius.ACCESS_ACCEPT  # sem Access-Challenge


def test_single_mode_nas_rejects_wrong_code(svc):
    svc.add_nas("IPsec", "10.2.0.1", SECRET, mode="single")
    store = radius.ChallengeStore()
    resp = radius.handle_request(request("cesar", PRIMARY + "000000"), "10.2.0.1", {}, svc, store)
    assert resp[0] == radius.ACCESS_REJECT


def test_single_mode_respects_lockout(svc):
    svc.add_nas("IPsec", "10.2.0.1", SECRET, mode="single")
    store = radius.ChallengeStore()
    for _ in range(5):
        radius.handle_request(request("cesar", "errada000000"), "10.2.0.1", {}, svc, store)
    code = pyotp.TOTP(svc._totp_secret).now()
    resp = radius.handle_request(request("cesar", PRIMARY + code), "10.2.0.1", {}, svc, store)
    assert resp[0] == radius.ACCESS_REJECT  # bloqueado mesmo com o código certo


def test_challenge_mode_is_default_and_unchanged(svc):
    svc.add_nas("FortiGate", "10.1.30.254", SECRET)
    assert svc.nas["10.1.30.254"]["mode"] == "challenge"
    store = radius.ChallengeStore()
    resp = radius.handle_request(request("cesar", PRIMARY), "10.1.30.254", {}, svc, store)
    assert resp[0] == radius.ACCESS_CHALLENGE


def test_invalid_mode_rejected(svc):
    with pytest.raises(MfaError):
        svc.add_nas("X", "10.9.9.9", SECRET, mode="inventado")


def test_requires_message_authenticator_when_enforced(svc, monkeypatch):
    # com a política ligada, um Access-Request sem Message-Authenticator é
    # descartado (mitigação CVE-2024-3596 / BlastRADIUS)
    svc.add_nas("IPsec", "10.2.0.1", SECRET, mode="single")
    store = radius.ChallengeStore()
    code = pyotp.TOTP(svc._totp_secret).now()
    monkeypatch.setenv("RADIUS_REQUIRE_MESSAGE_AUTHENTICATOR", "1")
    assert radius.handle_request(request("cesar", PRIMARY + code), "10.2.0.1", {}, svc, store) is None
    # sem a política, o mesmo pedido (sem MA) continua a ser aceite
    monkeypatch.delenv("RADIUS_REQUIRE_MESSAGE_AUTHENTICATOR", raising=False)
    fresh = pyotp.TOTP(svc._totp_secret).now()
    resp = radius.handle_request(request("cesar", PRIMARY + fresh), "10.2.0.1", {}, svc, store)
    assert resp[0] == radius.ACCESS_ACCEPT


# ---------- API ----------
@pytest.fixture
def client(svc, monkeypatch):
    monkeypatch.setenv("ADMIN_API_KEY", "chave-mode")
    main.set_service(svc)
    return TestClient(main.app)


def test_api_creates_single_mode_app(client):
    r = client.post("/nas", headers={"X-API-Key": "chave-mode"},
                    json={"name": "IPsec", "ip": "10.2.0.1", "secret": SECRET, "mode": "single"})
    assert r.status_code == 201
    assert r.json()["mode"] == "single"
    assert SECRET not in r.text
