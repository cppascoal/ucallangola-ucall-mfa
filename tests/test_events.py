import os

import pyotp
import pytest
from fastapi.testclient import TestClient

from app import main, radius
from app.mfa import MfaService
from app.primary import PrimaryAuthenticator
from app.sms import SmsGateway
from app.store import SqliteUserStore

PRIMARY = "Senha-Forte-1"
SECRET = "segredo-eventos-123"


class NullGateway(SmsGateway):
    def send(self, to, message):
        pass


class FakePrimary(PrimaryAuthenticator):
    def verify(self, username, password):
        return username == "cesar" and password == PRIMARY


@pytest.fixture
def svc(tmp_path):
    s = MfaService(NullGateway(), primary=FakePrimary(), store=SqliteUserStore(str(tmp_path / "e.db")))
    s.create_user("u1", "cesar")
    d = s.totp_enroll("u1")
    s.totp_confirm("u1", pyotp.TOTP(d["secret"]).now())
    s._totp = d["secret"]
    return s


def request(username, password):
    auth = os.urandom(16)
    enc = radius.encrypt_password(password.encode(), SECRET.encode(), auth)
    attrs = [(radius.ATTR_USER_NAME, username.encode()), (radius.ATTR_USER_PASSWORD, enc)]
    return radius.build_packet(radius.ACCESS_REQUEST, 5, auth, attrs)


def test_log_and_read_back(svc):
    svc.log_event("radius", "fail", "cesar", "10.0.0.1", "motivo de teste")
    rows = svc.events()
    assert rows[0]["result"] == "fail"
    assert rows[0]["detail"] == "motivo de teste"
    assert rows[0]["username"] == "cesar"


def test_filter_by_result_and_kind(svc):
    svc.log_event("radius", "fail", "a", "1", "x")
    svc.log_event("radius", "ok", "b", "1", "y")
    svc.log_event("web", "fail", "c", "1", "z")
    assert {r["username"] for r in svc.events(result="fail")} == {"a", "c"}
    assert [r["username"] for r in svc.events(kind="radius", result="fail")] == ["a"]


def test_radius_wrong_password_is_logged_with_reason(svc):
    clients = {"10.0.0.1": SECRET.encode()}
    radius.handle_request(request("cesar", "errada"), "10.0.0.1", clients, svc, radius.ChallengeStore())
    row = svc.events(result="fail")[0]
    assert row["kind"] == "radius"
    assert "palavra-passe" in row["detail"]


def test_radius_unknown_nas_is_logged(svc):
    radius.handle_request(request("cesar", PRIMARY), "10.9.9.9", {}, svc, radius.ChallengeStore())
    row = svc.events(result="fail")[0]
    assert row["source"] == "10.9.9.9"
    assert "não registado" in row["detail"]


def test_radius_challenge_and_accept_are_logged(svc):
    clients = {"10.0.0.1": SECRET.encode()}
    store = radius.ChallengeStore()
    resp = radius.handle_request(request("cesar", PRIMARY), "10.0.0.1", clients, svc, store)
    assert svc.events(result="challenge")
    state = None
    length = int.from_bytes(resp[2:4], "big")
    i = 20
    while i < length:
        if resp[i] == radius.ATTR_STATE:
            state = resp[i + 2:i + resp[i + 1]]
            break
        i += resp[i + 1]
    assert state is not None
    req = radius.build_packet(radius.ACCESS_REQUEST, 6, os.urandom(16), [])  # placeholder not used
    enc_auth = os.urandom(16)
    enc = radius.encrypt_password(pyotp.TOTP(svc._totp).now().encode(), SECRET.encode(), enc_auth)
    attrs = [(radius.ATTR_USER_NAME, b"cesar"), (radius.ATTR_USER_PASSWORD, enc),
             (radius.ATTR_STATE, state)]
    radius.handle_request(radius.build_packet(radius.ACCESS_REQUEST, 7, enc_auth, attrs),
                          "10.0.0.1", clients, svc, store)
    assert svc.events(result="ok")[0]["kind"] == "radius"


def test_events_endpoint_requires_key_and_filters(svc, monkeypatch):
    monkeypatch.setenv("ADMIN_API_KEY", "chave-ev")
    main.set_service(svc)
    svc.log_event("sms", "fail", "a", "1", "saldo insuficiente")
    svc.log_event("sms", "ok", "b", "1", "enviado")
    c = TestClient(main.app)
    assert c.get("/events").status_code == 401
    rows = c.get("/events?result=fail", headers={"X-API-Key": "chave-ev"}).json()
    assert len(rows) == 1 and rows[0]["detail"] == "saldo insuficiente"


def test_logging_failure_never_breaks_auth(tmp_path):
    class BrokenStore(SqliteUserStore):
        def add_event(self, row):
            raise RuntimeError("disco cheio")

    s = MfaService(NullGateway(), primary=FakePrimary(), store=BrokenStore(str(tmp_path / "b.db")))
    s.create_user("u1", "cesar")
    s.log_event("radius", "fail", "cesar", "1", "x")  # não deve lançar exceção
