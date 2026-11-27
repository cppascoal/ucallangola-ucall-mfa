import os

import pyotp
import pytest
from fastapi.testclient import TestClient

from app import ad_sync, main, radius
from app.ad_sync import DirectoryError
from app.mfa import MfaError, MfaService
from app.primary import PrimaryAuthenticator
from app.sms import SmsGateway
from app.store import SqliteUserStore

KEY = {"X-API-Key": "chave-config"}
PRIMARY = "Senha-Forte-1"
SECRET = "segredo-do-fortigate-123"


class RecordingGateway(SmsGateway):
    def __init__(self):
        self.sent = []

    def send(self, to, message):
        self.sent.append(message)


class FakePrimary(PrimaryAuthenticator):
    def verify(self, username, password):
        return username in {"cesar", "ana"} and password == PRIMARY


@pytest.fixture
def svc(tmp_path):
    s = MfaService(RecordingGateway(), primary=FakePrimary(), store=SqliteUserStore(str(tmp_path / "c.db")))
    s.create_user("u1", "cesar", phone="+244900000000")
    return s


@pytest.fixture
def client(svc, monkeypatch):
    monkeypatch.setenv("ADMIN_API_KEY", "chave-config")
    main.set_service(svc)
    return TestClient(main.app)


# ---------- aplicações (RADIUS) ----------
def test_add_nas_and_radius_accepts_it_without_restart(svc):
    svc.create_user("u2", "ana")
    d = svc.totp_enroll("u2")
    svc.totp_confirm("u2", pyotp.TOTP(d["secret"]).now())
    store = radius.ChallengeStore()
    req = _request("ana", PRIMARY, "10.1.30.254")
    # antes de existir na consola, o equipamento é desconhecido
    assert radius.handle_request(req, "10.1.30.254", {}, svc, store) is None
    svc.add_nas("FortiGate", "10.1.30.254", SECRET)
    # depois, o RADIUS aceita-o na mesma instância, sem reiniciar
    resp = radius.handle_request(_request("ana", PRIMARY, "10.1.30.254"), "10.1.30.254", {}, svc, store)
    assert resp is not None and resp[0] == radius.ACCESS_CHALLENGE


def test_nas_secret_never_returned_by_api(client):
    r = client.post("/nas", headers=KEY, json={"name": "FortiGate", "ip": "10.1.30.254", "secret": SECRET})
    assert r.status_code == 201
    assert SECRET not in r.text
    listed = client.get("/nas", headers=KEY).json()
    assert listed == [{"ip": "10.1.30.254", "name": "FortiGate", "secret_set": True, "mode": "challenge"}]


def test_nas_validation(client):
    assert client.post("/nas", headers=KEY, json={"name": "X", "ip": "não-é-ip", "secret": SECRET}).status_code == 400
    assert client.post("/nas", headers=KEY, json={"name": "X", "ip": "10.0.0.1", "secret": "curto"}).status_code == 400
    assert client.post("/nas", headers=KEY, json={"name": "  ", "ip": "10.0.0.1", "secret": SECRET}).status_code == 400


def test_delete_nas_stops_access(svc):
    svc.add_nas("FortiGate", "10.1.30.254", SECRET)
    svc.delete_nas("10.1.30.254")
    assert "10.1.30.254" not in svc.nas_secrets()
    with pytest.raises(Exception):
        svc.delete_nas("10.1.30.254")


def test_nas_persists_across_restart(svc, tmp_path):
    svc.add_nas("FortiGate", "10.1.30.254", SECRET)
    other = MfaService(RecordingGateway(), store=SqliteUserStore(str(tmp_path / "c.db")))
    assert other.nas_secrets()["10.1.30.254"] == SECRET.encode()


# ---------- políticas ----------
def test_policies_default_allow_all(svc):
    assert svc.policies == {"allow_sms": True, "allow_security_questions": True}


def test_unknown_policy_rejected(svc):
    with pytest.raises(MfaError):
        svc.update_policies(permitir_tudo=True)


def test_sms_disabled_blocks_web_sms(client, svc):
    client.patch("/policies", headers=KEY, json={"allow_sms": False})
    r = client.post("/self/sms", json={"username": "cesar", "password": PRIMARY})
    assert r.status_code == 403
    assert svc.gateway.sent == []


def test_sms_disabled_radius_does_not_send_sms(svc):
    svc.update_policies(allow_sms=False)
    store = radius.ChallengeStore()
    resp = radius.handle_request(_request("cesar", PRIMARY, "10.1.30.254"), "10.1.30.254",
                                 {"10.1.30.254": SECRET.encode()}, svc, store)
    # sem SMS e sem perguntas: não há segundo fator, logo recusa
    assert resp[0] == radius.ACCESS_REJECT
    assert svc.gateway.sent == []


def test_policy_persists(svc, tmp_path):
    svc.update_policies(allow_security_questions=False)
    other = MfaService(RecordingGateway(), store=SqliteUserStore(str(tmp_path / "c.db")))
    assert other.policy_allows("allow_security_questions") is False


def test_policies_api(client):
    r = client.patch("/policies", headers=KEY, json={"allow_sms": False})
    assert r.json()["policies"]["allow_sms"] is False
    assert client.get("/policies", headers=KEY).json()["policies"]["allow_sms"] is False


# ---------- fontes de identidade ----------
def test_directory_status_never_includes_password(client, monkeypatch):
    monkeypatch.setenv("AD_BIND_PASSWORD", "nao-pode-aparecer")
    monkeypatch.setenv("AD_BIND_DN", "svc@ucall.co.ao")
    r = client.get("/directory/status", headers=KEY)
    assert r.status_code == 200
    assert "nao-pode-aparecer" not in r.text
    assert r.json()["bind_password_set"] is True


def test_directory_test_endpoint_reports_failure(client, monkeypatch):
    class Broken:
        def test(self):
            raise DirectoryError("Falha ao ligar ao AD: sem rede")
    monkeypatch.setattr(main, "directory_from_env", lambda: Broken())
    r = client.post("/directory/test", headers=KEY)
    assert r.status_code == 502
    assert "sem rede" in r.json()["detail"]


def test_directory_test_endpoint_ok(client, monkeypatch):
    class Fine:
        def test(self):
            return None
    monkeypatch.setattr(main, "directory_from_env", lambda: Fine())
    assert client.post("/directory/test", headers=KEY).json() == {"ok": True}


def test_config_pages_require_key(client):
    assert client.get("/nas").status_code == 401
    assert client.get("/policies").status_code == 401
    assert client.get("/directory/status").status_code == 401


def test_console_has_new_sections(client):
    html = client.get("/admin").text
    assert 'id="v-idp"' in html and 'id="v-apps"' in html and 'id="v-policies"' in html


def _request(username, password, _ip):
    auth = os.urandom(16)
    enc = radius.encrypt_password(password.encode(), SECRET.encode(), auth)
    attrs = [(radius.ATTR_USER_NAME, username.encode()), (radius.ATTR_USER_PASSWORD, enc)]
    return radius.build_packet(radius.ACCESS_REQUEST, 9, auth, attrs)
