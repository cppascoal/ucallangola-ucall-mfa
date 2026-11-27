import pyotp
import pytest
from fastapi.testclient import TestClient

from app import main
from app.mfa import MfaService
from app.primary import PrimaryAuthenticator
from app.ratelimit import Limiter
from app.sms import SmsGateway
from app.store import SqliteUserStore

PRIMARY = "Senha-Forte-1"
AGENT = {"X-Agent-Key": "chave-agente-123456"}


class NullGateway(SmsGateway):
    def send(self, to, message):
        pass


class FakePrimary(PrimaryAuthenticator):
    def verify(self, username, password):
        return username == "cesar" and password == PRIMARY


@pytest.fixture
def client(tmp_path, monkeypatch):
    # limitador de chaves novo em cada teste (o IP de teste é sempre o mesmo)
    monkeypatch.setattr(main, "_KEY_LIMITER", Limiter(max_failures=10, window=900, lockout=900))
    monkeypatch.setenv("LOGON_AGENT_KEY", "chave-agente-123456")
    monkeypatch.setenv("ADMIN_API_KEY", "chave-admin-outra")
    s = MfaService(NullGateway(), primary=FakePrimary(), store=SqliteUserStore(str(tmp_path / "l.db")))
    s.create_user("u1", "cesar")
    d = s.totp_enroll("u1")
    s.totp_confirm("u1", pyotp.TOTP(d["secret"]).now())
    s._totp = d["secret"]
    main.set_service(s)
    return TestClient(main.app), s


def test_logon_accepts_password_and_code(client):
    c, s = client
    r = c.post("/agent/logon", headers=AGENT, json={
        "username": "cesar", "password": PRIMARY, "code": pyotp.TOTP(s._totp).now()})
    assert r.status_code == 200 and r.json() == {"ok": True}


def test_logon_rejects_wrong_password(client):
    c, s = client
    r = c.post("/agent/logon", headers=AGENT, json={
        "username": "cesar", "password": "errada", "code": pyotp.TOTP(s._totp).now()})
    assert r.status_code == 401


def test_logon_requires_agent_key_not_admin_key(client):
    c, s = client
    body = {"username": "cesar", "password": PRIMARY, "code": pyotp.TOTP(s._totp).now()}
    assert c.post("/agent/logon", json=body).status_code == 401
    # a chave de administração não serve para o agente
    assert c.post("/agent/logon", headers={"X-Agent-Key": "chave-admin-outra"}, json=body).status_code == 401


def test_logon_locked_after_failures(client):
    c, s = client
    for _ in range(5):
        c.post("/agent/logon", headers=AGENT, json={"username": "cesar", "password": "x", "code": "000000"})
    r = c.post("/agent/logon", headers=AGENT, json={
        "username": "cesar", "password": PRIMARY, "code": pyotp.TOTP(s._totp).now()})
    assert r.status_code == 429


def test_logon_events_recorded(client):
    c, s = client
    c.post("/agent/logon", headers=AGENT, json={"username": "cesar", "password": "x", "code": "000000"})
    assert s.events(kind="logon", result="fail")[0]["detail"].startswith("palavra-passe")


# ---------- fluxo em três passos (start / challenge / verify) ----------

def _start(c, password=PRIMARY):
    return c.post("/agent/logon/start", headers=AGENT, json={"username": "cesar", "password": password})


def test_start_lists_available_methods(client):
    c, s = client
    r = _start(c)
    assert r.status_code == 200
    assert r.json()["methods"] == ["totp"]
    assert r.json()["session"]


def test_start_rejects_wrong_password(client):
    c, s = client
    assert _start(c, "errada").status_code == 401


def test_start_requires_agent_key(client):
    c, s = client
    r = c.post("/agent/logon/start", json={"username": "cesar", "password": PRIMARY})
    assert r.status_code == 401


def test_totp_full_flow(client):
    c, s = client
    session = _start(c).json()["session"]
    r = c.post("/agent/logon/challenge", headers=AGENT, json={"session": session, "method": "totp"})
    assert r.status_code == 200 and "aplicação" in r.json()["prompt"]
    r = c.post("/agent/logon/verify", headers=AGENT, json={
        "session": session, "method": "totp", "code": pyotp.TOTP(s._totp).now()})
    assert r.status_code == 200 and r.json() == {"ok": True}


def test_verify_session_is_single_use(client):
    c, s = client
    session = _start(c).json()["session"]
    body = {"session": session, "method": "totp", "code": pyotp.TOTP(s._totp).now()}
    assert c.post("/agent/logon/verify", headers=AGENT, json=body).status_code == 200
    assert c.post("/agent/logon/verify", headers=AGENT, json=body).status_code == 401


def test_wrong_code_drops_session(client):
    c, s = client
    session = _start(c).json()["session"]
    bad = {"session": session, "method": "totp", "code": "000000"}
    assert c.post("/agent/logon/verify", headers=AGENT, json=bad).status_code == 401
    good = {"session": session, "method": "totp", "code": pyotp.TOTP(s._totp).now()}
    assert c.post("/agent/logon/verify", headers=AGENT, json=good).status_code == 401


def test_method_not_enrolled_is_rejected(client):
    c, s = client
    session = _start(c).json()["session"]
    r = c.post("/agent/logon/challenge", headers=AGENT, json={"session": session, "method": "sms"})
    assert r.status_code == 400


def test_unknown_session_rejected(client):
    c, s = client
    r = c.post("/agent/logon/challenge", headers=AGENT, json={"session": "inexistente", "method": "totp"})
    assert r.status_code == 401


def test_security_question_flow(client):
    c, s = client
    s.set_security_questions("u1", [("Nome do primeiro animal?", "Bobi"), ("Cidade natal?", "Luanda")])
    session = _start(c).json()["session"]
    r = c.post("/agent/logon/challenge", headers=AGENT, json={"session": session, "method": "question"})
    assert r.status_code == 200 and r.json()["prompt"].startswith("Pergunta de segurança: ")
    question = r.json()["prompt"].split(": ", 1)[1]
    answer = "Bobi" if question.startswith("Nome do primeiro") else "Luanda"
    r = c.post("/agent/logon/verify", headers=AGENT, json={
        "session": session, "method": "question", "code": answer})
    assert r.status_code == 200


def test_security_question_wrong_answer(client):
    c, s = client
    s.set_security_questions("u1", [("Nome do primeiro animal?", "Bobi"), ("Cidade natal?", "Luanda")])
    session = _start(c).json()["session"]
    c.post("/agent/logon/challenge", headers=AGENT, json={"session": session, "method": "question"})
    r = c.post("/agent/logon/verify", headers=AGENT, json={
        "session": session, "method": "question", "code": "errada"})
    assert r.status_code == 401


def test_three_step_failures_are_logged(client):
    c, s = client
    _start(c, "errada")
    assert s.events(kind="logon", result="fail")[0]["detail"].startswith("palavra-passe AD")



def test_windows_agent_package_download(client, tmp_path, monkeypatch):
    c, s = client
    monkeypatch.setattr(main, "AGENT_WIN_DIR", tmp_path)
    (tmp_path / main.AGENT_WIN_SETUP).write_bytes(b"MZ-fake-instalador")
    assert c.get("/agent/windows/package").status_code == 401
    r = c.get("/agent/windows/package", headers={"X-API-Key": "chave-admin-outra"})
    assert r.status_code == 200
    assert r.content == b"MZ-fake-instalador"
    assert "ucall-mfa-agente-setup.exe" in r.headers["content-disposition"]


def test_wrong_keys_lock_the_ip(client):
    c, s = client
    for _ in range(10):
        assert c.get("/agent/windows/package", headers={"X-API-Key": "errada"}).status_code == 401
    # bloqueado: nem a chave certa passa até o bloqueio expirar
    assert c.get("/agent/windows/package", headers={"X-API-Key": "chave-admin-outra"}).status_code == 429
    # o bloqueio é por tipo de chave: a chave do agente tem contador próprio
    assert c.post("/agent/logon/start", headers={"X-Agent-Key": "errada"},
                  json={"username": "cesar", "password": PRIMARY}).status_code == 401


def test_oversized_request_is_refused(client):
    c, s = client
    body = b"x" * (main.MAX_BODY_BYTES + 1)
    r = c.post("/agent/logon/start", headers={**AGENT, "Content-Type": "application/json"}, content=body)
    assert r.status_code == 413


def test_windows_agent_package_missing_is_404(client, tmp_path, monkeypatch):
    c, s = client
    monkeypatch.setattr(main, "AGENT_WIN_DIR", tmp_path)
    r = c.get("/agent/windows/package", headers={"X-API-Key": "chave-admin-outra"})
    assert r.status_code == 404
