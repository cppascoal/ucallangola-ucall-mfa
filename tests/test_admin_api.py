import base64
import pyotp
import pytest
from fastapi.testclient import TestClient

from app import main
from app.mfa import MfaService
from app.sms import SmsGateway
from app.store import SqliteUserStore

KEY = {"X-API-Key": "chave-admin"}


class NullGateway(SmsGateway):
    def send(self, to, message):
        pass


@pytest.fixture
def api_key(monkeypatch):
    monkeypatch.setenv("ADMIN_API_KEY", "chave-admin")


@pytest.fixture
def db_path(tmp_path):
    return str(tmp_path / "mfa.db")


@pytest.fixture
def client(db_path, api_key):
    svc = MfaService(NullGateway(), store=SqliteUserStore(db_path))
    main.set_service(svc)
    return TestClient(main.app)


# ---------- autenticação ----------
def test_no_key_configured_returns_503(monkeypatch, db_path):
    monkeypatch.delenv("ADMIN_API_KEY", raising=False)
    main.set_service(MfaService(NullGateway(), store=SqliteUserStore(db_path)))
    c = TestClient(main.app)
    assert c.get("/users").status_code == 503


def test_missing_or_wrong_key_returns_401(client):
    assert client.get("/users").status_code == 401
    assert client.get("/users", headers={"X-API-Key": "errada"}).status_code == 401


def test_correct_key_allowed(client):
    assert client.get("/users", headers=KEY).status_code == 200


# ---------- CRUD ----------
def test_create_get_list_update_delete(client):
    r = client.post("/users", headers=KEY,
                    json={"id": "u1", "username": "cesar", "phone": "+244900000000"})
    assert r.status_code == 201
    assert r.json()["username"] == "cesar"

    assert client.get("/users/u1", headers=KEY).json()["phone"] == "+244900000000"
    assert [u["id"] for u in client.get("/users", headers=KEY).json()] == ["u1"]

    r = client.patch("/users/u1", headers=KEY, json={"phone": "+244911111111"})
    assert r.status_code == 200
    assert r.json()["phone"] == "+244911111111"
    assert r.json()["username"] == "cesar"  # campo não enviado fica igual

    assert client.delete("/users/u1", headers=KEY).status_code == 204
    assert client.get("/users/u1", headers=KEY).status_code == 404


def test_unknown_user_returns_404(client):
    assert client.get("/users/nope", headers=KEY).status_code == 404
    assert client.patch("/users/nope", headers=KEY, json={"username": "x"}).status_code == 404
    assert client.delete("/users/nope", headers=KEY).status_code == 404
    assert client.post("/users/nope/sms/send", headers=KEY).status_code == 404


def test_duplicate_user_returns_400(client):
    body = {"id": "u1", "username": "cesar"}
    client.post("/users", headers=KEY, json=body)
    assert client.post("/users", headers=KEY, json=body).status_code == 400


def test_empty_username_rejected(client):
    client.post("/users", headers=KEY, json={"id": "u1", "username": "cesar"})
    assert client.patch("/users/u1", headers=KEY, json={"username": "  "}).status_code == 400


def test_responses_never_expose_secrets(client):
    client.post("/users", headers=KEY, json={"id": "u1", "username": "cesar"})
    d = client.post("/users/u1/totp/enroll", headers=KEY).json()
    codes = client.post("/users/u1/totp/confirm", headers=KEY,
                        json={"code": pyotp.TOTP(d["secret"]).now()}).json()["recovery_codes"]
    assert len(codes) == 10
    for body in (client.get("/users/u1", headers=KEY).json(),
                 client.get("/users", headers=KEY).json()):
        text = str(body)
        assert d["secret"] not in text
        assert "recovery_hashes" not in text and "totp_secret" not in text
    assert client.get("/users/u1", headers=KEY).json()["recovery_codes_left"] == 10


# ---------- persistência ----------
def test_users_survive_restart(client, db_path):
    client.post("/users", headers=KEY, json={"id": "u1", "username": "cesar", "phone": "+244900000000"})
    d = client.post("/users/u1/totp/enroll", headers=KEY).json()
    client.post("/users/u1/totp/confirm", headers=KEY,
                json={"code": pyotp.TOTP(d["secret"]).now()})

    # simula reinício: novo serviço a ler a mesma base de dados
    main.set_service(MfaService(NullGateway(), store=SqliteUserStore(db_path)))
    c2 = TestClient(main.app)
    u = c2.get("/users/u1", headers=KEY).json()
    assert u["totp_enabled"] is True
    assert u["recovery_codes_left"] == 10
    # o TOTP continua válido depois do reinício
    assert c2.post("/users/u1/totp/verify", headers=KEY,
                   json={"code": pyotp.TOTP(d["secret"]).now()}).json() == {"valid": True}


def test_delete_persists(client, db_path):
    client.post("/users", headers=KEY, json={"id": "u1", "username": "cesar"})
    client.delete("/users/u1", headers=KEY)
    main.set_service(MfaService(NullGateway(), store=SqliteUserStore(db_path)))
    assert TestClient(main.app).get("/users", headers=KEY).json() == []


# ---------- consola web ----------
def test_admin_console_served_without_key(client):
    r = client.get("/admin")
    assert r.status_code == 200
    assert "text/html" in r.headers["content-type"]
    assert "Utilizadores" in r.text and "Dashboard" in r.text


def test_root_redirects_to_admin(client):
    r = client.get("/", follow_redirects=False)
    assert r.status_code in (302, 307) and r.headers["location"] == "/admin"


def test_totp_enroll_returns_qr_code(client):
    client.post("/users", headers=KEY, json={"id": "qr1", "username": "qr"})
    r = client.post("/users/qr1/totp/enroll", headers=KEY)
    body = r.json()
    assert body["qr_data_uri"].startswith("data:image/svg+xml;base64,")
    svg = base64.b64decode(body["qr_data_uri"].split(",", 1)[1]).decode()
    assert "<svg" in svg and "<path" in svg
    assert "otpauth://totp/" in body["otpauth_uri"]
