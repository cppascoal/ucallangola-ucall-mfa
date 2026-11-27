import csv
import io

import pyotp
import pytest
from fastapi.testclient import TestClient

from app import main
from app.mfa import MfaError, MfaService
from app.sms import SmsGateway
from app.store import SqliteUserStore

KEY = {"X-API-Key": "chave-grupos"}


class NullGateway(SmsGateway):
    def send(self, to, message):
        pass


@pytest.fixture
def api_key(monkeypatch):
    monkeypatch.setenv("ADMIN_API_KEY", "chave-grupos")


@pytest.fixture
def db_path(tmp_path):
    return str(tmp_path / "mfa.db")


@pytest.fixture
def svc(db_path):
    s = MfaService(NullGateway(), store=SqliteUserStore(db_path))
    s.create_user("u1", "ana", phone="+244900000001")
    s.create_user("u2", "bruno")
    return s


@pytest.fixture
def client(svc, api_key):
    main.set_service(svc)
    return TestClient(main.app)


def enable_totp(svc, user_id):
    d = svc.totp_enroll(user_id)
    svc.totp_confirm(user_id, pyotp.TOTP(d["secret"]).now())


# ---------- grupos (serviço) ----------
def test_group_membership_and_coverage(svc):
    g = svc.create_group("Financeiro", "equipa de contas")
    svc.add_member(g.id, "u1")
    svc.add_member(g.id, "u2")
    enable_totp(svc, "u1")
    cov = svc.group_coverage(svc.get_group(g.id))
    assert cov == {"member_count": 2, "with_2fa": 1, "without_2fa": 1, "coverage_percent": 50.0}


def test_empty_group_coverage_is_zero(svc):
    g = svc.create_group("Vazio")
    assert svc.group_coverage(g)["coverage_percent"] == 0.0


def test_add_unknown_user_rejected(svc):
    g = svc.create_group("X")
    with pytest.raises(MfaError):
        svc.add_member(g.id, "fantasma")


def test_blank_group_name_rejected(svc):
    with pytest.raises(MfaError):
        svc.create_group("   ")


def test_deleting_user_removes_membership(svc):
    g = svc.create_group("X")
    svc.add_member(g.id, "u1")
    svc.delete_user("u1")
    assert svc.get_group(g.id).members == set()


def test_groups_persist_across_restart(svc, db_path):
    g = svc.create_group("Persistente")
    svc.add_member(g.id, "u1")
    svc2 = MfaService(NullGateway(), store=SqliteUserStore(db_path))
    loaded = svc2.get_group(g.id)
    assert loaded.name == "Persistente"
    assert loaded.members == {"u1"}


# ---------- grupos (API) ----------
def test_group_crud_via_api(client):
    r = client.post("/groups", headers=KEY, json={"name": "TI", "description": "suporte"})
    assert r.status_code == 201
    gid = r.json()["id"]
    assert client.get(f"/groups/{gid}", headers=KEY).json()["name"] == "TI"

    assert client.patch(f"/groups/{gid}", headers=KEY, json={"name": "Infra"}).json()["name"] == "Infra"
    assert client.post(f"/groups/{gid}/members", headers=KEY, json={"user_id": "u1"}).status_code == 200
    assert client.get(f"/groups/{gid}", headers=KEY).json()["members"] == ["u1"]
    assert client.delete(f"/groups/{gid}/members/u1", headers=KEY).status_code == 200
    assert client.get(f"/groups/{gid}", headers=KEY).json()["members"] == []
    assert client.delete(f"/groups/{gid}", headers=KEY).status_code == 204
    assert client.get(f"/groups/{gid}", headers=KEY).status_code == 404


def test_group_404_and_user_404(client):
    assert client.get("/groups/nope", headers=KEY).status_code == 404
    gid = client.post("/groups", headers=KEY, json={"name": "A"}).json()["id"]
    assert client.post(f"/groups/{gid}/members", headers=KEY, json={"user_id": "nope"}).status_code == 404


def test_groups_require_key(client):
    assert client.get("/groups").status_code == 401
    assert client.get("/reports/summary").status_code == 401
    assert client.get("/reports/users.csv").status_code == 401


# ---------- relatórios ----------
def test_summary_counts(client, svc):
    gid = client.post("/groups", headers=KEY, json={"name": "G"}).json()["id"]
    client.post(f"/groups/{gid}/members", headers=KEY, json={"user_id": "u1"})
    enable_totp(svc, "u1")
    s = client.get("/reports/summary", headers=KEY).json()
    assert s["users_total"] == 2
    assert s["users_with_totp"] == 1
    assert s["users_without_2fa"] == 1
    assert s["users_without_phone"] == 1
    assert s["coverage_percent"] == 50.0
    assert s["groups"][0]["name"] == "G"
    assert s["groups"][0]["with_2fa"] == 1


def test_users_csv_export(client, svc):
    gid = client.post("/groups", headers=KEY, json={"name": "Vendas"}).json()["id"]
    client.post(f"/groups/{gid}/members", headers=KEY, json={"user_id": "u1"})
    r = client.get("/reports/users.csv", headers=KEY)
    assert r.status_code == 200
    assert "attachment" in r.headers["content-disposition"]
    rows = list(csv.DictReader(io.StringIO(r.text)))
    ana = next(x for x in rows if x["id"] == "u1")
    assert ana["groups"] == "Vendas"
    assert ana["totp_enabled"] == "no"


def test_csv_blocks_formula_injection(svc):
    svc.create_user("u9", "=HYPERLINK(\"http://x\")")
    text = svc.users_csv()
    rows = list(csv.DictReader(io.StringIO(text)))
    row = next(r for r in rows if r["id"] == "u9")
    assert row["username"].startswith("'=")


def test_console_has_new_pages(client):
    html = client.get("/admin").text
    assert 'data-view="groups"' in html
    assert 'data-view="reports"' in html


def test_second_process_sees_changes_after_reload(db_path):
    # simula a consola (processo A) e o RADIUS (processo B) com a mesma base de dados
    a = MfaService(NullGateway(), store=SqliteUserStore(db_path))
    b = MfaService(NullGateway(), store=SqliteUserStore(db_path))
    a.create_user("novo", "criado-na-consola")
    assert b.find_by_username("criado-na-consola") is None  # ainda sem recarregar
    b.reload()
    assert b.find_by_username("criado-na-consola") is not None
    d = a.totp_enroll("novo")
    a.totp_confirm("novo", pyotp.TOTP(d["secret"]).now())
    b.reload()
    assert b.get_user("novo").totp_enabled is True
