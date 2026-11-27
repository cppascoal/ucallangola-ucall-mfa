import pytest
from fastapi.testclient import TestClient

from app import ad_sync, main
from app.ad_sync import AdDirectory, AdRecord, DirectoryError, records_from_entries, sync_users
from app.mfa import MfaService
from app.sms import SmsGateway
from app.store import SqliteUserStore

KEY = {"X-API-Key": "chave-ad"}


class NullGateway(SmsGateway):
    def send(self, to, message):
        pass


@pytest.fixture
def svc(tmp_path):
    return MfaService(NullGateway(), store=SqliteUserStore(str(tmp_path / "ad.db")))


# ---------- mapeamento das entradas ----------
def test_records_map_sam_and_phone():
    entries = [
        {"sAMAccountName": "cesar", "mobile": "+244900000001"},
        {"sAMAccountName": "ana", "mobile": None},
        {"sAMAccountName": "bruno"},  # sem atributo de telemóvel
    ]
    recs = records_from_entries(entries)
    assert recs == [AdRecord("cesar", "+244900000001"), AdRecord("ana", None), AdRecord("bruno", None)]


def test_records_skip_missing_and_duplicate_sam():
    entries = [{"sAMAccountName": None}, {"mobile": "1"},
               {"sAMAccountName": "x"}, {"sAMAccountName": "x"}]
    assert [r.sam for r in records_from_entries(entries)] == ["x"]


def test_records_accept_list_values_from_ldap():
    entries = [{"sAMAccountName": ["cesar"], "mobile": ["+244900000001"]}]
    assert records_from_entries(entries) == [AdRecord("cesar", "+244900000001")]


def test_custom_phone_attribute():
    entries = [{"sAMAccountName": "cesar", "telephoneNumber": "+244911111111"}]
    assert records_from_entries(entries, phone_attr="telephoneNumber")[0].phone == "+244911111111"


# ---------- sincronização ----------
def test_sync_creates_then_is_idempotent(svc):
    recs = [AdRecord("cesar", "+244900000001"), AdRecord("ana", None)]
    r1 = sync_users(svc, recs)
    assert (r1["created"], r1["updated"], r1["unchanged"]) == (2, 0, 0)
    assert svc.get_user("cesar").username == "cesar"
    assert svc.get_user("cesar").phone == "+244900000001"
    r2 = sync_users(svc, recs)
    assert (r2["created"], r2["updated"], r2["unchanged"]) == (0, 0, 2)


def test_sync_updates_phone_when_changed_in_ad(svc):
    sync_users(svc, [AdRecord("cesar", "+244900000001")])
    r = sync_users(svc, [AdRecord("cesar", "+244922222222")])
    assert r["updated"] == 1
    assert svc.get_user("cesar").phone == "+244922222222"


def test_sync_keeps_phone_when_ad_has_none(svc):
    sync_users(svc, [AdRecord("cesar", "+244900000001")])
    sync_users(svc, [AdRecord("cesar", None)])
    assert svc.get_user("cesar").phone == "+244900000001"


def test_users_missing_from_ad_are_counted_not_deleted(svc):
    sync_users(svc, [AdRecord("cesar", None), AdRecord("ana", None)])
    r = sync_users(svc, [AdRecord("cesar", None)])
    assert r["not_in_directory"] == 1
    assert svc.get_user("ana") is not None  # não é apagado automaticamente


def test_sync_persists(svc, tmp_path):
    sync_users(svc, [AdRecord("cesar", "+244900000001")])
    svc2 = MfaService(NullGateway(), store=SqliteUserStore(str(tmp_path / "ad.db")))
    assert svc2.get_user("cesar").phone == "+244900000001"


# ---------- conta de serviço ----------
def test_empty_bind_password_refused():
    with pytest.raises(DirectoryError):
        AdDirectory("ldaps://dc", "CN=svc", "", "DC=ucall,DC=co,DC=ao")


def test_directory_from_env_requires_settings(monkeypatch):
    for var in ["LDAP_URL", "AD_BIND_DN", "AD_BASE_DN"]:
        monkeypatch.delenv(var, raising=False)
    with pytest.raises(DirectoryError):
        ad_sync.directory_from_env()


def test_default_filter_excludes_disabled_accounts():
    assert "1.2.840.113556.1.4.803:=2" in ad_sync.DEFAULT_FILTER


# ---------- API ----------
class FakeDirectory:
    def __init__(self, records):
        self.records = records

    def fetch(self):
        return self.records


def test_api_sync_endpoint(svc, monkeypatch):
    monkeypatch.setenv("ADMIN_API_KEY", "chave-ad")
    main.set_service(svc)
    monkeypatch.setattr(main, "directory_from_env",
                        lambda: FakeDirectory([AdRecord("cesar", "+244900000001")]))
    c = TestClient(main.app)
    r = c.post("/directory/sync", headers=KEY)
    assert r.status_code == 200
    assert r.json()["created"] == 1
    assert c.get("/users/cesar", headers=KEY).json()["phone"] == "+244900000001"


def test_api_sync_requires_key(svc, monkeypatch):
    monkeypatch.setenv("ADMIN_API_KEY", "chave-ad")
    main.set_service(svc)
    assert TestClient(main.app).post("/directory/sync").status_code == 401


def test_api_sync_reports_directory_failure(svc, monkeypatch):
    monkeypatch.setenv("ADMIN_API_KEY", "chave-ad")
    main.set_service(svc)

    def boom():
        raise DirectoryError("Falha ao ligar ao AD")

    monkeypatch.setattr(main, "directory_from_env", boom)
    r = TestClient(main.app).post("/directory/sync", headers=KEY)
    assert r.status_code == 502
    assert "Falha ao ligar" in r.json()["detail"]


# ---------- nome completo e email ----------
def test_records_map_name_and_email():
    entries = [{"sAMAccountName": "cesar", "displayName": "César Pascoal", "mail": "cesar@ucall.co.ao"}]
    r = records_from_entries(entries)[0]
    assert r.name == "César Pascoal"
    assert r.email == "cesar@ucall.co.ao"


def test_name_falls_back_to_given_and_surname():
    entries = [{"sAMAccountName": "ana", "givenName": "Ana", "sn": "Silva"}]
    assert records_from_entries(entries)[0].name == "Ana Silva"


def test_email_falls_back_to_upn():
    entries = [{"sAMAccountName": "ana", "userPrincipalName": "ana@ucall.co.ao"}]
    assert records_from_entries(entries)[0].email == "ana@ucall.co.ao"


def test_sync_stores_name_and_email(svc):
    sync_users(svc, [AdRecord("cesar", None, name="César Pascoal", email="cesar@ucall.co.ao")])
    u = svc.get_user("cesar")
    assert u.name == "César Pascoal"
    assert u.email == "cesar@ucall.co.ao"


def test_sync_updates_name_when_changed_in_ad(svc):
    sync_users(svc, [AdRecord("cesar", None, name="Cesar", email=None)])
    r = sync_users(svc, [AdRecord("cesar", None, name="César Pascoal", email=None)])
    assert r["updated"] == 1
    assert svc.get_user("cesar").name == "César Pascoal"
