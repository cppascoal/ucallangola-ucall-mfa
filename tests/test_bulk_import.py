"""Testes da importação em massa (.xlsx / .csv)."""
import io
import zipfile
from xml.sax.saxutils import escape

import pytest
from fastapi.testclient import TestClient

from app import main
from app.bulk_import import ImportError_, parse_records
from app.mfa import MfaService
from app.sms import SmsGateway
from app.store import SqliteUserStore

KEY = {"X-API-Key": "chave-admin"}


class NullGateway(SmsGateway):
    def send(self, to, message):
        pass


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("ADMIN_API_KEY", "chave-admin")
    svc = MfaService(NullGateway(), store=SqliteUserStore(str(tmp_path / "mfa.db")))
    main.set_service(svc)
    return TestClient(main.app)


def make_xlsx(rows: list[list[str]]) -> bytes:
    """Gera um .xlsx mínimo (só o que o leitor precisa: sharedStrings + sheet1)."""
    strings: list[str] = []
    index: dict[str, int] = {}

    def sid(v: str) -> int:
        if v not in index:
            index[v] = len(strings)
            strings.append(v)
        return index[v]

    sheet_rows = []
    for r, row in enumerate(rows, start=1):
        cells = []
        for c, val in enumerate(row):
            col = chr(ord("A") + c)
            cells.append(f'<c r="{col}{r}" t="s"><v>{sid(str(val))}</v></c>')
        sheet_rows.append(f'<row r="{r}">{"".join(cells)}</row>')
    sheet = (
        '<?xml version="1.0"?>'
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        f'<sheetData>{"".join(sheet_rows)}</sheetData></worksheet>')
    sst = (
        '<?xml version="1.0"?>'
        '<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        + "".join(f"<si><t>{escape(s)}</t></si>" for s in strings) + "</sst>")

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("xl/sharedStrings.xml", sst)
        zf.writestr("xl/worksheets/sheet1.xml", sheet)
    return buf.getvalue()


# ---------- parser puro ----------
def test_parse_xlsx_basic():
    data = make_xlsx([
        ["Utilizador", "Telemovel", "Nome", "Email"],
        ["joao.silva", "923456789", "Joao Silva", "joao@ucall.co.ao"],
        ["maria.costa", "+244924000111", "Maria Costa", ""],
    ])
    records, warnings = parse_records("users.xlsx", data)
    assert [r.sam for r in records] == ["joao.silva", "maria.costa"]
    assert records[0].phone == "923456789"
    assert records[1].phone == "+244924000111"
    assert records[0].name == "Joao Silva"
    assert warnings == []


def test_parse_accent_and_alias_headers():
    # cabeçalhos com acento / nomes alternativos
    data = make_xlsx([
        ["Nome de utilizador", "Telemóvel", "Nome completo"],
        ["ana", "923111222", "Ana P"],
    ])
    records, _ = parse_records("x.xlsx", data)
    assert records[0].sam == "ana"
    assert records[0].phone == "923111222"
    assert records[0].name == "Ana P"


def test_phone_cleaned_from_excel_text():
    data = make_xlsx([
        ["Utilizador", "Telemovel"],
        ["pedro", " 923 456 789 "],
        ["rita", "'924000111"],
    ])
    records, _ = parse_records("x.xlsx", data)
    assert records[0].phone == "923456789"
    assert records[1].phone == "924000111"


def test_duplicate_and_empty_rows_warn():
    data = make_xlsx([
        ["Utilizador", "Telemovel"],
        ["joao", "923000000"],
        ["joao", "924000000"],      # repetido
        ["", "925000000"],          # sem utilizador
    ])
    records, warnings = parse_records("x.xlsx", data)
    assert [r.sam for r in records] == ["joao"]
    assert any("repetido" in w for w in warnings)
    assert any("sem utilizador" in w for w in warnings)


def test_missing_phone_column_rejected():
    data = make_xlsx([["Utilizador", "Nome"], ["joao", "Joao"]])
    with pytest.raises(ImportError_):
        parse_records("x.xlsx", data)


def test_no_header_rejected():
    data = make_xlsx([["foo", "bar"], ["x", "y"]])
    with pytest.raises(ImportError_):
        parse_records("x.xlsx", data)


def test_parse_csv_semicolon():
    csv = "Utilizador;Telemovel;Nome\njoao.silva;923456789;Joao\n".encode()
    records, _ = parse_records("users.csv", csv)
    assert records[0].sam == "joao.silva"
    assert records[0].phone == "923456789"


def test_parse_csv_comma():
    csv = "Utilizador,Telemovel\nana,923111222\n".encode()
    records, _ = parse_records("users.csv", csv)
    assert records[0].sam == "ana"


# ---------- endpoint ----------
def test_import_endpoint_creates_and_updates(client):
    # cria um à mão primeiro, para validar que a importação o atualiza
    client.post("/users", headers=KEY, json={"id": "joao.silva", "username": "joao.silva"})

    data = make_xlsx([
        ["Utilizador", "Telemovel", "Nome"],
        ["joao.silva", "923456789", "Joao Silva"],   # atualiza
        ["nova.pessoa", "924000111", "Nova"],         # cria
    ])
    r = client.post("/users/import?filename=users.xlsx", headers=KEY, content=data)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["created"] == 1
    assert body["updated"] == 1

    users = {u["id"]: u for u in client.get("/users", headers=KEY).json()}
    assert users["joao.silva"]["phone"] == "923456789"
    assert users["nova.pessoa"]["phone"] == "924000111"


def test_import_requires_key(client):
    data = make_xlsx([["Utilizador", "Telemovel"], ["x", "923000000"]])
    assert client.post("/users/import?filename=x.xlsx", content=data).status_code == 401


def test_import_bad_file_returns_400(client):
    r = client.post("/users/import?filename=x.xlsx", headers=KEY, content=b"not a zip")
    assert r.status_code == 400


def test_template_download(client):
    r = client.get("/users/import/template.csv", headers=KEY)
    assert r.status_code == 200
    assert "Utilizador" in r.text
    assert "Telemovel" in r.text
