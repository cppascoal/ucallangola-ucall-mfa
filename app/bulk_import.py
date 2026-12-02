"""Importação de utilizadores em massa a partir de um ficheiro .xlsx ou .csv.

Sem dependências externas: lê .xlsx com a biblioteca-padrão (zipfile + XML),
para não exigir openpyxl num servidor offline. Devolve registos `AdRecord`
(os mesmos que a sincronização do AD usa), para reaproveitar `sync_users`.

Colunas reconhecidas (cabeçalho obrigatório, sem distinção de maiúsculas/acentos):
  - utilizador : id/username  -> "utilizador", "username", "user", "login",
                                 "conta", "sam", "id"
  - telemovel  : número       -> "telemovel", "telefone", "numero", "nº",
                                 "contacto", "celular", "phone", "mobile", "msisdn"
  - nome       : nome completo-> "nome", "name", "displayname"  (opcional)
  - email      : email        -> "email", "e-mail", "mail"       (opcional)
"""

from __future__ import annotations

import csv
import io
import re
import unicodedata
import zipfile
from xml.etree import ElementTree as ET

from .ad_sync import AdRecord

# Limite de descompressão: trava zip-bombs (o corpo HTTP já está limitado a 1 MB,
# mas um .xlsx é um zip e pode expandir muito).
_MAX_UNZIPPED = 40 * 1024 * 1024  # 40 MB
_MAX_ROWS = 20000


class ImportError_(Exception):
    """Ficheiro inválido ou sem as colunas necessárias."""


# ---------- normalização ----------
def _norm(text: str) -> str:
    """minúsculas, sem acentos, sem espaços/símbolos nas pontas."""
    text = unicodedata.normalize("NFKD", text or "")
    text = "".join(c for c in text if not unicodedata.combining(c))
    return text.strip().lower()


_ALIASES = {
    "id": {"utilizador", "username", "user", "login", "conta", "sam",
           "samaccountname", "id", "ut", "nome de utilizador"},
    "phone": {"telemovel", "telemóvel", "telefone", "numero", "numero de telemovel",
              "n", "no", "nº", "contacto", "celular", "phone", "mobile", "msisdn",
              "tel", "telem"},
    "name": {"nome", "name", "displayname", "nome completo"},
    "email": {"email", "e-mail", "mail", "correio"},
}


def _classify(header: str) -> str | None:
    h = _norm(header)
    for field, names in _ALIASES.items():
        if h in names:
            return field
    # correspondências parciais tolerantes
    if "telem" in h or "telef" in h or "phone" in h or "mobile" in h or "contact" in h:
        return "phone"
    if h.startswith("email") or "mail" in h:
        return "email"
    if "nome" in h or h == "name":
        return "name"
    if "utiliz" in h or "user" in h or "login" in h or "conta" in h or h == "id":
        return "id"
    return None


_PHONE_OK = re.compile(r"^\+?\d{6,15}$")


def _clean_phone(raw: str) -> str | None:
    if not raw:
        return None
    # o Excel costuma guardar números como texto ("'923..."); tirar espaços e símbolos
    digits = re.sub(r"[\s().\-]", "", str(raw).strip().lstrip("'"))
    if not digits:
        return None
    return digits if _PHONE_OK.match(digits) else digits  # guarda como veio se não bater


# ---------- leitura de .xlsx (biblioteca-padrão) ----------
def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _col_to_index(ref: str) -> int:
    letters = "".join(c for c in ref if c.isalpha())
    n = 0
    for ch in letters:
        n = n * 26 + (ord(ch.upper()) - 64)
    return n - 1 if n else 0


def _read_entry(zf: zipfile.ZipFile, name: str) -> bytes:
    info = zf.getinfo(name)
    if info.file_size > _MAX_UNZIPPED:
        raise ImportError_("Ficheiro demasiado grande depois de descomprimido.")
    with zf.open(info) as fh:
        data = fh.read(_MAX_UNZIPPED + 1)
    if len(data) > _MAX_UNZIPPED:
        raise ImportError_("Ficheiro demasiado grande depois de descomprimido.")
    return data


def _xlsx_rows(data: bytes) -> list[list[str]]:
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile as exc:
        raise ImportError_("Ficheiro .xlsx inválido ou corrompido.") from exc
    names = set(zf.namelist())

    # shared strings (opcional)
    shared: list[str] = []
    if "xl/sharedStrings.xml" in names:
        root = ET.fromstring(_read_entry(zf, "xl/sharedStrings.xml"))
        for si in root:
            if _local(si.tag) != "si":
                continue
            # junta todo o texto dentro do <si> (pode ter vários <r><t>)
            parts = [n.text or "" for n in si.iter() if _local(n.tag) == "t"]
            shared.append("".join(parts))

    # primeira folha
    sheets = sorted(n for n in names if re.match(r"xl/worksheets/sheet\d+\.xml$", n))
    if not sheets:
        raise ImportError_("O .xlsx não tem folhas de cálculo legíveis.")
    root = ET.fromstring(_read_entry(zf, sheets[0]))

    rows: list[list[str]] = []
    for elem in root.iter():
        if _local(elem.tag) != "row":
            continue
        cells: dict[int, str] = {}
        for c in elem:
            if _local(c.tag) != "c":
                continue
            idx = _col_to_index(c.get("r", "A"))
            ctype = c.get("t")
            value = ""
            if ctype == "inlineStr":
                value = "".join(t.text or "" for t in c.iter() if _local(t.tag) == "t")
            else:
                v = next((n for n in c if _local(n.tag) == "v"), None)
                if v is not None and v.text is not None:
                    if ctype == "s":
                        try:
                            value = shared[int(v.text)]
                        except (ValueError, IndexError):
                            value = ""
                    else:
                        value = v.text
            cells[idx] = value.strip()
        if cells:
            width = max(cells) + 1
            rows.append([cells.get(i, "") for i in range(width)])
        else:
            rows.append([])
        if len(rows) > _MAX_ROWS + 1:
            raise ImportError_(f"Demasiadas linhas (máx. {_MAX_ROWS}).")
    return rows


def _csv_rows(data: bytes) -> list[list[str]]:
    for enc in ("utf-8-sig", "latin-1"):
        try:
            text = data.decode(enc)
            break
        except UnicodeDecodeError:
            continue
    else:
        raise ImportError_("Não foi possível ler o CSV (codificação desconhecida).")
    # deteta ; ou , como separador
    sample = text[:4096]
    delim = ";" if sample.count(";") > sample.count(",") else ","
    rows = list(csv.reader(io.StringIO(text), delimiter=delim))
    if len(rows) > _MAX_ROWS + 1:
        raise ImportError_(f"Demasiadas linhas (máx. {_MAX_ROWS}).")
    return [[(c or "").strip() for c in r] for r in rows]


# ---------- ponto de entrada ----------
def parse_records(filename: str, data: bytes) -> tuple[list[AdRecord], list[str]]:
    """Lê o ficheiro e devolve (registos válidos, lista de avisos por linha)."""
    name = (filename or "").lower()
    if name.endswith(".xlsx"):
        rows = _xlsx_rows(data)
    elif name.endswith(".csv"):
        rows = _csv_rows(data)
    elif data[:2] == b"PK":                       # zip -> provavelmente xlsx
        rows = _xlsx_rows(data)
    else:
        rows = _csv_rows(data)

    # encontra a linha de cabeçalho (a primeira que tenha uma coluna de identidade)
    header_at = None
    mapping: dict[str, int] = {}
    for i, row in enumerate(rows[:5]):
        found: dict[str, int] = {}
        for col, cell in enumerate(row):
            field = _classify(cell)
            if field and field not in found:
                found[field] = col
        if "id" in found:
            header_at, mapping = i, found
            break
    if header_at is None:
        raise ImportError_(
            "Não encontrei o cabeçalho. A 1ª linha deve ter colunas como "
            "'Utilizador' e 'Telemovel' (e opcionalmente 'Nome' e 'Email').")
    if "phone" not in mapping:
        raise ImportError_(
            "Falta a coluna do número de telemóvel "
            "(ex.: 'Telemovel', 'Telefone' ou 'Numero').")

    records: list[AdRecord] = []
    warnings: list[str] = []
    seen: set[str] = set()
    for n, row in enumerate(rows[header_at + 1:], start=header_at + 2):
        def cell(field: str) -> str:
            col = mapping.get(field)
            return row[col].strip() if col is not None and col < len(row) else ""

        uid = cell("id")
        if not uid:
            if any(c.strip() for c in row):     # linha com dados mas sem utilizador
                warnings.append(f"Linha {n}: ignorada (sem utilizador).")
            continue
        key = uid.lower()
        if key in seen:
            warnings.append(f"Linha {n}: '{uid}' repetido no ficheiro, ignorado.")
            continue
        seen.add(key)
        phone = _clean_phone(cell("phone"))
        if cell("phone") and phone is None:
            warnings.append(f"Linha {n}: número de '{uid}' vazio após limpeza.")
        records.append(AdRecord(
            sam=uid, phone=phone,
            name=cell("name") or None, email=cell("email") or None))

    if not records:
        raise ImportError_("Nenhum utilizador válido encontrado no ficheiro.")
    return records, warnings
