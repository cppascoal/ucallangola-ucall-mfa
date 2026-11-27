"""Importação de utilizadores do AD (LDAPS) para o MFA.

- O ID e o nome de utilizador do MFA são o sAMAccountName do AD.
- O telemóvel vem do atributo configurado em AD_PHONE_ATTR (default: mobile).
- Só entram contas ativas (não desativadas em userAccountControl).
- Utilizadores que deixaram de existir no AD NÃO são apagados: são apenas
  contados, para decisão manual.

Configuração (variáveis de ambiente):
  AD_BIND_DN         conta de serviço para ler o AD, ex.: CN=svc-mfa,OU=Servicos,DC=ucall,DC=co,DC=ao
  AD_BIND_PASSWORD   palavra-passe da conta de serviço
  AD_BASE_DN         ex.: DC=ucall,DC=co,DC=ao (ou um OU específico)
  AD_USER_FILTER     opcional; filtro LDAP adicional
  AD_PHONE_ATTR      default mobile
  LDAP_URL, LDAP_CA_FILE   os mesmos da autenticação
"""

from __future__ import annotations

import os
import ssl
from dataclasses import dataclass

from ldap3 import NONE, Connection, Server, Tls

# utilizadores ativos: bit 2 (ACCOUNTDISABLE) de userAccountControl a zero
DEFAULT_FILTER = (
    "(&(objectCategory=person)(objectClass=user)(sAMAccountName=*)"
    "(!(userAccountControl:1.2.840.113556.1.4.803:=2)))"
)


class DirectoryError(Exception):
    """Falha ao ler o diretório."""


@dataclass
class AdRecord:
    sam: str
    phone: str | None
    name: str | None = None
    email: str | None = None


def _first(value):
    if isinstance(value, list):
        return value[0] if value else None
    return value


def _text(value) -> str | None:
    value = _first(value)
    if value is None:
        return None
    text = str(value).strip()
    return text or None


def records_from_entries(entries: list[dict], phone_attr: str = "mobile") -> list[AdRecord]:
    """Transforma entradas já lidas do AD em registos (função pura, testável).

    Nome completo: displayName; se não existir, givenName + sn.
    Email: mail (ou userPrincipalName, se mail estiver vazio)."""
    out: list[AdRecord] = []
    seen: set[str] = set()
    for e in entries:
        sam = _text(e.get("sAMAccountName"))
        if not sam or sam in seen:
            continue
        seen.add(sam)
        name = _text(e.get("displayName"))
        if not name:
            given, surname = _text(e.get("givenName")), _text(e.get("sn"))
            name = " ".join(p for p in (given, surname) if p) or None
        email = _text(e.get("mail")) or _text(e.get("userPrincipalName"))
        out.append(AdRecord(sam=sam, phone=_text(e.get(phone_attr)), name=name, email=email))
    return out


def sync_users(service, records: list[AdRecord]) -> dict:
    """Cria ou atualiza utilizadores no MFA a partir dos registos do AD."""
    created = updated = unchanged = 0
    seen: set[str] = set()
    for r in records:
        seen.add(r.sam)
        user = service.users.get(r.sam)
        if user is None:
            service.create_user(r.sam, r.sam, r.phone, name=r.name, email=r.email)
            created += 1
            continue
        changed = (
            user.username != r.sam
            or (r.phone and user.phone != r.phone)
            or (r.name and user.name != r.name)
            or (r.email and user.email != r.email)
        )
        if changed:
            service.update_user(
                r.sam, username=r.sam,
                phone=r.phone or None, name=r.name or None, email=r.email or None,
            )
            updated += 1
        else:
            unchanged += 1
    not_in_directory = [uid for uid in service.users if uid not in seen]
    return {
        "read_from_directory": len(records),
        "created": created,
        "updated": updated,
        "unchanged": unchanged,
        "not_in_directory": len(not_in_directory),
    }


class AdDirectory:
    def __init__(self, server_url: str, bind_dn: str, bind_password: str, base_dn: str,
                 search_filter: str = DEFAULT_FILTER, phone_attr: str = "mobile",
                 ca_file: str | None = None, timeout: float = 10.0):
        if not bind_password:
            # bind sem palavra-passe seria anónimo: recusar
            raise DirectoryError("AD_BIND_PASSWORD obrigatória")
        self.server_url = server_url
        self.bind_dn = bind_dn
        self.bind_password = bind_password
        self.base_dn = base_dn
        self.search_filter = search_filter
        self.phone_attr = phone_attr
        self.ca_file = ca_file
        self.timeout = timeout

    def _connect(self) -> Connection:
        tls = Tls(validate=ssl.CERT_REQUIRED, ca_certs_file=self.ca_file)
        server = Server(self.server_url, get_info=NONE, connect_timeout=self.timeout, tls=tls)
        return Connection(server, user=self.bind_dn, password=self.bind_password,
                          auto_bind=True, receive_timeout=self.timeout)

    def test(self) -> None:
        """Só testa a ligação e a autenticação da conta de serviço."""
        try:
            conn = self._connect()
        except Exception as exc:
            raise DirectoryError(f"Falha ao ligar ao AD: {exc}") from exc
        try:
            conn.unbind()
        except Exception:
            pass

    def fetch(self) -> list[AdRecord]:
        try:
            conn = self._connect()
        except Exception as exc:
            raise DirectoryError(f"Falha ao ligar ao AD: {exc}") from exc
        try:
            entries = []
            for item in conn.extend.standard.paged_search(
                    self.base_dn, self.search_filter,
                    attributes=["sAMAccountName", self.phone_attr, "displayName",
                                "givenName", "sn", "mail", "userPrincipalName"],
                    paged_size=200, generator=True):
                if item.get("type") != "searchResEntry":
                    continue
                attrs = item.get("attributes", {})
                entries.append({k: _first(v) for k, v in attrs.items()})
        except Exception as exc:
            raise DirectoryError(f"Falha na pesquisa do AD: {exc}") from exc
        finally:
            try:
                conn.unbind()
            except Exception:
                pass
        return records_from_entries(entries, self.phone_attr)


def directory_status_from_env() -> dict:
    """Configuração do AD para mostrar na consola. Nunca inclui a palavra-passe."""
    ca = os.getenv("LDAP_CA_FILE") or None
    return {
        "server_url": os.getenv("LDAP_URL"),
        "base_dn": os.getenv("AD_BASE_DN"),
        "bind_dn": os.getenv("AD_BIND_DN"),
        "phone_attr": os.getenv("AD_PHONE_ATTR", "mobile"),
        "ca_file": ca,
        "ca_file_exists": bool(ca and os.path.isfile(ca)),
        "bind_password_set": bool(os.getenv("AD_BIND_PASSWORD")),
        "configured": bool(os.getenv("LDAP_URL") and os.getenv("AD_BIND_DN")
                           and os.getenv("AD_BASE_DN") and os.getenv("AD_BIND_PASSWORD")),
    }


def directory_from_env() -> AdDirectory:
    url = os.getenv("LDAP_URL")
    bind_dn = os.getenv("AD_BIND_DN")
    base_dn = os.getenv("AD_BASE_DN")
    if not (url and bind_dn and base_dn):
        raise DirectoryError("AD não configurado (LDAP_URL, AD_BIND_DN, AD_BASE_DN)")
    extra = os.getenv("AD_USER_FILTER")
    search_filter = f"(&{DEFAULT_FILTER}{extra})" if extra else DEFAULT_FILTER
    return AdDirectory(
        server_url=url,
        bind_dn=bind_dn,
        bind_password=os.getenv("AD_BIND_PASSWORD", ""),
        base_dn=base_dn,
        search_filter=search_filter,
        phone_attr=os.getenv("AD_PHONE_ATTR", "mobile"),
        ca_file=os.getenv("LDAP_CA_FILE") or None,
    )
