"""Validação da palavra-passe primária (AD/LDAP) antes do segundo fator.

Configuração (variáveis de ambiente):
  LDAP_URL                ex.: ldaps://dc01.ucall.local  (ou ldap://...)
  LDAP_USER_DN_TEMPLATE   ex.: {username}@ucall.local (UPN do AD)
                          ou   uid={username},ou=people,dc=ucall,dc=local
  LDAP_TIMEOUT            segundos (default 5)

Sem LDAP_URL configurado, usa-se DenyAllAuthenticator: ninguém passa a
palavra-passe primária (default seguro).
"""

from __future__ import annotations

import logging
import os
import re
import ssl
from abc import ABC, abstractmethod
from typing import Callable

from ldap3 import NONE, Connection, Server, Tls
from ldap3.core.exceptions import LDAPException

log = logging.getLogger("mfa.primary")

# só caracteres seguros para entrar num DN/UPN (evita injeção no template)
_USERNAME_RE = re.compile(r"^[A-Za-z0-9._@-]{1,128}$")


class PrimaryAuthenticator(ABC):
    @abstractmethod
    def verify(self, username: str, password: str) -> bool:
        """True só se a palavra-passe primária estiver correta."""


class DenyAllAuthenticator(PrimaryAuthenticator):
    def verify(self, username: str, password: str) -> bool:
        return False


class LdapAuthenticator(PrimaryAuthenticator):
    def __init__(self, server_url: str, user_dn_template: str, timeout: float = 5.0,
                 connection_factory: Callable[[str, str], Connection] | None = None,
                 ca_file: str | None = None):
        self.server_url = server_url
        self.user_dn_template = user_dn_template
        self.timeout = timeout
        self.ca_file = ca_file
        self._factory = connection_factory or self._default_factory

    def _default_factory(self, dn: str, password: str) -> Connection:
        # validar sempre o certificado do servidor: sem isto, alguém no meio da
        # ligação poderia ler as palavras-passe enviadas no bind
        tls = Tls(validate=ssl.CERT_REQUIRED, ca_certs_file=self.ca_file)
        # ldap3 exige timeouts inteiros (float dá struct.error na ligação TLS)
        timeout = max(1, int(self.timeout))
        server = Server(self.server_url, get_info=NONE, connect_timeout=timeout, tls=tls)
        return Connection(server, user=dn, password=password, auto_bind=False,
                          receive_timeout=timeout)

    def verify(self, username: str, password: str) -> bool:
        # palavra-passe vazia causaria bind anónimo/não autenticado: recusar sempre
        if not password or not _USERNAME_RE.match(username):
            return False
        dn = self.user_dn_template.format(username=username)
        conn = self._factory(dn, password)
        try:
            return bool(conn.bind())
        except LDAPException as exc:
            log.info("bind LDAP falhou para %s: %s", username, exc)
            return False
        finally:
            try:
                conn.unbind()
            except LDAPException:
                pass


def primary_from_env() -> PrimaryAuthenticator:
    url = os.getenv("LDAP_URL")
    template = os.getenv("LDAP_USER_DN_TEMPLATE")
    if not url or not template:
        log.warning("LDAP não configurado: a palavra-passe primária será sempre recusada")
        return DenyAllAuthenticator()
    return LdapAuthenticator(url, template, timeout=float(os.getenv("LDAP_TIMEOUT", "5")),
                             ca_file=os.getenv("LDAP_CA_FILE") or None)
