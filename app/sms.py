"""Camada de envio de SMS através de um gateway configurável.

Provedores:
- "console": imprime o código no log (desenvolvimento/testes).
- "http":    POST JSON genérico para um gateway SMS (ex.: GetaWay / operador local).
             Configurado por variáveis de ambiente:
               SMS_GATEWAY_URL      URL do endpoint de envio
               SMS_GATEWAY_TOKEN    token/API key (enviado em Authorization: Bearer)
               SMS_SENDER_ID        identificador do remetente (opcional)
               SMS_TIMEOUT          timeout em segundos (default 10)
             Payload enviado: {"to": "+244...", "message": "...", "sender": "..."}
"""

from __future__ import annotations

import logging
import os
from abc import ABC, abstractmethod

import httpx

log = logging.getLogger("mfa.sms")


class SmsError(RuntimeError):
    """Falha ao enviar SMS."""


class SmsGateway(ABC):
    @abstractmethod
    def send(self, to: str, message: str) -> None:
        """Envia uma mensagem. Lança SmsError em caso de falha."""


class ConsoleSmsGateway(SmsGateway):
    def send(self, to: str, message: str) -> None:
        log.warning("[SMS-CONSOLE] para=%s msg=%s", to, message)


class HttpSmsGateway(SmsGateway):
    def __init__(self, url: str, token: str | None = None,
                 sender_id: str | None = None, timeout: float = 10.0,
                 client: httpx.Client | None = None):
        self.url = url
        self.token = token
        self.sender_id = sender_id
        self._client = client or httpx.Client(timeout=timeout)

    def send(self, to: str, message: str) -> None:
        headers = {"Content-Type": "application/json"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        payload = {"to": to, "message": message}
        if self.sender_id:
            payload["sender"] = self.sender_id
        try:
            resp = self._client.post(self.url, json=payload, headers=headers)
        except httpx.HTTPError as exc:
            raise SmsError(f"Falha de ligação ao gateway SMS: {exc}") from exc
        if resp.status_code >= 300:
            raise SmsError(f"Gateway SMS respondeu {resp.status_code}: {resp.text[:200]}")


PLACEHOLDERS = ("{to}", "{message}", "{sender}")


def _fill(node, values: dict):
    """Substitui os marcadores dentro de strings de um JSON já interpretado.
    Os valores são inseridos como texto, por isso não podem partir a estrutura JSON."""
    if isinstance(node, dict):
        return {k: _fill(v, values) for k, v in node.items()}
    if isinstance(node, list):
        return [_fill(v, values) for v in node]
    if isinstance(node, str):
        for key, val in values.items():
            node = node.replace("{" + key + "}", val)
        return node
    return node


class TemplatedHttpSmsGateway(SmsGateway):
    """Gateway HTTP configurável pela consola.

    config = {
      "url": "https://...",
      "auth_header": "Authorization",           # nome do cabeçalho (opcional)
      "auth_value": "Bearer {token}",            # valor; {token} é substituído pelo token
      "token": "...",
      "sender": "UCALL",
      "payload": {"to": "{to}", "message": "{message}", "sender": "{sender}"}
    }
    """

    def __init__(self, config: dict, client: httpx.Client | None = None):
        self.config = config
        self._client = client or httpx.Client(timeout=10.0)

    @staticmethod
    def _substitute(text: str, values: dict[str, str]) -> str:
        # aceita ##phone## (estilo miniOrange) e {to} (estilo do modelo JSON)
        for key, val in values.items():
            text = text.replace(f"##{key}##", val).replace("{" + key + "}", val)
        return text

    def send(self, to: str, message: str) -> None:
        cfg = self.config
        token = cfg.get("token") or ""
        values = {"to": to, "phone": to, "message": message,
                  "sender": cfg.get("sender") or "", "token": token}
        headers = {}
        if cfg.get("auth_header"):
            headers[cfg["auth_header"]] = (cfg.get("auth_value") or "{token}").replace("{token}", token)

        method = (cfg.get("method") or "POST_JSON").upper()
        params = cfg.get("params") or []
        try:
            if params:
                # lista chave/valor, como no painel do provedor
                data = {p["key"]: self._substitute(str(p.get("value", "")), values)
                        for p in params if p.get("key")}
                if method == "GET":
                    resp = self._client.get(cfg["url"], params=data, headers=headers)
                elif method == "POST_FORM":
                    resp = self._client.post(cfg["url"], data=data, headers=headers)
                else:
                    resp = self._client.post(cfg["url"], json=data, headers=headers)
            else:
                payload = _fill(cfg.get("payload") or {"to": "{to}", "message": "{message}"}, values)
                resp = self._client.post(cfg["url"], json=payload, headers=headers)
        except httpx.HTTPError as exc:
            raise SmsError(f"Falha de ligação ao gateway SMS: {exc}") from exc
        self.last_response = f"{resp.status_code} {resp.text[:300]}"
        if resp.status_code >= 300:
            raise SmsError(f"Gateway SMS respondeu {resp.status_code}: {resp.text[:200]}")
        # alguns gateways devolvem 200 com "Exito": false (ex.: saldo insuficiente)
        try:
            body = resp.json()
        except ValueError:
            body = None
        if isinstance(body, dict) and body.get("Exito") is False:
            raise SmsError(f"Gateway SMS recusou o envio: {body.get('Message') or 'sem detalhe'}")


def gateway_from_config(config: dict | None) -> SmsGateway | None:
    """Devolve o gateway configurado na consola, ou None se não houver configuração."""
    if not config or not config.get("url"):
        return None
    return TemplatedHttpSmsGateway(config)


def gateway_from_env() -> SmsGateway:
    provider = os.getenv("SMS_PROVIDER", "console").lower()
    if provider == "http":
        url = os.getenv("SMS_GATEWAY_URL")
        if not url:
            raise SmsError("SMS_PROVIDER=http requer SMS_GATEWAY_URL")
        return HttpSmsGateway(
            url=url,
            token=os.getenv("SMS_GATEWAY_TOKEN"),
            sender_id=os.getenv("SMS_SENDER_ID"),
            timeout=float(os.getenv("SMS_TIMEOUT", "10")),
        )
    return ConsoleSmsGateway()
