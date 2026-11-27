"""Servidor RADIUS (RFC 2865/2866/3579) para MFA de VPNs, firewalls e routers.

Fluxo em duas etapas (Access-Challenge), como o FortiGate espera:

  Etapa 1 — Access-Request SEM atributo State
    User-Password = palavra-passe AD
    -> palavra-passe válida (LDAPS) e utilizador com 2FA: Access-Challenge
       com um State e uma Reply-Message ("Introduza o código ...").
       Se for SMS, o código é enviado nesta etapa.
    -> palavra-passe errada, ou sem 2FA configurado: Access-Reject.

  Etapa 2 — Access-Request COM o State devolvido
    User-Password = código (TOTP, SMS ou recuperação)
    -> código válido: Access-Accept; caso contrário Access-Reject.
    O State é de uso único, expira em CHALLENGE_TTL segundos e fica preso
    ao utilizador e ao NAS que iniciaram o desafio.

Configuração (variáveis de ambiente):
  RADIUS_CLIENTS  lista "ip=segredo,ip2=segredo2"
  RADIUS_HOST     default 0.0.0.0
  RADIUS_PORT     default 1812
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import os
import secrets
import socketserver
import struct
import threading
import time

from .mfa import MfaError

log = logging.getLogger("mfa.radius")

CHALLENGE_TTL = 120  # segundos para responder ao desafio

ACCESS_REQUEST = 1
ACCESS_ACCEPT = 2
ACCESS_REJECT = 3
ACCESS_CHALLENGE = 11

ATTR_USER_NAME = 1
ATTR_USER_PASSWORD = 2
ATTR_REPLY_MESSAGE = 18
ATTR_STATE = 24
ATTR_MESSAGE_AUTHENTICATOR = 80


# ---------- parsing / construção ----------
def parse_packet(data: bytes):
    """Devolve (code, id, authenticator, [(type, value_bytes), ...])."""
    if len(data) < 20:
        raise ValueError("pacote demasiado curto")
    code, pid, length = struct.unpack("!BBH", data[:4])
    if length != len(data) or length < 20 or length > 4096:
        raise ValueError("comprimento inválido")
    authenticator = data[4:20]
    attrs, i = [], 20
    while i < length:
        if i + 2 > length:
            raise ValueError("atributo truncado")
        atype, alen = data[i], data[i + 1]
        if alen < 2 or i + alen > length:
            raise ValueError("atributo inválido")
        attrs.append((atype, data[i + 2:i + alen]))
        i += alen
    return code, pid, authenticator, attrs


def encode_attrs(attrs) -> bytes:
    return b"".join(bytes([t, len(v) + 2]) + v for t, v in attrs)


def build_packet(code: int, pid: int, authenticator: bytes, attrs) -> bytes:
    body = encode_attrs(attrs)
    length = 20 + len(body)
    return struct.pack("!BBH", code, pid, length) + authenticator + body


def decrypt_password(enc: bytes, secret: bytes, request_auth: bytes) -> bytes:
    """RFC 2865 §5.2: desencriptar User-Password."""
    out, prev = b"", request_auth
    for i in range(0, len(enc), 16):
        block = enc[i:i + 16]
        key = hashlib.md5(secret + prev).digest()
        out += bytes(a ^ b for a, b in zip(block, key))
        prev = block
    return out.rstrip(b"\x00")


def encrypt_password(password: bytes, secret: bytes, request_auth: bytes) -> bytes:
    """Inverso de decrypt_password (usado em testes e clientes de teste)."""
    padded = password + b"\x00" * (-len(password) % 16)
    out, prev = b"", request_auth
    for i in range(0, len(padded), 16):
        key = hashlib.md5(secret + prev).digest()
        block = bytes(a ^ b for a, b in zip(padded[i:i + 16], key))
        out += block
        prev = block
    return out


def response_authenticator(code: int, pid: int, length: int, request_auth: bytes,
                           attrs_bytes: bytes, secret: bytes) -> bytes:
    """RFC 2865 §3: Response Authenticator."""
    header = struct.pack("!BBH", code, pid, length)
    return hashlib.md5(header + request_auth + attrs_bytes + secret).digest()


def _message_authenticator(raw: bytes, offset: int, secret: bytes) -> bytes:
    """HMAC-MD5 sobre o pacote com o Message-Authenticator a zeros (RFC 3579)."""
    zeroed = raw[:offset + 2] + b"\x00" * 16 + raw[offset + 18:]
    return hmac.new(secret, zeroed, hashlib.md5).digest()


def verify_message_authenticator(raw: bytes, secret: bytes, value: bytes) -> bool:
    i = 20
    # percorre os atributos com limites defensivos (alen>=2, dentro do pacote)
    # para nunca rebentar nem entrar em ciclo, mesmo num pacote malformado
    while i + 2 <= len(raw):
        atype, alen = raw[i], raw[i + 1]
        if alen < 2 or i + alen > len(raw):
            break
        if atype == ATTR_MESSAGE_AUTHENTICATOR:
            expected = _message_authenticator(raw, i, secret)
            return hmac.compare_digest(expected, value)
        i += alen
    return False


# ---------- desafios pendentes (etapa 1 -> etapa 2) ----------
class ChallengeStore:
    """Guarda os States emitidos. Uso único, com validade limitada."""

    def __init__(self, clock=time.time, ttl: int = CHALLENGE_TTL):
        self._items: dict[str, tuple[str, str, str, float]] = {}
        self._lock = threading.Lock()
        self._clock = clock
        self._ttl = ttl

    def create(self, username: str, nas_ip: str, user_id: str) -> bytes:
        state = secrets.token_hex(16)
        now = self._clock()
        with self._lock:
            # limpar desafios expirados para não crescer sem limite
            self._items = {k: v for k, v in self._items.items() if v[3] > now}
            self._items[state] = (username, nas_ip, user_id, now + self._ttl)
        return state.encode()

    def consume(self, state: bytes, username: str, nas_ip: str) -> str | None:
        """Devolve o user_id se o State for válido. Consome-o sempre."""
        key = state.decode("ascii", "replace")
        with self._lock:
            item = self._items.pop(key, None)
        if item is None:
            return None
        uname, ip, user_id, expires = item
        if self._clock() > expires or uname != username or ip != nas_ip:
            return None
        return user_id


DEFAULT_CHALLENGES = ChallengeStore()


# ---------- resposta ----------
def _reply(code: int, pid: int, req_auth: bytes, secret: bytes, attrs=(),
           with_message_authenticator: bool = False) -> bytes:
    attrs = list(attrs)
    if with_message_authenticator:
        # RFC 3579: o Message-Authenticator de uma resposta é calculado com o
        # Request Authenticator no cabeçalho e o campo a zeros.
        attrs.append((ATTR_MESSAGE_AUTHENTICATOR, b"\x00" * 16))
        raw = build_packet(code, pid, req_auth, attrs)
        offset = len(raw) - 18
        attrs[-1] = (ATTR_MESSAGE_AUTHENTICATOR, _message_authenticator(raw, offset, secret))
    attrs_bytes = encode_attrs(attrs)
    length = 20 + len(attrs_bytes)
    auth = response_authenticator(code, pid, length, req_auth, attrs_bytes, secret)
    return struct.pack("!BBH", code, pid, length) + auth + attrs_bytes


# ---------- lógica de pedido ----------
def parse_clients(spec: str | None) -> dict[str, bytes]:
    clients: dict[str, bytes] = {}
    for item in (spec or "").split(","):
        item = item.strip()
        if not item:
            continue
        ip, _, secret = item.partition("=")
        if not ip or not secret:
            raise ValueError(f"entrada RADIUS_CLIENTS inválida: {item!r}")
        clients[ip.strip()] = secret.strip().encode()
    return clients


def handle_request(data: bytes, src_ip: str, clients: dict[str, bytes], service,
                   challenges: ChallengeStore | None = None) -> bytes | None:
    """Processa um Access-Request. Devolve a resposta ou None (descartar)."""
    challenges = challenges or DEFAULT_CHALLENGES
    try:
        code, pid, req_auth, attrs = parse_packet(data)
    except ValueError as exc:
        log.warning("pacote inválido de %s: %s", src_ip, exc)
        return None
    if code != ACCESS_REQUEST:
        return None

    service.reload()  # equipamentos e políticas alterados na consola
    secret = clients.get(src_ip) or service.nas_secrets().get(src_ip)
    if secret is None:
        log.warning("NAS desconhecido: %s", src_ip)
        # o FortiGate pode indicar o IP público do cliente em Calling-Station-Id
        calling = next((v.decode("utf-8", "replace") for t, v in attrs if t == 31), None)
        user = next((v.decode("utf-8", "replace") for t, v in attrs if t == ATTR_USER_NAME), None)
        detail = "equipamento não registado na consola (IP de origem desconhecido)"
        if calling:
            detail += f"; cliente (Calling-Station-Id): {calling}"
        service.log_event("radius", "fail", user, src_ip, detail)
        return None

    attr = {}
    for t, v in attrs:
        attr.setdefault(t, v)

    has_ma = ATTR_MESSAGE_AUTHENTICATOR in attr
    # Mitigação CVE-2024-3596 (BlastRADIUS): opcionalmente exigir o
    # Message-Authenticator (HMAC) em TODOS os Access-Request, fechando o
    # ataque de forja via colisão do Response Authenticator (MD5). Desligado
    # por omissão para compatibilidade; o FortiGate suporta-o. Ligar com
    # RADIUS_REQUIRE_MESSAGE_AUTHENTICATOR=1 no ambiente do servidor.
    if os.getenv("RADIUS_REQUIRE_MESSAGE_AUTHENTICATOR") == "1" and not has_ma:
        uname = attr.get(ATTR_USER_NAME, b"").decode("utf-8", "replace").strip() or None
        log.warning("Access-Request sem Message-Authenticator recusado de %s", src_ip)
        service.log_event("radius", "fail", uname, src_ip,
                          "Message-Authenticator em falta (exigido por política)")
        return None
    if has_ma and not verify_message_authenticator(data, secret, attr[ATTR_MESSAGE_AUTHENTICATOR]):
        log.warning("Message-Authenticator inválido de %s", src_ip)
        return None

    def reject():
        return _reply(ACCESS_REJECT, pid, req_auth, secret, with_message_authenticator=has_ma)

    username = attr.get(ATTR_USER_NAME, b"").decode("utf-8", "replace").strip()
    enc_pwd = attr.get(ATTR_USER_PASSWORD)
    if not username or not enc_pwd or len(enc_pwd) % 16:
        return reject()
    password = decrypt_password(enc_pwd, secret, req_auth).decode("utf-8", "replace").strip()

    state = attr.get(ATTR_STATE)
    try:
        mode = service.nas.get(src_ip, {}).get("mode", "challenge")
        if mode == "single":
            return _single_step(pid, req_auth, secret, src_ip, username, password,
                                service, has_ma)
        if state is None:
            return _primary_step(pid, req_auth, secret, src_ip, username, password,
                                 service, challenges, has_ma)
        return _second_step(pid, req_auth, secret, src_ip, username, password, state,
                            service, challenges, has_ma)
    except Exception:  # não deixar um erro interno vazar detalhes ao NAS
        log.exception("erro no pedido RADIUS de %s", username)
        return reject()


def _primary_step(pid, req_auth, secret, src_ip, username, password, service,
                  challenges, has_ma):
    def reject():
        return _reply(ACCESS_REJECT, pid, req_auth, secret, with_message_authenticator=has_ma)

    # bloqueado: não validar nada no AD (evita bloquear a conta no próprio AD)
    if service.login_locked(username):
        log.info("Access-Reject (bloqueado) user=%s nas=%s", username, src_ip)
        service.log_event("radius", "locked", username, src_ip, "conta bloqueada por tentativas")
        return reject()

    user = service.find_by_username(username)
    if user is None or not password or not service.verify_primary(username, password):
        service.login_failed(username)
        log.info("Access-Reject (palavra-passe) user=%s nas=%s", username, src_ip)
        service.log_event("radius", "fail", username, src_ip,
                          "palavra-passe AD incorreta ou utilizador inexistente")
        return reject()

    use_sms = bool(user.phone) and service.policy_allows("allow_sms")
    use_sq = bool(user.security_questions) and service.policy_allows("allow_security_questions")

    if user.totp_enabled:
        prompt = "Introduza o código da aplicação de autenticação"
    elif use_sms:
        masked = "*" * max(len(user.phone) - 2, 0) + user.phone[-2:]
        prompt = f"O código SMS foi enviado para {masked}. Introduza o código recebido"
        try:
            service.sms_send(user.id)
        except MfaError:
            pass  # pedido recente: o código anterior continua válido
    elif use_sq:
        # método mais fraco: só usado se não houver TOTP nem SMS permitido
        prompt = "Pergunta de segurança: " + service.pick_security_question(user.id)
    else:
        log.info("Access-Reject (sem 2FA) user=%s nas=%s", username, src_ip)
        service.log_event("radius", "fail", username, src_ip,
                          "utilizador sem TOTP, telemóvel ou perguntas configurados (ou métodos desativados)")
        return reject()

    state = challenges.create(username, src_ip, user.id)
    log.info("Access-Challenge user=%s nas=%s", username, src_ip)
    service.log_event("radius", "challenge", username, src_ip, prompt)
    return _reply(
        ACCESS_CHALLENGE, pid, req_auth, secret,
        attrs=[(ATTR_STATE, state), (ATTR_REPLY_MESSAGE, prompt.encode())],
        with_message_authenticator=has_ma,
    )


def _single_step(pid, req_auth, secret, src_ip, username, password, service, has_ma):
    """Modo de uma etapa (IPsec): palavra-passe AD + código no mesmo campo."""
    if service.login_locked(username):
        log.info("Access-Reject (bloqueado) user=%s nas=%s", username, src_ip)
        service.log_event("radius", "locked", username, src_ip, "conta bloqueada por tentativas")
        return _reply(ACCESS_REJECT, pid, req_auth, secret, with_message_authenticator=has_ma)
    accepted = service.verify_login_single(username, password)
    if accepted:
        service.login_succeeded(username)
    else:
        service.login_failed(username)
    log.info("Access-%s (uma etapa) user=%s nas=%s",
             "Accept" if accepted else "Reject", username, src_ip)
    service.log_event("radius", "ok" if accepted else "fail", username, src_ip,
                      "palavra-passe e código corretos (uma etapa)" if accepted
                      else "palavra-passe ou código incorreto (uma etapa)")
    return _reply(ACCESS_ACCEPT if accepted else ACCESS_REJECT, pid, req_auth, secret,
                  with_message_authenticator=has_ma)


def _second_step(pid, req_auth, secret, src_ip, username, password, state, service,
                 challenges, has_ma):
    if service.login_locked(username):
        log.info("Access-Reject (bloqueado) user=%s nas=%s", username, src_ip)
        service.log_event("radius", "locked", username, src_ip, "conta bloqueada por tentativas")
        return _reply(ACCESS_REJECT, pid, req_auth, secret, with_message_authenticator=has_ma)

    user_id = challenges.consume(state, username, src_ip)
    accepted = False
    if user_id is not None and password:
        if service.get_user(user_id).sq_pending is not None:
            accepted = service.verify_security_answer(user_id, password)
        else:
            accepted = service.verify_second_factor(user_id, password)
    if accepted:
        service.login_succeeded(username)
    else:
        service.login_failed(username)
    log.info("Access-%s (2.º fator) user=%s nas=%s",
             "Accept" if accepted else "Reject", username, src_ip)
    if user_id is None:
        detail = "estado do desafio inválido ou expirado (responder em até 120 s)"
    elif accepted:
        detail = "código/resposta correto"
    else:
        detail = "código ou resposta incorreto"
    service.log_event("radius", "ok" if accepted else "fail", username, src_ip, detail)
    return _reply(ACCESS_ACCEPT if accepted else ACCESS_REJECT, pid, req_auth, secret,
                  with_message_authenticator=has_ma)


# ---------- servidor UDP ----------
def make_server(host: str, port: int, clients: dict[str, bytes], service,
                challenges: ChallengeStore | None = None):
    store = challenges or DEFAULT_CHALLENGES

    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            data, sock = self.request
            resp = handle_request(data, self.client_address[0], clients, service, store)
            if resp:
                sock.sendto(resp, self.client_address)

    return socketserver.ThreadingUDPServer((host, port), Handler)


def main() -> None:
    from .main import get_service  # importa o serviço configurado
    logging.basicConfig(level=logging.INFO)
    clients = parse_clients(os.getenv("RADIUS_CLIENTS"))
    if not clients:
        raise SystemExit("Defina RADIUS_CLIENTS (ex.: 10.0.0.1=segredo)")
    host = os.getenv("RADIUS_HOST", "0.0.0.0")
    port = int(os.getenv("RADIUS_PORT", "1812"))
    log.info("RADIUS a escutar em %s:%s para %d NAS", host, port, len(clients))
    make_server(host, port, clients, get_service()).serve_forever()


if __name__ == "__main__":
    main()
