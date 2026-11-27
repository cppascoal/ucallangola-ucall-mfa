"""Lógica de MFA: TOTP, OTP por SMS, códigos de recuperação e palavra-passe primária.

Os utilizadores são mantidos em memória e, se for dado um store, gravados em
disco a cada alteração. Segredos TOTP ficam em claro (são necessários para
validar); códigos de recuperação e OTP SMS ficam só como hash SHA-256.
"""

from __future__ import annotations

import csv
import hashlib
from datetime import datetime, timezone
import hmac
import io
import ipaddress
import re
import secrets
import time
from dataclasses import asdict, dataclass, field

import pyotp

from .primary import DenyAllAuthenticator, PrimaryAuthenticator
from .ratelimit import Limiter
from .sms import SmsGateway

SMS_TTL_SECONDS = 300        # validade do código SMS
SMS_MAX_ATTEMPTS = 5         # tentativas antes de invalidar o código
SMS_RESEND_COOLDOWN = 30     # segundos entre envios
RECOVERY_CODE_COUNT = 10
ISSUER = "UCALL MFA"


def _hash(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


@dataclass
class SmsChallenge:
    code_hash: str
    expires_at: float
    attempts: int = 0


@dataclass
class User:
    id: str
    username: str
    phone: str | None = None
    name: str | None = None
    email: str | None = None
    totp_secret: str | None = None
    totp_enabled: bool = False
    recovery_hashes: set[str] = field(default_factory=set)
    sms_challenge: SmsChallenge | None = None
    last_sms_sent_at: float = 0.0
    # perguntas de segurança: [{"question": str, "salt": str, "hash": str}]
    security_questions: list = field(default_factory=list)
    sq_pending: int | None = None  # índice da pergunta pedida no desafio em curso

    def to_dict(self) -> dict:
        d = asdict(self)
        d["recovery_hashes"] = sorted(self.recovery_hashes)
        return d

    @classmethod
    def from_dict(cls, d: dict) -> "User":
        d = dict(d)
        d["recovery_hashes"] = set(d.get("recovery_hashes", []))
        ch = d.get("sms_challenge")
        d["sms_challenge"] = SmsChallenge(**ch) if ch else None
        return cls(**d)


class MfaError(Exception):
    """Erro de regra de negócio (código inválido, limite excedido, etc.)."""


class NotFound(MfaError):
    """Recurso inexistente (mapeado para 404 na API)."""


class UserNotFound(NotFound):
    """Utilizador inexistente."""


class GroupNotFound(NotFound):
    """Grupo inexistente."""


@dataclass
class Group:
    id: str
    name: str
    description: str = ""
    members: set[str] = field(default_factory=set)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["members"] = sorted(self.members)
        return d

    @classmethod
    def from_dict(cls, d: dict) -> "Group":
        d = dict(d)
        d["members"] = set(d.get("members", []))
        return cls(**d)


CSV_FORMULA_PREFIXES = ("=", "+", "-", "@")

# modos de um equipamento RADIUS:
#   challenge = pede o código num passo seguinte (SSL VPN do FortiGate)
#   single    = palavra-passe e código no mesmo pedido (IPsec)
NAS_MODES = ("challenge", "single")

# métodos de segundo fator que o administrador pode desativar (TOTP é sempre permitido)
DEFAULT_POLICIES = {"allow_sms": True, "allow_security_questions": True}

# Um código de recuperação é token_hex(8) em maiúsculas = 16 hex (ver
# _regenerate_recovery). Usado no modo single/IPsec para separar palavra-passe
# do código colado. Case-insensitive porque recovery_verify normaliza em upper.
_RECOVERY_TAIL_RE = re.compile(r"(?i)^[0-9a-f]{16}$")


def _csv_safe(value) -> str:
    """Evita injeção de fórmulas ao abrir o CSV no Excel."""
    s = "" if value is None else str(value)
    return "'" + s if s.startswith(CSV_FORMULA_PREFIXES) else s


class MfaService:
    def __init__(self, gateway: SmsGateway, clock=time.time,
                 primary: PrimaryAuthenticator | None = None, store=None):
        self.gateway = gateway
        self._default_gateway = gateway  # gateway do ambiente (SMS_PROVIDER)
        self._sms_config_seen: dict | None = None
        self.clock = clock
        self.primary = primary or DenyAllAuthenticator()
        self.store = store
        # por utilizador: 5 falhas em 15 min bloqueiam 15 min
        self.user_limiter = Limiter(max_failures=5, window=900, lockout=900, clock=clock)
        # por IP (só na web): 20 falhas em 15 min bloqueiam 15 min
        self.ip_limiter = Limiter(max_failures=20, window=900, lockout=900, clock=clock)
        self.users: dict[str, User] = {}
        self.groups: dict[str, Group] = {}
        self.nas: dict[str, dict] = {}
        self.policies: dict[str, bool] = dict(DEFAULT_POLICIES)
        self.reload()

    # ---------- aplicações (equipamentos RADIUS) ----------
    def add_nas(self, name: str, ip: str, secret: str, mode: str = "challenge") -> dict:
        name = (name or "").strip()
        if not name:
            raise MfaError("Nome obrigatório")
        if mode not in NAS_MODES:
            raise MfaError("Modo inválido (challenge ou single)")
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            raise MfaError("IP inválido") from None
        if len(secret or "") < 12:
            raise MfaError("O segredo tem de ter pelo menos 12 caracteres")
        data = {"ip": ip, "name": name, "secret": secret, "mode": mode}
        self.nas[ip] = data
        if self.store is not None:
            self.store.save_nas(ip, data)
        return data

    def delete_nas(self, ip: str) -> None:
        if ip not in self.nas:
            raise NotFound("Aplicação não encontrada")
        del self.nas[ip]
        if self.store is not None:
            self.store.delete_nas(ip)

    def nas_secrets(self) -> dict[str, bytes]:
        return {ip: d["secret"].encode() for ip, d in self.nas.items()}

    # ---------- políticas ----------
    def update_policies(self, **changes) -> dict[str, bool]:
        for key, value in changes.items():
            if key not in DEFAULT_POLICIES:
                raise MfaError(f"Política desconhecida: {key}")
            if value is None:
                continue
            self.policies[key] = bool(value)
            if self.store is not None:
                self.store.save_setting(key, self.policies[key])
        return dict(self.policies)

    def policy_allows(self, key: str) -> bool:
        return bool(self.policies.get(key, DEFAULT_POLICIES[key]))

    # ---------- registo de eventos (relatórios de autenticação) ----------
    def log_event(self, kind: str, result: str, username: str | None = None,
                  source: str | None = None, detail: str | None = None) -> None:
        """Regista uma tentativa. Nunca deve impedir a autenticação: erros são ignorados."""
        if self.store is None:
            return
        row = {"ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
               "kind": kind, "result": result, "username": username,
               "source": source, "detail": detail}
        try:
            self.store.add_event(row)
        except Exception:
            pass

    def events(self, limit: int = 100, result: str | None = None,
               kind: str | None = None, since: str | None = None) -> list[dict]:
        if self.store is None:
            return []
        return self.store.load_events(limit=limit, result=result, kind=kind, since=since)

    # ---------- limite de tentativas ----------
    def login_locked(self, username: str, source: str | None = None) -> bool:
        """True se o utilizador (ou o IP de origem, na web) estiver bloqueado."""
        if self.user_limiter.is_blocked(f"u:{username.lower()}"):
            return True
        return source is not None and self.ip_limiter.is_blocked(f"ip:{source}")

    def login_failed(self, username: str, source: str | None = None) -> None:
        self.user_limiter.record_failure(f"u:{username.lower()}")
        if source is not None:
            self.ip_limiter.record_failure(f"ip:{source}")

    def login_succeeded(self, username: str) -> None:
        self.user_limiter.reset(f"u:{username.lower()}")

    def reload(self) -> None:
        """Recarrega utilizadores e grupos da base de dados.

        Necessário porque a consola (API) e o servidor RADIUS são processos
        separados que partilham o mesmo ficheiro SQLite."""
        if self.store is None:
            return
        self.users = {}
        for d in self.store.load_all():
            u = User.from_dict(d)
            self.users[u.id] = u
        self.groups = {}
        for d in self.store.load_groups():
            g = Group.from_dict(d)
            self.groups[g.id] = g
        self.nas = {d["ip"]: d for d in self.store.load_nas()}
        settings = self.store.load_settings()
        self.policies = {**DEFAULT_POLICIES, **{k: v for k, v in settings.items() if k in DEFAULT_POLICIES}}
        self._apply_sms_config(settings.get("sms_provider"))

    def _apply_sms_config(self, config: dict | None) -> None:
        # só recria o gateway quando a configuração mudou
        if config == self._sms_config_seen:
            return
        self._sms_config_seen = config
        from .sms import gateway_from_config  # import local: evita ciclo
        custom = gateway_from_config(config)
        self.gateway = custom if custom is not None else self._default_gateway

    def sms_config_view(self) -> dict:
        cfg = (self.store.load_settings().get("sms_provider") if self.store else None) or {}
        return {
            "url": cfg.get("url"),
            "auth_header": cfg.get("auth_header"),
            "auth_value": cfg.get("auth_value"),
            "sender": cfg.get("sender"),
            "payload": cfg.get("payload"),
            "method": cfg.get("method") or "POST_JSON",
            "params": cfg.get("params") or [],
            "token_set": bool(cfg.get("token")),
            "active": bool(cfg.get("url")),
        }

    def update_sms_config(self, url: str, token: str | None = None, sender: str | None = None,
                          auth_header: str | None = None, auth_value: str | None = None,
                          payload: dict | None = None, method: str | None = None,
                          params: list[dict] | None = None) -> dict:
        if method is not None and method.upper() not in ("POST_JSON", "POST_FORM", "GET"):
            raise MfaError("Método inválido (POST_JSON, POST_FORM ou GET)")
        # o nome do cabeçalho tem de ser um token HTTP (ex.: Authorization), não um Content-Type
        if auth_header and not re.fullmatch(r"[A-Za-z0-9-]+", auth_header.strip()):
            raise MfaError("Cabeçalho de autenticação inválido: use só o nome (ex.: Authorization), "
                           "deixe em branco se o gateway não usar cabeçalho")
        from urllib.parse import urlparse
        if url and urlparse(url).scheme != "https":
            raise MfaError("O URL do gateway tem de usar HTTPS")  # URL vazio = desativar
        if self.store is None:
            raise MfaError("Sem base de dados configurada")
        current = self.store.load_settings().get("sms_provider") or {}
        # um token em branco mantém o anterior
        config = {
            "url": url,
            "token": token if token else current.get("token", ""),
            "sender": sender or "",
            "auth_header": auth_header or None,
            "auth_value": auth_value or None,
            "payload": payload or {"to": "{to}", "message": "{message}", "sender": "{sender}"},
            "method": (method or "POST_JSON").upper(),
            "params": [{"key": p.get("key", ""), "value": p.get("value", "")}
                       for p in (params or []) if p.get("key")],
        }
        self.store.save_setting("sms_provider", config)
        self._sms_config_seen = None
        self.reload()
        return self.sms_config_view()

    def _save(self, user: User) -> None:
        if self.store is not None:
            self.store.save(user.id, user.to_dict())

    def _save_group(self, group: Group) -> None:
        if self.store is not None:
            self.store.save_group(group.id, group.to_dict())

    # ---------- grupos ----------
    def create_group(self, name: str, description: str = "") -> Group:
        if not name or not name.strip():
            raise MfaError("Nome do grupo obrigatório")
        group = Group(id=secrets.token_hex(8), name=name.strip(), description=description or "")
        self.groups[group.id] = group
        self._save_group(group)
        return group

    def get_group(self, group_id: str) -> Group:
        try:
            return self.groups[group_id]
        except KeyError:
            raise GroupNotFound("Grupo não encontrado") from None

    def list_groups(self) -> list[Group]:
        return sorted(self.groups.values(), key=lambda g: g.name.lower())

    def update_group(self, group_id: str, name: str | None = None,
                     description: str | None = None) -> Group:
        group = self.get_group(group_id)
        if name is not None:
            if not name.strip():
                raise MfaError("Nome do grupo vazio")
            group.name = name.strip()
        if description is not None:
            group.description = description
        self._save_group(group)
        return group

    def delete_group(self, group_id: str) -> None:
        self.get_group(group_id)
        del self.groups[group_id]
        if self.store is not None:
            self.store.delete_group(group_id)

    def add_member(self, group_id: str, user_id: str) -> Group:
        group = self.get_group(group_id)
        self.get_user(user_id)  # valida que o utilizador existe
        group.members.add(user_id)
        self._save_group(group)
        return group

    def remove_member(self, group_id: str, user_id: str) -> Group:
        group = self.get_group(group_id)
        group.members.discard(user_id)
        self._save_group(group)
        return group

    def groups_of(self, user_id: str) -> list[Group]:
        return [g for g in self.list_groups() if user_id in g.members]

    def group_coverage(self, group: Group) -> dict:
        members = [self.users[m] for m in group.members if m in self.users]
        with_2fa = sum(1 for u in members if u.totp_enabled)
        return {
            "member_count": len(members),
            "with_2fa": with_2fa,
            "without_2fa": len(members) - with_2fa,
            "coverage_percent": round(100 * with_2fa / len(members), 1) if members else 0.0,
        }

    # ---------- relatórios ----------
    def report_summary(self) -> dict:
        users = list(self.users.values())
        total = len(users)
        with_totp = sum(1 for u in users if u.totp_enabled)
        return {
            "users_total": total,
            "users_with_totp": with_totp,
            "users_without_2fa": total - with_totp,
            "users_sms_pending": sum(1 for u in users if u.sms_challenge is not None),
            "users_without_phone": sum(1 for u in users if not u.phone),
            "coverage_percent": round(100 * with_totp / total, 1) if total else 0.0,
            "groups": [
                {"id": g.id, "name": g.name, **self.group_coverage(g)}
                for g in self.list_groups()
            ],
        }

    def users_csv(self) -> str:
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["id", "username", "phone", "totp_enabled", "recovery_codes_left",
                    "sms_pending", "groups"])
        for u in sorted(self.users.values(), key=lambda x: x.id):
            w.writerow([
                _csv_safe(u.id), _csv_safe(u.username), _csv_safe(u.phone or ""),
                "yes" if u.totp_enabled else "no", len(u.recovery_hashes),
                "yes" if u.sms_challenge is not None else "no",
                _csv_safe("; ".join(g.name for g in self.groups_of(u.id))),
            ])
        return buf.getvalue()

    # ---------- utilizadores ----------
    def create_user(self, user_id: str, username: str, phone: str | None = None,
                    name: str | None = None, email: str | None = None) -> User:
        if user_id in self.users:
            raise MfaError("Utilizador já existe")
        user = User(id=user_id, username=username, phone=phone,
                    name=name or None, email=email or None)
        self.users[user_id] = user
        self._save(user)
        return user

    def get_user(self, user_id: str) -> User:
        try:
            return self.users[user_id]
        except KeyError:
            raise UserNotFound("Utilizador não encontrado") from None

    def list_users(self) -> list[User]:
        return sorted(self.users.values(), key=lambda u: u.id)

    def update_user(self, user_id: str, username: str | None = None,
                    phone: str | None = None, name: str | None = None,
                    email: str | None = None) -> User:
        user = self.get_user(user_id)
        if username is not None:
            if not username.strip():
                raise MfaError("Nome de utilizador vazio")
            user.username = username
        if phone is not None:
            # trocar o telemóvel invalida um código SMS pendente
            if phone != user.phone:
                user.sms_challenge = None
            user.phone = phone or None
        if name is not None:
            user.name = name or None
        if email is not None:
            user.email = email or None
        self._save(user)
        return user

    def delete_user(self, user_id: str) -> None:
        self.get_user(user_id)
        del self.users[user_id]
        if self.store is not None:
            self.store.delete(user_id)
        for g in self.groups.values():
            if user_id in g.members:
                g.members.discard(user_id)
                self._save_group(g)

    def find_by_username(self, username: str) -> User | None:
        return next((u for u in self.users.values() if u.username == username), None)

    # ---------- TOTP ----------
    def totp_enroll(self, user_id: str) -> dict:
        user = self.get_user(user_id)
        user.totp_secret = pyotp.random_base32()
        user.totp_enabled = False
        self._save(user)
        uri = pyotp.TOTP(user.totp_secret).provisioning_uri(
            name=user.username, issuer_name=ISSUER)
        return {"secret": user.totp_secret, "otpauth_uri": uri}

    def totp_confirm(self, user_id: str, code: str) -> list[str]:
        """Ativa o TOTP após o utilizador provar que configurou a app.
        Devolve os códigos de recuperação (mostrados uma única vez)."""
        user = self.get_user(user_id)
        if not user.totp_secret:
            raise MfaError("TOTP não iniciado")
        if not pyotp.TOTP(user.totp_secret).verify(code, valid_window=1):
            raise MfaError("Código TOTP inválido")
        user.totp_enabled = True
        codes = self._regenerate_recovery(user)
        self._save(user)
        return codes

    def totp_verify(self, user_id: str, code: str) -> bool:
        user = self.get_user(user_id)
        if not (user.totp_enabled and user.totp_secret):
            raise MfaError("TOTP não está ativo")
        return pyotp.TOTP(user.totp_secret).verify(code, valid_window=1)

    # ---------- códigos de recuperação ----------
    def _regenerate_recovery(self, user: User) -> list[str]:
        # o código nunca pode terminar em 6 dígitos nem ser só dígitos,
        # para não ser confundido com TOTP/SMS em verify_login
        codes = []
        while len(codes) < RECOVERY_CODE_COUNT:
            # 64 bits: com o hash sem sal, 32 bits seriam testáveis offline se a base vazasse
            c = secrets.token_hex(8).upper()
            if not c[-6:].isdigit():
                codes.append(c)
        user.recovery_hashes = {_hash(c) for c in codes}
        return codes

    def recovery_verify(self, user_id: str, code: str) -> bool:
        """Valida e consome um código de recuperação (uso único)."""
        user = self.get_user(user_id)
        h = _hash(code.strip().upper())
        if h in user.recovery_hashes:
            user.recovery_hashes.discard(h)
            self._save(user)
            return True
        return False

    # ---------- OTP por SMS ----------
    def sms_send(self, user_id: str) -> None:
        user = self.get_user(user_id)
        if not user.phone:
            raise MfaError("Utilizador sem número de telemóvel")
        now = self.clock()
        if now - user.last_sms_sent_at < SMS_RESEND_COOLDOWN:
            raise MfaError("Aguarde antes de pedir novo código")
        code = f"{secrets.randbelow(10**6):06d}"
        self.gateway.send(
            user.phone,
            f"O seu código de verificação é {code}. Válido por {SMS_TTL_SECONDS // 60} min.",
        )
        # só guarda o desafio depois do envio bem-sucedido
        user.sms_challenge = SmsChallenge(_hash(code), now + SMS_TTL_SECONDS)
        user.last_sms_sent_at = now
        self._save(user)

    def sms_verify(self, user_id: str, code: str) -> bool:
        user = self.get_user(user_id)
        ch = user.sms_challenge
        if ch is None:
            raise MfaError("Nenhum código SMS pedido")
        if self.clock() > ch.expires_at:
            user.sms_challenge = None
            self._save(user)
            raise MfaError("Código SMS expirado")
        if ch.attempts >= SMS_MAX_ATTEMPTS:
            user.sms_challenge = None
            self._save(user)
            raise MfaError("Demasiadas tentativas; peça novo código")
        ch.attempts += 1
        ok = hmac.compare_digest(ch.code_hash, _hash(code))
        if ok:
            user.sms_challenge = None  # uso único
        self._save(user)
        return ok

    # ---------- perguntas de segurança ----------
    SQ_MIN, SQ_MAX = 2, 5
    SQ_ITERATIONS = 100_000

    @staticmethod
    def _normalize_answer(answer: str) -> str:
        return " ".join(answer.lower().split())

    @classmethod
    def _answer_hash(cls, answer: str, salt: str) -> str:
        return hashlib.pbkdf2_hmac("sha256", cls._normalize_answer(answer).encode(),
                                   bytes.fromhex(salt), cls.SQ_ITERATIONS).hex()

    def set_security_questions(self, user_id: str, pairs: list[tuple[str, str]]) -> None:
        user = self.get_user(user_id)
        clean = [(q.strip(), a) for q, a in pairs]
        if not (self.SQ_MIN <= len(clean) <= self.SQ_MAX):
            raise MfaError(f"Defina entre {self.SQ_MIN} e {self.SQ_MAX} perguntas")
        for q, a in clean:
            if not q or not self._normalize_answer(a):
                raise MfaError("Cada pergunta e resposta são obrigatórias")
        stored = []
        for q, a in clean:
            salt = secrets.token_hex(16)
            stored.append({"question": q, "salt": salt, "hash": self._answer_hash(a, salt)})
        user.security_questions = stored
        user.sq_pending = None
        self._save(user)

    def clear_security_questions(self, user_id: str) -> None:
        user = self.get_user(user_id)
        user.security_questions = []
        user.sq_pending = None
        self._save(user)

    def pick_security_question(self, user_id: str) -> str:
        """Escolhe uma pergunta ao acaso para o desafio em curso e devolve o texto."""
        user = self.get_user(user_id)
        if not user.security_questions:
            raise MfaError("Sem perguntas de segurança configuradas")
        idx = secrets.randbelow(len(user.security_questions))
        user.sq_pending = idx
        self._save(user)
        return user.security_questions[idx]["question"]

    def verify_security_answer(self, user_id: str, answer: str) -> bool:
        user = self.get_user(user_id)
        idx = user.sq_pending
        user.sq_pending = None  # uso único
        self._save(user)
        if idx is None or idx >= len(user.security_questions):
            return False
        entry = user.security_questions[idx]
        return hmac.compare_digest(entry["hash"], self._answer_hash(answer, entry["salt"]))

    # ---------- login completo (RADIUS) ----------
    def verify_login_single(self, username: str, password: str) -> bool:
        """Modo de uma etapa (IPsec): palavra-passe AD e código no mesmo campo.

        Formato: <palavra-passe><código>
          - código de 6 dígitos (TOTP ou SMS), ou
          - código de recuperação de 16 caracteres hex (os últimos 6 nunca são
            todos dígitos, por isso não colidem com o ramo dos 6 dígitos).
        Só o código TOTP ou um SMS já pedido na página web funcionam aqui,
        porque não há desafio para pedir um SMS novo."""
        user = self.find_by_username(username)
        if user is None or not password:
            return False
        # 6 dígitos (TOTP/SMS) tem prioridade; um TOTP colado é sempre lido como 6.
        if len(password) > 6 and password[-6:].isdigit():
            n = 6
        elif len(password) > 16 and _RECOVERY_TAIL_RE.match(password[-16:]):
            n = 16
        else:
            return False
        primary_pwd, otp = password[:-n], password[-n:]
        if not self.verify_primary(username, primary_pwd):
            return False
        return self.verify_second_factor(user.id, otp)

    def verify_primary(self, username: str, password: str) -> bool:
        """Valida a palavra-passe primária (AD/LDAP)."""
        if not password:
            return False
        return bool(self.primary.verify(username, password))

    def verify_second_factor(self, user_id: str, code: str) -> bool:
        """Aceita TOTP, código SMS pendente ou código de recuperação.
        Devolve False em vez de lançar erro, para uso em RADIUS."""
        user = self.get_user(user_id)
        if user.totp_enabled and user.totp_secret and self.totp_verify(user_id, code):
            return True
        if user.sms_challenge is not None:
            try:
                if self.sms_verify(user_id, code):
                    return True
            except MfaError:
                pass
        return self.recovery_verify(user_id, code)
