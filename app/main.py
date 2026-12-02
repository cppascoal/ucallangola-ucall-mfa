"""API HTTP do serviço MFA (FastAPI).

Todos os endpoints exigem o cabeçalho `X-API-Key` com o valor de ADMIN_API_KEY.
Sem essa variável configurada, a API recusa todos os pedidos (503).
"""

from __future__ import annotations

import hmac
import logging
import os

from pathlib import Path

from fastapi import Depends, FastAPI, Header, HTTPException, Request, Response
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse
from pydantic import BaseModel

from .ad_sync import DirectoryError, directory_from_env, directory_status_from_env, sync_users
from .bulk_import import ImportError_, parse_records
from .mfa import MfaError, MfaService, NotFound, User
from .primary import primary_from_env
from .qr import qr_svg_data_uri
from .ratelimit import Limiter
from .selfservice import DEFAULT_QUESTIONS, SESSION_TTL, SessionStore
from .sms import SmsError, gateway_from_env
from .store import SqliteUserStore

log = logging.getLogger("mfa.api")

app = FastAPI(title="UCALL MFA", version="0.2.0")
_service: MfaService | None = None


MAX_BODY_BYTES = 1024 * 1024  # 1 MB: chega para importações; trava pedidos gigantes


@app.middleware("http")
async def security_headers(request: Request, call_next):
    # pedidos grandes recusados antes de serem lidos
    declared = request.headers.get("content-length")
    if declared and declared.isdigit() and int(declared) > MAX_BODY_BYTES:
        return JSONResponse({"detail": "Pedido demasiado grande"}, status_code=413)
    # cabeçalhos defensivos: nada de cache das respostas da API, sem enquadramento
    # (clickjacking), sem adivinhar tipos de conteúdo, sem fuga de URLs no referer
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault("Content-Security-Policy", "frame-ancestors 'none'")
    response.headers.setdefault("Cache-Control", "no-store")
    return response


def get_service() -> MfaService:
    global _service
    if _service is None:
        store = SqliteUserStore(os.getenv("MFA_DB", "mfa.db"))
        _service = MfaService(gateway_from_env(), primary=primary_from_env(), store=store)
    # ver alterações feitas pelo servidor RADIUS (outro processo)
    _service.reload()
    return _service


def set_service(svc: MfaService) -> None:
    """Permite injetar um serviço (testes)."""
    global _service
    _service = svc


# tentativas com chave errada por IP: travam a adivinhação da chave (admin e agentes)
_KEY_LIMITER = Limiter(max_failures=10, window=900, lockout=900)


def _check_shared_key(request: Request, provided: str | None, expected: str | None,
                      label: str, not_configured: str, invalid: str) -> None:
    if not expected:
        raise HTTPException(status_code=503, detail=not_configured)
    ip = request.client.host if request.client else "desconhecido"
    key = f"{label}:{ip}"
    if _KEY_LIMITER.is_blocked(key):
        raise HTTPException(status_code=429, detail="Demasiadas tentativas com chave inválida; aguarde")
    if not provided or not hmac.compare_digest(provided, expected):
        _KEY_LIMITER.record_failure(key)
        raise HTTPException(status_code=401, detail=invalid)


def require_api_key(request: Request, x_api_key: str | None = Header(default=None)) -> None:
    _check_shared_key(request, x_api_key, os.getenv("ADMIN_API_KEY"), "admin",
                      "ADMIN_API_KEY não configurada", "Chave de API inválida")


class UserIn(BaseModel):
    id: str
    username: str
    phone: str | None = None
    name: str | None = None
    email: str | None = None


class UserUpdate(BaseModel):
    username: str | None = None
    phone: str | None = None
    name: str | None = None
    email: str | None = None


class CodeIn(BaseModel):
    code: str


def public_view(u: User) -> dict:
    """Nunca devolve segredos nem hashes."""
    return {
        "id": u.id,
        "username": u.username,
        "name": u.name,
        "email": u.email,
        "phone": u.phone,
        "totp_enabled": u.totp_enabled,
        "recovery_codes_left": len(u.recovery_hashes),
        "security_questions": len(u.security_questions),
        "sms_pending": u.sms_challenge is not None,
    }


def _translate(fn):
    try:
        return fn()
    except NotFound as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except MfaError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except SmsError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc


# ---------- consola web ----------
ADMIN_HTML = Path(__file__).parent / "static" / "admin.html"


@app.get("/", include_in_schema=False)
def root():
    return RedirectResponse("/admin")


@app.get("/admin", include_in_schema=False)
def admin_console():
    # a página é pública; os dados só são obtidos com a chave de API
    return FileResponse(ADMIN_HTML, media_type="text/html")


# ---------- gestão de utilizadores ----------
@app.post("/users", status_code=201, dependencies=[Depends(require_api_key)])
def create_user(body: UserIn, svc: MfaService = Depends(get_service)):
    user = _translate(lambda: svc.create_user(body.id, body.username, body.phone,
                                              name=body.name, email=body.email))
    return public_view(user)


@app.get("/users", dependencies=[Depends(require_api_key)])
def list_users(svc: MfaService = Depends(get_service)):
    return [public_view(u) for u in svc.list_users()]


@app.get("/users/{user_id}", dependencies=[Depends(require_api_key)])
def get_user(user_id: str, svc: MfaService = Depends(get_service)):
    return public_view(_translate(lambda: svc.get_user(user_id)))


@app.patch("/users/{user_id}", dependencies=[Depends(require_api_key)])
def update_user(user_id: str, body: UserUpdate, svc: MfaService = Depends(get_service)):
    user = _translate(lambda: svc.update_user(user_id, body.username, body.phone,
                                              name=body.name, email=body.email))
    return public_view(user)


@app.delete("/users/{user_id}", status_code=204, dependencies=[Depends(require_api_key)])
def delete_user(user_id: str, svc: MfaService = Depends(get_service)):
    _translate(lambda: svc.delete_user(user_id))
    return Response(status_code=204)


# ---------- importação em massa (.xlsx / .csv) ----------
@app.get("/users/import/template.csv", dependencies=[Depends(require_api_key)])
def import_template():
    content = (
        "Utilizador;Telemovel;Nome;Email\n"
        "joao.silva;923456789;Joao Silva;joao.silva@ucall.co.ao\n"
        "maria.costa;924000111;Maria Costa;maria.costa@ucall.co.ao\n"
    )
    return Response(
        content=content, media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=modelo_utilizadores.csv"})


@app.post("/users/import", dependencies=[Depends(require_api_key)])
async def import_users(request: Request, filename: str = "",
                       svc: MfaService = Depends(get_service)):
    """Cria/atualiza utilizadores a partir de um .xlsx ou .csv.

    O ficheiro vai no corpo bruto do pedido; o nome vem no parâmetro `filename`
    (para detetar a extensão). Reutiliza `sync_users` (cria os que faltam,
    atualiza telemóvel/nome/email dos existentes)."""
    data = await request.body()
    if not data:
        raise HTTPException(status_code=400, detail="Ficheiro vazio.")
    try:
        records, warnings = parse_records(filename, data)
    except ImportError_ as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    try:
        result = sync_users(svc, records)
    except MfaError as exc:
        svc.log_event("import", "fail", None, None, str(exc))
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    result["warnings"] = warnings
    svc.log_event(
        "import", "ok", None, None,
        f"ficheiro '{filename or '?'}': lidos {result['read_from_directory']}, "
        f"criados {result['created']}, atualizados {result['updated']}")
    return result


# ---------- fontes de identidade (AD) ----------
@app.get("/directory/status", dependencies=[Depends(require_api_key)])
def directory_status():
    return directory_status_from_env()


@app.post("/directory/test", dependencies=[Depends(require_api_key)])
def directory_test():
    try:
        directory_from_env().test()
    except DirectoryError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    return {"ok": True}


# ---------- aplicações (equipamentos RADIUS) ----------
class NasIn(BaseModel):
    name: str
    ip: str
    secret: str
    mode: str = "challenge"  # "challenge" (SSL VPN) ou "single" (IPsec)


class PoliciesIn(BaseModel):
    allow_sms: bool | None = None
    allow_security_questions: bool | None = None


def nas_view(d: dict) -> dict:
    # o segredo nunca é devolvido; só se indica que existe
    return {"ip": d["ip"], "name": d["name"], "secret_set": bool(d.get("secret")),
            "mode": d.get("mode", "challenge")}


@app.get("/nas", dependencies=[Depends(require_api_key)])
def list_nas(svc: MfaService = Depends(get_service)):
    return [nas_view(d) for d in sorted(svc.nas.values(), key=lambda x: x["name"].lower())]


@app.post("/nas", status_code=201, dependencies=[Depends(require_api_key)])
def create_nas(body: NasIn, svc: MfaService = Depends(get_service)):
    return nas_view(_translate(lambda: svc.add_nas(body.name, body.ip, body.secret, body.mode)))


@app.delete("/nas/{ip}", status_code=204, dependencies=[Depends(require_api_key)])
def delete_nas(ip: str, svc: MfaService = Depends(get_service)):
    _translate(lambda: svc.delete_nas(ip))
    return Response(status_code=204)


# ---------- políticas ----------
@app.get("/policies", dependencies=[Depends(require_api_key)])
def get_policies(svc: MfaService = Depends(get_service)):
    return {"policies": dict(svc.policies)}


@app.patch("/policies", dependencies=[Depends(require_api_key)])
def update_policies(body: PoliciesIn, svc: MfaService = Depends(get_service)):
    changes = body.model_dump(exclude_none=True) if hasattr(body, "model_dump") else body.dict(exclude_none=True)
    return {"policies": _translate(lambda: svc.update_policies(**changes))}


# ---------- personalização: gateway SMS próprio ----------
class SmsParam(BaseModel):
    key: str
    value: str = ""


class SmsConfigIn(BaseModel):
    url: str
    token: str | None = None
    sender: str | None = None
    auth_header: str | None = None
    auth_value: str | None = None
    payload: dict | None = None
    method: str | None = None
    params: list[SmsParam] | None = None


class SmsTestIn(BaseModel):
    to: str


@app.get("/sms/config", dependencies=[Depends(require_api_key)])
def get_sms_config(svc: MfaService = Depends(get_service)):
    return svc.sms_config_view()


@app.put("/sms/config", dependencies=[Depends(require_api_key)])
def put_sms_config(body: SmsConfigIn, svc: MfaService = Depends(get_service)):
    return _translate(lambda: svc.update_sms_config(
        body.url, token=body.token, sender=body.sender, auth_header=body.auth_header,
        auth_value=body.auth_value, payload=body.payload, method=body.method,
        params=[p.model_dump() for p in body.params] if body.params is not None else None))


@app.post("/sms/test", dependencies=[Depends(require_api_key)])
def test_sms(body: SmsTestIn, svc: MfaService = Depends(get_service)):
    if not body.to.strip():
        raise HTTPException(status_code=400, detail="Número de destino obrigatório")
    _translate(lambda: svc.gateway.send(body.to.strip(), "Teste de ligação ao UCALL MFA."))
    # resposta do gateway, para ver se aceitou o pedido e com que estado
    return {"ok": True, "active": svc.sms_config_view()["active"],
            "gateway_response": getattr(svc.gateway, "last_response", None)}


# ---------- agentes de logon (Windows Credential Provider / PAM) ----------
class LogonIn(BaseModel):
    username: str
    password: str
    code: str


def require_agent_key(request: Request, x_agent_key: str | None = Header(default=None)) -> None:
    _check_shared_key(request, x_agent_key, os.getenv("LOGON_AGENT_KEY"), "agente",
                      "LOGON_AGENT_KEY não configurada", "Chave de agente inválida")


@app.post("/agent/logon", dependencies=[Depends(require_agent_key)])
def agent_logon(body: LogonIn, request: Request, svc: MfaService = Depends(get_service)):
    """Valida palavra-passe AD + código para um login local/remoto de servidor.
    Usa as mesmas regras de bloqueio que a VPN e o autoatendimento."""
    source = _source(request)
    if svc.login_locked(body.username, source):
        svc.log_event("logon", "locked", body.username, source, "conta ou IP bloqueado por tentativas")
        raise HTTPException(status_code=429, detail=SELF_LOCKED)
    user = svc.find_by_username(body.username)
    ok = (user is not None
          and svc.verify_primary(body.username, body.password)
          and svc.verify_second_factor(user.id, body.code.strip()))
    if not ok:
        svc.login_failed(body.username, source)
        svc.log_event("logon", "fail", body.username, source,
                      "palavra-passe AD ou código incorreto (logon de servidor)")
        raise HTTPException(status_code=401, detail=SELF_BAD_LOGIN)
    svc.login_succeeded(body.username)
    svc.log_event("logon", "ok", body.username, source, "logon de servidor autorizado")
    return {"ok": True}


# Logon de servidor em três passos (como a miniOrange):
#   1. /agent/logon/start      palavra-passe AD -> sessão + métodos disponíveis
#   2. /agent/logon/challenge  escolhe um método -> envia SMS / pede pergunta
#   3. /agent/logon/verify     código TOTP, código SMS ou resposta -> aprovação
# A sessão vive 10 minutos e é de uso único: qualquer falha no passo 3 obriga a recomeçar.
AGENT_SESSIONS = SessionStore()
AGENT_METHOD_IDS = ("totp", "sms", "question")


class AgentStartIn(BaseModel):
    username: str
    password: str


class AgentChallengeIn(BaseModel):
    session: str
    method: str


class AgentVerifyIn(BaseModel):
    session: str
    method: str
    code: str


def _agent_methods(svc: MfaService, user: User) -> list[str]:
    methods = []
    if user.totp_enabled:
        methods.append("totp")
    if user.phone and svc.policy_allows("allow_sms"):
        methods.append("sms")
    if user.security_questions and svc.policy_allows("allow_security_questions"):
        methods.append("question")
    return methods


def _agent_session_user(svc: MfaService, token: str, method: str) -> User:
    user_id = AGENT_SESSIONS.get(token)
    if user_id is None:
        raise HTTPException(status_code=401, detail="Sessão expirada. Introduza outra vez a palavra-passe.")
    user = svc.get_user(user_id)
    if method not in _agent_methods(svc, user):
        raise HTTPException(status_code=400, detail="Método não disponível para este utilizador")
    return user


@app.post("/agent/logon/start", dependencies=[Depends(require_agent_key)])
def agent_logon_start(body: AgentStartIn, request: Request, svc: MfaService = Depends(get_service)):
    source = _source(request)
    if svc.login_locked(body.username, source):
        svc.log_event("logon", "locked", body.username, source, "conta ou IP bloqueado por tentativas")
        raise HTTPException(status_code=429, detail=SELF_LOCKED)
    user = svc.find_by_username(body.username)
    if user is None or not svc.verify_primary(body.username, body.password):
        svc.login_failed(body.username, source)
        svc.log_event("logon", "fail", body.username, source,
                      "palavra-passe AD incorreta (logon de servidor)")
        raise HTTPException(status_code=401, detail=SELF_BAD_LOGIN)
    methods = _agent_methods(svc, user)
    if not methods:
        svc.log_event("logon", "fail", body.username, source,
                      "utilizador sem segundo fator disponível (logon de servidor)")
        raise HTTPException(status_code=403, detail="Sem segundo fator configurado para este utilizador")
    return {"session": AGENT_SESSIONS.create(user.id), "methods": methods}


@app.post("/agent/logon/challenge", dependencies=[Depends(require_agent_key)])
def agent_logon_challenge(body: AgentChallengeIn, svc: MfaService = Depends(get_service)):
    if body.method not in AGENT_METHOD_IDS:
        raise HTTPException(status_code=400, detail="Método desconhecido")
    user = _agent_session_user(svc, body.session, body.method)
    if body.method == "totp":
        prompt = "Introduza o código da aplicação de autenticação"
    elif body.method == "sms":
        masked = "*" * max(len(user.phone) - 2, 0) + user.phone[-2:]
        try:
            svc.sms_send(user.id)
        except MfaError:
            pass  # pedido recente: o código anterior continua válido
        except SmsError as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from exc
        prompt = f"O código SMS foi enviado para {masked}. Introduza o código recebido"
    else:
        prompt = "Pergunta de segurança: " + svc.pick_security_question(user.id)
    return {"prompt": prompt}


@app.post("/agent/logon/verify", dependencies=[Depends(require_agent_key)])
def agent_logon_verify(body: AgentVerifyIn, request: Request, svc: MfaService = Depends(get_service)):
    source = _source(request)
    user = _agent_session_user(svc, body.session, body.method)
    if svc.login_locked(user.username, source):
        AGENT_SESSIONS.drop(body.session)
        svc.log_event("logon", "locked", user.username, source, "conta ou IP bloqueado por tentativas")
        raise HTTPException(status_code=429, detail=SELF_LOCKED)
    code = body.code.strip()
    if body.method == "totp":
        ok = svc.verify_second_factor(user.id, code)
    elif body.method == "sms":
        try:
            ok = svc.sms_verify(user.id, code)
        except MfaError:
            ok = False
    else:
        ok = svc.verify_security_answer(user.id, body.code)
    AGENT_SESSIONS.drop(body.session)
    if not ok:
        svc.login_failed(user.username, source)
        svc.log_event("logon", "fail", user.username, source,
                      "código ou resposta incorretos (logon de servidor, " + body.method + ")")
        raise HTTPException(status_code=401, detail=SELF_BAD_LOGIN)
    svc.login_succeeded(user.username)
    svc.log_event("logon", "ok", user.username, source,
                  "logon de servidor autorizado (" + body.method + ")")
    return {"ok": True}


# ---------- pacote do agente Windows (para descarregar na consola) ----------
AGENT_WIN_DIR = Path(os.getenv("MFA_AGENT_DIR") or (Path(__file__).resolve().parent.parent / "agent" / "windows"))
AGENT_WIN_SETUP = "ucall-mfa-agente-setup.exe"


@app.get("/agent/windows/package", include_in_schema=False, dependencies=[Depends(require_api_key)])
def agent_windows_package():
    setup = AGENT_WIN_DIR / AGENT_WIN_SETUP
    if not setup.exists():
        raise HTTPException(status_code=404,
                            detail="Instalador não encontrado: gere-o com agent\\windows\\build_setup.bat")
    return FileResponse(setup, media_type="application/vnd.microsoft.portable-executable",
                        filename=AGENT_WIN_SETUP)


# ---------- importação do AD ----------
@app.post("/directory/sync", dependencies=[Depends(require_api_key)])
def directory_sync(svc: MfaService = Depends(get_service)):
    try:
        records = directory_from_env().fetch()
    except DirectoryError as exc:
        svc.log_event("sync", "fail", None, None, str(exc))
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    try:
        result = sync_users(svc, records)
        svc.log_event("sync", "ok", None, None,
                      f"lidos {result['read_from_directory']}, criados {result['created']}, "
                      f"atualizados {result['updated']}")
        return result
    except MfaError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


# ---------- grupos ----------
class GroupIn(BaseModel):
    name: str
    description: str = ""


class GroupUpdate(BaseModel):
    name: str | None = None
    description: str | None = None


class MemberIn(BaseModel):
    user_id: str


def group_view(svc: MfaService, g) -> dict:
    return {
        "id": g.id, "name": g.name, "description": g.description,
        "members": sorted(g.members), **svc.group_coverage(g),
    }


@app.get("/groups", dependencies=[Depends(require_api_key)])
def list_groups(svc: MfaService = Depends(get_service)):
    return [group_view(svc, g) for g in svc.list_groups()]


@app.post("/groups", status_code=201, dependencies=[Depends(require_api_key)])
def create_group(body: GroupIn, svc: MfaService = Depends(get_service)):
    g = _translate(lambda: svc.create_group(body.name, body.description))
    return group_view(svc, g)


@app.get("/groups/{group_id}", dependencies=[Depends(require_api_key)])
def get_group(group_id: str, svc: MfaService = Depends(get_service)):
    return group_view(svc, _translate(lambda: svc.get_group(group_id)))


@app.patch("/groups/{group_id}", dependencies=[Depends(require_api_key)])
def update_group(group_id: str, body: GroupUpdate, svc: MfaService = Depends(get_service)):
    g = _translate(lambda: svc.update_group(group_id, body.name, body.description))
    return group_view(svc, g)


@app.delete("/groups/{group_id}", status_code=204, dependencies=[Depends(require_api_key)])
def delete_group(group_id: str, svc: MfaService = Depends(get_service)):
    _translate(lambda: svc.delete_group(group_id))
    return Response(status_code=204)


@app.post("/groups/{group_id}/members", dependencies=[Depends(require_api_key)])
def add_member(group_id: str, body: MemberIn, svc: MfaService = Depends(get_service)):
    g = _translate(lambda: svc.add_member(group_id, body.user_id))
    return group_view(svc, g)


@app.delete("/groups/{group_id}/members/{user_id}", dependencies=[Depends(require_api_key)])
def remove_member(group_id: str, user_id: str, svc: MfaService = Depends(get_service)):
    g = _translate(lambda: svc.remove_member(group_id, user_id))
    return group_view(svc, g)


# ---------- relatórios de autenticação ----------
@app.get("/events", dependencies=[Depends(require_api_key)])
def list_events(limit: int = 100, result: str | None = None, kind: str | None = None,
                since: str | None = None, svc: MfaService = Depends(get_service)):
    limit = max(1, min(limit, 500))
    return svc.events(limit=limit, result=result or None, kind=kind or None,
                      since=since or None)


# ---------- relatórios ----------
@app.get("/reports/summary", dependencies=[Depends(require_api_key)])
def report_summary(svc: MfaService = Depends(get_service)):
    return svc.report_summary()


@app.get("/reports/users.csv", dependencies=[Depends(require_api_key)])
def report_users_csv(svc: MfaService = Depends(get_service)):
    return Response(
        content=svc.users_csv(),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="utilizadores.csv"'},
    )


# ---------- autoatendimento (o próprio utilizador define as suas perguntas) ----------
SELF_SESSIONS = SessionStore()
SELF_BAD_LOGIN = "Credenciais ou código inválidos"
SELF_LOCKED = "Demasiadas tentativas. Aguarde 15 minutos e tente novamente."


class SelfCredentials(BaseModel):
    username: str
    password: str


class SelfLogin(SelfCredentials):
    code: str


class SelfQuestion(BaseModel):
    question: str
    answer: str


class SelfQuestions(BaseModel):
    token: str
    questions: list[SelfQuestion]


@app.get("/self", include_in_schema=False)
def self_page():
    return FileResponse(Path(__file__).parent / "static" / "self.html", media_type="text/html")


@app.get("/self/questions", include_in_schema=False)
def self_question_list():
    return {"questions": DEFAULT_QUESTIONS}


def _source(request: Request) -> str | None:
    return request.client.host if request.client else None


@app.post("/self/sms", status_code=202, include_in_schema=False)
def self_sms(body: SelfCredentials, request: Request, svc: MfaService = Depends(get_service)):
    source = _source(request)
    if svc.login_locked(body.username, source):
        svc.log_event("web", "locked", body.username, source, "conta ou IP bloqueado por tentativas")
        raise HTTPException(status_code=429, detail=SELF_LOCKED)
    if not svc.policy_allows("allow_sms"):
        svc.log_event("sms", "fail", body.username, source, "envio de SMS desativado pela política")
        raise HTTPException(status_code=403, detail="O envio de SMS está desativado pelo administrador")
    user = svc.find_by_username(body.username)
    if user is None or not svc.verify_primary(body.username, body.password):
        svc.login_failed(body.username, source)
        svc.log_event("sms", "fail", body.username, source, "palavra-passe AD incorreta")
        raise HTTPException(status_code=401, detail=SELF_BAD_LOGIN)
    try:
        svc.sms_send(user.id)
    except (MfaError, SmsError) as exc:
        svc.log_event("sms", "fail", body.username, source, str(exc))
        raise HTTPException(status_code=502 if isinstance(exc, SmsError) else 400, detail=str(exc)) from exc
    svc.log_event("sms", "ok", body.username, source, "código SMS enviado")
    return {"sent": True}


@app.post("/self/login", include_in_schema=False)
def self_login(body: SelfLogin, request: Request, svc: MfaService = Depends(get_service)):
    source = _source(request)
    if svc.login_locked(body.username, source):
        svc.log_event("web", "locked", body.username, source, "conta ou IP bloqueado por tentativas")
        raise HTTPException(status_code=429, detail=SELF_LOCKED)
    user = svc.find_by_username(body.username)
    ok = (user is not None
          and svc.verify_primary(body.username, body.password)
          and svc.verify_second_factor(user.id, body.code.strip()))
    if not ok:
        svc.login_failed(body.username, source)
        svc.log_event("web", "fail", body.username, source,
                      "palavra-passe AD ou código incorreto (login de autoatendimento)")
        raise HTTPException(status_code=401, detail=SELF_BAD_LOGIN)
    svc.login_succeeded(body.username)
    svc.log_event("web", "ok", body.username, source, "login de autoatendimento")
    return {"token": SELF_SESSIONS.create(user.id), "expires_in": SESSION_TTL}


@app.post("/self/security-questions", include_in_schema=False)
def self_set_questions(body: SelfQuestions, svc: MfaService = Depends(get_service)):
    user_id = SELF_SESSIONS.get(body.token)
    if user_id is None:
        raise HTTPException(status_code=401, detail="Sessão expirada. Volte a autenticar-se.")
    names = [q.question for q in body.questions]
    if any(n not in DEFAULT_QUESTIONS for n in names):
        raise HTTPException(status_code=400, detail="Pergunta não permitida")
    if len(set(names)) != len(names):
        raise HTTPException(status_code=400, detail="Não repita perguntas")
    _translate(lambda: svc.set_security_questions(user_id, [(q.question, q.answer) for q in body.questions]))
    SELF_SESSIONS.drop(body.token)  # a sessão termina depois de guardar
    return {"saved": len(body.questions)}


# ---------- perguntas de segurança (administração) ----------
class QuestionIn(BaseModel):
    question: str
    answer: str


class QuestionsIn(BaseModel):
    questions: list[QuestionIn]


@app.put("/users/{user_id}/security-questions", dependencies=[Depends(require_api_key)])
def set_security_questions(user_id: str, body: QuestionsIn, svc: MfaService = Depends(get_service)):
    pairs = [(q.question, q.answer) for q in body.questions]
    _translate(lambda: svc.set_security_questions(user_id, pairs))
    return public_view(svc.get_user(user_id))


@app.delete("/users/{user_id}/security-questions", status_code=204,
            dependencies=[Depends(require_api_key)])
def clear_security_questions(user_id: str, svc: MfaService = Depends(get_service)):
    _translate(lambda: svc.clear_security_questions(user_id))
    return Response(status_code=204)


# ---------- TOTP, recuperação e SMS ----------
@app.post("/users/{user_id}/totp/enroll", dependencies=[Depends(require_api_key)])
def totp_enroll(user_id: str, svc: MfaService = Depends(get_service)):
    data = _translate(lambda: svc.totp_enroll(user_id))
    # QR code para ler com o Google Authenticator ou o Microsoft Authenticator
    data["qr_data_uri"] = qr_svg_data_uri(data["otpauth_uri"])
    return data


@app.post("/users/{user_id}/totp/confirm", dependencies=[Depends(require_api_key)])
def totp_confirm(user_id: str, body: CodeIn, svc: MfaService = Depends(get_service)):
    codes = _translate(lambda: svc.totp_confirm(user_id, body.code))
    return {"enabled": True, "recovery_codes": codes}


@app.post("/users/{user_id}/totp/verify", dependencies=[Depends(require_api_key)])
def totp_verify(user_id: str, body: CodeIn, svc: MfaService = Depends(get_service)):
    return {"valid": _translate(lambda: svc.totp_verify(user_id, body.code))}


@app.post("/users/{user_id}/recovery/verify", dependencies=[Depends(require_api_key)])
def recovery_verify(user_id: str, body: CodeIn, svc: MfaService = Depends(get_service)):
    return {"valid": _translate(lambda: svc.recovery_verify(user_id, body.code))}


@app.post("/users/{user_id}/sms/send", status_code=202, dependencies=[Depends(require_api_key)])
def sms_send(user_id: str, svc: MfaService = Depends(get_service)):
    _translate(lambda: svc.sms_send(user_id))
    return {"sent": True}


@app.post("/users/{user_id}/sms/verify", dependencies=[Depends(require_api_key)])
def sms_verify(user_id: str, body: CodeIn, svc: MfaService = Depends(get_service)):
    return {"valid": _translate(lambda: svc.sms_verify(user_id, body.code))}
