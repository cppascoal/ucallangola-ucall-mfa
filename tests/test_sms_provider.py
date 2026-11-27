import json

import httpx
import pytest
from fastapi.testclient import TestClient

from app import main
from app.mfa import MfaError, MfaService
from app.sms import ConsoleSmsGateway, SmsError, TemplatedHttpSmsGateway, _fill
from app.store import SqliteUserStore

KEY = {"X-API-Key": "chave-sms"}


@pytest.fixture
def svc(tmp_path):
    return MfaService(ConsoleSmsGateway(), store=SqliteUserStore(str(tmp_path / "s.db")))


@pytest.fixture
def client(svc, monkeypatch):
    monkeypatch.setenv("ADMIN_API_KEY", "chave-sms")
    main.set_service(svc)
    return TestClient(main.app)


# ---------- modelo do corpo ----------
def test_placeholders_are_filled_inside_json_structure():
    payload = {"to": "{to}", "text": "{message}", "meta": {"from": "{sender}"}}
    out = _fill(payload, {"to": "+244900000000", "message": 'Código "123456"', "sender": "UCALL"})
    assert out == {"to": "+244900000000", "text": 'Código "123456"', "meta": {"from": "UCALL"}}


def test_quotes_in_message_cannot_break_structure():
    payload = {"text": "{message}"}
    out = _fill(payload, {"message": '"}, "admin": true, "x": "'})
    assert json.dumps(out)  # continua a ser JSON válido
    assert set(out.keys()) == {"text"}


# ---------- gateway ----------
def make_gateway(handler, config):
    client = httpx.Client(transport=httpx.MockTransport(handler))
    return TemplatedHttpSmsGateway(config, client=client)


def test_gateway_sends_filled_payload_and_auth_header():
    seen = {}

    def handler(request):
        seen["url"] = str(request.url)
        seen["auth"] = request.headers.get("Authorization")
        seen["body"] = json.loads(request.read())
        return httpx.Response(200, json={"ok": True})

    gw = make_gateway(handler, {
        "url": "https://gw.example/send", "token": "T0K", "sender": "UCALL",
        "auth_header": "Authorization", "auth_value": "Bearer {token}",
        "payload": {"to": "{to}", "message": "{message}", "sender": "{sender}"},
    })
    gw.send("+244900000000", "123456")
    assert seen["url"] == "https://gw.example/send"
    assert seen["auth"] == "Bearer T0K"
    assert seen["body"] == {"to": "+244900000000", "message": "123456", "sender": "UCALL"}


def test_gateway_error_status_raises():
    gw = make_gateway(lambda r: httpx.Response(503, text="indisponível"),
                      {"url": "https://gw.example/send", "payload": {"to": "{to}", "message": "{message}"}})
    with pytest.raises(SmsError, match="503"):
        gw.send("+244900000000", "1")


# ---------- serviço ----------
def test_https_required(svc):
    with pytest.raises(MfaError):
        svc.update_sms_config("http://gw.example/send", token="x")


def test_config_applied_and_persisted(svc, tmp_path):
    svc.update_sms_config("https://gw.example/send", token="T0K", sender="UCALL")
    assert isinstance(svc.gateway, TemplatedHttpSmsGateway)
    other = MfaService(ConsoleSmsGateway(), store=SqliteUserStore(str(tmp_path / "s.db")))
    assert isinstance(other.gateway, TemplatedHttpSmsGateway)


def test_blank_token_keeps_previous(svc):
    svc.update_sms_config("https://gw.example/send", token="T0K")
    view = svc.update_sms_config("https://gw.example/v2", token="")
    assert view["token_set"] is True
    assert svc.store.load_settings()["sms_provider"]["token"] == "T0K"


def test_clearing_url_returns_to_default_gateway(svc):
    svc.update_sms_config("https://gw.example/send", token="T0K")
    svc.update_sms_config("")  # sem URL: volta ao gateway do ambiente
    assert svc.gateway is svc._default_gateway


# ---------- API ----------
def test_api_never_returns_token(client):
    r = client.put("/sms/config", headers=KEY, json={
        "url": "https://gw.example/send", "token": "SEGREDO-SMS",
        "sender": "UCALL", "auth_header": "Authorization", "auth_value": "Bearer {token}"})
    assert r.status_code == 200
    assert "SEGREDO-SMS" not in r.text
    assert r.json()["token_set"] is True
    assert "SEGREDO-SMS" not in client.get("/sms/config", headers=KEY).text


def test_api_rejects_http_url(client):
    r = client.put("/sms/config", headers=KEY, json={"url": "http://gw.example/send"})
    assert r.status_code == 400


def test_api_requires_key(client):
    assert client.get("/sms/config").status_code == 401
    assert client.put("/sms/config", json={"url": "https://x"}).status_code == 401


def test_api_test_sms_uses_configured_gateway(client, svc, monkeypatch):
    sent = []

    class Spy:
        def send(self, to, message):
            sent.append((to, message))

    monkeypatch.setattr(svc, "gateway", Spy())
    r = client.post("/sms/test", headers=KEY, json={"to": "+244900000000"})
    assert r.status_code == 200
    assert sent == [("+244900000000", "Teste de ligação ao UCALL MFA.")]


def test_console_has_sms_page(client):
    assert 'id="v-custom-sms"' in client.get("/admin").text


# ---------- parâmetros chave/valor (estilo miniOrange) ----------
PARAMS = [
    {"key": "Mensagem", "value": "##message##"},
    {"key": "Destino", "value": "##phone##"},
    {"key": "ApiKey", "value": "{token}"},
    {"key": "CEspeciais", "value": "True"},
]


def test_get_sends_params_in_url_with_token_replaced():
    seen = {}

    def handler(request):
        seen["url"] = str(request.url)
        return httpx.Response(200)

    gw = make_gateway(handler, {"url": "https://gw.example/send", "token": "CHAVE-123",
                                "method": "GET", "params": PARAMS})
    gw.send("+244900000000", "Codigo 123456")
    assert "Mensagem=Codigo+123456" in seen["url"]
    assert "Destino=%2B244900000000" in seen["url"]
    assert "ApiKey=CHAVE-123" in seen["url"]
    assert "CEspeciais=True" in seen["url"]


def test_post_form_sends_params_as_form_body():
    seen = {}

    def handler(request):
        seen["body"] = request.read().decode()
        seen["ctype"] = request.headers["content-type"]
        return httpx.Response(200)

    gw = make_gateway(handler, {"url": "https://gw.example/send", "token": "K",
                                "method": "POST_FORM", "params": PARAMS})
    gw.send("+244900000000", "1")
    assert seen["ctype"].startswith("application/x-www-form-urlencoded")
    assert "ApiKey=K" in seen["body"]


def test_post_json_sends_params_as_object():
    seen = {}

    def handler(request):
        seen["body"] = json.loads(request.read())
        return httpx.Response(200)

    gw = make_gateway(handler, {"url": "https://gw.example/send", "token": "K",
                                "method": "POST_JSON", "params": PARAMS})
    gw.send("+244900000000", "1")
    assert seen["body"] == {"Mensagem": "1", "Destino": "+244900000000", "ApiKey": "K", "CEspeciais": "True"}


def test_params_saved_but_token_never_in_view(svc):
    view = svc.update_sms_config("https://gw.example/send", token="SEGREDO-K",
                                 method="GET", params=PARAMS)
    assert view["method"] == "GET"
    assert view["params"][2]["value"] == "{token}"  # marcador, não o segredo
    assert "SEGREDO-K" not in json.dumps(view)


def test_invalid_method_rejected(svc):
    with pytest.raises(MfaError):
        svc.update_sms_config("https://gw.example/send", method="DELETE")


def test_auth_header_must_be_a_header_name(svc):
    with pytest.raises(MfaError):
        svc.update_sms_config("https://gw.example/send", auth_header="application/json")
    # em branco é válido (No Auth)
    assert svc.update_sms_config("https://gw.example/send", auth_header="")["active"] is True


def test_gateway_200_with_exito_false_is_an_error():
    gw = make_gateway(lambda r: httpx.Response(200, json={"Exito": False, "Message": "Saldo insuficiente para realizar envio", "Objeto": None}),
                      {"url": "https://gw.example/send", "payload": {"to": "{to}", "message": "{message}"}})
    with pytest.raises(SmsError, match="Saldo insuficiente"):
        gw.send("+244900000000", "1")


def test_gateway_200_with_exito_true_is_ok():
    gw = make_gateway(lambda r: httpx.Response(200, json={"Exito": True, "Message": "OK"}),
                      {"url": "https://gw.example/send", "payload": {"to": "{to}", "message": "{message}"}})
    gw.send("+244900000000", "1")
