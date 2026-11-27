import pyotp
import pytest
from fastapi.testclient import TestClient

from app import main
from app.mfa import MfaService
from app.primary import PrimaryAuthenticator
from app.selfservice import DEFAULT_QUESTIONS, SessionStore
from app.sms import SmsGateway

PRIMARY = "Senha-Forte-1"


class NullGateway(SmsGateway):
    def __init__(self):
        self.sent = []

    def send(self, to, message):
        self.sent.append(message)


class FakePrimary(PrimaryAuthenticator):
    def verify(self, username, password):
        return username == "cesar" and password == PRIMARY


class Clock:
    def __init__(self):
        self.now = 1_000_000.0

    def __call__(self):
        return self.now


@pytest.fixture
def setup(monkeypatch):
    svc = MfaService(NullGateway(), primary=FakePrimary())
    svc.create_user("u1", "cesar")
    d = svc.totp_enroll("u1")
    svc.totp_confirm("u1", pyotp.TOTP(d["secret"]).now())
    main.set_service(svc)
    monkeypatch.setattr(main, "SELF_SESSIONS", SessionStore())
    return svc, TestClient(main.app), d["secret"]


def login(client, secret, password=PRIMARY):
    return client.post("/self/login", json={
        "username": "cesar", "password": password, "code": pyotp.TOTP(secret).now()})


def test_self_page_is_public(setup):
    _, client, _ = setup
    r = client.get("/self")
    assert r.status_code == 200
    assert "Perguntas de segurança" in r.text


def test_question_catalog_is_public_and_fixed(setup):
    _, client, _ = setup
    assert client.get("/self/questions").json()["questions"] == DEFAULT_QUESTIONS


def test_wrong_password_rejected_with_generic_message(setup):
    _, client, secret = setup
    r = login(client, secret, password="errada")
    assert r.status_code == 401
    assert r.json()["detail"] == "Credenciais ou código inválidos"


def test_wrong_code_rejected_with_same_message(setup):
    _, client, _ = setup
    r = client.post("/self/login", json={"username": "cesar", "password": PRIMARY, "code": "000000"})
    assert r.status_code == 401
    assert r.json()["detail"] == "Credenciais ou código inválidos"


def test_unknown_user_gets_same_message(setup):
    _, client, _ = setup
    r = client.post("/self/login", json={"username": "ninguem", "password": PRIMARY, "code": "123456"})
    assert r.status_code == 401
    assert r.json()["detail"] == "Credenciais ou código inválidos"


def test_user_sets_own_questions_and_answers_are_hashed(setup):
    svc, client, secret = setup
    token = login(client, secret).json()["token"]
    r = client.post("/self/security-questions", json={"token": token, "questions": [
        {"question": DEFAULT_QUESTIONS[0], "answer": "Escola Central"},
        {"question": DEFAULT_QUESTIONS[1], "answer": "Luanda"}]})
    assert r.status_code == 200
    assert r.json() == {"saved": 2}
    stored = svc.get_user("u1").security_questions
    assert len(stored) == 2
    assert all("Escola Central" not in str(entry) and "Luanda" not in str(entry) for entry in stored)


def test_token_is_single_use_after_saving(setup):
    _, client, secret = setup
    token = login(client, secret).json()["token"]
    body = {"token": token, "questions": [
        {"question": DEFAULT_QUESTIONS[0], "answer": "A"},
        {"question": DEFAULT_QUESTIONS[1], "answer": "B"}]}
    assert client.post("/self/security-questions", json=body).status_code == 200
    assert client.post("/self/security-questions", json=body).status_code == 401


def test_question_outside_catalog_rejected(setup):
    _, client, secret = setup
    token = login(client, secret).json()["token"]
    r = client.post("/self/security-questions", json={"token": token, "questions": [
        {"question": "Qual é a minha senha?", "answer": "x"},
        {"question": DEFAULT_QUESTIONS[1], "answer": "y"}]})
    assert r.status_code == 400


def test_repeated_question_rejected(setup):
    _, client, secret = setup
    token = login(client, secret).json()["token"]
    r = client.post("/self/security-questions", json={"token": token, "questions": [
        {"question": DEFAULT_QUESTIONS[0], "answer": "x"},
        {"question": DEFAULT_QUESTIONS[0], "answer": "y"}]})
    assert r.status_code == 400


def test_invalid_token_rejected(setup):
    _, client, _ = setup
    r = client.post("/self/security-questions", json={"token": "inventado", "questions": [
        {"question": DEFAULT_QUESTIONS[0], "answer": "x"},
        {"question": DEFAULT_QUESTIONS[1], "answer": "y"}]})
    assert r.status_code == 401


def test_expired_session_rejected(setup, monkeypatch):
    _, client, secret = setup
    clock = Clock()
    monkeypatch.setattr(main, "SELF_SESSIONS", SessionStore(clock=clock, ttl=60))
    token = login(client, secret).json()["token"]
    clock.now += 61
    r = client.post("/self/security-questions", json={"token": token, "questions": [
        {"question": DEFAULT_QUESTIONS[0], "answer": "x"},
        {"question": DEFAULT_QUESTIONS[1], "answer": "y"}]})
    assert r.status_code == 401


def test_user_without_second_factor_cannot_log_in(setup):
    svc, client, _ = setup
    svc.create_user("u2", "cesar2")  # sem TOTP nem telemóvel
    r = client.post("/self/login", json={"username": "cesar2", "password": PRIMARY, "code": "123456"})
    assert r.status_code == 401


def test_self_sms_needs_correct_password(setup):
    svc, client, _ = setup
    svc.users["u1"].phone = "+244900000000"
    assert client.post("/self/sms", json={"username": "cesar", "password": "errada"}).status_code == 401
    assert client.post("/self/sms", json={"username": "cesar", "password": PRIMARY}).status_code == 202
    assert len(svc.gateway.sent) == 1
