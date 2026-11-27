import os
import struct

import pytest
from fastapi.testclient import TestClient

from app import main, radius
from app.mfa import MfaError, MfaService
from app.primary import PrimaryAuthenticator
from app.sms import SmsGateway

SECRET = b"segredo-nas"
NAS_IP = "10.0.0.1"
PRIMARY = "Senha-Forte-1"
KEY = {"X-API-Key": "chave-sq"}


class NullGateway(SmsGateway):
    def send(self, to, message):
        pass


class FakePrimary(PrimaryAuthenticator):
    def verify(self, username, password):
        return username == "cesar" and password == PRIMARY


QUESTIONS = [("Nome da primeira escola?", "Escola Central"),
             ("Cidade de nascimento?", "Luanda")]


@pytest.fixture
def svc():
    s = MfaService(NullGateway(), primary=FakePrimary())
    s.create_user("u1", "cesar")  # sem TOTP nem telemóvel
    s.set_security_questions("u1", QUESTIONS)
    return s


# ---------- serviço ----------
def test_answers_are_normalized(svc):
    question = svc.pick_security_question("u1")
    answer = dict(QUESTIONS)[question]
    # maiúsculas, espaços extra e espaços nas pontas não contam
    messy = "  " + "   ".join(answer.upper().split()) + "  "
    assert svc.verify_security_answer("u1", messy) is True


def test_wrong_answer_rejected(svc):
    svc.pick_security_question("u1")
    assert svc.verify_security_answer("u1", "outra coisa") is False


def test_answer_is_single_use(svc):
    question = svc.pick_security_question("u1")
    answer = dict(QUESTIONS)[question]
    assert svc.verify_security_answer("u1", answer) is True
    # sem nova pergunta pedida, nenhuma resposta vale
    assert svc.verify_security_answer("u1", answer) is False


def test_answers_stored_as_hashes(svc):
    stored = svc.get_user("u1").security_questions
    assert all("Escola Central" not in str(entry) for entry in stored)
    assert all(len(entry["hash"]) == 64 for entry in stored)


def test_requires_between_two_and_five_questions(svc):
    with pytest.raises(MfaError):
        svc.set_security_questions("u1", [("só uma?", "sim")])
    with pytest.raises(MfaError):
        svc.set_security_questions("u1", [("q", "a")] * 6)


def test_blank_answer_rejected(svc):
    with pytest.raises(MfaError):
        svc.set_security_questions("u1", [("pergunta?", "   "), ("outra?", "x")])


def test_pick_without_questions_fails():
    s = MfaService(NullGateway())
    s.create_user("u2", "ana")
    with pytest.raises(MfaError):
        s.pick_security_question("u2")


# ---------- RADIUS ----------
def build_request(username, password, state=None, pid=7):
    auth = os.urandom(16)
    enc = radius.encrypt_password(password.encode(), SECRET, auth)
    attrs = [(radius.ATTR_USER_NAME, username.encode()),
             (radius.ATTR_USER_PASSWORD, enc)]
    if state is not None:
        attrs.append((radius.ATTR_STATE, state))
    return radius.build_packet(radius.ACCESS_REQUEST, pid, auth, attrs)


def response_attrs(resp):
    length = struct.unpack("!H", resp[2:4])[0]
    out, i = {}, 20
    while i < length:
        out.setdefault(resp[i], resp[i + 2:i + resp[i + 1]])
        i += resp[i + 1]
    return out


def test_radius_challenge_asks_a_question_and_accepts_right_answer(svc):
    clients = {NAS_IP: SECRET}
    store = radius.ChallengeStore()
    resp = radius.handle_request(build_request("cesar", PRIMARY), NAS_IP, clients, svc, store)
    assert resp[0] == radius.ACCESS_CHALLENGE
    prompt = response_attrs(resp)[radius.ATTR_REPLY_MESSAGE].decode()
    assert prompt.startswith("Pergunta de segurança: ")
    question = prompt.split(": ", 1)[1]
    answer = dict(QUESTIONS)[question]
    state = response_attrs(resp)[radius.ATTR_STATE]
    resp2 = radius.handle_request(build_request("cesar", answer, state=state), NAS_IP, clients, svc, store)
    assert resp2[0] == radius.ACCESS_ACCEPT


def test_radius_wrong_answer_rejected(svc):
    clients = {NAS_IP: SECRET}
    store = radius.ChallengeStore()
    resp = radius.handle_request(build_request("cesar", PRIMARY), NAS_IP, clients, svc, store)
    state = response_attrs(resp)[radius.ATTR_STATE]
    resp2 = radius.handle_request(build_request("cesar", "errada", state=state), NAS_IP, clients, svc, store)
    assert resp2[0] == radius.ACCESS_REJECT


# ---------- API ----------
@pytest.fixture
def client(monkeypatch):
    monkeypatch.setenv("ADMIN_API_KEY", "chave-sq")
    s = MfaService(NullGateway())
    s.create_user("u1", "cesar")
    main.set_service(s)
    return TestClient(main.app)


def test_api_sets_and_clears_questions(client):
    r = client.put("/users/u1/security-questions", headers=KEY,
                   json={"questions": [{"question": "Q1?", "answer": "A1"},
                                       {"question": "Q2?", "answer": "A2"}]})
    assert r.status_code == 200
    body = r.json()
    assert body["security_questions"] == 2
    assert "A1" not in str(body) and "A2" not in str(body)
    assert client.delete("/users/u1/security-questions", headers=KEY).status_code == 204
    assert client.get("/users/u1", headers=KEY).json()["security_questions"] == 0


def test_api_questions_require_key(client):
    r = client.put("/users/u1/security-questions",
                   json={"questions": [{"question": "Q1?", "answer": "A1"},
                                       {"question": "Q2?", "answer": "A2"}]})
    assert r.status_code == 401


def test_api_invalid_questions_return_400(client):
    r = client.put("/users/u1/security-questions", headers=KEY,
                   json={"questions": [{"question": "só uma", "answer": "x"}]})
    assert r.status_code == 400
