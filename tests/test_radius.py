import hashlib
import hmac
import os
import re
import socket
import struct
import threading

import pyotp
import pytest

from app import radius
from app.mfa import MfaService
from app.primary import PrimaryAuthenticator
from app.sms import SmsGateway

SECRET = b"segredo-nas"
NAS_IP = "10.0.0.1"
OTHER_NAS = "10.0.0.2"
PRIMARY = "Senha-Forte-1"


class FakeGateway(SmsGateway):
    def __init__(self):
        self.sent = []

    def send(self, to, message):
        self.sent.append(message)


class FakePrimary(PrimaryAuthenticator):
    USERS = {"cesar", "outro"}

    def verify(self, username, password):
        return username in self.USERS and password == PRIMARY


class Clock:
    def __init__(self):
        self.now = 1_000_000.0

    def __call__(self):
        return self.now


@pytest.fixture
def svc():
    s = MfaService(FakeGateway(), primary=FakePrimary())
    s.create_user("u1", "cesar", phone="+244900000000")
    return s


@pytest.fixture
def clients():
    return {NAS_IP: SECRET, OTHER_NAS: SECRET}


@pytest.fixture
def challenges():
    return radius.ChallengeStore(clock=Clock())


# ---------- helpers ----------
def build_request(username, password, state=None, secret=SECRET, with_ma=False, pid=7):
    auth = os.urandom(16)
    enc = radius.encrypt_password(password.encode(), secret, auth)
    attrs = [(radius.ATTR_USER_NAME, username.encode()),
             (radius.ATTR_USER_PASSWORD, enc)]
    if state is not None:
        attrs.append((radius.ATTR_STATE, state))
    if with_ma:
        attrs.append((radius.ATTR_MESSAGE_AUTHENTICATOR, b"\x00" * 16))
        raw = radius.build_packet(radius.ACCESS_REQUEST, pid, auth, attrs)
        attrs[-1] = (radius.ATTR_MESSAGE_AUTHENTICATOR, hmac.new(secret, raw, hashlib.md5).digest())
    return radius.build_packet(radius.ACCESS_REQUEST, pid, auth, attrs), auth


def response_attrs(resp):
    """Devolve dict {tipo: valor} com o primeiro atributo de cada tipo."""
    length = struct.unpack("!H", resp[2:4])[0]
    out, i = {}, 20
    while i < length:
        t, l = resp[i], resp[i + 1]
        out.setdefault(t, resp[i + 2:i + l])
        i += l
    return out


def check_response_auth(resp, req_auth, secret=SECRET):
    code, pid, length = resp[0], resp[1], struct.unpack("!H", resp[2:4])[0]
    attrs_bytes = resp[20:length]
    expected = radius.response_authenticator(code, pid, length, req_auth, attrs_bytes, secret)
    assert resp[4:20] == expected


def check_response_message_authenticator(resp, req_auth, secret=SECRET):
    length = struct.unpack("!H", resp[2:4])[0]
    i = 20
    while i < length:
        if resp[i] == radius.ATTR_MESSAGE_AUTHENTICATOR:
            value = resp[i + 2:i + 18]
            zeroed = resp[:i + 2] + b"\x00" * 16 + resp[i + 18:]
            # o cabeçalho da resposta usa o Request Authenticator (RFC 3579)
            zeroed = zeroed[:4] + req_auth + zeroed[20:]
            assert hmac.compare_digest(hmac.new(secret, zeroed, hashlib.md5).digest(), value)
            return
        i += resp[i + 1]
    raise AssertionError("resposta sem Message-Authenticator")


def enroll(svc, user_id="u1"):
    d = svc.totp_enroll(user_id)
    svc.totp_confirm(user_id, pyotp.TOTP(d["secret"]).now())
    return d["secret"]


def start_challenge(svc, clients, challenges, username="cesar", nas=NAS_IP, **kw):
    req, auth = build_request(username, PRIMARY, **kw)
    resp = radius.handle_request(req, nas, clients, svc, challenges)
    return resp, auth


# ---------- criptografia / pacotes ----------
def test_encrypt_decrypt_roundtrip():
    auth = os.urandom(16)
    for pw in ["123456", "a" * 16, "x" * 40]:
        enc = radius.encrypt_password(pw.encode(), SECRET, auth)
        assert radius.decrypt_password(enc, SECRET, auth) == pw.encode()


# ---------- fluxo em duas etapas ----------
def test_step1_returns_challenge_with_state(svc, clients, challenges):
    enroll(svc)
    resp, auth = start_challenge(svc, clients, challenges)
    assert resp[0] == radius.ACCESS_CHALLENGE
    check_response_auth(resp, auth)
    attrs = response_attrs(resp)
    assert radius.ATTR_STATE in attrs
    assert attrs[radius.ATTR_REPLY_MESSAGE].decode().startswith("Introduza")


def test_step2_totp_accept(svc, clients, challenges):
    secret = enroll(svc)
    resp, _ = start_challenge(svc, clients, challenges)
    state = response_attrs(resp)[radius.ATTR_STATE]
    req, auth = build_request("cesar", pyotp.TOTP(secret).now(), state=state)
    resp2 = radius.handle_request(req, NAS_IP, clients, svc, challenges)
    assert resp2[0] == radius.ACCESS_ACCEPT
    check_response_auth(resp2, auth)


def test_step2_wrong_code_reject_and_state_is_single_use(svc, clients, challenges):
    secret = enroll(svc)
    resp, _ = start_challenge(svc, clients, challenges)
    state = response_attrs(resp)[radius.ATTR_STATE]
    code = pyotp.TOTP(secret).now()
    bad = "000000" if code != "000000" else "111111"
    req, _ = build_request("cesar", bad, state=state)
    assert radius.handle_request(req, NAS_IP, clients, svc, challenges)[0] == radius.ACCESS_REJECT
    # o State foi consumido: nem o código certo funciona agora
    req, _ = build_request("cesar", code, state=state)
    assert radius.handle_request(req, NAS_IP, clients, svc, challenges)[0] == radius.ACCESS_REJECT


def test_wrong_primary_rejected_without_challenge(svc, clients, challenges):
    enroll(svc)
    req, _ = build_request("cesar", "errada")
    resp = radius.handle_request(req, NAS_IP, clients, svc, challenges)
    assert resp[0] == radius.ACCESS_REJECT


def test_user_without_second_factor_rejected(svc, clients, challenges):
    svc.create_user("u2", "outro")  # sem TOTP nem telemóvel
    req, _ = build_request("outro", PRIMARY)
    assert radius.handle_request(req, NAS_IP, clients, svc, challenges)[0] == radius.ACCESS_REJECT


def test_sms_second_factor(svc, clients, challenges):
    resp, auth = start_challenge(svc, clients, challenges)  # sem TOTP: envia SMS
    assert resp[0] == radius.ACCESS_CHALLENGE
    assert len(svc.gateway.sent) == 1
    code = re.search(r"\b(\d{6})\b", svc.gateway.sent[0]).group(1)
    state = response_attrs(resp)[radius.ATTR_STATE]
    req, auth2 = build_request("cesar", code, state=state)
    resp2 = radius.handle_request(req, NAS_IP, clients, svc, challenges)
    assert resp2[0] == radius.ACCESS_ACCEPT
    check_response_auth(resp2, auth2)


def test_state_bound_to_user(svc, clients, challenges):
    secret = enroll(svc)
    svc.create_user("u2", "outro")
    resp, _ = start_challenge(svc, clients, challenges)
    state = response_attrs(resp)[radius.ATTR_STATE]
    req, _ = build_request("outro", pyotp.TOTP(secret).now(), state=state)
    assert radius.handle_request(req, NAS_IP, clients, svc, challenges)[0] == radius.ACCESS_REJECT


def test_state_bound_to_nas(svc, clients, challenges):
    secret = enroll(svc)
    resp, _ = start_challenge(svc, clients, challenges)
    state = response_attrs(resp)[radius.ATTR_STATE]
    req, _ = build_request("cesar", pyotp.TOTP(secret).now(), state=state)
    assert radius.handle_request(req, OTHER_NAS, clients, svc, challenges)[0] == radius.ACCESS_REJECT


def test_state_expires(svc, clients):
    clock = Clock()
    store = radius.ChallengeStore(clock=clock, ttl=60)
    secret = enroll(svc)
    resp, _ = start_challenge(svc, clients, store)
    state = response_attrs(resp)[radius.ATTR_STATE]
    clock.now += 61
    req, _ = build_request("cesar", pyotp.TOTP(secret).now(), state=state)
    assert radius.handle_request(req, NAS_IP, clients, svc, store)[0] == radius.ACCESS_REJECT


def test_challenge_carries_message_authenticator(svc, clients, challenges):
    enroll(svc)
    req, auth = build_request("cesar", PRIMARY, with_ma=True)
    resp = radius.handle_request(req, NAS_IP, clients, svc, challenges)
    assert resp[0] == radius.ACCESS_CHALLENGE
    check_response_auth(resp, auth)
    check_response_message_authenticator(resp, auth)


# ---------- validações de transporte ----------
def test_unknown_user_rejected(svc, clients, challenges):
    req, _ = build_request("ninguem", PRIMARY)
    assert radius.handle_request(req, NAS_IP, clients, svc, challenges)[0] == radius.ACCESS_REJECT


def test_unknown_nas_dropped(svc, clients, challenges):
    req, _ = build_request("cesar", PRIMARY)
    assert radius.handle_request(req, "10.9.9.9", clients, svc, challenges) is None


def test_no_primary_configured_rejects_everything(clients, challenges):
    s = MfaService(FakeGateway())  # DenyAll por omissão
    s.create_user("u1", "cesar", phone="+244900000000")
    req, _ = build_request("cesar", PRIMARY)
    assert radius.handle_request(req, NAS_IP, clients, s, challenges)[0] == radius.ACCESS_REJECT


def test_message_authenticator_tampered_dropped(svc, clients, challenges):
    req, _ = build_request("cesar", PRIMARY, with_ma=True)
    tampered = bytearray(req)
    tampered[-1] ^= 0xFF
    assert radius.handle_request(bytes(tampered), NAS_IP, clients, svc, challenges) is None


def test_malformed_packet_dropped(svc, clients, challenges):
    assert radius.handle_request(b"\x01\x02", NAS_IP, clients, svc, challenges) is None


def test_parse_clients_env_format():
    assert radius.parse_clients("10.0.0.1=abc, 10.0.0.2=xyz") == {
        "10.0.0.1": b"abc", "10.0.0.2": b"xyz"}
    with pytest.raises(ValueError):
        radius.parse_clients("10.0.0.1")


# ---------- UDP de ponta a ponta ----------
def test_udp_two_step_roundtrip(svc, clients):
    secret = enroll(svc)
    store = radius.ChallengeStore()
    server = radius.make_server("127.0.0.1", 0, clients, svc, store)
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    clients["127.0.0.1"] = SECRET
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(5)
            req, auth = build_request("cesar", PRIMARY)
            s.sendto(req, ("127.0.0.1", port))
            resp, _ = s.recvfrom(4096)
            assert resp[0] == radius.ACCESS_CHALLENGE
            state = response_attrs(resp)[radius.ATTR_STATE]

            req2, auth2 = build_request("cesar", pyotp.TOTP(secret).now(), state=state)
            s.sendto(req2, ("127.0.0.1", port))
            resp2, _ = s.recvfrom(4096)
            assert resp2[0] == radius.ACCESS_ACCEPT
            check_response_auth(resp2, auth2)
    finally:
        server.shutdown()
        server.server_close()
