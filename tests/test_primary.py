from ldap3.core.exceptions import LDAPSocketOpenError

from app.primary import DenyAllAuthenticator, LdapAuthenticator


class FakeConn:
    """Substitui a ligação LDAP real; regista o DN usado e simula o bind."""

    def __init__(self, dn, password, valid, raise_on_bind=False):
        self.dn, self.password = dn, password
        self._valid = valid
        self._raise = raise_on_bind
        self.unbound = False

    def bind(self):
        if self._raise:
            raise LDAPSocketOpenError("servidor em baixo")
        return (self.dn, self.password) in self._valid

    def unbind(self):
        self.unbound = True


def make_auth(valid, raise_on_bind=False, log=None):
    def factory(dn, pwd):
        if log is not None:
            log.append(dn)
        return FakeConn(dn, pwd, valid, raise_on_bind)
    return LdapAuthenticator("ldaps://dc.test", "{username}@ucall.local",
                             connection_factory=factory)


VALID = {("cesar@ucall.local", "Senha-Forte-1")}


def test_correct_password_accepted():
    assert make_auth(VALID).verify("cesar", "Senha-Forte-1")


def test_wrong_password_rejected():
    assert not make_auth(VALID).verify("cesar", "errada")


def test_empty_password_never_binds():
    seen = []
    auth = make_auth(VALID, log=seen)
    assert not auth.verify("cesar", "")
    assert seen == []  # nem chega a ligar ao AD


def test_username_injection_rejected():
    seen = []
    auth = make_auth(VALID, log=seen)
    for bad in ["cesar,ou=admins", "x*", "a b", "../x", ""]:
        assert not auth.verify(bad, "Senha-Forte-1")
    assert seen == []


def test_ldap_error_means_reject_not_crash():
    assert not make_auth(VALID, raise_on_bind=True).verify("cesar", "Senha-Forte-1")


def test_deny_all():
    assert not DenyAllAuthenticator().verify("cesar", "Senha-Forte-1")


def test_ldaps_requires_valid_certificate():
    import ssl
    auth = LdapAuthenticator("ldaps://dc.ucall.co.ao", "{username}@ucall.co.ao")
    conn = auth._default_factory("cesar@ucall.co.ao", "x")
    assert conn.server.tls.validate == ssl.CERT_REQUIRED
    assert conn.server.ssl is True
