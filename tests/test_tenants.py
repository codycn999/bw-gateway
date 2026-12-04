"""Tenant isolation: several Bitwarden stores behind one gateway."""
import hashlib
import importlib
import json
import os
import sys
import uuid
from types import SimpleNamespace

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_app import DB_ID, KEY_A, KEY_D, FakeClient, ok  # noqa: E402

import grants as G  # noqa: E402
import tenants as T  # noqa: E402

ACME = {}


def _acme(key, value, project=None):
    sid = uuid.uuid4()
    ACME[sid] = SimpleNamespace(id=sid, key=key, value=value, note="", project_ids=[project] if project else [])
    return str(sid)


ACME_PROJ = str(uuid.uuid4())
ACME_ID = _acme("OPENAI_API_KEY", "sk-acme", ACME_PROJ)
ACME_OTHER = _acme("ACME_ONLY", "acme-only")


class AcmeSecrets:
    def list(self, org):
        return ok(SimpleNamespace(data=[SimpleNamespace(id=s.id, key=s.key, project_ids=s.project_ids)
                                        for s in ACME.values()]))

    def get(self, sid):
        return ok(ACME[uuid.UUID(str(sid))])

    def get_by_ids(self, ids):
        return ok(SimpleNamespace(data=[ACME[uuid.UUID(str(i))] for i in ids]))


class AcmeClient:
    def secrets(self):
        return AcmeSecrets()


MASTER = T.new_master_key()
ACME_KEY = "e" * 64
ACME_CHAT = "f" * 64


def bearer(k):
    return {"Authorization": "Bearer " + k}


def sha(k):
    return hashlib.sha256(k.encode()).hexdigest()


@pytest.fixture
def gw(monkeypatch, tmp_path):
    from fastapi.testclient import TestClient

    for k in list(os.environ):
        if k.startswith(("GATEWAY_", "BWS_")):
            monkeypatch.delenv(k)
    gfile = tmp_path / "state" / "grants.json"
    monkeypatch.setenv("BW_GATEWAY_CONFIG_FILE", "/nonexistent")
    monkeypatch.setenv("GATEWAY_GRANTS_FILE", str(gfile))
    monkeypatch.setenv("BWS_ACCESS_TOKEN", "0.fake")
    monkeypatch.setenv("BWS_ORGANIZATION_ID", str(uuid.uuid4()))
    monkeypatch.setenv("GATEWAY_KEY_CODY", sha(KEY_A) + ":OPENAI_*")
    monkeypatch.setenv("GATEWAY_KEY_CHAT", sha(KEY_D) + ":by-uuid")
    monkeypatch.setenv("GATEWAY_ADMIN_ALLOWED_EMAILS", "Owner@Gmail.com")
    monkeypatch.setenv("GATEWAY_MASTER_KEY", MASTER)
    monkeypatch.setenv("GATEWAY_RATE_PER_MIN", "1000")
    import app as appmod
    appmod = importlib.reload(appmod)

    def login(self):
        if self._client is None:
            token, org, _ = self._credentials()
            self._client = (FakeClient(), org) if self.tenant_id == T.DEFAULT else (AcmeClient(), org)
        return self._client

    monkeypatch.setattr(appmod.Vault, "_login", login)
    c = TestClient(appmod.app)
    c.appmod = appmod
    c.gfile = str(gfile)
    return c


def add_acme(gw, *, token="0.acme-token", disabled=False):
    reg = gw.appmod.REGISTRY
    master = T.parse_master_key(MASTER)
    reg.update(lambda d: T.create_tenant(d, "acme", "Acme", ["boss@acme.com"]))
    reg.update(lambda d: T.set_bitwarden(d, "acme", master, str(uuid.uuid4()), token))
    if disabled:
        reg.update(lambda d: T.set_disabled(d, "acme", True))
    store = gw.appmod.store_of("acme")
    store.update(lambda d: G.create_agent(d, "cody", sha(ACME_KEY), "", set()))
    store.update(lambda d: G.grant(d, "cody", ACME_PROJ, "project", "", "", set()))
    store.update(lambda d: G.create_agent(d, "chat", sha(ACME_CHAT), "", set()))
    store.update(lambda d: G.grant(d, "chat", ACME_OTHER, "secret", "", "", set()))


# -- crypto -------------------------------------------------------------------


def test_token_encryption_roundtrip_and_binding():
    m = T.parse_master_key(T.new_master_key())
    blob = T.encrypt_token(m, "acme", "0.secret-token")
    assert "secret-token" not in blob
    assert T.decrypt_token(m, "acme", blob) == "0.secret-token"
    with pytest.raises(Exception):
        T.decrypt_token(m, "other", blob)  # ciphertext moved to another tenant
    with pytest.raises(Exception):
        T.decrypt_token(T.parse_master_key(T.new_master_key()), "acme", blob)


def test_bad_master_key_is_ignored():
    assert T.parse_master_key("") is None
    assert T.parse_master_key("too-short") is None


# -- single-tenant installs are unchanged ---------------------------------------


def test_no_registry_means_one_default_tenant(gw):
    assert not os.path.exists(os.path.join(os.path.dirname(gw.gfile), "tenants.json"))
    ts = gw.appmod.REGISTRY.tenants()
    assert list(ts) == ["default"]
    assert ts["default"].owner_emails == ("owner@gmail.com",)
    assert ts["default"].grants_file == gw.gfile
    assert gw.get("/health").json()["tenants"] == 1
    assert gw.get("/v1/whoami", headers=bearer(KEY_A)).json() == {"agent": "cody", "allow": ["OPENAI_*"]}


def test_first_registry_write_keeps_default_on_env(gw):
    add_acme(gw)
    d = json.load(open(os.path.join(os.path.dirname(gw.gfile), "tenants.json")))
    assert d["tenants"]["default"]["bws"] == {"source": "env"}
    assert d["tenants"]["default"]["owner_emails"] == ["owner@gmail.com"]
    assert "0.acme-token" not in json.dumps(d)
    assert oct(os.stat(os.path.join(os.path.dirname(gw.gfile), "tenants.json")).st_mode & 0o777) == "0o600"
    # The default tenant's grants file stays where it was.
    assert gw.appmod.REGISTRY.get("default").grants_file == gw.gfile
    assert gw.appmod.REGISTRY.get("acme").grants_file.endswith(os.path.join("tenants", "acme", "grants.json"))


# -- isolation --------------------------------------------------------------------


def test_tenant_key_reads_only_its_own_store(gw):
    add_acme(gw)
    r = gw.get("/v1/whoami", headers=bearer(ACME_KEY)).json()
    assert r["agent"] == "cody" and r["tenant"] == "acme"
    assert [s["name"] for s in gw.get("/v1/secrets", headers=bearer(ACME_KEY)).json()["secrets"]] == \
        ["OPENAI_API_KEY"]
    assert gw.get("/v1/value/OPENAI_API_KEY", headers=bearer(ACME_KEY)).text == "sk-acme"
    assert gw.get("/v1/value/OPENAI_API_KEY", headers=bearer(KEY_A)).text == "sk-openai"
    assert gw.get("/v1/value/" + DB_ID, headers=bearer(ACME_KEY)).status_code == 404
    assert gw.get("/v1/projects/%s/secrets" % ACME_PROJ, headers=bearer(ACME_KEY)).json()["secrets"][0][
        "value"] == "sk-acme"


def test_by_uuid_cannot_cross_tenants(gw):
    add_acme(gw)
    # The default tenant's by-uuid key: an acme uuid does not exist in its store.
    assert gw.get("/v1/value/" + ACME_OTHER, headers=bearer(KEY_D)).status_code == 404
    assert gw.get("/v1/projects/%s/secrets" % ACME_PROJ, headers=bearer(KEY_D)).status_code == 404
    assert gw.get("/v1/value/" + DB_ID, headers=bearer(KEY_D)).text == "db-pass"
    # acme's "chat" has the same name as the default "chat" but only its own binding.
    assert gw.get("/v1/value/" + ACME_OTHER, headers=bearer(ACME_CHAT)).text == "acme-only"
    assert gw.get("/v1/value/" + DB_ID, headers=bearer(ACME_CHAT)).status_code == 404


def test_grant_in_one_tenant_does_not_leak(gw):
    add_acme(gw)
    # Binding the default "cody" to a uuid does not touch acme's "cody", and vice versa.
    gw.appmod.GRANTS.update(lambda d: G.grant(d, "cody", DB_ID, "secret", "", "", {"cody", "chat"}))
    assert gw.get("/v1/value/" + DB_ID, headers=bearer(KEY_A)).text == "db-pass"
    assert gw.get("/v1/value/" + DB_ID, headers=bearer(ACME_KEY)).status_code == 404
    assert "cody" not in G.panel_keys(gw.appmod.GRANTS.data()).values()


def test_disabled_tenant_keys_fail(gw):
    add_acme(gw, disabled=True)
    assert gw.get("/v1/whoami", headers=bearer(ACME_KEY)).status_code == 401
    assert gw.get("/v1/whoami", headers=bearer(KEY_A)).status_code == 200


def test_stored_token_is_decrypted_for_login(gw):
    add_acme(gw)
    vault = gw.appmod.vault_of(gw.appmod.Agent("cody", [], "acme"))
    token, org, server = vault._credentials()
    assert token == "0.acme-token" and server == "https://vault.bitwarden.com"
    assert org == gw.appmod.REGISTRY.get("acme").org_id


def test_new_token_logs_the_tenant_in_again(gw):
    add_acme(gw)
    assert gw.get("/v1/secrets", headers=bearer(ACME_KEY)).status_code == 200
    vault = gw.appmod.vault_of(gw.appmod.Agent("cody", [], "acme"))
    assert vault.logged_in
    master = T.parse_master_key(MASTER)
    gw.appmod.REGISTRY.update(lambda d: T.set_bitwarden(d, "acme", master, str(uuid.uuid4()), "0.new"))
    gw.appmod.runtime("acme")
    assert not vault.logged_in
    assert vault._credentials()[0] == "0.new"


def test_missing_master_key_gives_503_for_stored_tenant_only(gw, monkeypatch):
    add_acme(gw)
    monkeypatch.setattr(gw.appmod, "MASTER_KEY", None)
    assert gw.get("/v1/secrets", headers=bearer(ACME_KEY)).status_code == 503
    assert gw.get("/v1/secrets", headers=bearer(KEY_A)).status_code == 200


def test_unconfigured_tenant_gives_503(gw):
    gw.appmod.REGISTRY.update(lambda d: T.create_tenant(d, "new", "", ["n@x.com"]))
    gw.appmod.store_of("new").update(lambda d: G.create_agent(d, "a", sha("9" * 64), "", set()))
    assert gw.get("/v1/secrets", headers=bearer("9" * 64)).status_code == 503


def test_broken_registry_keeps_default_tenant(gw):
    add_acme(gw)
    with open(gw.appmod.REGISTRY.path, "w") as f:
        f.write("{not json")
    assert list(gw.appmod.REGISTRY.tenants()) == ["default"]
    assert gw.get("/v1/whoami", headers=bearer(ACME_KEY)).status_code == 401
    assert gw.get("/v1/whoami", headers=bearer(KEY_A)).status_code == 200


# -- registry rules ----------------------------------------------------------------


def test_registry_rules(gw):
    reg = gw.appmod.REGISTRY
    reg.update(lambda d: T.create_tenant(d, "acme", "", ["boss@acme.com"]))
    with pytest.raises(T.TenantError):
        reg.update(lambda d: T.create_tenant(d, "acme", "", ["x@y.com"]))
    with pytest.raises(T.TenantError):  # one Google account, one tenant
        reg.update(lambda d: T.create_tenant(d, "beta", "", ["OWNER@gmail.com"]))
    with pytest.raises(T.TenantError):
        reg.update(lambda d: T.create_tenant(d, "Bad_Id", "", ["x@y.com"]))
    with pytest.raises(T.TenantError):
        reg.update(lambda d: T.set_disabled(d, "default", True))
    with pytest.raises(T.TenantError):
        reg.update(lambda d: T.set_bitwarden(d, "acme", None, str(uuid.uuid4()), "t"))
    with pytest.raises(T.TenantError):
        reg.update(lambda d: T.set_bitwarden(d, "acme", T.parse_master_key(MASTER), "not-a-uuid", "t"))
    assert reg.for_email("Boss@Acme.com").id == "acme"
    assert reg.for_email("owner@gmail.com").id == "default"
    assert reg.for_email("stranger@gmail.com") is None
    assert all(e["detail"] != "t" for e in reg.data()["log"])


def test_cli(gw, monkeypatch, tmp_path, capsys):
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scripts"))
    cli = importlib.import_module("tenant")
    env = tmp_path / "env"
    env.write_text("GATEWAY_GRANTS_FILE=%s\nGATEWAY_MASTER_KEY=%s\nBWS_ACCESS_TOKEN=0.fake\n" % (gw.gfile, MASTER))
    monkeypatch.setenv("BW_GATEWAY_ENV", str(env))
    assert cli.main(["add", "acme", "boss@acme.com", "Acme"]) == 0
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt="": "0.cli-token")
    org = str(uuid.uuid4())
    assert cli.main(["set-bitwarden", "acme", org]) == 0
    capsys.readouterr()
    assert cli.main(["list"]) == 0
    out = capsys.readouterr().out
    assert "acme" in out and "token:set" in out and "0.cli-token" not in out
    t = gw.appmod.REGISTRY.get("acme")
    assert t.org_id == org and T.decrypt_token(T.parse_master_key(MASTER), "acme", t.token_enc) == "0.cli-token"
