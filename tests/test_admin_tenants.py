"""Admin panel isolation between tenants (one Google account = one secret store)."""
import hashlib
import json
import os
import re
import sys
import uuid

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_admin import PASSWORD, access, env, login  # noqa: E402,F401  (fixtures)
from test_app import DB_ID, FakeClient  # noqa: E402
from test_tenants import ACME_ID, ACME_OTHER, AcmeClient  # noqa: E402

import grants as G  # noqa: E402
import tenants as T  # noqa: E402

MASTER = T.parse_master_key(T.new_master_key())
BOSS = "boss@acme.com"


@pytest.fixture
def mt(access, monkeypatch):
    """Owner (default tenant) and boss (tenant acme), both through Cloudflare Access."""
    adminmod, token, remote, local, _ = access
    gw = adminmod.gw
    monkeypatch.setattr(gw, "MASTER_KEY", MASTER)

    def login_as(self):
        if self._client is None:
            token_, org, _ = self._credentials()
            if token_ == "0.bad":
                from fastapi import HTTPException
                raise HTTPException(status_code=502, detail="bitwarden login failed")
            self._client = (FakeClient(), org) if self.tenant_id == T.DEFAULT else (AcmeClient(), org)
        return self._client

    monkeypatch.setattr(gw.Vault, "_login", login_as)
    gw.REGISTRY.update(lambda d: T.create_tenant(d, "acme", "Acme 团队", [BOSS]))
    gw.REGISTRY.update(lambda d: T.set_bitwarden(d, "acme", MASTER, str(uuid.uuid4()), "0.acme"))
    # The owner's own store has a key with a binding.
    gw.store_of("default").update(lambda d: G.create_agent(d, "muse", hashlib.sha256(b"bwg_owner").hexdigest(), "owner note", set(), "bwg_owner"))
    gw.store_of("default").update(lambda d: G.grant(d, "muse", DB_ID, "secret", "DB_PASSWORD", "", set()))
    boss = remote(token(email=BOSS))
    owner = remote(token())
    owner.post("/login", data={"password": PASSWORD})
    return adminmod, gw, boss, owner, remote, token


def csrf_of(c, path="/"):
    return re.search(r"name=csrf value='([^']+)'", c.get(path).text).group(1)


def test_tenant_logs_in_with_google_only_and_sees_only_its_store(mt):
    adminmod, gw, boss, owner, _, _ = mt
    r = boss.get("/")
    assert r.status_code == 200          # no admin password for a tenant
    assert "Acme 团队" in r.text
    assert "/agent/muse" not in r.text and "owner note" not in r.text
    assert "/tenants" not in r.text
    assert boss.get("/tenants").status_code == 404
    page = boss.get("/secrets").text
    assert "ACME_ONLY" in page and "DB_PASSWORD" not in page and "ROOT_PASSWORD" not in page
    assert "/agent/muse" not in boss.get("/log").text
    assert boss.get("/agent/muse").status_code == 404
    assert boss.post("/agent/muse/key", data={"csrf": csrf_of(boss)}).status_code == 404


def test_tenant_keys_and_bindings_stay_in_their_store(mt):
    adminmod, gw, boss, owner, _, _ = mt
    csrf = csrf_of(boss)
    r = boss.post("/do", data={"csrf": csrf, "op": "create", "name": "muse"})   # same name as the owner's key
    key = re.search(r"(bwg_[A-Za-z0-9_-]+)", r.text).group(1)
    boss.post("/do", data={"csrf": csrf, "op": "grant", "agent": "muse", "target": ACME_OTHER})
    # Another tenant's uuid is not visible to this machine account.
    boss.post("/do", data={"csrf": csrf, "op": "grant", "agent": "muse", "target": DB_ID})
    assert "机器账户看不到" in boss.get("/").text
    acme = gw.store_of("acme").data()["agents"]["muse"]
    assert set(acme["grants"]) == {ACME_OTHER}
    owner_muse = gw.store_of("default").data()["agents"]["muse"]
    assert set(owner_muse["grants"]) == {DB_ID} and owner_muse["note"] == "owner note"
    # The new key reads acme's store through the gateway, and only that.
    from fastapi.testclient import TestClient
    api = TestClient(gw.app)
    h = {"Authorization": "Bearer " + key}
    assert api.get("/v1/whoami", headers=h).json()["tenant"] == "acme"
    assert api.get("/v1/value/" + ACME_OTHER, headers=h).text == "acme-only"
    assert api.get("/v1/value/" + DB_ID, headers=h).status_code == 404
    assert api.get("/v1/value/" + ACME_ID, headers=h).status_code == 404   # not bound


def test_settings_of_one_tenant_do_not_touch_another(mt):
    adminmod, gw, boss, owner, _, _ = mt
    boss.post("/do", data={"csrf": csrf_of(boss), "op": "setting", "key": "accent_color",
                           "value": "#123456", "back": "/settings"})
    assert gw.store_of("acme").data()["settings"]["accent_color"] == "#123456"
    assert "accent_color" not in gw.store_of("default").data().get("settings", {})
    # A tenant cannot switch the owner's password setting.
    boss.post("/do", data={"csrf": csrf_of(boss), "op": "setting", "key": "access_skip_password", "value": "1"})
    assert "access_skip_password" not in gw.store_of("default").data().get("settings", {})
    assert "不需要管理员密码" in boss.get("/settings").text


def test_session_does_not_cross_tenants(mt):
    adminmod, gw, boss, owner, remote, token = mt
    boss.get("/")
    cookie = boss.cookies.get("bwg_admin")
    other = remote(token())          # the owner's identity with the boss's cookie
    other.cookies.set("bwg_admin", cookie)
    assert other.get("/").status_code == 303


def test_tenant_bitwarden_connection_is_tested_then_saved(mt):
    adminmod, gw, boss, owner, _, _ = mt
    org = str(uuid.uuid4())
    boss.post("/do", data={"csrf": csrf_of(boss), "op": "bitwarden", "org_id": org, "token": "0.bad",
                           "back": "/settings"})
    assert "连接 Bitwarden 失败" in boss.get("/settings").text
    assert gw.REGISTRY.get("acme").org_id != org
    boss.post("/do", data={"csrf": csrf_of(boss), "op": "bitwarden", "org_id": org, "token": "0.good",
                           "back": "/settings"})
    page = boss.get("/settings").text
    assert "已保存" in page and "0.good" not in page
    t = gw.REGISTRY.get("acme")
    assert t.org_id == org and T.decrypt_token(MASTER, "acme", t.token_enc) == "0.good"
    assert "0.good" not in open(gw.REGISTRY.path).read()


def test_owner_manages_tenants(mt):
    adminmod, gw, boss, owner, remote, token = mt
    page = owner.get("/tenants").text
    assert "Acme 团队" in page and BOSS in page
    # The tenant page shows counts, not another tenant's keys.
    gw.store_of("acme").update(lambda d: G.create_agent(d, "secret-agent", hashlib.sha256(b"bwg_acme").hexdigest(), "", set(), "bwg_acme"))
    page = owner.get("/tenants").text
    assert "secret-agent" not in page and "bwg_acme" not in page
    csrf = csrf_of(owner, "/tenants")
    owner.post("/tenants/do", data={"csrf": csrf, "op": "create", "tenant": "beta", "name": "B",
                                    "emails": "b@beta.com"})
    assert "已新建租户 beta" in owner.get("/tenants").text
    owner.post("/tenants/do", data={"csrf": csrf, "op": "create", "tenant": "gamma", "emails": BOSS})
    assert "只能属于一个租户" in owner.get("/tenants").text
    assert gw.REGISTRY.get("gamma") is None
    # Disabling a tenant locks its owner out of the panel and its keys out of the gateway.
    assert boss.get("/").status_code == 200
    owner.post("/tenants/do", data={"csrf": csrf, "op": "disable", "tenant": "acme"})
    assert boss.get("/").status_code == 403
    owner.post("/tenants/do", data={"csrf": csrf, "op": "disable", "tenant": "default"})
    assert "默认租户不能停用" in owner.get("/tenants").text
    # The superadmin can set another tenant's token, still tested first.
    org = str(uuid.uuid4())
    owner.post("/tenants/do", data={"csrf": csrf, "op": "bitwarden", "tenant": "beta", "org_id": org,
                                    "token": "0.beta"})
    assert T.decrypt_token(MASTER, "beta", gw.REGISTRY.get("beta").token_enc) == "0.beta"
    log = json.load(open(gw.REGISTRY.path))["log"]
    assert all("0.beta" not in json.dumps(e) for e in log)


def test_tenant_ops_need_superadmin_and_csrf(mt):
    adminmod, gw, boss, owner, _, _ = mt
    r = boss.post("/tenants/do", data={"csrf": csrf_of(boss), "op": "create", "tenant": "evil", "emails": "e@x.com"})
    assert r.status_code == 404 and gw.REGISTRY.get("evil") is None
    r = owner.post("/tenants/do", data={"csrf": "wrong", "op": "create", "tenant": "evil", "emails": "e@x.com"})
    assert r.status_code == 403 and gw.REGISTRY.get("evil") is None


def test_unbound_google_account_gets_nothing(mt):
    adminmod, gw, boss, owner, remote, token = mt
    assert remote(token(email="stranger@gmail.com")).get("/").status_code == 403


def test_local_ssh_login_is_the_default_tenant(mt, env):
    adminmod, gw, boss, owner, _, _ = mt
    from fastapi.testclient import TestClient
    local = TestClient(adminmod.app, base_url="http://127.0.0.1:8081", follow_redirects=False)
    login(local)
    page = local.get("/").text
    assert "muse" in page and "/tenants" in page
