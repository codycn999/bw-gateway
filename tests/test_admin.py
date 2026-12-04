"""Tests for the admin panel (admin.py) and panel grants in the gateway."""
import hashlib
import importlib
import json
import os
import re
import sys
import uuid

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_app import (DB_ID, KEY_A, KEY_D, PROJ, SECRETS, FakeClient, FakeSecrets,  # noqa: E402
                      bearer)

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import grants as G  # noqa: E402

PASSWORD = "correct horse battery"
LOCAL = "http://127.0.0.1:8081"


@pytest.fixture
def env(monkeypatch, tmp_path):
    from fastapi.testclient import TestClient

    for k in list(os.environ):
        if k.startswith(("GATEWAY_", "BWS_")):
            monkeypatch.delenv(k)
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scripts"))
    mkhash = importlib.import_module("admin-password").make_hash
    monkeypatch.setenv("BW_GATEWAY_CONFIG_FILE", "/nonexistent")
    monkeypatch.setenv("GATEWAY_GRANTS_FILE", str(tmp_path / "state" / "grants.json"))
    monkeypatch.setenv("BWS_ACCESS_TOKEN", "0.fake")
    monkeypatch.setenv("BWS_ORGANIZATION_ID", str(uuid.uuid4()))
    monkeypatch.setenv("GATEWAY_KEY_CODY", hashlib.sha256(KEY_A.encode()).hexdigest() + ":OPENAI_*")
    monkeypatch.setenv("GATEWAY_KEY_CHAT", hashlib.sha256(KEY_D.encode()).hexdigest() + ":by-uuid")
    monkeypatch.setenv("GATEWAY_ADMIN_PASSWORD_HASH", mkhash(PASSWORD))
    monkeypatch.setenv("GATEWAY_RATE_PER_MIN", "1000")
    import app as appmod
    appmod = importlib.reload(appmod)
    monkeypatch.setattr(appmod.Vault, "_login", lambda self: (FakeClient(), "org"))
    import admin as adminmod
    adminmod = importlib.reload(adminmod)
    adminmod.LOCAL_PEERS.add("testclient")
    # Helpers called directly by tests act on the default tenant, like a local login.
    adminmod.CURRENT_TENANT.set("default")
    FakeSecrets.calls.clear()
    gw = TestClient(appmod.app)
    adm = TestClient(adminmod.app, base_url=LOCAL, follow_redirects=False)
    return gw, adm, adminmod, tmp_path


def login(adm):
    r = adm.post("/login", data={"password": PASSWORD})
    assert r.status_code == 303 and r.headers["location"] == "/"
    page = adm.get("/").text
    return re.search(r"name=csrf value='([^']+)'", page).group(1)


def do(adm, csrf, **fields):
    return adm.post("/do", data=dict(fields, csrf=csrf))


def create(adm, csrf, name):
    r = do(adm, csrf, op="create", name=name)
    assert r.status_code == 200, r.text
    return re.search(r"(bwg_[A-Za-z0-9_-]+)", r.text).group(1)


def flash(adm, path="/"):
    return adm.get(path).text


def test_guard_local_only(env):
    gw, adm, adminmod, _ = env
    from fastapi.testclient import TestClient
    assert TestClient(adminmod.app, base_url="http://evil.example:8081").get("/login").status_code == 403
    assert adm.get("/login", headers={"cf-connecting-ip": "1.2.3.4"}).status_code == 403
    assert adm.get("/login", headers={"x-forwarded-for": "1.2.3.4"}).status_code == 403
    adminmod.LOCAL_PEERS.discard("testclient")
    assert adm.get("/login").status_code == 403


def test_login_required_and_wrong_password(env):
    _, adm, _, _ = env
    r = adm.get("/")
    assert r.status_code == 303 and r.headers["location"] == "/login"
    r = adm.post("/login", data={"password": "nope"})
    assert "m=" in r.headers["location"]
    assert adm.get("/").status_code == 303
    r = adm.get("/login")
    assert "csp" not in r.text and "frame-ancestors 'none'" in r.headers["content-security-policy"]


def test_login_lockout(env):
    _, adm, _, _ = env
    for _ in range(5):
        adm.post("/login", data={"password": "nope"})
    r = adm.post("/login", data={"password": PASSWORD})
    assert "/login?m=" in r.headers["location"]


def test_csrf_and_origin(env):
    _, adm, _, _ = env
    csrf = login(adm)
    assert adm.post("/do", data={"op": "create", "name": "x"}).status_code == 403
    r = adm.post("/do", data={"op": "create", "name": "x", "csrf": csrf}, headers={"origin": "http://evil.example"})
    assert r.status_code == 403


def test_create_grant_revoke_flow(env):
    gw, adm, _, tmp = env
    csrf = login(adm)
    key = create(adm, csrf, "muse")
    h = bearer(key)
    assert gw.get("/v1/whoami", headers=h).json() == {"agent": "muse", "allow": []}
    assert gw.get("/v1/value/" + DB_ID, headers=h).status_code == 404

    r = do(adm, csrf, op="grant", agent="muse", target=DB_ID.upper(), back="/agent/muse")
    assert r.status_code == 303
    assert "已把机密 DB_PASSWORD 绑定给 muse" in flash(adm, "/agent/muse")
    assert gw.get("/v1/value/" + DB_ID, headers=h).text == "db-pass"
    assert [s["name"] for s in gw.get("/v1/secrets", headers=h).json()["secrets"]] == ["DB_PASSWORD"]
    assert gw.get("/v1/value/DB_USER", headers=h).status_code == 404

    # Panel keys remain recoverable; the state file stays owner-only.
    raw = (tmp / "state" / "grants.json").read_text()
    assert json.loads(raw)["agents"]["muse"]["key"] == key
    assert hashlib.sha256(key.encode()).hexdigest() in raw
    assert oct(os.stat(tmp / "state" / "grants.json").st_mode & 0o777) == "0o600"

    do(adm, csrf, op="revoke", agent="muse", target=DB_ID, back="/agent/muse")
    assert gw.get("/v1/value/" + DB_ID, headers=h).status_code == 404
    assert gw.get("/v1/secrets", headers=h).json()["secrets"] == []


def test_grant_project_and_pick(env):
    gw, adm, _, _ = env
    csrf = login(adm)
    key = create(adm, csrf, "ci")
    do(adm, csrf, op="grant", agent="ci", pick=PROJ)
    r = gw.get("/v1/projects/%s/secrets" % PROJ, headers=bearer(key))
    assert [s["name"] for s in r.json()["secrets"]] == ["DB_PASSWORD", "DB_USER"]
    assert sorted(s["name"] for s in gw.get("/v1/secrets", headers=bearer(key)).json()["secrets"]) == \
        ["DB_PASSWORD", "DB_USER"]


def test_grant_unknown_or_bad_uuid(env):
    _, adm, _, _ = env
    csrf = login(adm)
    create(adm, csrf, "muse")
    do(adm, csrf, op="grant", agent="muse", target=str(uuid.uuid4()), back="/agent/muse")
    assert "机器账户看不到这个 UUID" in flash(adm, "/agent/muse")
    do(adm, csrf, op="grant", agent="muse", target="'><script>", back="/agent/muse")
    page = flash(adm, "/agent/muse")
    assert "不是合法的 UUID" in page and "<script>" not in page
    do(adm, csrf, op="grant", agent="ghost", target=DB_ID)
    assert "没有这个网关 key" in flash(adm)


def test_move_between_agents(env):
    gw, adm, _, _ = env
    csrf = login(adm)
    k1, k2 = create(adm, csrf, "a1"), create(adm, csrf, "a2")
    do(adm, csrf, op="grant", agent="a1", target=DB_ID)
    do(adm, csrf, op="move", agent="a1", to="a2", target=DB_ID)
    assert gw.get("/v1/value/" + DB_ID, headers=bearer(k1)).status_code == 404
    assert gw.get("/v1/value/" + DB_ID, headers=bearer(k2)).text == "db-pass"
    assert "从 a1 转移" in adm.get("/agent/a2").text


def test_env_agent_grants_and_disable(env):
    gw, adm, _, _ = env
    csrf = login(adm)
    h = bearer(KEY_A)
    assert gw.get("/v1/value/" + DB_ID, headers=h).status_code == 404
    do(adm, csrf, op="grant", agent="cody", target=DB_ID)
    assert gw.get("/v1/value/" + DB_ID, headers=h).text == "db-pass"
    assert gw.get("/v1/value/OPENAI_API_KEY", headers=h).text == "sk-openai"  # env rule still applies
    do(adm, csrf, op="disable", agent="cody")
    assert gw.get("/v1/whoami", headers=h).status_code == 401
    do(adm, csrf, op="enable", agent="cody")
    assert gw.get("/v1/whoami", headers=h).status_code == 200
    # env keys cannot be rotated or deleted from the panel
    do(adm, csrf, op="delete", agent="cody", confirm="cody")
    assert "只能在 VM 上删除" in flash(adm)
    do(adm, csrf, op="rotate", agent="cody")
    assert "只能在 VM 上更换" in flash(adm)
    # and a panel agent may not take an env name
    do(adm, csrf, op="create", name="cody")
    assert "配置文件里已有同名 key" in flash(adm)


def test_rotate_and_delete(env):
    gw, adm, _, _ = env
    csrf = login(adm)
    old = create(adm, csrf, "muse")
    do(adm, csrf, op="grant", agent="muse", target=DB_ID)
    r = do(adm, csrf, op="rotate", agent="muse")
    new = re.search(r"(bwg_[A-Za-z0-9_-]+)", r.text).group(1)
    assert gw.get("/v1/whoami", headers=bearer(old)).status_code == 401
    assert gw.get("/v1/value/" + DB_ID, headers=bearer(new)).text == "db-pass"
    do(adm, csrf, op="delete", agent="muse", confirm="wrong")
    assert "确认删除" in flash(adm)
    do(adm, csrf, op="delete", agent="muse", confirm="muse")
    assert gw.get("/v1/whoami", headers=bearer(new)).status_code == 401


def read_key(adm, csrf, name="muse", **kwargs):
    return adm.post("/agent/%s/key" % name, data={"csrf": csrf},
                    headers={"accept": "application/json"}, **kwargs)


def test_rename_keeps_credentials_grants_and_metadata(env):
    gw, adm, adminmod, tmp = env
    csrf = login(adm)
    key = create(adm, csrf, "muse")
    do(adm, csrf, op="note", agent="muse", note="keep key note")
    do(adm, csrf, op="grant", agent="muse", target=DB_ID, note="keep secret note")
    do(adm, csrf, op="grant", agent="muse", target=PROJ, note="keep project note")
    before = json.loads(json.dumps(adminmod.gw.store_of("default").data()["agents"]["muse"]))
    page = adm.get("/agent/muse").text
    assert "name=new_name" in page and "修改名称" in page

    r = do(adm, csrf, op="rename", agent="muse", new_name=" Production-CI ", back="/agent/muse")
    assert r.status_code == 303 and r.headers["location"] == "/agent/production-ci"
    state = adminmod.gw.store_of("default").data()
    assert "muse" not in state["agents"]
    assert state["agents"]["production-ci"] == before
    assert state["log"][-1]["action"] == "rename"
    assert state["log"][-1]["agent"] == "production-ci"
    assert state["log"][-1]["target"] == "muse"
    assert any(e["action"] == "create" and e["agent"] == "muse" for e in state["log"])
    assert adm.get("/agent/muse").status_code == 404
    assert read_key(adm, csrf, "muse").status_code == 404
    assert read_key(adm, csrf, "production-ci").json() == {"key": key}
    assert gw.get("/v1/whoami", headers=bearer(key)).json()["agent"] == "production-ci"
    assert gw.get("/v1/value/" + DB_ID, headers=bearer(key)).text == "db-pass"
    assert gw.get("/v1/value/DB_USER", headers=bearer(key)).status_code == 200
    for path in ("/", "/agent/production-ci", "/secrets", "/log"):
        page = adm.get(path).text
        assert "production-ci" in page and key not in page
    assert "href='/agent/muse'" not in adm.get("/").text
    assert G.GrantStore(str(tmp / "state" / "grants.json")).data()["agents"]["production-ci"] == before
    do(adm, csrf, op="note", agent="production-ci", note="after rename")
    assert adminmod.gw.store_of("default").data()["agents"]["production-ci"]["note"] == "after rename"


@pytest.mark.parametrize("new_name", ["", "../muse", "<script>", "x" * 41, "cody", "other", "orphan"])
def test_rename_rejects_invalid_and_taken_names_atomically(env, new_name):
    _, adm, adminmod, tmp = env
    csrf = login(adm)
    create(adm, csrf, "muse")
    create(adm, csrf, "other")
    adminmod.gw.store_of("default").update(lambda d: G.set_note(d, "orphan", "removed env key", {"orphan"}))
    before = (tmp / "state" / "grants.json").read_bytes()
    do(adm, csrf, op="rename", agent="muse", new_name=new_name, back="/agent/muse")
    assert (tmp / "state" / "grants.json").read_bytes() == before
    assert "role='alert'" in adm.get("/agent/muse").text


def test_rename_disabled_and_hash_only_keys(env):
    gw, adm, adminmod, _ = env
    csrf = login(adm)
    key = create(adm, csrf, "muse")
    do(adm, csrf, op="grant", agent="muse", target=DB_ID)
    do(adm, csrf, op="disable", agent="muse")
    do(adm, csrf, op="rename", agent="muse", new_name="renamed")
    assert adminmod.gw.store_of("default").data()["agents"]["renamed"]["disabled"]
    assert gw.get("/v1/whoami", headers=bearer(key)).status_code == 401
    do(adm, csrf, op="enable", agent="renamed")
    assert gw.get("/v1/value/" + DB_ID, headers=bearer(key)).text == "db-pass"

    old_key = "bwg_hash_only_for_rename"
    adminmod.gw.store_of("default").update(lambda d: G.create_agent(d, "legacy", hashlib.sha256(old_key.encode()).hexdigest(), "", set()))
    do(adm, csrf, op="rename", agent="legacy", new_name="legacy-renamed")
    assert read_key(adm, csrf, "legacy-renamed").status_code == 409
    assert gw.get("/v1/whoami", headers=bearer(old_key)).json()["agent"] == "legacy-renamed"


def test_rename_same_name_and_missing_or_env_keys(env):
    _, adm, adminmod, tmp = env
    csrf = login(adm)
    create(adm, csrf, "muse")
    before = (tmp / "state" / "grants.json").read_bytes()
    do(adm, csrf, op="rename", agent="muse", new_name="MUSE")
    assert (tmp / "state" / "grants.json").read_bytes() == before
    for name in ("ghost", "cody"):
        do(adm, csrf, op="rename", agent=name, new_name="renamed")
        assert (tmp / "state" / "grants.json").read_bytes() == before
    page = adm.get("/agent/cody").text
    assert "name=new_name" not in page
    assert "只能在 VM 上修改名称" in page


def test_rename_requires_session_csrf_and_same_origin(env):
    _, adm, _, tmp = env
    fields = {"op": "rename", "agent": "muse", "new_name": "renamed"}
    assert adm.post("/do", data=fields).status_code == 303
    csrf = login(adm)
    create(adm, csrf, "muse")
    before = (tmp / "state" / "grants.json").read_bytes()
    assert adm.post("/do", data=fields).status_code == 403
    assert adm.post("/do", data=dict(fields, csrf=csrf), headers={"origin": "https://evil.example"}).status_code == 403
    assert (tmp / "state" / "grants.json").read_bytes() == before


def test_saved_key_available_after_reload_and_login(env):
    gw, adm, adminmod, tmp = env
    csrf = login(adm)
    key = create(adm, csrf, "muse")
    assert "data-key-copy" in adm.get("/").text
    assert "data-reveal" in adm.get("/agent/muse").text
    # Ordinary pages and audit logs don't embed the key.
    for path in ("/", "/agent/muse", "/secrets", "/log"):
        assert key not in adm.get(path).text
    adminmod.gw._RUNTIMES["default"] = (adminmod.gw.VAULT, G.GrantStore(str(tmp / "state" / "grants.json")))
    adm.post("/logout", data={"csrf": csrf})
    csrf = login(adm)
    r = read_key(adm, csrf)
    assert r.status_code == 200 and r.json() == {"key": key}
    assert r.headers["cache-control"] == "no-store"
    assert gw.get("/v1/whoami", headers=bearer(key)).json() == {"agent": "muse", "allow": []}
    assert key not in gw.get("/v1/whoami", headers=bearer(key)).text
    # A browser without JavaScript can still submit the copy form and select the key.
    r = adm.post("/agent/muse/key", data={"csrf": csrf})
    assert r.status_code == 200 and key in r.text
    assert "<noscript>" in r.text


def test_copy_key_requires_session_csrf_and_same_origin(env):
    _, adm, _, _ = env
    assert read_key(adm, "wrong").status_code == 303
    csrf = login(adm)
    create(adm, csrf, "muse")
    assert read_key(adm, "wrong").status_code == 403
    assert adm.post("/agent/muse/key").status_code == 403
    r = adm.post("/agent/muse/key", data={"csrf": csrf}, headers={"origin": "https://evil.example"})
    assert r.status_code == 403
    assert adm.get("/agent/muse/key").status_code == 405
    adm.post("/logout", data={"csrf": csrf})
    assert read_key(adm, csrf).status_code == 303


def test_copy_after_rotation_and_deletion(env):
    gw, adm, _, tmp = env
    csrf = login(adm)
    old = create(adm, csrf, "muse")
    do(adm, csrf, op="grant", agent="muse", target=DB_ID)
    r = do(adm, csrf, op="rotate", agent="muse")
    new = re.search(r"(bwg_[A-Za-z0-9_-]+)", r.text).group(1)
    assert new != old and read_key(adm, csrf).json() == {"key": new}
    assert old not in (tmp / "state" / "grants.json").read_text()
    assert gw.get("/v1/whoami", headers=bearer(old)).status_code == 401
    assert gw.get("/v1/value/" + DB_ID, headers=bearer(new)).text == "db-pass"
    do(adm, csrf, op="delete", agent="muse", confirm="muse")
    assert read_key(adm, csrf).status_code == 404
    assert new not in (tmp / "state" / "grants.json").read_text()


def test_legacy_and_env_keys_remain_hash_only(env):
    gw, adm, adminmod, _ = env
    csrf = login(adm)
    old = "bwg_legacy_only_hash"
    adminmod.gw.store_of("default").update(lambda d: G.create_agent(d, "legacy", hashlib.sha256(old.encode()).hexdigest(), "", set()))
    assert gw.get("/v1/whoami", headers=bearer(old)).json() == {"agent": "legacy", "allow": []}
    assert read_key(adm, csrf, "legacy").status_code == 409
    assert "更换 key" in adm.get("/agent/legacy").text
    assert "data-key-copy" not in adm.get("/agent/cody").text
    assert read_key(adm, csrf, "cody").status_code == 404
    assert read_key(adm, csrf, "ghost").status_code == 404
    do(adm, csrf, op="rotate", agent="legacy")
    assert read_key(adm, csrf, "legacy").status_code == 200
    assert gw.get("/v1/whoami", headers=bearer(old)).status_code == 401


def test_copy_refuses_inconsistent_key_and_store_drops_stale_key(env):
    _, adm, adminmod, _ = env
    csrf = login(adm)
    key = create(adm, csrf, "muse")
    adminmod.gw.store_of("default").update(lambda d: d["agents"]["muse"].update(key="wrong-key"))
    assert read_key(adm, csrf).status_code == 409
    adminmod.gw.store_of("default").update(lambda d: G.rotate_key(d, "muse", hashlib.sha256(key.encode()).hexdigest()))
    assert "key" not in adminmod.gw.store_of("default").data()["agents"]["muse"]
    with pytest.raises(G.GrantError, match="不匹配"):
        adminmod.gw.store_of("default").update(lambda d: G.rotate_key(d, "muse", "a" * 64, key))


def test_copy_script_and_csp(env):
    _, adm, _, _ = env
    login(adm)
    r = adm.get("/")
    assert 'src="/assets/admin.js"' in r.text
    csp = r.headers["content-security-policy"]
    assert "script-src 'self'" in csp and "connect-src 'self'" in csp
    assert "script-src 'unsafe-inline'" not in csp
    script = adm.get("/assets/admin.js")
    assert script.status_code == 200
    assert script.headers["content-type"].startswith("application/javascript")


def test_pages_render_without_values(env):
    _, adm, _, _ = env
    csrf = login(adm)
    create(adm, csrf, "muse")
    do(adm, csrf, op="grant", agent="muse", target=DB_ID)
    pages = [adm.get(p) for p in ("/", "/agent/muse", "/agent/chat", "/secrets", "/log")]
    assert all(p.status_code == 200 for p in pages)
    text = "".join(p.text for p in pages)
    for s in SECRETS.values():
        assert len(s.value) < 4 or s.value not in text
    assert "by-uuid" in pages[0].text
    assert "DB_PASSWORD" in pages[3].text and "muse" in pages[3].text
    assert "绑定" in pages[4].text
    assert adm.get("/agent/ghost").status_code == 404


def test_logout(env):
    _, adm, _, _ = env
    csrf = login(adm)
    adm.post("/logout", data={"csrf": csrf})
    assert adm.get("/").status_code == 303


def test_store_reloads_on_change_and_fails_closed(tmp_path):
    path = str(tmp_path / "g.json")
    writer, reader = G.GrantStore(path), G.GrantStore(path)
    assert reader.data()["agents"] == {}
    writer.update(lambda d: G.create_agent(d, "x", "a" * 64, "", set()))
    assert "x" in reader.data()["agents"]
    writer.update(lambda d: G.grant(d, "x", DB_ID, "secret", "DB", "", set()))
    assert DB_ID in reader.data()["agents"]["x"]["grants"]
    with open(path, "w") as f:
        f.write("{broken")
    assert reader.data()["agents"] == {}
    assert json.loads(json.dumps(G.empty()))["version"] == 1


# ---------------------------------------------------------------------------
# Remote access through the Cloudflare tunnel, behind Cloudflare Access
# ---------------------------------------------------------------------------

TEAM = "myteam.cloudflareaccess.com"
AUD = "a" * 64
REMOTE = "https://admin.example.com"


@pytest.fixture
def access(env, monkeypatch):
    import time as _t

    import jwt
    from cryptography.hazmat.primitives.asymmetric import rsa
    from fastapi.testclient import TestClient

    monkeypatch.setenv("GATEWAY_ADMIN_ACCESS_TEAM_DOMAIN", "https://" + TEAM + "/")
    monkeypatch.setenv("GATEWAY_ADMIN_ACCESS_AUD", AUD)
    monkeypatch.setenv("GATEWAY_ADMIN_ALLOWED_EMAILS", "Owner@Example.com, second@example.com")
    import admin as adminmod
    adminmod = importlib.reload(adminmod)
    adminmod.LOCAL_PEERS.add("testclient")
    # The gateway module was loaded before these settings; give its tenant
    # registry the same config (the default tenant's Google accounts).
    monkeypatch.setattr(adminmod.gw.REGISTRY, "cfg", adminmod._cfg)
    adminmod.gw.REGISTRY._sig = object()
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    monkeypatch.setattr(adminmod, "access_signing_key", lambda token: key.public_key())

    def token(email="owner@example.com", aud=AUD, iss="https://" + TEAM, exp=600, signer=key):
        now = int(_t.time())
        return jwt.encode({"email": email, "aud": [aud], "iss": iss, "iat": now, "exp": now + exp},
                          signer, algorithm="RS256")

    def remote(tok=None):
        c = TestClient(adminmod.app, base_url=REMOTE, follow_redirects=False)
        c.headers.update({"cf-connecting-ip": "203.0.113.9", "cf-ray": "x"})
        if tok:
            c.headers["cf-access-jwt-assertion"] = tok
        return c

    local = TestClient(adminmod.app, base_url=LOCAL, follow_redirects=False)
    return adminmod, token, remote, local, other


def test_access_required_through_tunnel(access):
    adminmod, token, remote, local, other = access
    assert adminmod.ACCESS_ON
    assert remote().get("/login").status_code == 403
    assert remote(token()).get("/login").status_code == 200
    assert remote(token(email="Second@example.com")).get("/login").status_code == 200
    for bad in (token(email="intruder@example.com"), token(aud="b" * 64), token(iss="https://evil.cloudflareaccess.com"),
                token(exp=-120), token(signer=other), "not-a-jwt"):
        assert remote(bad).get("/login").status_code == 403
    # loopback without proxy headers still works (SSH port-forward)
    assert local.get("/login").status_code == 200


def test_access_login_still_needs_password(access):
    _, token, remote, _, _ = access
    c = remote(token())
    assert c.post("/login", data={"password": "nope"}).headers["location"].startswith("/login?m=")
    r = c.post("/login", data={"password": PASSWORD})
    assert r.status_code == 303 and "secure" in r.headers["set-cookie"].lower()
    # Strict would be withheld on the redirect chain back from the Access login
    assert "samesite=lax" in r.headers["set-cookie"].lower()
    assert c.get("/").status_code == 200


def test_session_bound_to_identity(access):
    _, token, remote, local, _ = access
    c = remote(token())
    c.post("/login", data={"password": PASSWORD})
    cookie = c.cookies.get("bwg_admin")
    # same cookie, other identity or no tunnel: logged out
    d = remote(token(email="second@example.com"))
    d.cookies.set("bwg_admin", cookie)
    assert d.get("/").status_code == 303
    local.cookies.set("bwg_admin", cookie)
    assert local.get("/").status_code == 303


def test_access_off_refuses_tunnel(env):
    _, adm, adminmod, _ = env
    assert not adminmod.ACCESS_ON
    assert adm.get("/login", headers={"cf-access-jwt-assertion": "x", "cf-ray": "y"}).status_code == 403


def test_referrer_policy_keeps_origin_on_posts(env):
    # "no-referrer" makes browsers send "Origin: null" on form posts, which the
    # origin check refuses; same-origin keeps the real origin.
    _, adm, _, _ = env
    assert adm.get("/login").headers["referrer-policy"] == "same-origin"
    r = adm.post("/login", data={"password": PASSWORD}, headers={"origin": LOCAL})
    assert r.status_code == 303 and r.headers["location"] == "/"
    assert adm.post("/login", data={"password": PASSWORD}, headers={"origin": "null"}).status_code == 403


def test_access_can_skip_password(access, monkeypatch):
    adminmod, token, remote, local, _ = access
    # off by default: the password page shows
    c = remote(token())
    assert "type=password" in c.get("/login").text
    monkeypatch.setattr(adminmod, "ACCESS_SKIP_PASSWORD_DEFAULT", True)
    r = c.get("/login")
    assert r.status_code == 303 and r.headers["location"] == "/"
    assert c.get("/").status_code == 200
    # any page opens the session on the spot: no /login round trip to loop on
    d = remote(token(email="second@example.com"))
    r = d.get("/secrets")
    assert r.status_code == 200 and "samesite=lax" in r.headers["set-cookie"].lower()
    assert "secure" in r.headers["set-cookie"].lower()
    assert "set-cookie" not in d.get("/").headers          # cookie reused, no new session
    # even if the browser drops the cookie, the page still renders instead of redirecting
    d.cookies.clear()
    assert d.get("/").status_code == 200
    # loopback still needs the password, and a bad token still gets 403
    assert "type=password" in local.get("/login").text
    assert remote(token(email="intruder@example.com")).get("/login").status_code == 403


def test_skip_password_needs_access(env, monkeypatch):
    monkeypatch.setenv("GATEWAY_ADMIN_ACCESS_SKIP_PASSWORD", "1")
    import admin as adminmod
    adminmod = importlib.reload(adminmod)
    assert not adminmod.skip_password()


def test_logout_through_access_ends_access_session(access, monkeypatch):
    adminmod, token, remote, local, _ = access
    monkeypatch.setattr(adminmod, "ACCESS_SKIP_PASSWORD_DEFAULT", True)
    c = remote(token())
    c.get("/login")
    csrf = re.search(r"name=csrf value='([^']+)'", c.get("/").text).group(1)
    r = c.post("/logout", data={"csrf": csrf})
    assert r.headers["location"] == "/cdn-cgi/access/logout"
    # locally, logout goes back to the password page
    csrf = login(local)
    assert local.post("/logout", data={"csrf": csrf}).headers["location"] == "/login"


def test_password_setting_in_panel(access):
    adminmod, token, remote, local, _ = access
    c = remote(token())
    c.post("/login", data={"password": PASSWORD})
    page = c.get("/settings").text
    csrf = re.search(r"name=csrf value='([^']+)'", page).group(1)
    assert "改为不需要密码" in page
    c.post("/do", data={"csrf": csrf, "op": "setting", "key": "access_skip_password", "value": "1"})
    assert adminmod.skip_password()
    d = remote(token())
    assert d.get("/login").headers["location"] == "/"          # straight in
    assert "type=password" in local.get("/login").text           # SSH still asks
    c.post("/do", data={"csrf": csrf, "op": "setting", "key": "access_skip_password", "value": "0"})
    assert not adminmod.skip_password()
    assert "type=password" in remote(token()).get("/login").text
    c.post("/do", data={"csrf": csrf, "op": "setting", "key": "nope", "value": "1"})
    assert "未知设置" in c.get("/settings").text
    assert "设置" in c.get("/log").text


def test_broad_keys_not_on_binding_page(env):
    _, adm, _, _ = env
    csrf = login(adm)
    create(adm, csrf, "muse")
    page = adm.get("/secrets").text
    assert "不在下表中：chat" in page
    assert "value='chat'" not in page and "value='muse'" in page
    assert "chat · by-uuid" not in page


def test_csp_lets_logout_reach_access_team_domain(access, env):
    # Chrome applies form-action to redirects after a form post: the logout
    # chain ends on the team domain, so it must be allowed.
    _, token, remote, local, _ = access
    csp = remote(token()).get("/login").headers["content-security-policy"]
    assert "form-action 'self' https://" + TEAM + ";" in csp


def test_csp_local_only_without_access(env):
    _, adm, _, _ = env
    assert "form-action 'self';" in adm.get("/login").headers["content-security-policy"]


def test_accent_setting_persists_across_sessions_and_pages(env):
    _, adm, adminmod, tmp = env
    csrf = login(adm)
    do(adm, csrf, op="setting", key="accent_color", value="#7C9CFF", back="/settings")
    saved = json.loads((tmp / "state" / "grants.json").read_text())
    assert saved["settings"]["accent_color"] == "#7c9cff"
    assert saved["log"][-1]["target"] == "accent_color"
    # Reopen the persisted store, as a restarted admin process would.
    adminmod.gw._RUNTIMES["default"] = (adminmod.gw.VAULT, G.GrantStore(str(tmp / "state" / "grants.json")))
    for path in ("/", "/secrets", "/agent/chat", "/log", "/settings"):
        assert "--acc:#7c9cff;" in adm.get(path).text
    adm.post("/logout", data={"csrf": csrf})
    assert "--acc:#7c9cff;" in adm.get("/login").text
    csrf = login(adm)
    do(adm, csrf, op="setting", key="accent_color", value=adminmod.DEFAULT_ACCENT)
    assert adminmod.accent_color() == adminmod.DEFAULT_ACCENT


@pytest.mark.parametrize("value", ["#fff", "red", "#123456;}", "</style><script>alert(1)</script>", "#123456\ncolor:red", ""])
def test_accent_setting_rejects_invalid_css(env, value):
    _, adm, adminmod, _ = env
    csrf = login(adm)
    before = json.dumps(adminmod.gw.store_of("default").data(), sort_keys=True)
    do(adm, csrf, op="setting", key="accent_color", value=value, back="/settings")
    page = adm.get("/settings").text
    assert "强调色格式不正确" in page
    assert json.dumps(adminmod.gw.store_of("default").data(), sort_keys=True) == before
    assert adminmod.accent_color() == adminmod.DEFAULT_ACCENT


def test_accent_setting_requires_login_and_csrf(env):
    _, adm, adminmod, _ = env
    fields = {"op": "setting", "key": "accent_color", "value": "#112233"}
    assert adm.post("/do", data=fields).status_code == 303
    login(adm)
    assert adm.post("/do", data=fields).status_code == 403
    assert adminmod.accent_color() == adminmod.DEFAULT_ACCENT


@pytest.mark.parametrize("color", ["#000000", "#ffffff", "#0000ff", "#ff0000", "#777777", "#b4ed72", "#7ac143"])
def test_custom_accent_has_readable_text(env, color):
    _, _, adminmod, _ = env
    adminmod.gw.store_of("default").update(lambda d: G.set_setting(d, "accent_color", color))
    css = adminmod.theme_css()
    blocks = re.findall(r"--acc:(#[0-9a-f]{6});--acc-hover:(#[0-9a-f]{6});--acc-ink:(#[0-9a-f]{6})", css)
    assert len(blocks) == 3  # light, dark, system-dark
    for normal, hover, ink in blocks:
        for shade in (normal, hover):
            assert adminmod.contrast(adminmod.hex_rgb(ink), adminmod.hex_rgb(shade)) >= 4.5
    text = re.search(r"--acc-text:(#[0-9a-f]{6})", css).group(1)
    assert adminmod.contrast(adminmod.hex_rgb(text), [0x24 / 255] * 3) >= 4.5


@pytest.mark.parametrize("value", ["</style>", None, 123, ["#123456"]])
def test_invalid_stored_accent_falls_back(env, value):
    _, adm, adminmod, _ = env
    adminmod.gw.store_of("default").update(lambda d: G.set_setting(d, "accent_color", value))
    assert adminmod.accent_color() == adminmod.DEFAULT_ACCENT
    assert adm.get("/login").status_code == 200


@pytest.fixture
def named_groups(env, monkeypatch):
    """A prefix spans projects and contains duplicate names and nested paths."""
    names = ["ops/token", "ops2/token", "ops/nested/password", "ops//user",
             "Ops/token", "ops-extra/token", "PLAIN", "/leading"]
    members = {}
    for (sid, secret), name in zip(SECRETS.items(), names):
        monkeypatch.setattr(secret, "key", name)
        members.setdefault(name.partition("/")[0] if "/" in name else "", set()).add(str(sid))
    # One duplicate name in the same group, in a different project.
    from types import SimpleNamespace
    sid = uuid.uuid4()
    monkeypatch.setitem(SECRETS, sid, SimpleNamespace(
        id=sid, key="ops/token", value="duplicate-group-value", note="", project_ids=[str(uuid.uuid4())]))
    members["ops"].add(str(sid))
    members["ops/nested"] = {str(sid) for sid, sec in SECRETS.items() if sec.key == "ops/nested/password"}
    return members


def test_name_prefix_groups_and_project_view(env, named_groups):
    _, adm, adminmod, _ = env
    csrf = login(adm)
    create(adm, csrf, "muse")
    actual = adminmod.secret_groups(adminmod.vault_index())
    assert {prefix: {sec["id"] for sec in members} for prefix, members in actual.items()} == named_groups
    assert list(actual)[-1] == ""
    page = adm.get("/secrets").text
    assert "按名称前缀" in page and "组绑定" in page and "未分组" in page
    assert page.count("<b>ops/token</b>") == 2
    assert "组绑定" in adm.get("/agent/muse").text
    assert "整个项目绑定" in adm.get("/secrets?group=project").text
    for secret in SECRETS.values():
        assert len(secret.value) < 4 or secret.value not in page
    assert not any(call in FakeSecrets.calls for call in ("get", "get_by_ids"))


@pytest.fixture
def nested_groups(env, monkeypatch):
    names = ["A/B/S", "A/B/deep/token", "A/C/S", "A/direct", "A/B", "A/B2/S", "a/B/S", "PLAIN"]
    ids = {}
    for (sid, secret), name in zip(SECRETS.items(), names):
        monkeypatch.setattr(secret, "key", name)
        ids[name] = str(sid)
    return ids


def test_nested_group_tree_and_binding_controls(env, nested_groups):
    from html.parser import HTMLParser

    class Groups(HTMLParser):
        def __init__(self, page):
            super().__init__()
            self.stack = []
            self.parents = {}
            self.prefixes = []
            self.feed(page)

        def handle_starttag(self, tag, attrs):
            attrs = dict(attrs)
            if tag == "details":
                label = attrs.get("aria-label")
                if label:
                    self.parents[label] = self.stack[-1] if self.stack else None
                self.stack.append(label)
            if tag == "input" and attrs.get("name") == "prefix":
                self.prefixes.append((self.stack[-1], attrs["value"]))

        def handle_endtag(self, tag):
            if tag == "details":
                self.stack.pop()

    _, adm, _, _ = env
    csrf = login(adm)
    create(adm, csrf, "muse")
    for path in ("/secrets", "/agent/muse"):
        page = adm.get(path).text
        tree = Groups(page)
        assert tree.parents["A/"] is None
        assert tree.parents["A/B/"] == "A/"
        assert tree.parents["A/B/deep/"] == "A/B/"
        assert tree.parents["A/C/"] == "A/"
        assert tree.parents["A/B2/"] == "A/"
        assert tree.parents["a/"] is None
        assert tree.parents["a/B/"] == "a/"
        assert ("A/", "A") in tree.prefixes
        assert ("A/B/", "A/B") in tree.prefixes
        assert ("A/B/deep/", "A/B/deep") in tree.prefixes
    page = adm.get("/secrets").text
    for name in nested_groups:
        assert page.count("<b>%s</b>" % name) == 1
    assert "6 个机密 · 含子组" in page
    assert "已绑定 0/6" in adm.get("/agent/muse").text


@pytest.mark.parametrize("prefix,names", [
    ("A", ["A/B/S", "A/B/deep/token", "A/C/S", "A/direct", "A/B", "A/B2/S"]),
    ("A/B", ["A/B/S", "A/B/deep/token"]),
    ("A/B/deep", ["A/B/deep/token"]),
])
def test_bind_at_any_group_depth(env, nested_groups, prefix, names):
    gw, adm, adminmod, _ = env
    csrf = login(adm)
    key = create(adm, csrf, "muse")
    do(adm, csrf, op="grant_group", agent="muse", prefix=prefix)
    expected = {nested_groups[name] for name in names}
    assert set(adminmod.gw.store_of("default").data()["agents"]["muse"]["grants"]) == expected
    for sid in nested_groups.values():
        assert gw.get("/v1/value/" + sid, headers=bearer(key)).status_code == (200 if sid in expected else 404)


def test_child_revoke_and_parent_rebind(env, nested_groups):
    gw, adm, adminmod, _ = env
    csrf = login(adm)
    key = create(adm, csrf, "muse")
    do(adm, csrf, op="grant_group", agent="muse", prefix="A")
    original = dict(adminmod.gw.store_of("default").data()["agents"]["muse"]["grants"])
    do(adm, csrf, op="revoke_group", agent="muse", prefix="A/B")
    removed = {nested_groups["A/B/S"], nested_groups["A/B/deep/token"]}
    remaining = set(original) - removed
    assert set(adminmod.gw.store_of("default").data()["agents"]["muse"]["grants"]) == remaining
    for sid in original:
        assert gw.get("/v1/value/" + sid, headers=bearer(key)).status_code == (200 if sid in remaining else 404)
    page = adm.get("/agent/muse").text
    assert "已绑定 4/6" in page and "已绑定 0/2" in page
    do(adm, csrf, op="grant_group", agent="muse", prefix="A")
    grants = adminmod.gw.store_of("default").data()["agents"]["muse"]["grants"]
    assert set(grants) == set(original)
    assert all(grants[sid] == original[sid] for sid in remaining)
    do(adm, csrf, op="revoke_group", agent="muse", prefix="A")
    assert not adminmod.gw.store_of("default").data()["agents"]["muse"]["grants"]


def test_group_bind_is_exact_atomic_and_idempotent(env, named_groups, monkeypatch):
    gw, adm, adminmod, _ = env
    csrf = login(adm)
    key = create(adm, csrf, "muse")
    # Existing notes and timestamps survive a group bind.
    existing_id = sorted(named_groups["ops"])[0]
    do(adm, csrf, op="grant", agent="muse", target=existing_id, note="keep this note")
    existing = dict(adminmod.gw.store_of("default").data()["agents"]["muse"]["grants"][existing_id])
    writes = []
    original_write = adminmod.gw.store_of("default")._write

    def write(data):
        writes.append(set(data["agents"]["muse"]["grants"]))
        original_write(data)

    monkeypatch.setattr(adminmod.gw.store_of("default"), "_write", write)
    r = do(adm, csrf, op="grant_group", agent="muse", prefix="ops", back="/secrets")
    assert r.status_code == 303 and r.headers["location"] == "/secrets"
    assert writes == [named_groups["ops"]]  # a single, complete store write
    entry = adminmod.gw.store_of("default").data()["agents"]["muse"]
    assert set(entry["grants"]) == named_groups["ops"]
    assert entry["grants"][existing_id] == existing
    for sid in named_groups["ops"]:
        assert gw.get("/v1/value/" + sid, headers=bearer(key)).status_code == 200
    for group in ("ops2", "Ops", "ops-extra", ""):
        for sid in named_groups[group]:
            assert gw.get("/v1/value/" + sid, headers=bearer(key)).status_code == 404
    before = json.dumps(adminmod.gw.store_of("default").data(), sort_keys=True)
    do(adm, csrf, op="grant_group", agent="muse", prefix="ops")
    assert json.dumps(adminmod.gw.store_of("default").data(), sort_keys=True) == before
    assert "绑定 0 个机密" in adm.get("/secrets").text
    assert adminmod.gw.store_of("default").data()["log"][-1]["action"] == "grant_group"


def test_group_revoke_keeps_other_groups_agents_and_project_access(env, named_groups):
    gw, adm, adminmod, _ = env
    csrf = login(adm)
    key = create(adm, csrf, "muse")
    create(adm, csrf, "other")
    for name in ("muse", "other"):
        do(adm, csrf, op="grant_group", agent=name, prefix="ops")
    do(adm, csrf, op="grant_group", agent="muse", prefix="ops2")
    do(adm, csrf, op="grant", agent="muse", target=PROJ)
    r = do(adm, csrf, op="revoke_group", agent="muse", prefix="ops", back="/agent/muse")
    assert r.status_code == 303 and r.headers["location"] == "/agent/muse"
    store = adminmod.gw.store_of("default").data()
    assert set(store["agents"]["muse"]["grants"]) == named_groups["ops2"] | {PROJ}
    assert set(store["agents"]["other"]["grants"]) == named_groups["ops"]
    page = adm.get("/agent/muse").text
    assert "仍可通过项目绑定" in page
    for sid in named_groups["ops"]:
        expected = 200 if PROJ in SECRETS[uuid.UUID(sid)].project_ids else 404
        assert gw.get("/v1/value/" + sid, headers=bearer(key)).status_code == expected
    do(adm, csrf, op="revoke_group", agent="muse", prefix="ops")
    assert "解绑 0 个机密" in adm.get("/secrets").text
    assert "分组解绑" in adm.get("/log").text


def test_group_revoke_preserves_env_rules_and_allows_disabled_keys(env, named_groups, monkeypatch):
    gw, adm, adminmod, _ = env
    csrf = login(adm)
    monkeypatch.setitem(adminmod.gw.AGENTS, adminmod.gw.hash_key(KEY_A), adminmod.gw.Agent("cody", ["ops/*"]))
    do(adm, csrf, op="grant_group", agent="cody", prefix="ops")
    do(adm, csrf, op="revoke_group", agent="cody", prefix="ops")
    assert "仍可通过项目绑定、配置规则" in adm.get("/secrets").text
    assert not adminmod.gw.store_of("default").data()["agents"]["cody"]["grants"]
    for sid in named_groups["ops"]:
        assert gw.get("/v1/value/" + sid, headers=bearer(KEY_A)).status_code == 200
    key = create(adm, csrf, "muse")
    do(adm, csrf, op="grant_group", agent="muse", prefix="ops")
    do(adm, csrf, op="disable", agent="muse")
    assert "组解绑" in adm.get("/secrets").text
    before = json.dumps(adminmod.gw.store_of("default").data(), sort_keys=True)
    do(adm, csrf, op="grant_group", agent="muse", prefix="ops2")
    assert json.dumps(adminmod.gw.store_of("default").data(), sort_keys=True) == before
    assert "这把 key 已停用" in adm.get("/secrets").text
    do(adm, csrf, op="revoke_group", agent="muse", prefix="ops")
    assert not adminmod.gw.store_of("default").data()["agents"]["muse"]["grants"]
    assert gw.get("/v1/whoami", headers=bearer(key)).status_code == 401


def test_ungrouped_bind_and_revoke_require_explicit_prefix(env, named_groups):
    gw, adm, adminmod, _ = env
    csrf = login(adm)
    key = create(adm, csrf, "muse")
    do(adm, csrf, op="grant_group", agent="muse")
    assert "缺少分组信息" in adm.get("/secrets").text
    assert not adminmod.gw.store_of("default").data()["agents"]["muse"]["grants"]
    do(adm, csrf, op="grant_group", agent="muse", prefix="")
    assert set(adminmod.gw.store_of("default").data()["agents"]["muse"]["grants"]) == named_groups[""]
    do(adm, csrf, op="revoke_group", agent="muse", prefix="")
    assert not adminmod.gw.store_of("default").data()["agents"]["muse"]["grants"]


@pytest.mark.parametrize("op", ["grant_group", "revoke_group"])
def test_group_operations_reject_unknown_groups_and_unavailable_vault(env, named_groups, monkeypatch, op):
    _, adm, adminmod, _ = env
    csrf = login(adm)
    create(adm, csrf, "muse")
    before = json.dumps(adminmod.gw.store_of("default").data(), sort_keys=True)
    for prefix in ("missing", "ops/*", "ops/", "<script>"):
        do(adm, csrf, op=op, agent="muse", prefix=prefix)
        page = adm.get("/secrets").text
        assert "这个分组已不存在" in page and "<script>" not in page
        assert json.dumps(adminmod.gw.store_of("default").data(), sort_keys=True) == before
    monkeypatch.setattr(adminmod, "vault_index", lambda: None)
    do(adm, csrf, op=op, agent="muse", prefix="ops")
    assert "无法校验分组" in adm.get("/").text
    assert json.dumps(adminmod.gw.store_of("default").data(), sort_keys=True) == before


def test_group_operations_auth_and_broad_key_guards(env, named_groups):
    _, adm, adminmod, _ = env
    fields = {"op": "grant_group", "agent": "cody", "prefix": "ops"}
    assert adm.post("/do", data=fields).status_code == 303
    csrf = login(adm)
    assert adm.post("/do", data=fields).status_code == 403
    do(adm, csrf, op="grant_group", agent="ghost", prefix="ops")
    assert "没有这个网关 key" in adm.get("/secrets").text
    do(adm, csrf, op="grant_group", agent="chat", prefix="ops")
    assert "分组绑定不能限制" in adm.get("/secrets").text
    assert not adminmod.gw.store_of("default").data()["agents"]


def test_new_group_member_requires_another_bind(env, named_groups, monkeypatch):
    from types import SimpleNamespace
    gw, adm, adminmod, _ = env
    csrf = login(adm)
    key = create(adm, csrf, "muse")
    do(adm, csrf, op="grant_group", agent="muse", prefix="ops")
    sid = uuid.uuid4()
    monkeypatch.setitem(SECRETS, sid, SimpleNamespace(
        id=sid, key="ops/new-token", value="new-group-value", note="", project_ids=[]))
    adminmod.gw.VAULT._index_at = 0
    assert gw.get("/v1/value/" + str(sid), headers=bearer(key)).status_code == 404
    do(adm, csrf, op="grant_group", agent="muse", prefix="ops")
    assert gw.get("/v1/value/" + str(sid), headers=bearer(key)).status_code == 200
    assert set(adminmod.gw.store_of("default").data()["agents"]["muse"]["grants"]) == named_groups["ops"] | {str(sid)}


@pytest.mark.parametrize("op", ["grant_group", "revoke_group"])
def test_group_operation_failure_rolls_back_all_members(env, named_groups, monkeypatch, op):
    _, adm, adminmod, tmp = env
    csrf = login(adm)
    create(adm, csrf, "muse")
    if op == "revoke_group":
        do(adm, csrf, op="grant_group", agent="muse", prefix="ops")
    before = (tmp / "state" / "grants.json").read_bytes()
    before_data = json.dumps(adminmod.gw.store_of("default").data(), sort_keys=True)
    name = "grant" if op == "grant_group" else "revoke"
    original = getattr(G, name)
    calls = []

    def fail_on_second(*args):
        calls.append(args[2])
        if len(calls) == 2:
            raise G.GrantError("test batch failure")
        return original(*args)

    monkeypatch.setattr(G, name, fail_on_second)
    do(adm, csrf, op=op, agent="muse", prefix="ops")
    assert len(calls) == 2
    assert "test batch failure" in adm.get("/secrets").text
    assert (tmp / "state" / "grants.json").read_bytes() == before
    assert json.dumps(adminmod.gw.store_of("default").data(), sort_keys=True) == before_data


def test_theme_setting(env):
    _, adm, adminmod, _ = env
    csrf = login(adm)
    assert "data-theme=system" in adm.get("/").text
    do(adm, csrf, op="setting", key="theme", value="light", back="/settings")
    for path in ("/", "/secrets", "/log", "/settings"):
        assert "data-theme=light" in adm.get(path).text
    adm.post("/logout", data={"csrf": csrf})
    assert "data-theme=light" in adm.get("/login").text
    csrf = login(adm)
    do(adm, csrf, op="setting", key="theme", value="</style>", back="/settings")
    page = adm.get("/settings").text
    assert "未知主题" in page and "data-theme=light" in page
    adminmod.gw.store_of("default").update(lambda d: G.set_setting(d, "theme", ["dark"]))
    assert adminmod.theme_mode() == adminmod.DEFAULT_THEME


@pytest.mark.parametrize("color", ["#ffffff", "#b4ed72", "#ffff00", "#000000"])
def test_accent_readable_on_light_theme(env, color):
    _, _, adminmod, _ = env
    adminmod.gw.store_of("default").update(lambda d: G.set_setting(d, "accent_color", color))
    strong = re.search(r"--acc-strong:(#[0-9a-f]{6})", adminmod.theme_css()).group(1)
    lum = adminmod.luminance([int(strong[i:i + 2], 16) / 255 for i in (1, 3, 5)])
    assert 1.05 / (lum + 0.05) >= 4.5


@pytest.mark.parametrize("color", ["#b4ed72", "#7ac143", "#0000ff", "#e11d48", "#777777"])
def test_accent_shades_share_hue_and_differ_in_lightness(env, color):
    import colorsys
    _, _, adminmod, _ = env
    for theme in adminmod.ACCENT_LIGHTNESS:
        sh = adminmod.accent_shades(color, theme)
        h0, _, s0 = colorsys.rgb_to_hls(*adminmod.hex_rgb(color))
        h1, l1, s1 = colorsys.rgb_to_hls(*adminmod.hex_rgb(sh["normal"]))
        h2, l2, s2 = colorsys.rgb_to_hls(*adminmod.hex_rgb(sh["hover"]))
        assert abs(l1 - l2) > 0.05
        if s0 > 0.05:
            assert abs(h0 - h1) < 0.01 and abs(h0 - h2) < 0.01
            assert abs(s0 - s1) < 0.03 and abs(s0 - s2) < 0.03
    # In the dark theme the normal shade stands out from the dark surface.
    dark = adminmod.accent_shades(color, "dark")["normal"]
    assert adminmod.contrast(adminmod.hex_rgb(dark), [0x17 / 255] * 3) >= 3


def test_primary_button_not_overridden_by_theme(env):
    _, _, adminmod, _ = env
    assert "[data-theme=dark] button" not in adminmod.CSS
