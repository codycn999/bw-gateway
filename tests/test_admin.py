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

    # the file holds only the hash, never the key
    raw = (tmp / "state" / "grants.json").read_text()
    assert key not in raw and hashlib.sha256(key.encode()).hexdigest() in raw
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
    assert "从 a1 调换" in adm.get("/agent/a2").text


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
    adminmod.STORE = G.GrantStore(str(tmp / "state" / "grants.json"))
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
    before = json.dumps(adminmod.STORE.data(), sort_keys=True)
    do(adm, csrf, op="setting", key="accent_color", value=value, back="/settings")
    page = adm.get("/settings").text
    assert "强调色格式不正确" in page
    assert json.dumps(adminmod.STORE.data(), sort_keys=True) == before
    assert adminmod.accent_color() == adminmod.DEFAULT_ACCENT


def test_accent_setting_requires_login_and_csrf(env):
    _, adm, adminmod, _ = env
    fields = {"op": "setting", "key": "accent_color", "value": "#112233"}
    assert adm.post("/do", data=fields).status_code == 303
    login(adm)
    assert adm.post("/do", data=fields).status_code == 403
    assert adminmod.accent_color() == adminmod.DEFAULT_ACCENT


@pytest.mark.parametrize("color", ["#000000", "#ffffff", "#0000ff", "#ff0000", "#777777"])
def test_custom_accent_has_readable_text(env, color):
    _, _, adminmod, _ = env
    adminmod.STORE.update(lambda d: G.set_setting(d, "accent_color", color))
    css = adminmod.theme_css()
    ink = re.search(r"--acc-ink:(#[0-9a-f]{6})", css).group(1)
    text = re.search(r"--acc-text:(#[0-9a-f]{6})", css).group(1)

    def lum(hex_color):
        return adminmod.luminance([int(hex_color[i:i + 2], 16) / 255 for i in (1, 3, 5)])

    button_lums = sorted((lum(ink), lum(color)))
    assert (button_lums[1] + 0.05) / (button_lums[0] + 0.05) >= 4.5
    assert (lum(text) + 0.05) / (lum("#242424") + 0.05) >= 4.5


@pytest.mark.parametrize("value", ["</style>", None, 123, ["#123456"]])
def test_invalid_stored_accent_falls_back(env, value):
    _, adm, adminmod, _ = env
    adminmod.STORE.update(lambda d: G.set_setting(d, "accent_color", value))
    assert adminmod.accent_color() == adminmod.DEFAULT_ACCENT
    assert adm.get("/login").status_code == 200
