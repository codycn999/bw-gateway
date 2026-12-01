"""bw-gateway admin panel: bind secret / project uuids to agent keys.

Runs as its own service on 127.0.0.1:8081 (bw-gateway-admin.service). It is
not routed by the Cloudflare tunnel; the owner reaches it through an SSH
port-forward. It writes the grant store (grants.py); the gateway picks up
every change on its next request. The panel never reads or shows a secret
value: it only lists names and uuids from Bitwarden to help pick one.
"""
import hashlib
import hmac
import html
import secrets
import threading
import time
from typing import Dict, List, Optional
from urllib.parse import parse_qs, quote

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, PlainTextResponse, RedirectResponse, Response

import app as gw
import grants as G

log = gw.log
_cfg = gw.load_config()

PASSWORD_HASH = _cfg.get("GATEWAY_ADMIN_PASSWORD_HASH", "")
SESSION_IDLE = gw._int(_cfg, "GATEWAY_ADMIN_SESSION_IDLE", 1800)
SESSION_MAX = gw._int(_cfg, "GATEWAY_ADMIN_SESSION_MAX", 8 * 3600)
LOCAL_PEERS = {"127.0.0.1", "::1"}
LOCAL_HOSTS = {"127.0.0.1", "localhost", "[::1]"}
PROXY_HEADERS = ("cf-connecting-ip", "cf-ray", "cf-visitor", "cf-access-jwt-assertion",
                 "x-forwarded-for", "x-real-ip", "forwarded")
COOKIE = "bwg_admin"

# Optional remote access through the Cloudflare tunnel, behind Cloudflare
# Access (Google login). Every proxied request must carry a valid Access JWT
# for this application and an allowed email; the admin password is still
# required on top. Without these settings the panel is loopback/SSH only.
ACCESS_TEAM = _cfg.get("GATEWAY_ADMIN_ACCESS_TEAM_DOMAIN", "").strip().lower()
ACCESS_TEAM = ACCESS_TEAM.replace("https://", "").replace("http://", "").strip("/")
ACCESS_AUD = _cfg.get("GATEWAY_ADMIN_ACCESS_AUD", "").strip()
ACCESS_EMAILS = {e.strip().lower() for e in _cfg.get("GATEWAY_ADMIN_ALLOWED_EMAILS", "").split(",") if e.strip()}
ACCESS_ON = bool(ACCESS_TEAM and ACCESS_AUD and ACCESS_EMAILS)
# Opt-in: a verified Access login (allowed Google account) is enough, no admin
# password. Loopback / SSH access still needs the password.
# The panel's 设置 page can change it; the env value is only the default.
ACCESS_SKIP_PASSWORD_DEFAULT = _cfg.get("GATEWAY_ADMIN_ACCESS_SKIP_PASSWORD", "").lower() in ("1", "true", "yes")


def skip_password() -> bool:
    if not ACCESS_ON:
        return False
    v = gw.GRANTS.data().get("settings", {}).get("access_skip_password")
    return ACCESS_SKIP_PASSWORD_DEFAULT if v is None else bool(v)
if any((ACCESS_TEAM, ACCESS_AUD, ACCESS_EMAILS)) and not ACCESS_ON:
    log.error("admin: GATEWAY_ADMIN_ACCESS_TEAM_DOMAIN, GATEWAY_ADMIN_ACCESS_AUD and "
              "GATEWAY_ADMIN_ALLOWED_EMAILS must all be set; remote access stays off")

try:
    from zoneinfo import ZoneInfo
    TZ = ZoneInfo(_cfg.get("GATEWAY_ADMIN_TZ", "UTC"))
except Exception:
    TZ = None

LOGIN_LIMITER = gw.RateLimiter(per_key_per_min=10 ** 6, fail_limit=5, fail_window=900, block_seconds=900)
STORE = gw.GRANTS

app = FastAPI(title="bw-gateway admin", docs_url=None, redoc_url=None, openapi_url=None)


# ---------------------------------------------------------------------------
# Password and sessions
# ---------------------------------------------------------------------------


def verify_password(password: str, stored: str) -> bool:
    try:
        algo, n, r, p, salt, want = stored.split(":")
        if algo != "scrypt":
            return False
        dk = hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt), n=int(n), r=int(r), p=int(p),
                            maxmem=128 * 1024 * 1024, dklen=len(want) // 2)
    except Exception:
        return False
    return hmac.compare_digest(dk.hex(), want.lower())


class Sessions:
    def __init__(self):
        self._lock = threading.Lock()
        self._s: Dict[str, dict] = {}

    def create(self, email: Optional[str] = None) -> str:
        token = secrets.token_urlsafe(32)
        now = time.monotonic()
        with self._lock:
            self._s[token] = {"csrf": secrets.token_urlsafe(24), "born": now, "seen": now, "flash": [],
                              "email": email}
        return token

    def get(self, token: Optional[str]) -> Optional[dict]:
        if not token:
            return None
        now = time.monotonic()
        with self._lock:
            for t in [t for t, s in self._s.items()
                      if now - s["seen"] > SESSION_IDLE or now - s["born"] > SESSION_MAX]:
                del self._s[t]
            s = self._s.get(token)
            if s:
                s["seen"] = now
            return s

    def drop(self, token: Optional[str]) -> None:
        with self._lock:
            self._s.pop(token or "", None)


SESSIONS = Sessions()


# ---------------------------------------------------------------------------
# Request guard: loopback only. Proxied requests (the tunnel) only with a
# valid Cloudflare Access token; no DNS rebinding.
# ---------------------------------------------------------------------------

_jwks = None


def access_signing_key(token: str):
    """Public key for this Access token, from the team's JWKS (cached)."""
    global _jwks
    import jwt
    if _jwks is None:
        _jwks = jwt.PyJWKClient("https://%s/cdn-cgi/access/certs" % ACCESS_TEAM, cache_keys=True, lifespan=3600)
    return _jwks.get_signing_key_from_jwt(token).key


def access_email(token: str) -> Optional[str]:
    """Verified, allowed email from a Cf-Access-Jwt-Assertion, else None."""
    if not ACCESS_ON or not token:
        return None
    try:
        import jwt
        claims = jwt.decode(token, access_signing_key(token), algorithms=["RS256"], audience=ACCESS_AUD,
                            issuer="https://" + ACCESS_TEAM, leeway=30,
                            options={"require": ["exp", "iat", "aud", "iss"]})
    except Exception as e:
        log.warning("admin: cloudflare access token rejected: %s", type(e).__name__)
        return None
    email = str(claims.get("email", "")).lower()
    if email not in ACCESS_EMAILS:
        log.warning("admin: cloudflare access email not allowed: %s", email[:80])
        return None
    return email


@app.middleware("http")
async def guard(request: Request, call_next):
    peer = request.client.host if request.client else ""
    host = request.headers.get("host", "")
    hostname = host.rsplit(":", 1)[0] if not host.endswith("]") else host
    proxied = any(h in request.headers for h in PROXY_HEADERS) or hostname not in LOCAL_HOSTS
    email = None
    if peer in LOCAL_PEERS and proxied:
        email = access_email(request.headers.get("cf-access-jwt-assertion", ""))
    if peer not in LOCAL_PEERS or (proxied and email is None):
        log.warning("admin refused peer=%s host=%s path=%s", peer, host[:80], request.url.path)
        return PlainTextResponse("forbidden: the admin panel answers on 127.0.0.1 (SSH port-forward)"
                                 + (" or through Cloudflare Access" if ACCESS_ON else ""), status_code=403)
    request.state.email = email
    request.state.new_token = None
    if request.method == "POST":
        origin = request.headers.get("origin")
        if origin and origin not in ("http://" + host, "https://" + host):
            log.warning("admin refused cross-origin post origin=%s host=%s", origin[:80], host[:80])
            return PlainTextResponse("forbidden: cross-origin request", status_code=403)
    response = await call_next(request)
    if getattr(request.state, "new_token", None):
        set_session_cookie(response, request.state.new_token, secure=True)
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-Content-Type-Options"] = "nosniff"
    # same-origin, not no-referrer: with no-referrer browsers send "Origin: null"
    # on form posts, which the origin check above would refuse.
    response.headers["Referrer-Policy"] = "same-origin"
    # Logout redirects /cdn-cgi/access/logout -> the team's Access domain.
    # Chrome applies form-action to every redirect after a form post, so
    # without the team domain the logout navigation is silently blocked.
    form_action = "'self'" + (" https://" + ACCESS_TEAM if ACCESS_ON else "")
    response.headers["Content-Security-Policy"] = (
        "default-src 'none'; style-src 'unsafe-inline'; form-action %s; "
        "frame-ancestors 'none'; base-uri 'none'" % form_action)
    return response


async def form(request: Request) -> Dict[str, str]:
    body = (await request.body()).decode("utf-8", "replace")
    return {k: v[0] for k, v in parse_qs(body, keep_blank_values=True).items()}


def session_of(request: Request) -> Optional[dict]:
    s = SESSIONS.get(request.cookies.get(COOKIE))
    email = getattr(request.state, "email", None)
    # A session lives where it was opened: locally, or for one Access identity.
    if s is not None and s.get("email") != email:
        s = None
    if s is None and email and skip_password():
        # No password needed: open the session on this very request (the guard
        # sets the cookie on its response), with no /login round trip that a
        # withheld cookie could turn into a redirect loop.
        token = getattr(request.state, "new_token", None)
        if token is None:
            token = SESSIONS.create(email)
            request.state.new_token = token
            log.info("admin login ok via=cloudflare-access %s by=access-only", email)
        s = SESSIONS.get(token)
    return s


def set_session_cookie(response: Response, token: str, secure: bool) -> None:
    # Lax, not Strict: arriving from the Cloudflare Access login is a cross-site
    # redirect chain, and Strict cookies are withheld for that whole chain.
    # POSTs stay protected by the CSRF token, the Origin check, and Lax itself.
    response.set_cookie(COOKIE, token, httponly=True, samesite="lax", path="/", max_age=SESSION_MAX,
                        secure=secure)


def require(request: Request, f: Optional[Dict[str, str]] = None) -> dict:
    s = session_of(request)
    if s is None:
        raise HTTPException(status_code=303, headers={"Location": "/login"})
    if f is not None and not hmac.compare_digest(f.get("csrf", ""), s["csrf"]):
        raise HTTPException(status_code=403, detail="表单已过期，请刷新页面重试")
    return s


@app.exception_handler(HTTPException)
def _http_error(request: Request, exc: HTTPException):
    if exc.status_code == 303:
        return RedirectResponse(exc.headers["Location"], status_code=303)
    return HTMLResponse(page("出错了", "<p class=err>%s</p><p><a href='/'>返回</a></p>" % esc(exc.detail), None),
                        status_code=exc.status_code)


# ---------------------------------------------------------------------------
# Data helpers
# ---------------------------------------------------------------------------


def env_agents() -> Dict[str, gw.Agent]:
    return {a.name: a for a in gw.AGENTS.values()}


def all_agents() -> List[dict]:
    """Every agent known to the panel, env file and panel alike."""
    d = STORE.data()
    env = env_agents()
    rows = []
    for name in sorted(set(env) | set(d.get("agents", {}))):
        e = d.get("agents", {}).get(name, {})
        if name not in env and not e.get("hash"):
            continue  # leftover grants for an env key that was removed
        base = env.get(name)
        rows.append({
            "name": name,
            "source": "env" if base else "panel",
            "patterns": base.patterns if base else [],
            "disabled": bool(e.get("disabled")),
            "note": e.get("note", ""),
            "created": e.get("created", ""),
            "grants": e.get("grants", {}),
        })
    return rows


def orphans() -> List[str]:
    d = STORE.data()
    env = env_agents()
    return sorted(n for n, e in d.get("agents", {}).items() if n not in env and not e.get("hash"))


_projects_cache = {"at": 0.0, "names": {}}


def project_names() -> Dict[str, str]:
    """{project uuid: name}; empty if the SDK call fails (names are only a nicety)."""
    if time.monotonic() - _projects_cache["at"] < 60:
        return _projects_cache["names"]
    names = {}
    try:
        with gw.VAULT._lock:
            data = gw.VAULT._call(lambda c, org: c.projects().list(org), "list projects")
        names = {str(p.id).lower(): p.name for p in (data.data or [])}
    except Exception as e:
        log.info("project names unavailable: %s", getattr(e, "detail", e))
    _projects_cache.update(at=time.monotonic(), names=names)
    return names


def vault_index() -> Optional[List[dict]]:
    try:
        return gw.VAULT.index()
    except HTTPException as e:
        log.warning("admin: secret list unavailable: %s", e.detail)
        return None


def describe(target: str, index: List[dict], pnames: Dict[str, str]) -> Optional[tuple]:
    """(kind, label) for a uuid the machine account can see, else None."""
    for s in index:
        if s["id"] == target:
            return "secret", s["key"]
    count = sum(1 for s in index if target in s["project_ids"])
    if count or target in pnames:
        return "project", "%s（%d 个机密）" % (pnames.get(target, "未命名项目"), count)
    return None


def fmt_time(iso: str) -> str:
    if not iso:
        return ""
    try:
        t = time.strptime(iso, "%Y-%m-%dT%H:%M:%SZ")
        if TZ is None:
            return time.strftime("%Y-%m-%d %H:%M UTC", t)
        from datetime import datetime, timezone
        dt = datetime(*t[:6], tzinfo=timezone.utc).astimezone(TZ)
        return dt.strftime("%Y-%m-%d %H:%M")
    except Exception:
        return iso


# ---------------------------------------------------------------------------
# HTML
# ---------------------------------------------------------------------------


def esc(v) -> str:
    return html.escape(str(v), quote=True)


CSS = """
:root{--bg:#f7f7f5;--card:#fff;--fg:#1d1d1b;--mute:#6b6b66;--line:#e2e2dc;--acc:#2b5fd9;--bad:#b3261e;--ok:#1e7a3c;--warn:#8a5a00}
@media (prefers-color-scheme:dark){:root{--bg:#161615;--card:#1f1f1d;--fg:#ececea;--mute:#9a9a94;--line:#33332f;--acc:#7aa2ff;--bad:#ff8a80;--ok:#7bd88f;--warn:#e6b450}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.5 system-ui,-apple-system,"PingFang SC","Microsoft YaHei",sans-serif}
header{display:flex;gap:16px;align-items:center;padding:12px 20px;border-bottom:1px solid var(--line);background:var(--card)}
header b{font-size:16px}header nav{display:flex;gap:14px;flex:1}header form{margin:0}
main{max-width:1100px;margin:0 auto;padding:20px 16px 60px}
a{color:var(--acc);text-decoration:none}a:hover{text-decoration:underline}
h1{font-size:20px;margin:4px 0 16px}h2{font-size:16px;margin:28px 0 10px}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:16px;margin:12px 0;overflow-x:auto}
table{border-collapse:collapse;width:100%}th,td{text-align:left;padding:7px 8px;border-bottom:1px solid var(--line);vertical-align:top}
th{color:var(--mute);font-weight:500;font-size:12px}tr:last-child td{border-bottom:0}
code,.mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12.5px}
.mute{color:var(--mute)}.err{color:var(--bad)}.ok{color:var(--ok)}.warn{color:var(--warn)}
.tag{display:inline-block;padding:1px 7px;border-radius:99px;font-size:12px;border:1px solid var(--line);color:var(--mute);margin-right:4px}
.tag.bad{color:var(--bad);border-color:var(--bad)}.tag.warn{color:var(--warn);border-color:var(--warn)}.tag.ok{color:var(--ok);border-color:var(--ok)}
form.inline{display:inline-flex;gap:6px;align-items:center;margin:0 6px 0 0;flex-wrap:wrap}
input,select,button{font:inherit;color:var(--fg);background:var(--bg);border:1px solid var(--line);border-radius:6px;padding:5px 8px}
input[type=text],input[type=password]{min-width:220px}
button{cursor:pointer;background:var(--card)}button.primary{background:var(--acc);border-color:var(--acc);color:#fff}
button.danger{color:var(--bad);border-color:var(--bad)}
.flash{padding:10px 14px;border-radius:8px;margin:10px 0;border:1px solid var(--line);background:var(--card)}
.flash.e{border-color:var(--bad);color:var(--bad)}
.key{font-size:15px;padding:12px;border:2px dashed var(--warn);border-radius:8px;word-break:break-all;user-select:all}
.row{display:flex;gap:10px;flex-wrap:wrap;align-items:center}
@media (max-width:640px){header{flex-wrap:wrap}input[type=text]{min-width:0;width:100%}}
"""


def page(title: str, body: str, s: Optional[dict]) -> str:
    nav = ""
    if s is not None:
        nav = ("<nav><a href='/'>网关 key 与授权</a><a href='/secrets'>按机密查看</a><a href='/log'>操作记录</a><a href='/settings'>设置</a></nav>"
               "<form method=post action='/logout'><input type=hidden name=csrf value='%s'>"
               "<button>退出</button></form>" % esc(s["csrf"]))
    flash = ""
    if s is not None:
        for kind, msg in s.pop("flash", []):
            flash += "<div class='flash %s'>%s</div>" % ("e" if kind == "e" else "", esc(msg))
        s["flash"] = []
    return ("<!doctype html><html lang=zh-CN><head><meta charset=utf-8>"
            "<meta name=viewport content='width=device-width,initial-scale=1'>"
            "<title>%s · bw-gateway 管理</title><style>%s</style></head><body>"
            "<header><b>bw-gateway 管理</b>%s</header><main>%s%s</main></body></html>"
            % (esc(title), CSS, nav, flash, body))


def csrf_field(s: dict) -> str:
    return "<input type=hidden name=csrf value='%s'>" % esc(s["csrf"])


def btn(s: dict, op: str, label: str, fields: Dict[str, str], cls: str = "", confirm_back: str = "") -> str:
    hidden = "".join("<input type=hidden name='%s' value='%s'>" % (esc(k), esc(v)) for k, v in fields.items())
    return ("<form class=inline method=post action='/do'>%s<input type=hidden name=op value='%s'>"
            "<input type=hidden name=back value='%s'>%s<button class='%s'>%s</button></form>"
            % (csrf_field(s), esc(op), esc(confirm_back), hidden, cls, esc(label)))


def reads_everything(a: dict) -> bool:
    """by-uuid or '*' keys read any secret; per-uuid bindings mean nothing to them."""
    return gw.BY_UUID in a["patterns"] or "*" in a["patterns"]


def agent_select(name: str, exclude: str = "") -> str:
    opts = "".join("<option value='%s'>%s</option>" % (esc(a["name"]), esc(a["name"]))
                   for a in all_agents()
                   if a["name"] != exclude and not a["disabled"] and not reads_everything(a))
    return "<select name='%s' required><option value=''>选择网关 key</option>%s</select>" % (esc(name), opts)


def status_tags(a: dict) -> str:
    t = ""
    t += "<span class=tag>%s</span>" % ("面板创建" if a["source"] == "panel" else "配置文件")
    if a["disabled"]:
        t += "<span class='tag bad'>已停用</span>"
    if gw.BY_UUID in a["patterns"]:
        t += "<span class='tag warn'>by-uuid</span>"
    if "*" in a["patterns"]:
        t += "<span class='tag bad'>全部机密</span>"
    return t


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------


@app.get("/login", response_class=HTMLResponse)
def login_form(request: Request):
    if session_of(request):
        return RedirectResponse("/", status_code=303)
    if not PASSWORD_HASH:
        body = ("<h1>还没有设置管理员密码</h1><div class=card><p>在 VM 上执行：</p><pre class=mono>"
                "python3 /opt/bw-gateway/scripts/admin-password.py | sudo tee -a /etc/bw-gateway/env &gt;/dev/null\n"
                "sudo systemctl restart bw-gateway-admin</pre></div>")
        return HTMLResponse(page("登录", body, None))
    msg = request.query_params.get("m", "")
    body = ("<h1>登录</h1><div class=card><form method=post action='/login' class=row>"
            "<input type=password name=password placeholder='管理员密码' autofocus required autocomplete=current-password>"
            "<button class=primary>登录</button></form>%s</div>"
            % ("<p class=err>%s</p>" % esc(msg) if msg else ""))
    return HTMLResponse(page("登录", body, None))


@app.post("/login")
async def login(request: Request):
    wait = LOGIN_LIMITER.blocked_for("admin")
    if wait:
        return RedirectResponse("/login?m=" + quote("失败次数过多，请 %d 分钟后再试" % (wait // 60 + 1)), status_code=303)
    f = await form(request)
    if not PASSWORD_HASH or not verify_password(f.get("password", ""), PASSWORD_HASH):
        LOGIN_LIMITER.record_failure("admin")
        log.warning("admin login failed")
        return RedirectResponse("/login?m=" + quote("密码不对"), status_code=303)
    return start_session(getattr(request.state, "email", None))


def start_session(email: Optional[str]) -> RedirectResponse:
    token = SESSIONS.create(email)
    log.info("admin login ok via=%s by=%s", ("cloudflare-access " + email) if email else "local",
             "access-only" if email and skip_password() else "password")
    r = RedirectResponse("/", status_code=303)
    set_session_cookie(r, token, secure=bool(email))
    return r


@app.post("/logout")
async def logout(request: Request):
    f = await form(request)
    require(request, f)
    SESSIONS.drop(request.cookies.get(COOKIE))
    via_access = getattr(request.state, "email", None) is not None
    r = RedirectResponse("/cdn-cgi/access/logout" if via_access else "/login", status_code=303)
    r.delete_cookie(COOKIE, path="/")
    return r


@app.get("/", response_class=HTMLResponse)
def overview(request: Request):
    s = require(request)
    agents = all_agents()
    rows = ""
    for a in agents:
        n = len(a["grants"])
        rule = ", ".join(a["patterns"]) if a["patterns"] else ""
        rows += ("<tr><td><a href='/agent/%s'><b>%s</b></a><div class=mute>%s</div></td><td>%s</td>"
                 "<td>%d</td><td class=mono>%s</td></tr>"
                 % (quote(a["name"]), esc(a["name"]), esc(a["note"]), status_tags(a), n, esc(rule)))
    if not rows:
        rows = "<tr><td colspan=4 class=mute>还没有网关 key</td></tr>"
    warn = ""
    if any(gw.BY_UUID in a["patterns"] and not a["disabled"] for a in agents):
        warn = ("<div class='flash'><b class=warn>提示：</b>带 by-uuid 的 key 拿到任何 UUID 都能读，面板里的绑定对它起不到限制作用。"
                "要收紧，建议在面板里新建一把 key、绑定它需要的 UUID，交给使用方后，把旧 key 停用。</div>")
    orphan = ""
    if orphans():
        orphan = ("<div class=flash>配置文件里已删除、但面板里还留有授权的 key：%s</div>"
                  % esc(", ".join(orphans())))
    body = ("<h1>网关 key 与授权</h1>%s%s<div class=card><table><tr><th>网关 key</th><th>状态</th><th>面板绑定</th>"
            "<th>配置文件规则</th></tr>%s</table></div>"
            "<h2>新建网关 key</h2><div class=card><form method=post action='/do' class=row>%s"
            "<input type=hidden name=op value=create>"
            "<input type=text name=name placeholder='名字，如 muse' required pattern='[a-z0-9][a-z0-9_-]{0,39}'>"
            "<input type=text name=note placeholder='备注（可选）'>"
            "<button class=primary>生成 key</button></form>"
            "<p class=mute>新 key 默认什么都读不了，生成后到它的页面绑定 UUID。key 只显示一次。</p></div>"
            % (warn, orphan, rows, csrf_field(s)))
    return HTMLResponse(page("网关 key 与授权", body, s))


@app.get("/agent/{name}", response_class=HTMLResponse)
def agent_page(name: str, request: Request):
    s = require(request)
    a = next((x for x in all_agents() if x["name"] == name), None)
    if a is None:
        raise HTTPException(status_code=404, detail="没有这个网关 key：%s" % name)
    back = "/agent/" + quote(name)
    index = vault_index()
    pnames = project_names() if index is not None else {}

    grows = ""
    for target, g in sorted(a["grants"].items(), key=lambda kv: (kv[1].get("kind", ""), kv[1].get("label", ""))):
        moved = (" <span class=mute>· 从 %s 调换</span>" % esc(g["moved_from"])) if g.get("moved_from") else ""
        stale = ""
        if index is not None and describe(target, index, pnames) is None:
            stale = " <span class='tag bad'>机器账户已看不到</span>"
        move_form = ("<form class=inline method=post action='/do'>%s<input type=hidden name=op value=move>"
                     "<input type=hidden name=agent value='%s'><input type=hidden name=target value='%s'>"
                     "<input type=hidden name=back value='%s'>%s<button>调换</button></form>"
                     % (csrf_field(s), esc(name), esc(target), esc(back), agent_select("to", exclude=name)))
        grows += ("<tr><td>%s</td><td><b>%s</b>%s%s<div class='mono mute'>%s</div><div class=mute>%s</div></td>"
                  "<td class=mute>%s</td><td>%s%s</td></tr>"
                  % ("项目" if g.get("kind") == "project" else "机密", esc(g.get("label", "")), stale, moved,
                     esc(target), esc(g.get("note", "")), esc(fmt_time(g.get("created", ""))),
                     btn(s, "revoke", "解绑", {"agent": name, "target": target}, "danger", back), move_form))
    if not grows:
        grows = "<tr><td colspan=4 class=mute>还没有绑定</td></tr>"

    if index is None:
        picker = "<p class=err>暂时连不上 Bitwarden，无法校验 UUID，稍后再试。</p>"
    else:
        bound = set(a["grants"])
        sopts = "".join("<option value='%s'>%s — %s</option>" % (esc(x["id"]), esc(x["key"]), esc(x["id"]))
                        for x in sorted(index, key=lambda x: x["key"]) if x["id"] not in bound)
        pids = sorted({p for x in index for p in x["project_ids"]} | set(pnames))
        popts = "".join("<option value='%s'>%s — %s</option>" % (esc(p), esc(pnames.get(p, "项目")), esc(p))
                        for p in pids if p not in bound)
        picker = ("<form method=post action='/do' class=row>%s<input type=hidden name=op value=grant>"
                  "<input type=hidden name=agent value='%s'><input type=hidden name=back value='%s'>"
                  "<select name=pick><option value=''>从列表选</option><optgroup label='项目（整个项目）'>%s</optgroup>"
                  "<optgroup label='机密'>%s</optgroup></select>"
                  "<span class=mute>或</span><input type=text name=target placeholder='直接粘贴 UUID'>"
                  "<input type=text name=note placeholder='备注（可选）'>"
                  "<button class=primary>绑定</button></form>"
                  % (csrf_field(s), esc(name), esc(back), popts, sopts))

    actions = ""
    if a["disabled"]:
        actions += btn(s, "enable", "重新启用", {"agent": name}, "", back)
    else:
        actions += btn(s, "disable", "停用（立即吊销这把 key）", {"agent": name}, "danger", back)
    if a["source"] == "panel":
        actions += btn(s, "rotate", "更换 key", {"agent": name}, "", back)
        actions += ("<form class=inline method=post action='/do'>%s<input type=hidden name=op value=delete>"
                    "<input type=hidden name=agent value='%s'><input type=hidden name=back value='/'>"
                    "<input type=text name=confirm placeholder='输入名字确认删除' style='min-width:140px'>"
                    "<button class=danger>删除</button></form>" % (csrf_field(s), esc(name)))
    note_form = ("<form method=post action='/do' class=row>%s<input type=hidden name=op value=note>"
                 "<input type=hidden name=agent value='%s'><input type=hidden name=back value='%s'>"
                 "<input type=text name=note value='%s' placeholder='备注'><button>保存备注</button></form>"
                 % (csrf_field(s), esc(name), esc(back), esc(a["note"])))
    env_info = ""
    if a["source"] == "env":
        env_info = ("<p class=mute>这把 key 写在 <code>/etc/bw-gateway/env</code>，规则：<code>%s</code>。"
                    "面板绑定会叠加在规则之上；更换或删除 key 需要在 VM 上改配置文件。</p>"
                    % esc(", ".join(a["patterns"]) or "（空）"))
        if gw.BY_UUID in a["patterns"]:
            env_info += ("<p class=warn>这把 key 是 by-uuid：拿到任何 UUID 都能读，下面的绑定只是记录，不构成限制。</p>")

    body = ("<p><a href='/'>← 全部网关 key</a></p><h1>%s %s</h1>%s"
            "<div class=card>%s<div class=row style='margin-top:10px'>%s</div></div>"
            "<h2>已绑定（%d）</h2><div class=card><table><tr><th>类型</th><th>名字 / UUID</th><th>绑定时间</th>"
            "<th>操作</th></tr>%s</table></div>"
            "<h2>绑定新的 UUID</h2><div class=card>%s<p class=mute>绑定项目时，这把 key 能读项目里现在和以后的所有机密。"
            "改动立即生效，持有这把 key 的一方可用 <code>GET /v1/secrets</code> 查看它能读什么。</p></div>"
            % (esc(name), status_tags(a), env_info, note_form, actions, len(a["grants"]), grows, picker))
    return HTMLResponse(page(name, body, s))


@app.get("/secrets", response_class=HTMLResponse)
def by_secret(request: Request):
    s = require(request)
    index = vault_index()
    if index is None:
        return HTMLResponse(page("按机密查看", "<h1>按机密查看</h1><p class=err>暂时连不上 Bitwarden，稍后再试。</p>", s))
    pnames = project_names()
    d = STORE.data()
    env = env_agents()
    active = [a for a in all_agents() if not a["disabled"]]
    agents = [a for a in active if not reads_everything(a)]
    broad = [a["name"] for a in active if reads_everything(a)]

    def readers(sec: dict) -> str:
        out = []
        for a in agents:
            e = d.get("agents", {}).get(a["name"], {})
            gr = e.get("grants", {})
            how = None
            if sec["id"] in gr:
                how = "绑定"
            elif any(p in gr and gr[p].get("kind") == "project" for p in sec["project_ids"]):
                how = "项目绑定"
            elif a["name"] in env and env[a["name"]].can_read(sec["key"], sec["id"], sec["project_ids"]):
                how = "配置规则"
            if how:
                cls = "warn" if how == "by-uuid" else ("ok" if "绑定" in how else "")
                out.append("<a class='tag %s' href='/agent/%s' title='%s'>%s</a>"
                           % (cls, quote(a["name"]), esc(how), esc(a["name"] + (" · " + how if how != "绑定" else ""))))
        return "".join(out) or "<span class=mute>无</span>"

    groups: Dict[str, List[dict]] = {}
    for sec in index:
        for p in (sec["project_ids"] or [""]):
            groups.setdefault(p, []).append(sec)
    body = "<h1>按机密查看</h1><p class=mute>每个机密现在能被哪些网关 key 读取。绿色是面板绑定，灰色是配置文件规则。</p>"
    if broad:
        body += ("<div class=flash>不在下表中：%s。它们是 by-uuid 或全部机密的 key，能读所有机密，不按 UUID 绑定。"
                 "</div>" % esc("、".join(broad)))
    for p in sorted(groups, key=lambda p: (p == "", pnames.get(p, p))):
        title = ("项目 %s <span class='mono mute'>%s</span>" % (esc(pnames.get(p, "")), esc(p))) if p else "不在项目里的机密"
        rows = ""
        for sec in sorted(groups[p], key=lambda x: x["key"]):
            grant_form = ("<form class=inline method=post action='/do'>%s<input type=hidden name=op value=grant>"
                          "<input type=hidden name=target value='%s'><input type=hidden name=back value='/secrets'>"
                          "%s<button>绑定给</button></form>"
                          % (csrf_field(s), esc(sec["id"]), agent_select("agent")))
            rows += ("<tr><td><b>%s</b><div class='mono mute'>%s</div></td><td>%s</td><td>%s</td></tr>"
                     % (esc(sec["key"]), esc(sec["id"]), readers(sec), grant_form))
        pgrant = ""
        if p:
            pgrant = ("<form class=inline method=post action='/do'>%s<input type=hidden name=op value=grant>"
                      "<input type=hidden name=target value='%s'><input type=hidden name=back value='/secrets'>"
                      "%s<button>整个项目绑定给</button></form>" % (csrf_field(s), esc(p), agent_select("agent")))
        body += ("<h2>%s</h2><div class=card>%s<table><tr><th>机密</th><th>能读的网关 key</th><th></th></tr>%s</table></div>"
                 % (title, pgrant, rows))
    return HTMLResponse(page("按机密查看", body, s))


@app.get("/settings", response_class=HTMLResponse)
def settings_page(request: Request):
    s = require(request)
    if not ACCESS_ON:
        body = ("<h1>设置</h1><div class=card><p>Cloudflare Access（Google 登录）未配置，面板只能通过 SSH 打开，"
                "始终需要管理员密码。</p></div>")
        return HTMLResponse(page("设置", body, s))
    on = skip_password()
    state = ("<b class=warn>关闭</b>：Google 登录后直接进入面板" if on
             else "<b class=ok>开启</b>：Google 登录后还要输入管理员密码")
    toggle = btn(s, "setting", "改为不需要密码" if not on else "改为需要密码",
                 {"key": "access_skip_password", "value": "0" if on else "1"}, "danger" if not on else "primary",
                 "/settings")
    warn = ""
    if on and not PASSWORD_HASH:
        warn = "<p class=err>还没有设置管理员密码，开启前先在 VM 上设置，否则将无法通过网页登录。</p>"
    body = ("<h1>设置</h1><h2>Google 登录后的管理员密码</h2><div class=card><p>当前：%s</p>%s"
            "<p class=row>%s</p><p class=mute>关闭后，面板只靠 Google 账号和 Cloudflare Access 策略把关，"
            "请确保 Google 账号开启了两步验证。通过 SSH 打开面板时始终需要密码。改动立即生效。</p></div>"
            "<h2>退出</h2><div class=card><p>右上角的“退出”会同时退出面板和 Cloudflare Access 的 Google 登录"
            "（跳转到 <code>/cdn-cgi/access/logout</code>）。也可以直接打开 "
            "<a href='/cdn-cgi/access/logout'>/cdn-cgi/access/logout</a>，只退出 Cloudflare 登录。</p></div>"
            % (state, warn, toggle))
    return HTMLResponse(page("设置", body, s))


ACTION_NAMES = {"setting": "设置","create": "新建", "rotate": "更换 key", "disable": "停用", "enable": "启用", "delete": "删除",
                "grant": "绑定", "revoke": "解绑", "move": "调换", "note": "备注"}


@app.get("/log", response_class=HTMLResponse)
def action_log(request: Request):
    s = require(request)
    rows = ""
    for e in reversed(STORE.data().get("log", [])[-300:]):
        rows += ("<tr><td class=mute>%s</td><td>%s</td><td><a href='/agent/%s'>%s</a></td>"
                 "<td class=mono>%s</td><td>%s</td></tr>"
                 % (esc(fmt_time(e.get("at", ""))), esc(ACTION_NAMES.get(e.get("action"), e.get("action"))),
                    quote(e.get("agent", "")), esc(e.get("agent", "")), esc(e.get("target", "")),
                    esc(e.get("detail", ""))))
    body = ("<h1>操作记录</h1><p class=mute>面板里的授权变更（最近 300 条）。各 key 读取机密的记录在 VM 日志："
            "<code>sudo journalctl -u bw-gateway | grep audit</code></p><div class=card><table>"
            "<tr><th>时间</th><th>操作</th><th>网关 key</th><th>UUID</th><th>说明</th></tr>%s</table></div>"
            % (rows or "<tr><td colspan=5 class=mute>暂无</td></tr>"))
    return HTMLResponse(page("操作记录", body, s))


def show_key(s: dict, name: str, key: str, verb: str) -> HTMLResponse:
    body = ("<h1>%s的 key：%s</h1><div class=card><p><b class=warn>只显示这一次。</b>关掉页面后无法再看到，丢了只能更换。</p>"
            "<div class='key mono'>%s</div>"
            "<p class=mute>交给使用方时，请对方放进环境变量 <code>BW_GATEWAY_KEY</code>；不要贴在聊天或代码里。同一把 key 给一个还是多个使用方，由你决定。</p>"
            "<p><a href='/agent/%s'>去绑定 UUID →</a></p></div>" % (esc(verb), esc(name), esc(key), quote(name)))
    return HTMLResponse(page("新 key", body, s))


@app.post("/do")
async def do(request: Request):
    f = await form(request)
    s = require(request, f)
    op = f.get("op", "")
    back = f.get("back", "/")
    if not back.startswith("/") or back.startswith("//"):
        back = "/"
    env = set(env_agents())
    try:
        if op in ("create", "rotate"):
            name = G.check_name(f.get("name") if op == "create" else f.get("agent"))
            key = "bwg_" + secrets.token_urlsafe(32)
            digest = gw.hash_key(key)
            if digest in gw.AGENTS:
                raise G.GrantError("key 冲突，请重试")
            if op == "create":
                STORE.update(lambda d: G.create_agent(d, name, digest, f.get("note", "").strip()[:200], env))
                return show_key(s, name, key, "新建")
            STORE.update(lambda d: G.rotate_key(d, name, digest))
            return show_key(s, name, key, "更换后")
        name = G.check_name(f.get("agent")) if op != "setting" else ""
        if op in ("disable", "enable"):
            STORE.update(lambda d: G.set_disabled(d, name, op == "disable", env))
            msg = "已停用 %s，它的 key 立即失效" % name if op == "disable" else "已重新启用 %s" % name
        elif op == "setting":
            if f.get("key") != "access_skip_password" or not ACCESS_ON:
                raise G.GrantError("未知设置")
            value = f.get("value") == "1"
            if not value and not PASSWORD_HASH:
                raise G.GrantError("还没有设置管理员密码，不能开启密码验证")
            STORE.update(lambda d: G.set_setting(d, "access_skip_password", value))
            msg = "已改为：Google 登录后%s管理员密码" % ("不需要" if value else "需要")
        elif op == "note":
            STORE.update(lambda d: G.set_note(d, name, f.get("note", "").strip()[:200], env))
            msg = "备注已保存"
        elif op == "delete":
            if f.get("confirm", "").strip().lower() != name:
                raise G.GrantError("请输入 key 名字确认删除")
            if name in env:
                raise G.GrantError("这把 key 在配置文件里，只能在 VM 上删除")
            STORE.update(lambda d: G.delete_agent(d, name))
            msg, back = "已删除 %s 及其所有绑定" % name, "/"
        elif op == "grant":
            raw = (f.get("target") or "").strip() or (f.get("pick") or "").strip()
            if not raw:
                raise G.GrantError("请选择或填写一个 UUID")
            target = G.check_uuid(raw)
            index = vault_index()
            if index is None:
                raise G.GrantError("暂时连不上 Bitwarden，无法校验 UUID，稍后再试")
            info = describe(target, index, project_names())
            if info is None:
                raise G.GrantError("机器账户看不到这个 UUID：%s（填错了，或者它不在机器账户有权限的项目里）" % target)
            kind, label = info
            STORE.update(lambda d: G.grant(d, name, target, kind, label, f.get("note", "").strip()[:200], env))
            msg = "已把%s %s 绑定给 %s" % ("项目" if kind == "project" else "机密", label, name)
        elif op == "revoke":
            target = G.check_uuid(f.get("target"))
            STORE.update(lambda d: G.revoke(d, name, target))
            msg = "已解绑 %s，立即生效" % target
        elif op == "move":
            target = G.check_uuid(f.get("target"))
            dst = G.check_name(f.get("to"))
            STORE.update(lambda d: G.move(d, name, dst, target, env))
            msg = "已把 %s 从 %s 调换给 %s" % (target, name, dst)
        else:
            raise G.GrantError("未知操作")
        s["flash"].append(("i", msg))
    except G.GrantError as e:
        s["flash"].append(("e", str(e)))
    return RedirectResponse(back, status_code=303)


@app.get("/health")
def health():
    return {"status": "ok", "password_set": bool(PASSWORD_HASH), "cloudflare_access": ACCESS_ON,
            "access_skips_password": skip_password()}
