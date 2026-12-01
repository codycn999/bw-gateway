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
import re
import secrets
import threading
import time
from pathlib import Path
from typing import Dict, List, Optional
from urllib.parse import parse_qs, quote

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse, Response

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
        "default-src 'none'; style-src 'unsafe-inline'; script-src 'self'; connect-src 'self'; form-action %s; "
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
            "copyable": bool(e.get("key")) and base is None,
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


def secret_groups(index: List[dict]) -> Dict[str, List[dict]]:
    """Index every literal ancestor path; each group includes its descendants."""
    groups: Dict[str, List[dict]] = {}
    for sec in sorted(index, key=lambda x: (x["key"], x["id"])):
        parts = []
        for part in sec["key"].split("/")[:-1]:
            # Preserve literal names without inventing groups for empty segments.
            if not part:
                break
            parts.append(part)
            groups.setdefault("/".join(parts), []).append(sec)
        if not parts:
            groups.setdefault("", []).append(sec)
    return dict(sorted(groups.items(), key=lambda item: (item[0] == "", item[0])))


GROUP_HELP = ("可在任意层级整组绑定或解绑；父组包含所有下级子组，子组仅操作自身范围。"
              "整组绑定仅包含当前列表中的机密，之后新增的同前缀机密需再次绑定。"
              "整组解绑仅移除本组的机密 UUID 绑定；项目绑定、配置规则和 by-uuid 权限仍可能允许读取。")


def direct_group_count(a: dict, members: List[dict]) -> int:
    return sum(a["grants"].get(sec["id"], {}).get("kind") == "secret" for sec in members)


def group_actions(s: dict, prefix: str, members: List[dict], agents: List[dict], back: str,
                  fixed_agent: bool = False) -> str:
    forms = ""
    for bind in (True, False):
        eligible = ([a for a in agents if not a["disabled"] and not reads_everything(a)
                     and direct_group_count(a, members) < len(members)] if bind else
                    [a for a in agents if direct_group_count(a, members)])
        if not eligible:
            continue
        label = "整组绑定" if bind else "整组解绑"
        op = "grant_group" if bind else "revoke_group"
        if fixed_agent:
            a = eligible[0]
            count = len(members) - direct_group_count(a, members) if bind else direct_group_count(a, members)
            forms += btn(s, op, "%s（%d）" % (label, count), {"agent": a["name"], "prefix": prefix},
                         "primary" if bind else "danger", back)
        else:
            options = "".join("<option value='%s'>%s · 已绑定 %d/%d%s</option>" % (
                esc(a["name"]), esc(a["name"]), direct_group_count(a, members), len(members),
                " · 已停用" if a["disabled"] else "") for a in eligible)
            forms += ("<form class=inline method=post action='/do'>%s<input type=hidden name=op value='%s'>"
                      "<input type=hidden name=prefix value='%s'><input type=hidden name=back value='%s'>"
                      "<select name=agent aria-label='%s的网关 key' required><option value=''>选择网关 key</option>%s</select>"
                      "<button class='%s'>%s</button></form>"
                      % (csrf_field(s), op, esc(prefix), esc(back), label, options,
                         "primary" if bind else "danger", label))
    return forms or "<span class=mute>暂无可操作的网关 key</span>"


def secret_group_sections(s: dict, groups: Dict[str, List[dict]], agents: List[dict], back: str,
                          render_members=None, fixed_agent: bool = False) -> str:
    """Render nested, independently actionable groups, listing each secret once."""
    children: Dict[Optional[str], List[str]] = {}
    for prefix in groups:
        parent = prefix.rpartition("/")[0] if "/" in prefix else None
        children.setdefault(parent, []).append(prefix)

    def render(prefix: str) -> str:
        members = groups[prefix]
        subgroups = children.get(prefix, [])
        count = "%d 个机密%s" % (len(members), " · 含子组" if subgroups else "")
        if fixed_agent:
            count += " · 已绑定 %d/%d" % (direct_group_count(agents[0], members), len(members))
        content = ""
        if render_members is not None:
            child_ids = {sec["id"] for child in subgroups for sec in groups[child]}
            direct = [sec for sec in members if sec["id"] not in child_ids]
            if direct:
                content = render_members(direct)
        if subgroups:
            content += "<div class=group-children>%s</div>" % "".join(render(child) for child in subgroups)
        label = prefix + "/" if prefix else "未分组"
        return ("<details class='card table-card secret-group' aria-label='%s' open>"
                "<summary class=group-heading><span class=group-title>%s</span> <span class=mute>%s</span></summary>"
                "<div class=group-tools>%s</div>%s</details>"
                % (esc(label), esc(label), count,
                   group_actions(s, prefix, members, agents, back, fixed_agent=fixed_agent), content))

    return "".join(render(prefix) for prefix in children.get(None, []))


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


DEFAULT_ACCENT = "#b4ed72"
ACCENT_RE = re.compile(r"#[0-9a-fA-F]{6}")


def accent_color() -> str:
    value = STORE.data().get("settings", {}).get("accent_color", DEFAULT_ACCENT)
    return value.lower() if isinstance(value, str) and ACCENT_RE.fullmatch(value) else DEFAULT_ACCENT


def luminance(rgb) -> float:
    linear = [c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4 for c in rgb]
    return sum(c * w for c, w in zip(linear, (0.2126, 0.7152, 0.0722)))


def theme_css() -> str:
    """Keep arbitrary user colors legible on buttons and dark surfaces."""
    accent = accent_color()
    rgb = [int(accent[i:i + 2], 16) / 255 for i in (1, 3, 5)]
    lum = luminance(rgb)
    ink = "#000000" if (lum + 0.05) / 0.05 >= 1.05 / (lum + 0.05) else "#ffffff"
    # Links/focus outlines need a lighter variant of very dark accents.
    text = rgb[:]
    while (luminance(text) + 0.05) / (luminance([0x24 / 255] * 3) + 0.05) < 4.5:
        text = [c + (1 - c) * 0.08 for c in text]
    readable = "#" + "".join("%02x" % round(c * 255) for c in text)
    return ":root{--acc:%s;--acc-ink:%s;--acc-text:%s}" % (accent, ink, readable)


CSS = """
:root{color-scheme:dark;--bg:#18191b;--sidebar:#121315;--card:#202124;--raised:#27282c;--fg:#eff0f2;--mute:#a2a5ad;--line:#34363c;--bad:#ff9d9d;--ok:#9ed9b0;--warn:#e9c080}
*{box-sizing:border-box}html{scroll-behavior:smooth}body{margin:0;background:var(--bg);color:var(--fg);font:16px/1.5 system-ui,-apple-system,"PingFang SC","Microsoft YaHei",sans-serif}
::selection{background:var(--acc);color:var(--acc-ink)}a{color:var(--acc-text);text-decoration:none}a:hover{text-decoration:underline}
button,input,select,summary,a{touch-action:manipulation}a,button,input,select,summary{outline-offset:4px}a:focus-visible,button:focus-visible,input:focus-visible,select:focus-visible,summary:focus-visible{outline:2px solid var(--acc-text)}
.skip{position:fixed;top:-80px;left:20px;z-index:5;background:var(--acc);color:var(--acc-ink);padding:10px 20px;border-radius:8px}.skip:focus{top:12px}
.sidebar{position:fixed;inset:0 auto 0 0;width:208px;display:flex;flex-direction:column;background:var(--sidebar);border-right:1px solid var(--line);padding:20px 12px;z-index:2}
.brand{display:flex;gap:12px;align-items:center;color:var(--fg);padding:0 10px 22px}.brand:hover{text-decoration:none}.brand b{display:block;font-size:18px;letter-spacing:-.5px}.brand small{display:block;color:var(--mute);font-size:12px;letter-spacing:1.4px}
.brand-mark{display:grid;place-items:center;width:36px;height:40px;border:1px solid var(--acc-text);border-radius:11px 11px 15px 15px;color:var(--acc-text);font-size:20px;font-weight:700}
.nav-caption{font-size:12px;color:var(--mute);letter-spacing:1.8px;padding:0 14px 12px}.sidebar nav{display:grid;gap:6px}.nav-link{display:flex;gap:13px;align-items:center;color:var(--mute);padding:9px 12px;border:1px solid transparent;border-radius:9px;font-size:14px;font-weight:500}.nav-link:hover{background:var(--raised);color:var(--fg);text-decoration:none}.nav-link[aria-current=page]{background:color-mix(in srgb,var(--acc) 10%,var(--sidebar));border-color:color-mix(in srgb,var(--acc) 22%,var(--sidebar));color:var(--acc-text)}
.icon{width:19px;height:19px;flex-shrink:0}.sidebar-foot{margin-top:auto;padding:25px 12px 0;border-top:1px solid var(--line)}.sidebar-foot p{font-size:12px;color:var(--mute);margin:12px 0 0}.sidebar-foot strong{font-size:14px;font-weight:500}.sidebar-foot .icon{vertical-align:middle;margin-right:8px;color:var(--acc-text)}
.workspace{margin-left:208px;min-width:0}.topbar{height:58px;display:flex;justify-content:space-between;align-items:center;gap:16px;padding:0 24px;border-bottom:1px solid var(--line)}.breadcrumb{color:var(--mute);font-size:14px;display:flex;gap:12px;min-width:0}.breadcrumb strong{color:var(--fg);font-weight:500;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}.topbar form{margin:0}.topbar button{background:transparent;min-height:36px;font-size:14px;padding:5px 14px}
main{max-width:1440px;margin:0 auto;padding:22px 24px 40px;min-width:0}h1{font-size:25px;line-height:1.4;font-weight:650;letter-spacing:-.6px;margin:0 0 9px;overflow-wrap:anywhere}h2{font-size:18px;font-weight:600;margin:20px 0 10px;overflow-wrap:anywhere}h1 .tag{vertical-align:middle;letter-spacing:0}p{margin:8px 0 12px}main>h1+p.mute{margin-top:0;margin-bottom:16px;font-size:14px}h2 .mono{display:block;margin-top:4px;font-weight:400}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:16px;margin:10px 0 16px;overflow-x:auto}.card>p:last-child{margin-bottom:0}.card>h2:first-child{margin-top:0}.card-head{display:flex;align-items:center;justify-content:space-between;gap:10px;margin-bottom:12px}.card-head h2{margin:0}.card-head .mute{font-size:13px}.table-card{padding:0}.table-card .card-head{padding:14px 16px 0}
table{border-collapse:collapse;width:100%;font-size:14px}th,td{text-align:left;padding:10px 12px;border-bottom:1px solid var(--line);vertical-align:middle}th{color:var(--mute);font-weight:500;font-size:14px;background:rgba(255,255,255,.018);white-space:nowrap}tr:last-child td{border-bottom:0}td:first-child,th:first-child{padding-left:16px}td:last-child,th:last-child{padding-right:16px}td .mute{font-size:13px;margin-top:3px}td b{font-weight:550}tr:hover td{background:rgba(255,255,255,.018)}td[colspan]{text-align:center;padding:24px 16px}.key-name{color:var(--fg);display:inline-flex;align-items:center;gap:8px;font-weight:600}.key-name:hover{color:var(--acc-text)}.key-avatar{display:grid;place-items:center;width:28px;height:28px;flex-shrink:0;border:1px solid var(--line);border-radius:9px;background:var(--raised);color:var(--mute);font-size:13px}
code,.mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:13px;overflow-wrap:anywhere}code{padding:2px 5px;background:var(--raised);border-radius:4px}pre{white-space:pre-wrap;overflow-wrap:anywhere}.mute{color:var(--mute)}.err{color:var(--bad)}.ok{color:var(--acc-text)}.warn{color:var(--warn)}
.tag{display:inline-block;padding:3px 9px;border-radius:6px;font-size:12px;border:1px solid var(--line);color:var(--mute);margin:2px 5px 2px 0;white-space:nowrap}.tag.bad{color:var(--bad);background:rgba(255,157,157,.06)}.tag.warn{color:var(--warn);background:rgba(233,192,128,.06)}.tag.ok{color:var(--acc-text);border-color:color-mix(in srgb,var(--acc) 25%,var(--line));background:color-mix(in srgb,var(--acc) 7%,var(--card))}
.row{display:flex;gap:8px;flex-wrap:wrap;align-items:center}form.inline{display:inline-flex;gap:6px;align-items:center;margin:2px 6px 2px 0;flex-wrap:wrap}input,select,button,.button{font:inherit;font-size:14px;color:var(--fg);background:var(--bg);border:1px solid var(--line);border-radius:8px;padding:7px 10px;min-height:36px;max-width:100%}input[type=text],input[type=password]{min-width:170px}input::placeholder{color:#8f939e}select{appearance:none;min-width:150px;max-width:100%;text-overflow:ellipsis;padding-right:34px;background-image:linear-gradient(45deg,transparent 50%,var(--mute) 50%),linear-gradient(135deg,var(--mute) 50%,transparent 50%);background-position:calc(100% - 17px) 50%,calc(100% - 12px) 50%;background-size:5px 5px;background-repeat:no-repeat}button,.button{cursor:pointer;background:var(--raised);font-weight:550;display:inline-flex;justify-content:center;align-items:center;gap:8px;transition:background .15s,border-color .15s;white-space:nowrap}button:hover,.button:hover{border-color:#747883;background:#303238;text-decoration:none}button.primary,.button.primary{background:var(--acc);border-color:var(--acc);color:var(--acc-ink)}button.primary:hover,.button.primary:hover{filter:brightness(1.08)}button.danger{color:var(--bad);background:transparent}button.danger:hover{border-color:var(--bad);background:rgba(255,157,157,.06)}label.field{display:grid;gap:7px;flex:1;font-size:14px;color:var(--mute)}.create-form{align-items:end}.create-form button{margin-bottom:0}.helper{font-size:14px;color:var(--mute)}
.flash{padding:10px 14px;border-radius:8px;margin:12px 0;border:1px solid var(--line);background:var(--card);font-size:14px;overflow-wrap:anywhere}.flash[role=status]{border-left:3px solid var(--acc-text)}.flash.e{border-left:3px solid var(--bad);color:var(--bad)}.key{font-size:16px;padding:20px;border:1px solid var(--acc-text);background:var(--bg);border-radius:9px;word-break:break-all;user-select:all}
.stats{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:10px;margin:16px 0}.stat{border:1px solid var(--line);background:var(--card);border-radius:9px;padding:12px 16px}.stat-label{display:block;font-size:14px;color:var(--mute);margin-bottom:4px}.stat strong{font-size:26px;line-height:1.3;font-weight:600;font-variant-numeric:tabular-nums;letter-spacing:-1px}.stat.highlight strong{color:var(--acc-text)}.stat small{color:var(--mute);font-size:12px;margin-left:8px}.stat.highlight{border-top:2px solid var(--acc-text);padding-top:11px}
.settings-section{max-width:900px}.settings-section>h2{margin-top:0}.appearance{display:flex;gap:28px;align-items:center;flex-wrap:wrap}.appearance-controls{flex:1;min-width:200px}.appearance-controls h3{font-size:16px;font-weight:550;margin:0 0 6px}.color-input{width:64px;height:44px;padding:4px;cursor:pointer;min-width:0}.color-form{display:flex;gap:12px;align-items:center;flex-wrap:wrap}.color-form label{font-size:14px;color:var(--mute)}.theme-sample{width:220px;border:1px solid var(--line);border-radius:10px;background:var(--bg);padding:16px;flex-shrink:0}.sample-bar{display:flex;gap:4px;padding-bottom:14px;border-bottom:1px solid var(--line)}.sample-bar i{display:block;width:5px;height:5px;border-radius:50%;background:var(--mute)}.sample-content{display:flex;gap:12px;padding-top:14px}.sample-nav{width:30px;border-radius:4px;background:color-mix(in srgb,var(--acc) 20%,var(--bg));border-left:2px solid var(--acc-text)}.sample-main{flex:1}.sample-main b{font-size:13px;display:block;margin-bottom:10px}.sample-main span{display:block;width:70px;padding:5px 8px;font-size:12px;text-align:center;background:var(--acc);color:var(--acc-ink);border-radius:5px}.color-details{border-top:1px solid var(--line);padding-top:18px;margin-top:22px}.color-details summary{cursor:pointer;color:var(--mute);font-size:14px}.color-details form{margin-top:14px}.reset{margin-top:18px}.reset button{font-size:13px;min-height:34px;padding:5px 10px;background:transparent}.empty{padding:38px 20px;text-align:center;color:var(--mute)}
.login-shell{min-height:100vh;display:grid;place-items:center;padding:30px 20px;background:radial-gradient(ellipse at 50% 0%,#27292d,transparent 65%)}.login-main{max-width:460px;width:100%;padding:0}.login-main .brand{justify-content:center;padding:0 0 36px}.login-main .card{padding:32px;margin:0}.login-main h1{font-size:24px}.login-main form{display:grid;gap:18px;margin-top:26px}.login-main input{width:100%;min-width:0}.login-main .helper{margin-top:8px}.login-foot{text-align:center;font-size:12px;color:var(--mute);margin-top:24px}
.view-switch{display:flex;flex-wrap:wrap;gap:10px;margin-bottom:20px}.group-tools{padding:0 16px 12px;border-bottom:1px solid var(--line)}.secret-group .card-head h2{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}.secret-group .group-tools .inline{max-width:100%}.secret-group select{min-width:190px}
.group-heading{cursor:pointer;padding:12px 16px;overflow-wrap:anywhere}.group-heading::marker{color:var(--acc-text)}.group-title{font:600 16px ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}.group-heading .mute{font-size:13px;margin-left:8px}.group-children{margin:12px 12px 12px 20px;padding-left:12px;border-left:2px solid var(--line)}.group-children>.secret-group{margin:10px 0}.secret-group[open]>.group-heading{padding-bottom:10px}.group-members{overflow-x:auto}
@media(max-width:760px){.group-tools{padding:0 18px 16px}.group-tools .inline{display:flex;margin:8px 0}.group-tools select{flex:1;min-width:0}.group-tools button{min-width:90px}.view-switch .button{flex:1;font-size:13px}.secret-group .card-head h2{font-size:17px}}
@media(min-width:1600px){main{padding-top:24px}}
@media(max-width:1100px){.sidebar{width:196px;padding-left:12px;padding-right:12px}.workspace{margin-left:196px}main{padding:22px 20px 40px}.topbar{padding:0 24px}.stats{gap:10px}.stat{padding:12px}.stat.highlight{padding-top:11px}.stat small{display:none}}
@media(max-width:760px){.sidebar{position:static;width:auto;padding:12px 14px 10px;border-right:0;border-bottom:1px solid var(--line)}.brand{padding:0 0 12px}.brand small{display:none}.brand-mark{width:28px;height:32px;font-size:16px}.brand b{font-size:16px}.nav-caption,.sidebar-foot{display:none}.sidebar nav{display:flex;gap:5px;overflow-x:auto}.nav-link{padding:9px 11px;white-space:nowrap;gap:7px;font-size:14px}.nav-link .icon{width:16px;height:16px}.workspace{margin-left:0}.topbar{height:50px;padding:0 16px}main{padding:18px 14px 32px}h1{font-size:24px}.stats{grid-template-columns:repeat(2,minmax(0,1fr));margin:14px 0}.stat{padding:12px}.stat.highlight{padding-top:11px}.stat strong{font-size:24px}.card{padding:18px}.table-card{padding:0}.table-card .card-head{padding:18px 18px 0}input[type=text],input[type=password]{min-width:0}.row>input,.row>select,.row>label.field{width:100%;flex-basis:100%}.row>button{width:100%}.card-head{flex-wrap:wrap}.card-head .mute{font-size:12px}.theme-sample{width:100%;max-width:280px}.appearance{gap:22px}th,td{padding:14px 12px}td:first-child,th:first-child{padding-left:18px}td:last-child,th:last-child{padding-right:18px}.table-card table{min-width:580px}.breadcrumb{font-size:13px}.login-main .card{padding:26px}.login-main{padding:0}}
.key-tools{max-width:100%;gap:6px}.key-tools .key-value{flex:1 1 280px;min-width:0;width:100%;font-size:14px}.key-tools .key-value[hidden]{display:none}.copy-status{font-size:13px;overflow-wrap:anywhere}button:disabled{opacity:.65;cursor:wait}
@media(max-width:760px){.key-tools button{min-height:40px}.card{padding:14px}.group-tools{padding:0 14px 10px}.card.table-card{padding:0}.table-card .card-head{padding:12px 14px 0}td:first-child,th:first-child{padding-left:14px}td:last-child,th:last-child{padding-right:14px}}
@media(max-width:760px){.group-heading{padding:12px 14px}.group-heading .mute{display:block;margin:4px 0 0 16px}.group-children{margin:8px 6px 8px 8px;padding-left:6px}}
@media(prefers-reduced-motion:reduce){html{scroll-behavior:auto}*{transition:none!important}}
"""


def icon(name: str) -> str:
    paths = {
        "keys": '<circle cx="8" cy="9" r="5"/><path d="m12 12 9 9m-3-3 3-3m-6 0 3-3"/>',
        "secrets": '<rect x="5" y="10" width="14" height="11" rx="2"/><path d="M8 10V7a4 4 0 0 1 8 0v3m-4 5v2"/>',
        "log": '<rect x="5" y="3" width="14" height="18" rx="2"/><path d="M9 8h6m-6 4h6m-6 4h4"/>',
        "settings": '<path d="M4 7h16M4 17h16"/><circle cx="9" cy="7" r="3" fill="var(--sidebar)"/><circle cx="15" cy="17" r="3" fill="var(--sidebar)"/>',
        "shield": '<path d="m12 3 8 3v6c0 5-8 9-8 9s-8-4-8-9V6Z"/><path d="m8 12 3 3 5-6"/>',
    }
    return ('<svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" '
            'stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">%s</svg>'
            % paths[name])


def page(title: str, body: str, s: Optional[dict]) -> str:
    brand = ("<a class=brand href='/' aria-label='bw-gateway 管理首页'><span class=brand-mark>bw</span>"
             "<span><b>bw-gateway</b><small>SECRETS MANAGER</small></span></a>")
    shell = ""
    if s is not None:
        nav = ""
        active = title if title in ("按机密查看", "操作记录", "设置") else "网关 key 与授权"
        for href, label, glyph in (("/", "网关 key 与授权", "keys"), ("/secrets", "按机密查看", "secrets"),
                                   ("/log", "操作记录", "log"), ("/settings", "设置", "settings")):
            nav += "<a class=nav-link href='%s'%s>%s%s</a>" % (
                href, ' aria-current="page"' if label == active else "", icon(glyph), label)
        shell = ("<a class=skip href='#content'>跳到主要内容</a><aside class=sidebar>%s"
                 "<div class=nav-caption>工作空间</div><nav aria-label='主导航'>%s</nav>"
                 "<div class=sidebar-foot>%s<strong>权限由你掌控</strong><p>按需授权 · 改动即时生效</p></div></aside>"
                 "<div class=workspace><header class=topbar><div class=breadcrumb><span>控制台</span>"
                 "<span aria-hidden=true>/</span><strong>%s</strong></div>"
                 "<form method=post action='/logout'>%s<button>退出登录</button></form></header>"
                 % (brand, nav, icon("shield"), esc(title), csrf_field(s)))
    flash = ""
    if s is not None:
        for kind, msg in s.pop("flash", []):
            flash += "<div class='flash %s' role='%s'>%s</div>" % (
                "e" if kind == "e" else "", "alert" if kind == "e" else "status", esc(msg))
        s["flash"] = []
    return ("<!doctype html><html lang=zh-CN><head><meta charset=utf-8>"
            "<meta name=viewport content='width=device-width,initial-scale=1'>"
            "<meta name=theme-color content='#18191b'>"
            "<title>%s · bw-gateway 管理</title><style>%s%s</style></head><body>"
            "%s<main id=content%s>%s%s%s</main>%s%s</body></html>"
            % (esc(title), CSS, theme_css(), shell if s is not None else '<div class=login-shell>',
               "" if s is not None else " class=login-main", "" if s is not None else brand,
               flash, body, "</div>", '<script src="/assets/admin.js" defer></script>' if s is not None else ""))


def csrf_field(s: dict) -> str:
    return "<input type=hidden name=csrf value='%s'>" % esc(s["csrf"])


def key_controls(s: dict, name: str, key: str = "", detail: bool = False) -> str:
    return ("<form class='inline key-tools' method=post action='/agent/%s/key' data-key-copy>%s"
            "<input class='mono key-value' type=%s value='%s' aria-label='网关密钥' readonly autocomplete=off%s>"
            "<button type=submit data-copy>复制 key</button>%s"
            "<span class='mute copy-status' role=status aria-live=polite></span></form>"
            % (quote(name), csrf_field(s), "password" if key else "text", esc(key), "" if key else " hidden",
               '<button type=button data-reveal aria-pressed=false>显示 key</button>' if detail else ""))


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
    return "<select name='%s' aria-label='选择网关 key' required><option value=''>选择网关 key</option>%s</select>" % (esc(name), opts)


def status_tags(a: dict) -> str:
    t = ""
    t += "<span class=tag>%s</span>" % ("面板创建" if a["source"] == "panel" else "配置文件")
    if a["disabled"]:
        t += "<span class='tag bad'>已停用</span>"
    else:
        t += "<span class='tag ok'>已启用</span>"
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
    body = ("<div class=card><h1>欢迎回来</h1><p class=helper>登录以管理网关 key 和机密访问权限。</p>"
            "<form method=post action='/login'>"
            "<label class=field for=password>管理员密码"
            "<input id=password type=password name=password placeholder='请输入管理员密码' autofocus required autocomplete=current-password></label>"
            "<button class=primary>登录</button></form>%s</div>"
            "<p class=login-foot>Bitwarden Secrets Manager · 访问管理控制台</p>"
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
        rows += ("<tr><td><a class=key-name href='/agent/%s'><span class=key-avatar aria-hidden=true>%s</span>%s</a>"
                 "<div class=mute>%s</div></td><td>%s</td>"
                 "<td><b>%d</b> <span class=mute>项绑定</span></td><td><div class=mono>%s</div>%s</td></tr>"
                 % (quote(a["name"]), esc(a["name"][:2].upper()), esc(a["name"]), esc(a["note"]),
                    status_tags(a), n, esc(rule) or '<span class=mute>仅按面板绑定授权</span>',
                    key_controls(s, a["name"]) if a["copyable"] else
                    ('<span class=mute>旧 key，更换后可复制</span>' if a["source"] == "panel" else "")))
    if not rows:
        rows = "<tr><td colspan=4 class=mute>还没有网关 key。使用下方表单创建第一把 key，再绑定它需要的机密。</td></tr>"
    warn = ""
    if any(gw.BY_UUID in a["patterns"] and not a["disabled"] for a in agents):
        warn = ("<div class='flash'><b class=warn>提示：</b>带 by-uuid 的 key 拿到任何 UUID 都能读，面板里的绑定对它起不到限制作用。"
                "要收紧，建议在面板里新建一把 key、绑定它需要的 UUID，交给使用方后，把旧 key 停用。</div>")
    orphan = ""
    if orphans():
        orphan = ("<div class=flash>配置文件里已删除、但面板里还留有授权的 key：%s</div>"
                  % esc(", ".join(orphans())))
    stats = ('<div class=stats aria-label="网关 key 概况">'
             '<div class=stat><span class=stat-label>网关 key 总数</span><strong>%d</strong><small>把 key</small></div>'
             '<div class="stat highlight"><span class=stat-label>已启用</span><strong>%d</strong><small>把 key</small></div>'
             '<div class=stat><span class=stat-label>面板绑定</span><strong>%d</strong><small>项授权</small></div>'
             '<div class=stat><span class=stat-label>已停用</span><strong>%d</strong><small>把 key</small></div></div>'
             % (len(agents), sum(not a["disabled"] for a in agents),
                sum(len(a["grants"]) for a in agents), sum(a["disabled"] for a in agents)))
    body = ("<h1>网关 key 与授权</h1><p class=mute>集中管理每把 key 的访问范围，让机密只向需要它的使用方开放。</p>"
            "%s%s%s<div class='card table-card'><div class=card-head><h2>全部网关 key</h2>"
            "<span class=mute>点击名称管理授权</span></div><table><tr><th>网关 key</th><th>状态 / 来源</th><th>面板绑定</th>"
            "<th>规则 / 凭证</th></tr>%s</table></div>"
            "<div class=card><h2>新建网关 key</h2><p class=helper>为新的使用方分配独立凭证，按需开放访问权限。</p>"
            "<form method=post action='/do' class='row create-form'>%s"
            "<input type=hidden name=op value=create>"
            "<label class=field>Key 名称<input type=text name=name placeholder='例如 muse 或 production-ci' required pattern='[a-z0-9][a-z0-9_\\-]{0,39}' maxlength=40></label>"
            "<label class=field>备注（可选）<input type=text name=note placeholder='用途或负责人' maxlength=200></label>"
            "<button class=primary>生成 key</button></form>"
            "<p class=helper>新 key 默认没有读取权限，生成后需绑定 UUID。凭证会保存，可随时在面板复制。</p></div>"
            % (stats, warn, orphan, rows, csrf_field(s)))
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
                  "<select name=pick aria-label='选择项目或机密'><option value=''>从列表选</option><optgroup label='项目（整个项目）'>%s</optgroup>"
                  "<optgroup label='机密'>%s</optgroup></select>"
                  "<span class=mute>或</span><input type=text name=target aria-label='机密或项目 UUID' placeholder='直接粘贴 UUID'>"
                  "<input type=text name=note aria-label='绑定备注' placeholder='备注（可选）'>"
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
                    "<input type=text name=confirm aria-label='输入 key 名字确认删除' placeholder='输入名字确认删除' style='min-width:140px'>"
                    "<button class=danger>删除</button></form>" % (csrf_field(s), esc(name)))
    note_form = ("<form method=post action='/do' class=row>%s<input type=hidden name=op value=note>"
                 "<input type=hidden name=agent value='%s'><input type=hidden name=back value='%s'>"
                 "<input type=text name=note value='%s' aria-label='Key 备注' placeholder='备注'><button>保存备注</button></form>"
                 % (csrf_field(s), esc(name), esc(back), esc(a["note"])))
    env_info = ""
    credential = ""
    rename_form = ""
    if a["source"] == "panel":
        credential = (key_controls(s, name, detail=True) if a["copyable"] else
                      "<p class=helper>旧 key 仅保存了哈希，无法恢复原值。点击「更换 key」后即可随时复制，已有授权会保留。</p>")
        rename_form = ("<form method=post action='/do' class=row>%s<input type=hidden name=op value=rename>"
                       "<input type=hidden name=agent value='%s'><input type=hidden name=back value='%s'>"
                       "<label class=field>Key 名称<input type=text name=new_name value='%s' required "
                       "pattern='[a-z0-9][a-z0-9_\\-]{0,39}' maxlength=40></label><button>修改名称</button></form>"
                       "<p class=helper>修改名称立即生效，密钥值和已有授权保持不变。"
                       "名称可使用小写字母、数字、_ 和 -，以字母或数字开头，最长 40 个字符。</p>"
                       % (csrf_field(s), esc(name), esc(back), esc(name)))
    if a["source"] == "env":
        env_info = ("<p class=mute>这把 key 写在 <code>/etc/bw-gateway/env</code>，规则：<code>%s</code>。"
                    "面板绑定会叠加在规则之上；修改名称、更换或删除 key 需要在 VM 上改配置文件。</p>"
                    % esc(", ".join(a["patterns"]) or "（空）"))
        if gw.BY_UUID in a["patterns"]:
            env_info += ("<p class=warn>这把 key 是 by-uuid：拿到任何 UUID 都能读，下面的绑定只是记录，不构成限制。</p>")

    body = ("<p class=helper><a href='/'>全部网关 key</a> / 授权详情</p><h1>%s %s</h1>%s"
            "<div class=card>%s%s%s<div class=row style='margin-top:10px'>%s</div></div>"
            "<h2>已绑定（%d）</h2><div class='card table-card'><table><tr><th>类型</th><th>名字 / UUID</th><th>绑定时间</th>"
            "<th>操作</th></tr>%s</table></div>"
            "<h2>绑定新的 UUID</h2><div class=card>%s<p class=mute>绑定项目时，这把 key 能读项目里现在和以后的所有机密。"
            "改动立即生效，持有这把 key 的一方可用 <code>GET /v1/secrets</code> 查看它能读什么。</p></div>"
            % (esc(name), status_tags(a), env_info, credential, rename_form, note_form, actions, len(a["grants"]), grows, picker))
    if index is not None and not reads_everything(a):
        sections = secret_group_sections(s, secret_groups(index), [a], back, fixed_agent=True)
        body += ("<h2>按名称分组授权</h2><p class=helper>%s</p>%s"
                 % (GROUP_HELP, sections or "<div class='card empty'>暂无可见机密</div>"))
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
    every_agent = all_agents()
    active = [a for a in every_agent if not a["disabled"]]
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

    by_project = request.query_params.get("group") == "project"
    back = "/secrets?group=project" if by_project else "/secrets"
    if by_project:
        groups: Dict[str, List[dict]] = {}
        for sec in index:
            for p in (sec["project_ids"] or [""]):
                groups.setdefault(p, []).append(sec)
        groups = dict(sorted(groups.items(), key=lambda item: (item[0] == "", pnames.get(item[0], item[0]))))
    else:
        groups = secret_groups(index)
    body = ("<h1>按机密查看</h1><p class=mute>查看每个机密的访问范围。强调色标记面板绑定，灰色标记配置文件规则。</p>"
            "<nav class=view-switch aria-label='机密分组方式'><a class='button %s' href='/secrets'%s>按名称前缀</a>"
            "<a class='button %s' href='/secrets?group=project'%s>按 Bitwarden 项目</a></nav>"
            % ("" if by_project else "primary", "" if by_project else ' aria-current="page"',
               "primary" if by_project else "", ' aria-current="page"' if by_project else ""))
    if not by_project:
        body += ("<p class=helper>按机密名称中的 <code>/</code> 逐层分组，精确区分大小写；无前缀的归入“未分组”。"
                 "例如 <code>A/B/S</code> 可选择 <code>A/</code> 大组或 <code>A/B/</code> 子组绑定。点击组名展开或收起。"
                 "下拉框中的已绑定数量仅统计机密 UUID 绑定。</p><p class=helper>%s</p>" % GROUP_HELP)
    if broad:
        body += ("<div class=flash>不在下表中：%s。它们是 by-uuid 或全部机密的 key，能读所有机密，不按 UUID 绑定。"
                 "</div>" % esc("、".join(broad)))
    if not groups:
        body += "<div class='card empty'>暂无可见机密。请确认 Bitwarden 机器账户已获得项目访问权限。</div>"

    def member_table(members: List[dict]) -> str:
        rows = ""
        for sec in sorted(members, key=lambda x: (x["key"], x["id"])):
            grant_form = ("<form class=inline method=post action='/do'>%s<input type=hidden name=op value=grant>"
                          "<input type=hidden name=target value='%s'><input type=hidden name=back value='%s'>"
                          "%s<button>绑定给</button></form>"
                          % (csrf_field(s), esc(sec["id"]), esc(back), agent_select("agent")))
            projects = "、".join(pnames.get(p, p) for p in sec["project_ids"]) or "无项目"
            rows += ("<tr><td><b>%s</b><div class='mono mute'>%s</div><div class=mute>项目：%s</div></td>"
                     "<td>%s</td><td>%s</td></tr>"
                     % (esc(sec["key"]), esc(sec["id"]), esc(projects), readers(sec), grant_form))
        return ("<div class=group-members><table><tr><th>机密 / 所属项目</th><th>能读的网关 key</th>"
                "<th>单项操作</th></tr>%s</table></div>" % rows)

    if not by_project:
        body += secret_group_sections(s, groups, every_agent, back, render_members=member_table)
        return HTMLResponse(page("按机密查看", body, s))

    for group, members in groups.items():
        title = ("项目 %s <span class='mono mute'>%s</span>" % (esc(pnames.get(group, "")), esc(group))) if group else "不在项目里的机密"
        actions = ""
        if group:
            actions = ("<form class=inline method=post action='/do'>%s<input type=hidden name=op value=grant>"
                       "<input type=hidden name=target value='%s'><input type=hidden name=back value='%s'>"
                       "%s<button>整个项目绑定给</button></form>" % (csrf_field(s), esc(group), esc(back), agent_select("agent")))
        body += ("<section class='card table-card secret-group' aria-label='%s'><div class=card-head><h2>%s</h2>"
                 "<span class=mute>%d 个机密</span></div><div class=group-tools>%s</div>"
                 "%s</section>"
                 % (esc(group or "未分组"), title, len(members), actions, member_table(members)))
    return HTMLResponse(page("按机密查看", body, s))


@app.get("/settings", response_class=HTMLResponse)
def settings_page(request: Request):
    s = require(request)
    accent = accent_color()
    body = ("<h1>设置</h1><p class=mute>调整控制台外观与登录方式。</p>"
            "<div class='card settings-section'><h2>外观与强调色</h2>"
            "<p class=helper>深灰色为主基调，强调色用于主要操作、当前导航和绑定标记。保存后应用到整个面板，所有管理员共享。</p>"
            "<div class=appearance><div class=appearance-controls><h3>强调色</h3>"
            "<p class=helper>选择你喜欢的颜色。</p>"
            "<form method=post action='/do' class=color-form>%s<input type=hidden name=op value=setting>"
            "<input type=hidden name=key value=accent_color><input type=hidden name=back value='/settings'>"
            "<label for=accent-picker>颜色</label><input id=accent-picker class=color-input type=color name=value value='%s'>"
            "<code>%s</code><button class=primary>保存强调色</button></form></div>"
            "<div class=theme-sample role=img aria-label='当前主题预览：深灰背景与自定义强调色'>"
            "<div class=sample-bar><i></i><i></i><i></i></div><div class=sample-content>"
            "<div class=sample-nav></div><div class=sample-main><b>你的工作空间</b><span>主要操作</span></div></div></div></div>"
            "<details class=color-details><summary>输入 HEX 色值</summary>"
            "<form method=post action='/do' class=color-form>%s<input type=hidden name=op value=setting>"
            "<input type=hidden name=key value=accent_color><input type=hidden name=back value='/settings'>"
            "<label for=accent-hex>HEX 色值</label><input id=accent-hex type=text name=value value='%s' "
            "pattern='#[0-9a-fA-F]{6}' maxlength=7 required placeholder='#b4ed72' spellcheck=false autocomplete=off>"
            "<button class=primary>保存 HEX 色值</button></form></details><div class=reset>%s</div></div>"
            % (csrf_field(s), accent, accent.upper(), csrf_field(s), accent,
               btn(s, "setting", "恢复默认强调色", {"key": "accent_color", "value": DEFAULT_ACCENT}, "", "/settings")))
    if not ACCESS_ON:
        body += ("<div class='card settings-section'><h2>登录与安全</h2><p>Cloudflare Access（Google 登录）未配置。</p>"
                 "<p class=helper>面板只能通过 SSH 打开，始终需要管理员密码。</p></div>")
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
    body += ("<div class='card settings-section'><h2>Google 登录后的管理员密码</h2><p>当前：%s</p>%s"
            "<div class=row>%s</div><p class=helper>关闭后，面板只靠 Google 账号和 Cloudflare Access 策略把关，"
            "请确保 Google 账号开启了两步验证。通过 SSH 打开面板时始终需要密码。改动立即生效。</p></div>"
            "<div class='card settings-section'><h2>退出登录</h2><p>右上角的“退出登录”会同时退出面板和 Cloudflare Access 的 Google 登录"
            "（跳转到 <code>/cdn-cgi/access/logout</code>）。也可以直接打开 "
            "<a href='/cdn-cgi/access/logout'>/cdn-cgi/access/logout</a>，只退出 Cloudflare 登录。</p></div>"
            % (state, warn, toggle))
    return HTMLResponse(page("设置", body, s))


ACTION_NAMES = {"grant_group": "分组绑定", "revoke_group": "分组解绑",
                "setting": "设置","create": "新建", "rotate": "更换 key", "disable": "停用", "enable": "启用", "delete": "删除",
                "grant": "绑定", "revoke": "解绑", "move": "调换", "note": "备注", "rename": "修改名称"}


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
            "<code>sudo journalctl -u bw-gateway | grep audit</code></p><div class='card table-card'><table>"
            "<tr><th>时间</th><th>操作</th><th>网关 key</th><th>UUID / 分组</th><th>说明</th></tr>%s</table></div>"
            % (rows or "<tr><td colspan=5 class=mute>暂无</td></tr>"))
    return HTMLResponse(page("操作记录", body, s))


def show_key(s: dict, name: str, key: str, verb: str) -> HTMLResponse:
    body = ("<h1>%s的 key：%s</h1><div class=card><p>密钥已保存，可随时在列表或详情页复制。</p>"
            "%s<noscript><p>请选择下方密钥并复制：</p><div class='key mono'>%s</div></noscript>"
            "<p class=mute>交给使用方时，请对方放进环境变量 <code>BW_GATEWAY_KEY</code>；不要贴在聊天或代码里。同一把 key 给一个还是多个使用方，由你决定。</p>"
            "<p><a class='button primary' href='/agent/%s'>管理授权</a></p></div>"
            % (esc(verb), esc(name), key_controls(s, name, key, detail=True), esc(key), quote(name)))
    return HTMLResponse(page("新 key", body, s))


@app.get("/assets/admin.js")
def admin_script():
    return Response(Path(__file__).with_name("static").joinpath("admin.js").read_text(),
                    media_type="application/javascript")


@app.post("/agent/{name}/key")
async def copy_key(name: str, request: Request):
    s = require(request, await form(request))
    entry = G.agent_entry(STORE.data(), name)
    if entry is None or not entry.get("hash"):
        raise HTTPException(status_code=404, detail="没有这把面板 key")
    key = entry.get("key", "") if name not in env_agents() else ""
    if not key:
        raise HTTPException(status_code=409, detail="这把 key 仅保存了哈希，更换后才能复制")
    if not hmac.compare_digest(gw.hash_key(key), entry["hash"]):
        raise HTTPException(status_code=409, detail="密钥记录不一致，请更换 key")
    if "application/json" in request.headers.get("accept", ""):
        return JSONResponse({"key": key})
    return show_key(s, name, key, "已保存")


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
                STORE.update(lambda d: G.create_agent(d, name, digest, f.get("note", "").strip()[:200], env, key))
                return show_key(s, name, key, "新建")
            STORE.update(lambda d: G.rotate_key(d, name, digest, key))
            return show_key(s, name, key, "更换后")
        name = G.check_name(f.get("agent")) if op != "setting" else ""
        if op in ("disable", "enable"):
            STORE.update(lambda d: G.set_disabled(d, name, op == "disable", env))
            msg = "已停用 %s，它的 key 立即失效" % name if op == "disable" else "已重新启用 %s" % name
        elif op == "setting":
            setting = f.get("key")
            if setting == "accent_color":
                value = f.get("value", "").strip()
                if not ACCENT_RE.fullmatch(value):
                    raise G.GrantError("强调色格式不正确，请输入 # 加 6 位十六进制色值，例如 #b4ed72")
                STORE.update(lambda d: G.set_setting(d, "accent_color", value.lower()))
                msg = "强调色已保存，已应用到整个面板"
            elif setting == "access_skip_password" and ACCESS_ON:
                value = f.get("value") == "1"
                if not value and not PASSWORD_HASH:
                    raise G.GrantError("还没有设置管理员密码，不能开启密码验证")
                STORE.update(lambda d: G.set_setting(d, "access_skip_password", value))
                msg = "已改为：Google 登录后%s管理员密码" % ("不需要" if value else "需要")
            else:
                raise G.GrantError("未知设置")
        elif op == "note":
            STORE.update(lambda d: G.set_note(d, name, f.get("note", "").strip()[:200], env))
            msg = "备注已保存"
        elif op == "rename":
            new_name = STORE.update(lambda d: G.rename_agent(d, name, f.get("new_name", ""), env))
            msg = "已将 %s 改名为 %s，密钥和已有授权保持不变" % (name, new_name)
            back = "/agent/" + quote(new_name)
        elif op == "delete":
            if f.get("confirm", "").strip().lower() != name:
                raise G.GrantError("请输入 key 名字确认删除")
            if name in env:
                raise G.GrantError("这把 key 在配置文件里，只能在 VM 上删除")
            STORE.update(lambda d: G.delete_agent(d, name))
            msg, back = "已删除 %s 及其所有绑定" % name, "/"
        elif op in ("grant_group", "revoke_group"):
            if "prefix" not in f:
                raise G.GrantError("缺少分组信息，请刷新页面")
            prefix = f["prefix"]
            a = next((a for a in all_agents() if a["name"] == name), None)
            if a is None:
                raise G.GrantError("没有这个网关 key：%s" % name)
            bind = op == "grant_group"
            if bind and reads_everything(a):
                raise G.GrantError("这把 key 可读取所有机密，分组绑定不能限制它的访问范围，请使用按 UUID 授权的 key")
            index = vault_index()
            if index is None:
                raise G.GrantError("暂时连不上 Bitwarden，无法校验分组，稍后再试")
            members = secret_groups(index).get(prefix)
            if not members:
                raise G.GrantError("这个分组已不存在或机器账户不可见，请刷新页面")
            count = STORE.update(lambda d: G.set_secret_group(d, name, prefix, members, bind, env))
            label = prefix + "/" if prefix else "未分组"
            msg = "分组 %s：已为 %s %s %d 个机密" % (label, name, "绑定" if bind else "解绑", count)
            if bind:
                msg += "（已有绑定已跳过，之后新增的机密需再次绑定）"
            else:
                entry = STORE.data().get("agents", {}).get(name, {})
                remaining = entry.get("grants", {})
                base = env_agents().get(name)
                still_readable = sum(
                    sec["id"] in remaining or reads_everything(a)
                    or any(remaining.get(p, {}).get("kind") == "project" for p in sec["project_ids"])
                    or bool(base and base.can_read(sec["key"], sec["id"], sec["project_ids"]))
                    for sec in members) if not entry.get("disabled") else 0
                if still_readable:
                    msg += "；其中 %d 个机密仍可通过项目绑定、配置规则等其他授权读取" % still_readable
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
