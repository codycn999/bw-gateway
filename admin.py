"""bw-gateway admin panel: bind secret / project uuids to agent keys.

Runs as its own service on 127.0.0.1:8081 (bw-gateway-admin.service). It is
not routed by the Cloudflare tunnel; the owner reaches it through an SSH
port-forward. It writes the grant store (grants.py); the gateway picks up
every change on its next request. The panel never reads or shows a secret
value: it only lists names and uuids from Bitwarden to help pick one.
"""
import contextvars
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
import tenants as TN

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
    """A verified Google login is enough. Always so for tenants other than the
    default one: the admin password belongs to the server owner."""
    if not ACCESS_ON:
        return False
    if (CURRENT_TENANT.get() or TN.DEFAULT) != TN.DEFAULT:
        return True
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

# ---------------------------------------------------------------------------
# Tenants. Every request belongs to exactly one tenant: a Cloudflare Access
# login to the tenant that Google account is bound to, a local (SSH) login to
# the default tenant. STORE and vault() always act on the current request's
# tenant; outside a request they fail instead of guessing.
# ---------------------------------------------------------------------------

CURRENT_TENANT: contextvars.ContextVar = contextvars.ContextVar("bwg_tenant", default=None)


def tenant_id() -> str:
    tid = CURRENT_TENANT.get()
    if tid is None:
        raise RuntimeError("no tenant bound to this request")
    return tid


def current_tenant() -> TN.Tenant:
    t = gw.REGISTRY.get(tenant_id())
    if t is None:
        raise HTTPException(status_code=403, detail="租户不存在")
    return t


def is_superadmin() -> bool:
    """Owners of the default tenant (and local SSH logins) manage tenants."""
    return tenant_id() == TN.DEFAULT


class _TenantStore:
    """The current tenant's GrantStore."""

    def __getattr__(self, name):
        return getattr(gw.store_of(tenant_id()), name)


STORE = _TenantStore()


def vault() -> gw.Vault:
    return gw.runtime(tenant_id())[0]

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

    def create(self, email: Optional[str] = None, tenant: str = TN.DEFAULT) -> str:
        token = secrets.token_urlsafe(32)
        now = time.monotonic()
        with self._lock:
            self._s[token] = {"csrf": secrets.token_urlsafe(24), "born": now, "seen": now, "flash": [],
                              "email": email, "tenant": tenant}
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
    t = gw.REGISTRY.for_email(email)
    if t is None or t.disabled:
        log.warning("admin: cloudflare access email not bound to an active tenant: %s", email[:80])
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
    tenant = gw.REGISTRY.for_email(email) if email else gw.REGISTRY.get(TN.DEFAULT)
    if tenant is None or tenant.disabled:
        return PlainTextResponse("forbidden: this account has no active secret store", status_code=403)
    request.state.tenant = tenant.id
    CURRENT_TENANT.set(tenant.id)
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
    # A session lives where it was opened: locally, or for one Access identity,
    # and for the tenant that identity belonged to then.
    if s is not None and (s.get("email") != email or s.get("tenant") != tenant_id()):
        s = None
    if s is None and email and skip_password():
        # No password needed: open the session on this very request (the guard
        # sets the cookie on its response), with no /login round trip that a
        # withheld cookie could turn into a redirect loop.
        token = getattr(request.state, "new_token", None)
        if token is None:
            token = SESSIONS.create(email, tenant_id())
            request.state.new_token = token
            log.info("admin login ok via=cloudflare-access %s tenant=%s by=access-only", email, tenant_id())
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
    """Keys from /etc/bw-gateway/env belong to the default tenant."""
    if tenant_id() != TN.DEFAULT:
        return {}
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


_projects_cache: Dict[str, dict] = {}


def project_names() -> Dict[str, str]:
    """{project uuid: name}; empty if the SDK call fails (names are only a nicety)."""
    cache = _projects_cache.setdefault(tenant_id(), {"at": 0.0, "names": {}, "sig": None})
    v = vault()
    if time.monotonic() - cache["at"] < 60 and cache["sig"] == v.signature:
        return cache["names"]
    names = {}
    try:
        with v._lock:
            data = v._call(lambda c, org: c.projects().list(org), "list projects")
        names = {str(p.id).lower(): p.name for p in (data.data or [])}
    except Exception as e:
        log.info("project names unavailable: %s", getattr(e, "detail", e))
    cache.update(at=time.monotonic(), names=names, sig=v.signature)
    return names


def vault_index() -> Optional[List[dict]]:
    try:
        return vault().index()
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


GROUP_HELP = ("可在任意层级组绑定或组解绑；父组包含所有下级子组，子组仅操作自身范围。"
              "组绑定仅包含当前列表中的机密，之后新增的同前缀机密需再次绑定。"
              "组解绑仅移除本组的机密 UUID 绑定；项目绑定、配置规则和 by-uuid 权限仍可能允许读取。")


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
        label = "组绑定" if bind else "组解绑"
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
                      "<select name=agent aria-label='%s的网关 key' required><option value=''>网关 key</option>%s</select>"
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
        # The actions sit on the heading row; clicking a control inside
        # <summary> does not toggle the group.
        return ("<details class='card table-card secret-group' aria-label='%s' open>"
                "<summary class=group-heading><span class=group-title>%s</span> <span class='mute group-count'>%s</span>"
                "<span class=group-tools>%s</span></summary>%s</details>"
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


# Theme configuration for the accent (shadcn/ui style: one set of CSS variables
# per theme). The saved accent supplies only hue and saturation (HSL); each
# theme sets its own lightness for the two shades:
#   normal: the accent's own lightness, clamped into this range
#   hover:  normal lightness plus this step (same H and S, lighter or darker)
# Both shades get a label color ("ink") readable on each of them.
#   surface: minimum contrast of the normal shade against the page background,
#            so a primary button never fades into a dark page
ACCENT_LIGHTNESS = {
    "light": {"normal": (0.30, 0.62), "hover": -0.08, "surface": None},
    "dark": {"normal": (0.50, 0.78), "hover": +0.08, "surface": (3.0, [0x0a / 255] * 3)},
}
MIN_CONTRAST = 4.5


def hex_rgb(value: str) -> List[float]:
    return [int(value[i:i + 2], 16) / 255 for i in (1, 3, 5)]


def rgb_hex(rgb) -> str:
    return "#" + "".join("%02x" % round(min(max(c, 0.0), 1.0) * 255) for c in rgb)


def contrast(a, b) -> float:
    la, lb = sorted((luminance(a), luminance(b)))
    return (lb + 0.05) / (la + 0.05)


def accent_shades(accent: str, theme: str) -> Dict[str, str]:
    """{normal, hover, ink} for one theme, derived from the accent's H and S."""
    import colorsys
    conf = ACCENT_LIGHTNESS[theme]
    h, l, sat = colorsys.rgb_to_hls(*hex_rgb(accent))
    lo, hi = conf["normal"]
    step = conf["hover"]
    base = min(max(l, lo), hi)
    black, white = [0.0] * 3, [1.0] * 3

    def shades(base_l):
        hover_l = min(max(base_l + step, 0.0), 1.0)
        return (colorsys.hls_to_rgb(h, base_l, sat), colorsys.hls_to_rgb(h, hover_l, sat))

    def worst(ink, pair):
        return min(contrast(ink, c) for c in pair)

    surface = conf["surface"]
    for _ in range(60):
        pair = shades(base)
        ink = black if worst(black, pair) >= worst(white, pair) else white
        visible = surface is None or contrast(pair[0], surface[1]) >= surface[0]
        if visible and worst(ink, pair) >= MIN_CONTRAST:
            break
        # Lighten on a dark page (helps both checks there); elsewhere move both
        # shades away from the ink, keeping the hover step.
        up = surface is not None or ink is black
        base = min(max(base + (0.02 if up else -0.02), 0.0), 1.0)
    normal = accent if abs(base - l) < 1e-9 else rgb_hex(pair[0])
    return {"normal": normal, "hover": rgb_hex(pair[1]), "ink": rgb_hex(ink)}


def theme_css() -> str:
    """Accent CSS variables for each theme; keeps any user color legible."""
    import colorsys
    accent = accent_color()
    rgb = hex_rgb(accent)
    # Links/focus outlines need a lighter variant of very dark accents.
    text = rgb[:]
    while contrast(text, [0x24 / 255] * 3) < MIN_CONTRAST:
        text = [c + (1 - c) * 0.08 for c in text]
    # ...and a darker variant of very light accents for the light theme.
    dark = rgb[:]
    while contrast(dark, [1.0] * 3) < MIN_CONTRAST:
        dark = [c * 0.92 for c in dark]
    h, _, sat = colorsys.rgb_to_hls(*rgb)
    blocks = {}
    for theme in ACCENT_LIGHTNESS:
        sh = accent_shades(accent, theme)
        blocks[theme] = "--acc:%s;--acc-hover:%s;--acc-ink:%s" % (sh["normal"], sh["hover"], sh["ink"])
    return (":root{--acc-h:%d;--acc-s:%d%%;--acc-text:%s;--acc-strong:%s;%s}"
            ":root[data-theme=dark]{%s}"
            "@media(prefers-color-scheme:dark){:root[data-theme=system]{%s}}"
            % (round(h * 360), round(sat * 100), rgb_hex(text), rgb_hex(dark), blocks["light"],
               blocks["dark"], blocks["dark"]))


def shade_swatches(accent: str) -> str:
    """Normal and hover shades of the accent in each theme, on that theme's page color."""
    out = ""
    for theme, label, page_bg in (("light", "浅色主题", "#ffffff"), ("dark", "深色主题", "#0a0a0a")):
        sh = accent_shades(accent, theme)
        cells = "".join("<span class=swatch style='background:%s;color:%s'>%s<code>%s</code></span>"
                        % (sh[k], sh["ink"], name, sh[k].upper()) for k, name in (("normal", "常态"), ("hover", "悬浮")))
        out += "<div class=swatch-row style='background:%s'><span class=swatch-label style='color:%s'>%s</span>%s</div>" % (
            page_bg, "#737373" if theme == "light" else "#a3a3a3", label, cells)
    return "<div class=swatches aria-label='强调色在各主题下的两档'>%s</div>" % out


THEMES = {"system": ("跟随系统", "随操作系统切换浅色或深色"),
          "light": ("浅色", "白色背景，适合明亮环境"),
          "dark": ("深色", "深色背景，减少夜间眩光")}
DEFAULT_THEME = "system"


def theme_mode() -> str:
    value = STORE.data().get("settings", {}).get("theme", DEFAULT_THEME)
    return value if isinstance(value, str) and value in THEMES else DEFAULT_THEME


CSS = """
:root{--radius:10px;--background:oklch(1 0 0);--foreground:oklch(.145 0 0);--card:oklch(1 0 0);--muted:oklch(.97 0 0);--muted-foreground:oklch(.556 0 0);--accent:oklch(.97 0 0);--border:oklch(.922 0 0);--input:oklch(.922 0 0);--ring:oklch(.708 0 0);--destructive:oklch(.577 .245 27.325);--warning:oklch(.555 .163 48.998);--sidebar:oklch(.985 0 0);--sidebar-accent:oklch(.97 0 0);--sidebar-border:oklch(.922 0 0);--field:transparent;--button-bg:var(--background);--row-hover:oklch(.97 0 0 / 60%);--shadow-xs:0 1px 2px 0 rgb(0 0 0 / .05);--shadow-sm:0 1px 3px 0 rgb(0 0 0 / .1),0 1px 2px -1px rgb(0 0 0 / .1);--brand:var(--acc-strong);color-scheme:light}
:root[data-theme=dark]{--background:oklch(.145 0 0);--foreground:oklch(.985 0 0);--card:oklch(.205 0 0);--muted:oklch(.269 0 0);--muted-foreground:oklch(.708 0 0);--accent:oklch(.269 0 0);--border:oklch(1 0 0 / 10%);--input:oklch(1 0 0 / 15%);--ring:oklch(.556 0 0);--destructive:oklch(.704 .191 22.216);--warning:oklch(.828 .189 84.429);--sidebar:oklch(.205 0 0);--sidebar-accent:oklch(.269 0 0);--sidebar-border:oklch(1 0 0 / 10%);--field:oklch(1 0 0 / 4.5%);--button-bg:var(--field);--row-hover:oklch(1 0 0 / 3%);--brand:var(--acc-text);color-scheme:dark}
@media(prefers-color-scheme:dark){:root[data-theme=system]{--background:oklch(.145 0 0);--foreground:oklch(.985 0 0);--card:oklch(.205 0 0);--muted:oklch(.269 0 0);--muted-foreground:oklch(.708 0 0);--accent:oklch(.269 0 0);--border:oklch(1 0 0 / 10%);--input:oklch(1 0 0 / 15%);--ring:oklch(.556 0 0);--destructive:oklch(.704 .191 22.216);--warning:oklch(.828 .189 84.429);--sidebar:oklch(.205 0 0);--sidebar-accent:oklch(.269 0 0);--sidebar-border:oklch(1 0 0 / 10%);--field:oklch(1 0 0 / 4.5%);--button-bg:var(--field);--row-hover:oklch(1 0 0 / 3%);--brand:var(--acc-text);color-scheme:dark}}
*,::before,::after{box-sizing:border-box;border-color:var(--border)}html{scroll-behavior:smooth;-webkit-text-size-adjust:100%}
body{margin:0;background:var(--sidebar);color:var(--foreground);font:14px/1.5 ui-sans-serif,system-ui,-apple-system,"Segoe UI","PingFang SC","Hiragino Sans GB","Microsoft YaHei",sans-serif;-webkit-font-smoothing:antialiased}
::selection{background:var(--acc);color:var(--acc-ink)}a{color:inherit;text-decoration:none}main a:not(.button):not(.tag):not(.key-name){color:var(--brand);text-underline-offset:4px}main a:not(.button):not(.tag):not(.key-name):hover{text-decoration:underline}
button,input,select,summary,a{touch-action:manipulation}:focus-visible{outline:none}a:focus-visible,button:focus-visible,input:focus-visible,select:focus-visible,summary:focus-visible{outline:none;border-color:var(--ring);box-shadow:0 0 0 3px color-mix(in oklab,var(--ring) 50%,transparent)}
.skip{position:fixed;top:-80px;left:16px;z-index:50;background:var(--foreground);color:var(--background);padding:8px 16px;border-radius:8px;font-weight:500}.skip:focus{top:12px}
.icon{width:16px;height:16px;flex-shrink:0}
/* Sidebar (shadcn "sidebar-07" / dashboard-01) */
.sidebar{position:fixed;inset:0 auto 0 0;width:240px;display:flex;flex-direction:column;gap:8px;background:var(--sidebar);padding:8px;z-index:10}
.brand{display:flex;gap:10px;align-items:center;padding:8px;border-radius:8px;color:var(--foreground)}.brand:hover{background:var(--sidebar-accent)}.brand b{display:block;font-size:14px;font-weight:600;line-height:1.25}.brand small{display:block;color:var(--muted-foreground);font-size:12px;line-height:1.3}
.brand-mark{display:grid;place-items:center;width:32px;height:32px;border-radius:8px;background:var(--acc);color:var(--acc-ink);flex-shrink:0}.brand-mark .icon{width:16px;height:16px}
.nav-caption{font-size:12px;font-weight:500;color:var(--muted-foreground);padding:0 8px;height:32px;display:flex;align-items:center}.sidebar-group{padding:8px 0}.sidebar nav{display:grid;gap:4px}
.nav-link{display:flex;gap:8px;align-items:center;height:32px;padding:0 8px;border-radius:6px;color:var(--foreground);font-size:14px;opacity:.82;transition:background .15s,opacity .15s}.nav-link:hover{background:var(--sidebar-accent);opacity:1}.nav-link[aria-current=page]{background:var(--sidebar-accent);font-weight:500;opacity:1}.nav-link[aria-current=page] .icon{color:var(--brand)}
.sidebar-foot{margin-top:auto;display:flex;align-items:center;gap:8px;padding:8px;border-radius:8px}.avatar{display:grid;place-items:center;width:32px;height:32px;border-radius:8px;background:var(--muted);color:var(--foreground);font-size:12px;font-weight:600;flex-shrink:0}.sidebar-foot .who{min-width:0;line-height:1.3}.sidebar-foot strong{display:block;font-size:14px;font-weight:500;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}.sidebar-foot small{display:block;font-size:12px;color:var(--muted-foreground);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
/* Inset content area */
.workspace{margin:8px 8px 8px 248px;min-width:0;min-height:calc(100vh - 16px);background:var(--background);border-radius:12px;box-shadow:var(--shadow-sm);border:1px solid var(--sidebar-border)}
.topbar{height:48px;display:flex;justify-content:space-between;align-items:center;gap:12px;padding:0 16px 0 24px;border-bottom:1px solid var(--border)}.breadcrumb{color:var(--muted-foreground);font-size:14px;display:flex;gap:8px;align-items:center;min-width:0}.breadcrumb .sep{width:1px;height:16px;background:var(--border)}.breadcrumb strong{color:var(--foreground);font-weight:500;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}.topbar form{margin:0}
main{max-width:1280px;margin:0 auto;padding:24px 24px 40px;min-width:0}
h1{font-size:24px;line-height:1.3;font-weight:600;letter-spacing:-.025em;margin:0 0 4px;overflow-wrap:anywhere;display:flex;flex-wrap:wrap;align-items:center;gap:6px 10px}h1 .tag{letter-spacing:0;margin:0}
h2{font-size:16px;line-height:1.4;font-weight:600;letter-spacing:-.01em;margin:28px 0 10px;overflow-wrap:anywhere}h3{font-size:14px;font-weight:600;margin:0 0 4px}p{margin:8px 0 12px}
main>h1+p.mute,.page-head p{margin:0 0 20px;font-size:14px}h2 .mono{display:block;margin-top:4px;font-weight:400}
/* Card */
.card{background:var(--card);border:1px solid var(--border);border-radius:var(--radius);padding:24px;margin:12px 0 16px;box-shadow:var(--shadow-xs)}.card>p:last-child{margin-bottom:0}.card>h2:first-child{margin-top:0}.card>h2+.helper{margin-top:-4px}
.card-head{display:flex;align-items:center;justify-content:space-between;gap:8px 12px;flex-wrap:wrap;margin-bottom:16px}.card-head h2{margin:0}.card-head .mute{font-size:13px}
.table-card{padding:0;overflow-x:auto}.table-card>.card-head{padding:16px 16px 0;margin-bottom:12px}.table-scroll{overflow-x:auto}
/* Table */
table{border-collapse:collapse;width:100%;font-size:14px}th,td{text-align:left;padding:8px 12px;border-bottom:1px solid var(--border);vertical-align:middle}th{height:40px;color:var(--muted-foreground);font-weight:500;background:var(--muted);white-space:nowrap}tr:last-child td{border-bottom:0}td:first-child,th:first-child{padding-left:16px}td:last-child,th:last-child{padding-right:16px}tbody tr,tr:has(td){transition:background .15s}tr:has(td):hover td{background:var(--row-hover)}
.table-card table{border-top:1px solid var(--border)}td .mute{font-size:12px;margin-top:2px}td b{font-weight:500}td[colspan]{text-align:center;padding:32px 16px;color:var(--muted-foreground)}
.key-name{color:var(--foreground);display:inline-flex;align-items:center;gap:10px;font-weight:500}.key-name:hover{text-decoration:underline;text-underline-offset:4px}.key-avatar{display:grid;place-items:center;width:28px;height:28px;flex-shrink:0;border-radius:999px;background:var(--muted);color:var(--muted-foreground);font-size:11px;font-weight:600}
code,.mono{font-family:ui-monospace,SFMono-Regular,"SF Mono",Menlo,Consolas,monospace;font-size:12.5px;overflow-wrap:anywhere}code{padding:2px 6px;background:var(--muted);border-radius:4px;font-size:12.5px}pre{white-space:pre-wrap;overflow-wrap:anywhere;background:var(--muted);padding:12px 14px;border-radius:8px}
.mute{color:var(--muted-foreground)}.err{color:var(--destructive)}.ok{color:var(--brand)}.warn{color:var(--warning)}
/* Badge */
.tag{display:inline-flex;align-items:center;gap:4px;padding:2px 8px;border-radius:6px;font-size:12px;font-weight:500;line-height:1.35;border:1px solid var(--border);color:var(--foreground);margin:2px 4px 2px 0;white-space:nowrap;background:transparent}a.tag:hover{background:var(--accent)}
.tag.ok{color:var(--brand);border-color:color-mix(in oklab,var(--brand) 35%,transparent);background:color-mix(in oklab,var(--acc) 10%,transparent)}.tag.bad{color:var(--destructive);border-color:color-mix(in oklab,var(--destructive) 30%,transparent);background:color-mix(in oklab,var(--destructive) 8%,transparent)}.tag.warn{color:var(--warning);border-color:color-mix(in oklab,var(--warning) 35%,transparent);background:color-mix(in oklab,var(--warning) 8%,transparent)}
.tag .dot{width:6px;height:6px;border-radius:999px;background:currentColor}
/* Form controls (Button / Input / Select) */
.row{display:flex;gap:8px;flex-wrap:wrap;align-items:center}form.inline{display:inline-flex;gap:6px;align-items:center;margin:2px 6px 2px 0;flex-wrap:wrap}
input,select,button,.button{font:inherit;font-size:14px;color:var(--foreground);border-radius:8px;min-height:36px;max-width:100%;transition:color .15s,background .15s,border-color .15s,box-shadow .15s}
input,select{background:var(--field);border:1px solid var(--input);padding:4px 12px;box-shadow:var(--shadow-xs)}input[type=text],input[type=password]{min-width:180px}input::placeholder{color:var(--muted-foreground)}input[readonly]{background:var(--muted)}
select{appearance:none;min-width:160px;text-overflow:ellipsis;padding-right:32px;background-image:linear-gradient(45deg,transparent 50%,var(--muted-foreground) 50%),linear-gradient(135deg,var(--muted-foreground) 50%,transparent 50%);background-position:calc(100% - 16px) 52%,calc(100% - 12px) 52%;background-size:4px 4px;background-repeat:no-repeat;cursor:pointer}select option,select optgroup{background:var(--card);color:var(--foreground)}
button,.button{cursor:pointer;display:inline-flex;justify-content:center;align-items:center;gap:8px;padding:0 16px;height:36px;font-weight:500;white-space:nowrap;background:var(--button-bg);border:1px solid var(--input);box-shadow:var(--shadow-xs)}
button:hover,.button:hover{background:var(--accent);text-decoration:none}
button.primary,.button.primary{background:var(--acc);border-color:transparent;color:var(--acc-ink)}button.primary:hover,.button.primary:hover{background:var(--acc-hover)}
button.danger{color:var(--destructive);border-color:color-mix(in oklab,var(--destructive) 30%,var(--input))}button.danger:hover{background:color-mix(in oklab,var(--destructive) 10%,transparent)}
button.ghost{background:transparent!important;border-color:transparent;box-shadow:none}button.ghost:hover{background:var(--accent)!important}
.btn-sm,form.inline button,.topbar button{height:32px;min-height:32px;padding:0 12px;font-size:13px;gap:6px}
button:disabled{opacity:.5;cursor:wait}
label.field{display:grid;gap:8px;flex:1;font-size:14px;font-weight:500;color:var(--foreground)}.create-form{align-items:end}.helper{font-size:14px;color:var(--muted-foreground)}
/* Alert (flash) */
.flash{display:flex;gap:10px;align-items:flex-start;padding:12px 16px;border-radius:var(--radius);margin:0 0 16px;border:1px solid var(--border);background:var(--card);font-size:14px;overflow-wrap:anywhere}.flash>.icon{margin-top:2px;color:var(--muted-foreground)}.flash[role=status]>.icon{color:var(--brand)}.flash.e{color:var(--destructive);border-color:color-mix(in oklab,var(--destructive) 35%,var(--border))}.flash.e>.icon{color:var(--destructive)}
.key{font-size:15px;padding:16px;border:1px dashed var(--border);background:var(--muted);border-radius:8px;word-break:break-all;user-select:all}
/* Section cards (dashboard-01) */
.stats{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:16px;margin:0 0 24px}
.stat{position:relative;border:1px solid var(--border);border-radius:var(--radius);padding:20px 24px;box-shadow:var(--shadow-xs);background:linear-gradient(to top,color-mix(in oklab,var(--foreground) 2.5%,var(--card)),var(--card))}
.stat-label{display:block;font-size:14px;color:var(--muted-foreground)}.stat strong{display:block;font-size:30px;line-height:1.25;font-weight:600;font-variant-numeric:tabular-nums;letter-spacing:-.025em;margin-top:4px}.stat small{display:block;color:var(--muted-foreground);font-size:13px;margin-top:12px}.stat .tag{position:absolute;top:18px;right:18px;margin:0}
.stat.highlight{background:linear-gradient(to top,color-mix(in oklab,var(--acc) 7%,var(--card)),var(--card))}.stat.highlight strong{color:var(--brand)}
/* Tabs */
.view-switch{display:inline-flex;gap:0;padding:3px;margin-bottom:20px;border-radius:10px;background:var(--muted);max-width:100%}.view-switch .button{height:30px;min-height:30px;padding:0 12px;border:1px solid transparent;background:transparent!important;box-shadow:none;color:var(--muted-foreground);border-radius:7px}.view-switch .button:hover{color:var(--foreground)}.view-switch .button[aria-current=page]{background:var(--background)!important;color:var(--foreground);box-shadow:var(--shadow-sm);border-color:var(--border)}
/* Collapsible groups */
.secret-group{padding:0;overflow:hidden}.group-heading{cursor:pointer;list-style:none;display:flex;align-items:center;gap:8px;flex-wrap:wrap;padding:12px 16px;overflow-wrap:anywhere}.group-heading::-webkit-details-marker{display:none}.group-heading::before{content:"";width:6px;height:6px;border-right:1.5px solid var(--muted-foreground);border-bottom:1.5px solid var(--muted-foreground);transform:rotate(-45deg);transition:transform .15s;margin:0 4px 0 2px;flex-shrink:0}.secret-group[open]>.group-heading::before{transform:rotate(45deg)}.group-heading:hover{background:var(--row-hover)}
.group-title{font:600 14px ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}.group-heading .mute{font-size:12px}.group-heading .group-tools{padding:0;margin-left:auto;display:flex;flex-wrap:wrap;justify-content:flex-end;align-items:center;gap:4px 0;cursor:default}.group-heading .group-tools form.inline{margin:0 0 0 6px}.group-tools{padding:0 16px 12px;display:flex;flex-wrap:wrap;gap:4px 0}.group-children{margin:4px 12px 12px 16px;padding-left:12px;border-left:1px solid var(--border)}.group-children>.secret-group{margin:8px 0;box-shadow:none}.group-members{overflow-x:auto}.group-members table{border-top:1px solid var(--border)}.secret-group>.card-head{padding:16px 16px 0;margin-bottom:8px}.secret-group select{min-width:190px}
/* Settings */
.settings-section{max-width:880px}.settings-section>h2{margin-top:0}.appearance{display:flex;gap:24px;align-items:center;flex-wrap:wrap}.appearance-controls{flex:1;min-width:220px}.color-input{width:56px;height:36px;padding:3px;cursor:pointer;min-width:0}.color-form{display:flex;gap:10px;align-items:center;flex-wrap:wrap}.color-form label{font-size:14px;color:var(--muted-foreground)}
.theme-sample{width:220px;border:1px solid var(--border);border-radius:var(--radius);background:var(--sidebar);padding:8px;flex-shrink:0;display:flex;gap:8px}.sample-nav{width:44px;display:grid;gap:5px;align-content:start;padding-top:4px}.sample-nav i{display:block;height:6px;border-radius:3px;background:var(--border)}.sample-nav i:first-child{background:var(--acc)}.sample-main{flex:1;background:var(--background);border:1px solid var(--border);border-radius:8px;padding:12px}.sample-main b{font-size:12px;display:block;margin-bottom:10px}.sample-main span{display:inline-block;padding:4px 10px;font-size:11px;font-weight:500;background:var(--acc);color:var(--acc-ink);border-radius:6px}
.swatches{display:grid;gap:8px;margin-top:20px;max-width:520px}.swatch-row{display:flex;align-items:center;gap:8px;padding:10px 12px;border:1px solid var(--border);border-radius:8px;flex-wrap:wrap}.swatch-label{font-size:12px;width:64px}.swatch{display:inline-flex;align-items:center;gap:8px;height:32px;padding:0 12px;border-radius:8px;font-size:13px;font-weight:500}.swatch code{background:transparent;color:inherit;padding:0;font-size:12px;opacity:.8}
.color-details{border-top:1px solid var(--border);padding-top:16px;margin-top:20px}.color-details summary{cursor:pointer;color:var(--muted-foreground);font-size:14px}.color-details form{margin-top:12px}.reset{margin-top:16px}
.theme-options{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:10px;max-width:520px}.theme-options button{height:auto;flex-direction:column;align-items:flex-start;gap:2px;padding:12px 14px;text-align:left;width:100%}.theme-options button small{font-weight:400;color:var(--muted-foreground);font-size:12px}.theme-options button[aria-pressed=true]{border-color:var(--brand);box-shadow:0 0 0 1px var(--brand)}.theme-options form{margin:0}
.sr-only{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0);white-space:nowrap}.agent-card{padding:0}.card-section{padding:16px 24px;border-bottom:1px solid var(--border)}.card-section:last-child{border-bottom:0}.card-section h3{margin-bottom:10px}.card-section>.helper:last-child{margin-bottom:0}.card-section .row>input[type=text]{flex:1 1 240px}
/* Tooltip hint (circled i) */
.hint{position:relative;display:inline-flex;align-items:center;vertical-align:-2px;margin-left:6px;color:var(--muted-foreground);cursor:help;border-radius:999px;font-weight:400;letter-spacing:0}.hint:hover,.hint.open{color:var(--foreground)}.hint:focus-visible{box-shadow:0 0 0 3px color-mix(in oklab,var(--ring) 50%,transparent)}.hint>.icon{width:15px;height:15px}
.hint-tip{display:none;position:absolute;top:calc(100% + 8px);left:-10px;z-index:40;width:max-content;max-width:min(340px,calc(100vw - 48px));padding:8px 12px;border-radius:8px;background:var(--foreground);color:var(--background);font-size:12.5px;line-height:1.55;font-weight:400;text-align:left;white-space:normal;box-shadow:var(--shadow-sm);cursor:auto}.hint-tip code{background:color-mix(in oklab,var(--background) 18%,transparent);color:inherit}
.hint:hover>.hint-tip,.hint:focus>.hint-tip,.hint.open>.hint-tip{display:block}.view-switch+.hint{vertical-align:12px;margin-left:10px}
.row-actions{display:flex;align-items:flex-start;gap:6px;flex-wrap:wrap}.row-actions>form.inline{margin:0}
.row-menu>summary{list-style:none}.row-menu>summary::-webkit-details-marker{display:none}.menu-trigger{display:inline-grid;place-items:center;width:32px;height:32px;border-radius:8px;cursor:pointer;color:var(--muted-foreground);font-size:18px;line-height:1;border:1px solid transparent}.menu-trigger:hover,.row-menu[open]>.menu-trigger{background:var(--accent);color:var(--foreground)}
.menu-panel{margin-top:6px;padding:10px 12px;border:1px solid var(--border);border-radius:8px;background:var(--card);box-shadow:var(--shadow-sm);min-width:260px}.menu-title{font-size:12px;font-weight:500;color:var(--muted-foreground);margin-bottom:8px}.menu-panel form.inline{margin:0}.menu-panel p{font-size:12px;margin:8px 0 0}
.empty{padding:40px 20px;text-align:center;color:var(--muted-foreground)}
/* Login */
.login-shell{min-height:100vh;display:grid;place-items:center;padding:24px 16px;background:var(--muted)}.login-main{max-width:400px;width:100%;padding:0}.login-main .brand{justify-content:center;padding:0 0 24px;background:transparent}.login-main .card{padding:28px;margin:0;box-shadow:var(--shadow-sm)}.login-main h1{font-size:20px;justify-content:center}.login-main .card>.helper{text-align:center;margin:4px 0 0}.login-main form{display:grid;gap:16px;margin-top:24px}.login-main input{width:100%;min-width:0}.login-main button{width:100%}.login-foot{text-align:center;font-size:12px;color:var(--muted-foreground);margin-top:20px}
/* Toolbar filter (tasks example) */
.toolbar{display:flex;gap:8px;align-items:center;flex-wrap:wrap}.toolbar input[type=search]{height:32px;min-height:32px;width:240px;min-width:0;font-size:13px}.filter-empty{font-size:12px}
.key-tools{max-width:100%;gap:6px}.key-tools .key-value{flex:1 1 260px;min-width:0;width:100%;height:32px;min-height:32px;font-size:13px}.key-tools .key-value[hidden]{display:none}.copy-status{font-size:12px;overflow-wrap:anywhere}
@media(max-width:1100px){.stats{grid-template-columns:repeat(2,minmax(0,1fr))}}
@media(max-width:860px){body{background:var(--background)}.card-section{padding:14px 16px}.sidebar{position:sticky;inset:auto;top:0;width:auto;flex-direction:row;align-items:center;gap:4px;padding:8px 12px;border-bottom:1px solid var(--border);background:var(--sidebar)}.brand{padding:4px}.brand small,.brand-text,.nav-caption,.sidebar-foot{display:none}.sidebar-group{padding:0;min-width:0;flex:1}.sidebar nav{display:flex;gap:2px;overflow-x:auto}.nav-link{white-space:nowrap;padding:0 10px}
.workspace{margin:0;border:0;border-radius:0;box-shadow:none;min-height:0}.topbar{padding:0 16px}main{padding:20px 16px 32px}h1{font-size:22px}.stats{gap:10px}.stat{padding:16px}.stat strong{font-size:24px}.stat .tag{position:static;margin-top:8px}.card{padding:16px}.table-card,.secret-group,.agent-card{padding:0}
input[type=text],input[type=password]{min-width:0}.row>input,.row>select,.row>label.field{width:100%;flex-basis:100%}.row>button{width:100%}.table-card table{min-width:600px}.theme-sample{width:100%;max-width:280px}.theme-options{grid-template-columns:1fr}
.group-tools .inline{display:flex;width:100%}.group-tools select{flex:1;min-width:0}.group-heading .group-count{flex:1 1 auto}.group-heading .group-tools{margin-left:16px;flex-basis:100%;justify-content:flex-start}.group-heading .group-tools form.inline{margin:4px 6px 0 0}.group-heading .group-tools form.inline:not(:has(select)){width:auto}.group-children{margin:4px 6px 8px 8px;padding-left:6px}.toolbar input[type=search]{width:100%}.view-switch{display:flex}.view-switch .button{flex:1}}
@media(max-width:480px){.stats{grid-template-columns:1fr 1fr}.stat small{display:none}}
@media(prefers-reduced-motion:reduce){html{scroll-behavior:auto}*{transition:none!important}}
"""


# Lucide icons (the icon set shadcn/ui uses), inlined: the CSP allows no images.
ICONS = {
    "keys": '<path d="M2.586 17.414A2 2 0 0 0 2 18.828V21a1 1 0 0 0 1 1h3a1 1 0 0 0 1-1v-1a1 1 0 0 1 1-1h1a1 1 0 0 0 1-1v-1a1 1 0 0 1 1-1h.172a2 2 0 0 0 1.414-.586l.814-.814a6.5 6.5 0 1 0-4-4z"/><circle cx="16.5" cy="7.5" r=".5" fill="currentColor"/>',
    "secrets": '<circle cx="12" cy="16" r="1"/><rect x="3" y="10" width="18" height="12" rx="2"/><path d="M7 10V7a5 5 0 0 1 10 0v3"/>',
    "log": '<path d="M3 12a9 9 0 1 0 9-9 9.75 9.75 0 0 0-6.74 2.74L3 8"/><path d="M3 3v5h5"/><path d="M12 7v5l4 2"/>',
    "settings": '<path d="M20 7h-9"/><path d="M14 17H5"/><circle cx="17" cy="17" r="3"/><circle cx="7" cy="7" r="3"/>',
    "shield": '<path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"/><path d="m9 12 2 2 4-4"/>',
    "logout": '<path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/><path d="m16 17 5-5-5-5"/><path d="M21 12H9"/>',
    "info": '<circle cx="12" cy="12" r="10"/><path d="M12 16v-4"/><path d="M12 8h.01"/>',
    "check": '<circle cx="12" cy="12" r="10"/><path d="m9 12 2 2 4-4"/>',
    "plus": '<path d="M5 12h14"/><path d="M12 5v14"/>',
}


def icon(name: str) -> str:
    return ('<svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" '
            'stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">%s</svg>'
            % ICONS[name])


def page(title: str, body: str, s: Optional[dict]) -> str:
    brand = ("<a class=brand href='/' aria-label='bw-gateway 管理首页'><span class=brand-mark>%s</span>"
             "<span class=brand-text><b>bw-gateway</b><small>Secrets Manager</small></span></a>" % icon("shield"))
    shell = ""
    if s is not None:
        nav = ""
        active = title if title in ("按机密查看", "操作记录", "设置", "租户管理") else "网关 key 与授权"
        links = [("/", "网关 key 与授权", "keys"), ("/secrets", "按机密查看", "secrets"),
                 ("/log", "操作记录", "log"), ("/settings", "设置", "settings")]
        if is_superadmin():
            links.append(("/tenants", "租户管理", "shield"))
        for href, label, glyph in links:
            nav += "<a class=nav-link href='%s'%s>%s<span>%s</span></a>" % (
                href, ' aria-current="page"' if label == active else "", icon(glyph), label)
        who = s.get("email") or "管理员"
        tenant = current_tenant()
        shell = ("<a class=skip href='#content'>跳到主要内容</a><aside class=sidebar>%s"
                 "<div class=sidebar-group><div class=nav-caption>工作空间</div><nav aria-label='主导航'>%s</nav></div>"
                 "<div class=sidebar-foot><span class=avatar aria-hidden=true>%s</span><span class=who>"
                 "<strong>%s</strong><small>%s</small></span></div></aside>"
                 "<div class=workspace><header class=topbar><div class=breadcrumb><span title='当前机密库（租户）'>%s</span>"
                 "<span class=sep aria-hidden=true></span><strong>%s</strong></div>"
                 "<form method=post action='/logout'>%s<button class=ghost>%s退出登录</button></form></header>"
                 % (brand, nav, esc(who[:1].upper()), esc(who),
                    "Cloudflare Access" if s.get("email") else "本地 · SSH 端口转发",
                    esc(tenant.name), esc(title), csrf_field(s), icon("logout")))
    flash = ""
    if s is not None:
        for kind, msg in s.pop("flash", []):
            flash += "<div class='flash %s' role='%s'>%s<div>%s</div></div>" % (
                "e" if kind == "e" else "", "alert" if kind == "e" else "status",
                icon("info" if kind == "e" else "check"), esc(msg))
        s["flash"] = []
    return ("<!doctype html><html lang=zh-CN data-theme=%s><head><meta charset=utf-8>"
            "<meta name=viewport content='width=device-width,initial-scale=1'>"
            "<meta name=theme-color content='#fafafa' media='(prefers-color-scheme: light)'>"
            "<meta name=theme-color content='#171717' media='(prefers-color-scheme: dark)'>"
            "<title>%s · bw-gateway 管理</title><style>%s%s</style></head><body>"
            "%s<main id=content%s>%s%s%s</main>%s%s</body></html>"
            % (theme_mode(), esc(title), CSS, theme_css(), shell if s is not None else '<div class=login-shell>',
               "" if s is not None else " class=login-main", "" if s is not None else brand,
               flash, body, "</div>", '<script src="/assets/admin.js" defer></script>' if s is not None else ""))


def csrf_field(s: dict) -> str:
    return "<input type=hidden name=csrf value='%s'>" % esc(s["csrf"])


def info_hint(text: str) -> str:
    """Circled-i icon; the explanation shows on hover, keyboard focus or tap.

    `text` is trusted markup written in this file, never user input."""
    return ("<span class=hint tabindex=0 role=button aria-label='说明'>%s"
            "<span class=hint-tip role=tooltip>%s</span></span>" % (icon("info"), text))


def table_filter(table_id: str, placeholder: str) -> str:
    """Client-side row filter (admin.js), like the shadcn/ui tasks toolbar."""
    return ("<div class=toolbar><input type=search data-filter='%s' placeholder='%s' aria-label='%s' "
            "autocomplete=off spellcheck=false><span class='mute filter-empty' role=status aria-live=polite></span></div>"
            % (esc(table_id), esc(placeholder), esc(placeholder.rstrip("…"))))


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
    return "<select name='%s' aria-label='网关 key' required><option value=''>网关 key</option>%s</select>" % (esc(name), opts)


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
    token = SESSIONS.create(email, tenant_id())
    log.info("admin login ok via=%s tenant=%s by=%s", ("cloudflare-access " + email) if email else "local",
             tenant_id(), "access-only" if email and skip_password() else "password")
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
        rows += ("<tr data-row><td><a class=key-name href='/agent/%s'><span class=key-avatar aria-hidden=true>%s</span>%s</a>"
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
        warn = ("<div class='flash'>%s<div><b class=warn>提示：</b>带 by-uuid 的 key 拿到任何 UUID 都能读，面板里的绑定对它起不到限制作用。"
                "要收紧，建议在面板里新建一把 key、绑定它需要的 UUID，交给使用方后，把旧 key 停用。</div></div>" % icon("info"))
    orphan = ""
    if orphans():
        orphan = ("<div class=flash>%s<div>配置文件里已删除、但面板里还留有授权的 key：%s</div></div>"
                  % (icon("info"), esc(", ".join(orphans()))))
    total = len(agents)
    enabled = sum(not a["disabled"] for a in agents)
    stats = ('<div class=stats aria-label="网关 key 概况">'
             '<div class=stat><span class=stat-label>网关 key 总数</span><strong>%d</strong>'
             '<span class=tag>%d 面板 · %d 配置</span><small>面板创建与配置文件中的全部 key</small></div>'
             '<div class="stat highlight"><span class=stat-label>已启用</span><strong>%d</strong>'
             '<span class="tag ok"><span class=dot></span>%d%%</span><small>当前可以读取机密的 key</small></div>'
             '<div class=stat><span class=stat-label>面板绑定</span><strong>%d</strong>'
             '<span class=tag>UUID</span><small>机密与项目的授权条目</small></div>'
             '<div class=stat><span class=stat-label>已停用</span><strong>%d</strong>%s'
             '<small>停用后 key 立即失效</small></div></div>'
             % (total, sum(a["source"] == "panel" for a in agents), sum(a["source"] == "env" for a in agents),
                enabled, round(100 * enabled / total) if total else 0,
                sum(len(a["grants"]) for a in agents), total - enabled,
                "<span class='tag bad'>需关注</span>" if total - enabled else "<span class=tag>无</span>"))
    body = ("<h1>网关 key 与授权</h1><p class=mute>集中管理每把 key 的访问范围，让机密只向需要它的使用方开放。</p>"
            "%s%s%s<div class='card table-card'><div class=card-head><div><h2>全部网关 key</h2>"
            "<span class=mute>点击名称管理授权</span></div>%s</div><table id=keys-table><tr><th>网关 key</th><th>状态 / 来源</th><th>面板绑定</th>"
            "<th>规则 / 凭证</th></tr>%s</table></div>"
            "<div class=card><h2>新建网关 key%s</h2>"
            "<form method=post action='/do' class='row create-form'>%s"
            "<input type=hidden name=op value=create>"
            "<label class=field>Key 名称<input type=text name=name placeholder='例如 muse 或 production-ci' required pattern='[a-z0-9][a-z0-9_\\-]{0,39}' maxlength=40></label>"
            "<label class=field>备注（可选）<input type=text name=note placeholder='用途或负责人' maxlength=200></label>"
            "<button class=primary>%s生成 key</button></form>"
            "</div>"
            % (stats, warn, orphan, table_filter("keys-table", "筛选网关 key…") if agents else "", rows,
               info_hint("为新的使用方分配独立凭证，按需开放访问权限。新 key 默认没有读取权限，生成后需绑定 UUID。"
                         "凭证会保存，可随时在面板复制。"),
               csrf_field(s), icon("plus")))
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
        moved = (" <span class=mute>· 从 %s 转移</span>" % esc(g["moved_from"])) if g.get("moved_from") else ""
        stale = ""
        if index is not None and describe(target, index, pnames) is None:
            stale = " <span class='tag bad'>机器账户已看不到</span>"
        # Rarely used, so it lives in the row's "⋯" menu (shadcn tasks style).
        move_form = ("<details class=row-menu><summary class=menu-trigger aria-label='更多操作' title='更多操作'>"
                     "<span aria-hidden=true>⋯</span></summary><div class=menu-panel>"
                     "<div class=menu-title>转移给其他网关 key</div>"
                     "<form class=inline method=post action='/do'>%s<input type=hidden name=op value=move>"
                     "<input type=hidden name=agent value='%s'><input type=hidden name=target value='%s'>"
                     "<input type=hidden name=back value='%s'>%s<button>转移</button></form>"
                     "<p class=mute>原 key 立即失去这项授权，目标 key 立即获得。</p></div></details>"
                     % (csrf_field(s), esc(name), esc(target), esc(back), agent_select("to", exclude=name)))
        grows += ("<tr><td>%s</td><td><b>%s</b>%s%s<div class='mono mute'>%s</div><div class=mute>%s</div></td>"
                  "<td class=mute>%s</td><td><div class=row-actions>%s%s</div></td></tr>"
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
    note_form = ("<div class=card-section><h3>备注</h3><form method=post action='/do' class=row>%s<input type=hidden name=op value=note>"
                 "<input type=hidden name=agent value='%s'><input type=hidden name=back value='%s'>"
                 "<input type=text name=note value='%s' aria-label='Key 备注' placeholder='备注'><button>保存备注</button></form></div>"
                 % (csrf_field(s), esc(name), esc(back), esc(a["note"])))
    env_info = ""
    credential = ""
    rename_form = ""
    if a["source"] == "panel":
        credential = ("<div class=card-section><h3>凭证%s</h3>%s</div>"
                      % ("" if a["copyable"] else
                         info_hint("旧 key 仅保存了哈希，无法恢复原值。点击「更换 key」后即可随时复制，已有授权会保留。"),
                         key_controls(s, name, detail=True) if a["copyable"] else
                         "<p class=mute>旧 key，无法复制</p>"))
        rename_form = ("<div class=card-section><h3>名称%s</h3><form method=post action='/do' class=row>%s<input type=hidden name=op value=rename>"
                       "<input type=hidden name=agent value='%s'><input type=hidden name=back value='%s'>"
                       "<label class=field><span class=sr-only>Key 名称</span><input type=text name=new_name value='%s' required "
                       "pattern='[a-z0-9][a-z0-9_\\-]{0,39}' maxlength=40></label><button>修改名称</button></form></div>"
                       % (info_hint("修改名称立即生效，密钥值和已有授权保持不变。"
                                    "名称可使用小写字母、数字、_ 和 -，以字母或数字开头，最长 40 个字符。"), csrf_field(s), esc(name), esc(back), esc(name)))
    if a["source"] == "env":
        env_info = ("<p class=mute>这把 key 写在 <code>/etc/bw-gateway/env</code>，规则：<code>%s</code>。"
                    "面板绑定会叠加在规则之上；修改名称、更换或删除 key 需要在 VM 上改配置文件。</p>"
                    % esc(", ".join(a["patterns"]) or "（空）"))
        if gw.BY_UUID in a["patterns"]:
            env_info += ("<p class=warn>这把 key 是 by-uuid：拿到任何 UUID 都能读，下面的绑定只是记录，不构成限制。</p>")

    body = ("<p class=helper><a href='/'>全部网关 key</a> / 授权详情</p><h1>%s %s</h1>%s"
            "<div class='card agent-card'>%s%s%s<div class=card-section><h3>状态与生命周期</h3><div class=row>%s</div></div></div>"
            "<h2>已绑定（%d）</h2><div class='card table-card'><table><tr><th>类型</th><th>名字 / UUID</th><th>绑定时间</th>"
            "<th>操作</th></tr>%s</table></div>"
            "<h2>绑定新的 UUID%s</h2><div class=card>%s</div>"
            % (esc(name), status_tags(a), env_info, credential, rename_form, note_form, actions, len(a["grants"]), grows,
               info_hint("绑定项目时，这把 key 能读项目里现在和以后的所有机密。"
                         "改动立即生效，持有这把 key 的一方可用 <code>GET /v1/secrets</code> 查看它能读什么。"), picker))
    if index is not None and not reads_everything(a):
        sections = secret_group_sections(s, secret_groups(index), [a], back, fixed_agent=True)
        body += ("<h2>按名称分组授权%s</h2>%s"
                 % (info_hint(GROUP_HELP), sections or "<div class='card empty'>暂无可见机密</div>"))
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
            "<a class='button %s' href='/secrets?group=project'%s>按 Bitwarden 项目</a></nav>%s"
            % ("" if by_project else "primary", "" if by_project else ' aria-current="page"',
               "primary" if by_project else "", ' aria-current="page"' if by_project else "",
               "" if by_project else info_hint(
                   "按机密名称中的 <code>/</code> 逐层分组，精确区分大小写；无前缀的归入“未分组”。"
                   "例如 <code>A/B/S</code> 可选择 <code>A/</code> 大组或 <code>A/B/</code> 子组绑定。点击组名展开或收起。"
                   "下拉框中的已绑定数量仅统计机密 UUID 绑定。<br><br>" + GROUP_HELP)))
    if broad:
        body += ("<div class=flash>%s<div>不在下表中：%s。它们是 by-uuid 或全部机密的 key，能读所有机密，不按 UUID 绑定。"
                 "</div></div>" % (icon("info"), esc("、".join(broad))))
    if not groups:
        body += "<div class='card empty'>暂无可见机密。请确认 Bitwarden 机器账户已获得项目访问权限。</div>"

    def member_table(members: List[dict]) -> str:
        rows = ""
        for sec in sorted(members, key=lambda x: (x["key"], x["id"])):
            grant_form = ("<form class=inline method=post action='/do'>%s<input type=hidden name=op value=grant>"
                          "<input type=hidden name=target value='%s'><input type=hidden name=back value='%s'>"
                          "%s<button>绑定</button></form>"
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
                       "%s<button>整个项目绑定</button></form>" % (csrf_field(s), esc(group), esc(back), agent_select("agent")))
        body += ("<section class='card table-card secret-group' aria-label='%s'><div class=card-head><h2>%s</h2>"
                 "<span class=mute>%d 个机密</span></div><div class=group-tools>%s</div>"
                 "%s</section>"
                 % (esc(group or "未分组"), title, len(members), actions, member_table(members)))
    return HTMLResponse(page("按机密查看", body, s))


@app.get("/settings", response_class=HTMLResponse)
def settings_page(request: Request):
    s = require(request)
    accent = accent_color()
    mode = theme_mode()
    themes = "".join(
        "<form method=post action='/do'>%s<input type=hidden name=op value=setting><input type=hidden name=key value=theme>"
        "<input type=hidden name=value value='%s'><input type=hidden name=back value='/settings'>"
        "<button aria-pressed=%s>%s<small>%s</small></button></form>"
        % (csrf_field(s), value, "true" if value == mode else "false", label, hint)
        for value, (label, hint) in THEMES.items())
    body = ("<h1>设置</h1><p class=mute>调整控制台外观与登录方式。</p>"
            "<div class='card settings-section'><h2>主题%s</h2>"
            "<div class=theme-options role=group aria-label='主题'>%s</div></div>"
            "<div class='card settings-section'><h2>强调色%s</h2>"
            "<div class=appearance><div class=appearance-controls>"
            "<form method=post action='/do' class=color-form>%s<input type=hidden name=op value=setting>"
            "<input type=hidden name=key value=accent_color><input type=hidden name=back value='/settings'>"
            "<label for=accent-picker>颜色</label><input id=accent-picker class=color-input type=color name=value value='%s'>"
            "<code>%s</code><button class=primary>保存强调色</button></form></div>"
            "<div class=theme-sample role=img aria-label='当前主题预览：自定义强调色'>"
            "<div class=sample-nav><i></i><i></i><i></i><i></i></div>"
            "<div class=sample-main><b>你的工作空间</b><span>主要操作</span></div></div></div>"
            "%s<details class=color-details><summary>输入 HEX 色值</summary>"
            "<form method=post action='/do' class=color-form>%s<input type=hidden name=op value=setting>"
            "<input type=hidden name=key value=accent_color><input type=hidden name=back value='/settings'>"
            "<label for=accent-hex>HEX 色值</label><input id=accent-hex type=text name=value value='%s' "
            "pattern='#[0-9a-fA-F]{6}' maxlength=7 required placeholder='#b4ed72' spellcheck=false autocomplete=off>"
            "<button class=primary>保存 HEX 色值</button></form></details><div class=reset>%s</div></div>"
            % (info_hint("界面采用 shadcn/ui 风格，支持浅色与深色。保存后应用到整个面板，所有管理员共享。"), themes,
               info_hint("强调色用于主要操作、当前导航和绑定标记。保存后应用到整个面板，所有管理员共享。"
                         "<br><br>强调色只取色相和饱和度（HSL 的 H、S），每个主题按自己的配置决定亮度 L："
                         "常态一档、悬浮一档，按钮文字自动选黑或白，保证两档都清晰可读。"),
               csrf_field(s), accent, accent.upper(), shade_swatches(accent), csrf_field(s), accent,
               btn(s, "setting", "恢复默认强调色", {"key": "accent_color", "value": DEFAULT_ACCENT}, "", "/settings")))
    body += bitwarden_card(s)
    if tenant_id() != TN.DEFAULT:
        body += ("<div class='card settings-section'><h2>登录与安全%s</h2><p>使用绑定的 Google 账号登录：%s</p>"
                 "<p><a href='/cdn-cgi/access/logout'>只退出 Cloudflare 登录</a></p></div>"
                 % (info_hint("这个机密库只能用绑定的 Google 账号通过 Cloudflare Access 登录，不需要管理员密码。"
                              "请确保该 Google 账号开启了两步验证。"),
                    esc("、".join(current_tenant().owner_emails) or "（未绑定）")))
        return HTMLResponse(page("设置", body, s))
    if not ACCESS_ON:
        body += ("<div class='card settings-section'><h2>登录与安全%s</h2><p>Cloudflare Access（Google 登录）未配置。</p></div>"
                 % info_hint("面板只能通过 SSH 打开，始终需要管理员密码。"))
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
    body += ("<div class='card settings-section'><h2>Google 登录后的管理员密码%s</h2><p>当前：%s</p>%s"
            "<div class=row>%s</div></div>"
            "<div class='card settings-section'><h2>退出登录</h2><p>右上角的“退出登录”会同时退出面板和 Cloudflare Access 的 Google 登录"
            "（跳转到 <code>/cdn-cgi/access/logout</code>）。也可以直接打开 "
            "<a href='/cdn-cgi/access/logout'>/cdn-cgi/access/logout</a>，只退出 Cloudflare 登录。</p></div>"
            % (info_hint("关闭后，面板只靠 Google 账号和 Cloudflare Access 策略把关，"
                         "请确保 Google 账号开启了两步验证。通过 SSH 打开面板时始终需要密码。改动立即生效。"),
               state, warn, toggle))
    return HTMLResponse(page("设置", body, s))


def token_status(t: TN.Tenant) -> str:
    if t.token_from_env:
        return "<span class='tag ok'>服务器配置文件</span>"
    if t.token_enc and t.org_id:
        return "<span class='tag ok'>已配置 · 加密保存</span>"
    return "<span class='tag bad'>未配置</span>"


def bitwarden_form(s: dict, action: str, t: TN.Tenant, extra: Dict[str, str]) -> str:
    hidden = "".join("<input type=hidden name='%s' value='%s'>" % (esc(k), esc(v)) for k, v in extra.items())
    return ("<form method=post action='%s' class='row create-form'>%s%s<input type=hidden name=op value=bitwarden>"
            "<label class=field>组织 ID<input type=text name=org_id value='%s' required maxlength=36 "
            "pattern='[0-9a-fA-F-]{36}' placeholder='Bitwarden 组织 UUID' spellcheck=false autocomplete=off></label>"
            "<label class=field>机器账号 access token<input type=password name=token required "
            "autocomplete=new-password placeholder='%s'></label>"
            "<button class=primary>测试并保存</button></form>"
            % (esc(action), csrf_field(s), hidden, esc(t.org_id),
               "粘贴新的 token（保存后不再显示）" if t.configured else "粘贴 token"))


def bitwarden_card(s: dict) -> str:
    t = current_tenant()
    if gw.MASTER_KEY is None:
        form_html = ("<p class=mute>服务器还没有配置 <code>GATEWAY_MASTER_KEY</code>，暂不能在面板里保存 token。"
                     "%s</p>" % ("在 VM 上运行 <code>scripts/tenant.py master-key</code> 生成。" if is_superadmin() else
                                 "请联系管理员。"))
    else:
        form_html = bitwarden_form(s, "/do", t, {"back": "/settings"})
    src = ("token 来自服务器配置文件。在这里保存新的 token 后，改为加密保存在面板数据里。" if t.token_from_env else
           "token 加密保存，任何页面和日志都不会显示它。")
    return ("<div class='card settings-section'><h2>Bitwarden 连接%s</h2>"
            "<p>状态：%s　组织 ID：<code>%s</code></p>%s</div>"
            % (info_hint("这个机密库对应的 Bitwarden 组织和机器账号。保存前会先用新的 token 登录一次并列出机密，"
                         "失败则不保存。%s" % src),
               token_status(t), esc(t.org_id or "未设置"), form_html))


def check_bitwarden(tid: str, org: str, token: str, server: str) -> None:
    """Log in with these credentials and list secrets once; GrantError if that fails."""
    if not TN.UUID_RE.match(org):
        raise G.GrantError("组织 ID 应为 UUID")
    if not token:
        raise G.GrantError("token 不能为空")
    v = gw.Vault(index_ttl=0, tenant_id=tid)
    v._credentials = lambda: (token, org, server)
    try:
        v.index()
    except HTTPException as e:
        raise G.GrantError("连接 Bitwarden 失败（%s），未保存。请检查 token 和组织 ID" % e.detail)


def save_bitwarden(tid: str, f: Dict[str, str]) -> str:
    if gw.MASTER_KEY is None:
        raise G.GrantError("服务器未配置 GATEWAY_MASTER_KEY，无法保存 token")
    t = gw.REGISTRY.get(tid)
    if t is None:
        raise G.GrantError("没有这个租户：%s" % tid)
    org, token = f.get("org_id", "").strip().lower(), f.get("token", "").strip()
    check_bitwarden(tid, org, token, t.server_url)
    gw.REGISTRY.update(lambda d: TN.set_bitwarden(d, tid, gw.MASTER_KEY, org, token, t.server_url))
    _projects_cache.pop(tid, None)
    log.info("admin: tenant %s bitwarden connection saved (org %s)", tid, org)
    return "Bitwarden 连接已保存，token 已加密存储，立即生效"


ACTION_NAMES = {"grant_group": "分组绑定", "revoke_group": "分组解绑",
                "setting": "设置","create": "新建", "rotate": "更换 key", "disable": "停用", "enable": "启用", "delete": "删除",
                "grant": "绑定", "revoke": "解绑", "move": "转移", "note": "备注", "rename": "修改名称"}


@app.get("/log", response_class=HTMLResponse)
def action_log(request: Request):
    s = require(request)
    rows = ""
    for e in reversed(STORE.data().get("log", [])[-300:]):
        rows += ("<tr data-row><td class=mute>%s</td><td><span class=tag>%s</span></td><td><a href='/agent/%s'>%s</a></td>"
                 "<td class=mono>%s</td><td>%s</td></tr>"
                 % (esc(fmt_time(e.get("at", ""))), esc(ACTION_NAMES.get(e.get("action"), e.get("action"))),
                    quote(e.get("agent", "")), esc(e.get("agent", "")), esc(e.get("target", "")),
                    esc(e.get("detail", ""))))
    body = ("<h1>操作记录</h1><p class=mute>面板里的授权变更（最近 300 条）。各 key 读取机密的记录在 VM 日志："
            "<code>sudo journalctl -u bw-gateway | grep audit</code></p><div class='card table-card'>"
            "<div class=card-head><div><h2>最近的变更</h2><span class=mute>最新的在最上面</span></div>%s</div><table id=log-table>"
            "<tr><th>时间</th><th>操作</th><th>网关 key</th><th>UUID / 分组</th><th>说明</th></tr>%s</table></div>"
            % (table_filter("log-table", "筛选操作记录…") if rows else "", rows or "<tr><td colspan=5 class=mute>暂无</td></tr>"))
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
            if gw.find_key(digest) is not None:
                raise G.GrantError("key 冲突，请重试")
            if op == "create":
                STORE.update(lambda d: G.create_agent(d, name, digest, f.get("note", "").strip()[:200], env, key))
                return show_key(s, name, key, "新建")
            STORE.update(lambda d: G.rotate_key(d, name, digest, key))
            return show_key(s, name, key, "更换后")
        name = G.check_name(f.get("agent")) if op not in ("setting", "bitwarden") else ""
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
            elif setting == "theme":
                value = f.get("value", "")
                if value not in THEMES:
                    raise G.GrantError("未知主题")
                STORE.update(lambda d: G.set_setting(d, "theme", value))
                msg = "主题已切换为：%s" % THEMES[value][0]
            elif setting == "access_skip_password" and ACCESS_ON and tenant_id() == TN.DEFAULT:
                value = f.get("value") == "1"
                if not value and not PASSWORD_HASH:
                    raise G.GrantError("还没有设置管理员密码，不能开启密码验证")
                STORE.update(lambda d: G.set_setting(d, "access_skip_password", value))
                msg = "已改为：Google 登录后%s管理员密码" % ("不需要" if value else "需要")
            else:
                raise G.GrantError("未知设置")
        elif op == "bitwarden":
            msg = save_bitwarden(tenant_id(), f)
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
            msg = "已把 %s 从 %s 转移给 %s" % (target, name, dst)
        else:
            raise G.GrantError("未知操作")
        s["flash"].append(("i", msg))
    except (G.GrantError, TN.TenantError) as e:
        s["flash"].append(("e", str(e)))
    return RedirectResponse(back, status_code=303)


# ---------------------------------------------------------------------------
# Tenant management (owners of the default tenant and local SSH logins only).
# It manages tenants themselves; it never shows another tenant's keys,
# bindings or secret names.
# ---------------------------------------------------------------------------


def require_superadmin(request: Request, f: Optional[Dict[str, str]] = None) -> dict:
    s = require(request, f)
    if not is_superadmin():
        raise HTTPException(status_code=404, detail="页面不存在")
    return s


def tenant_key_count(t: TN.Tenant) -> int:
    n = len(G.panel_keys(gw.store_of(t.id).data()))
    if t.id == TN.DEFAULT:
        n += len({a.name for a in gw.AGENTS.values()})
    return n


@app.get("/tenants", response_class=HTMLResponse)
def tenants_page(request: Request):
    s = require_superadmin(request)
    rows = ""
    for t in sorted(gw.REGISTRY.tenants().values(), key=lambda t: (t.id != TN.DEFAULT, t.id)):
        tid = esc(t.id)
        state = btn_tenant(s, "enable" if t.disabled else "disable", t.id,
                           "重新启用" if t.disabled else "停用", "primary" if t.disabled else "danger") \
            if t.id != TN.DEFAULT else "<span class=mute>你的机密库</span>"
        rows += ("<tr data-row><td><b>%s</b><div class='mono mute'>%s</div></td><td>%s"
                 "<details><summary class=mute>修改</summary>"
                 "<form method=post action='/tenants/do' class=row>%s<input type=hidden name=op value=emails>"
                 "<input type=hidden name=tenant value='%s'><label class=field>Google 账号（多个用逗号分隔）"
                 "<input type=text name=emails value='%s' required></label><button>保存</button></form></details></td>"
                 "<td>%s<div class='mono mute'>%s</div>%s</td><td>%d</td><td>%s %s</td></tr>"
                 % (esc(t.name), tid, esc(", ".join(t.owner_emails)) or "<span class=mute>未绑定</span>",
                    csrf_field(s), tid, esc(",".join(t.owner_emails)),
                    token_status(t), esc(t.org_id),
                    ("<details><summary class=mute>设置 token</summary>%s</details>"
                     % bitwarden_form(s, "/tenants/do", t, {"tenant": t.id})) if gw.MASTER_KEY is not None else "",
                    tenant_key_count(t),
                    "<span class='tag bad'>已停用</span>" if t.disabled else "<span class='tag ok'>启用</span>", state))
    warn = ""
    if gw.MASTER_KEY is None:
        warn = ("<div class=flash>%s<div>服务器还没有配置 <code>GATEWAY_MASTER_KEY</code>：可以新建租户，"
                "但不能保存它们的 token。在 VM 上运行 <code>scripts/tenant.py master-key</code>，"
                "把输出加进 /etc/bw-gateway/env 后重启服务。</div></div>" % icon("info"))
    body = ("<h1>租户管理</h1><p class=mute>每个租户是一套独立的 Bitwarden 机密库，由绑定的 Google 账号登录管理，"
            "彼此看不到对方的网关 key、授权和机密。这里只管理租户本身。</p>%s"
            "<div class='card table-card'><div class=card-head><div><h2>全部租户</h2></div></div>"
            "<table id=tenants-table><tr><th>租户</th><th>Google 账号</th><th>Bitwarden</th><th>网关 key</th>"
            "<th>状态</th></tr>%s</table></div>"
            "<div class=card><h2>新建租户%s</h2><form method=post action='/tenants/do' class='row create-form'>%s"
            "<input type=hidden name=op value=create>"
            "<label class=field>租户 ID<input type=text name=tenant required pattern='[a-z0-9][a-z0-9\\-]{0,31}' "
            "maxlength=32 placeholder='例如 team-a'></label>"
            "<label class=field>显示名<input type=text name=name maxlength=60 placeholder='例如 A 团队'></label>"
            "<label class=field>Google 账号<input type=email name=emails required placeholder='someone@gmail.com'></label>"
            "<button class=primary>%s新建</button></form></div>"
            % (warn, rows,
               info_hint("新建后，把这个 Google 账号加进 Cloudflare Access 应用的允许列表，对方即可用它登录面板，"
                         "在“设置”里填写自己的 Bitwarden 组织 ID 和机器账号 token。一个 Google 账号只能属于一个租户。"),
               csrf_field(s), icon("plus")))
    return HTMLResponse(page("租户管理", body, s))


def btn_tenant(s: dict, op: str, tid: str, label: str, cls: str) -> str:
    return ("<form class=inline method=post action='/tenants/do'>%s<input type=hidden name=op value='%s'>"
            "<input type=hidden name=tenant value='%s'><button class='%s'>%s</button></form>"
            % (csrf_field(s), esc(op), esc(tid), cls, esc(label)))


@app.post("/tenants/do")
async def tenants_do(request: Request):
    f = await form(request)
    s = require_superadmin(request, f)
    op, tid = f.get("op", ""), f.get("tenant", "").strip().lower()
    emails = [e for e in f.get("emails", "").replace("，", ",").split(",") if e.strip()]
    try:
        if op == "create":
            if not emails:
                raise TN.TenantError("请填写 Google 账号")
            gw.REGISTRY.update(lambda d: TN.create_tenant(d, tid, f.get("name", "")[:60], emails))
            msg = "已新建租户 %s。记得把 %s 加进 Cloudflare Access 的允许列表" % (tid, ", ".join(emails))
        elif op == "emails":
            if not emails:
                raise TN.TenantError("至少保留一个 Google 账号")
            gw.REGISTRY.update(lambda d: TN.set_emails(d, tid, emails))
            msg = "已更新 %s 的 Google 账号" % tid
        elif op in ("disable", "enable"):
            gw.REGISTRY.update(lambda d: TN.set_disabled(d, tid, op == "disable"))
            msg = ("已停用 %s：它的网关 key 立即失效，面板也无法登录" % tid if op == "disable"
                   else "已重新启用 %s" % tid)
        elif op == "bitwarden":
            msg = save_bitwarden(tid, f)
        else:
            raise TN.TenantError("未知操作")
        log.info("admin: tenant op=%s tenant=%s by=%s", op, tid, s.get("email") or "local")
        s["flash"].append(("i", msg))
    except (G.GrantError, TN.TenantError) as e:
        s["flash"].append(("e", str(e)))
    return RedirectResponse("/tenants", status_code=303)


@app.get("/health")
def health():
    return {"status": "ok", "password_set": bool(PASSWORD_HASH), "cloudflare_access": ACCESS_ON,
            "access_skips_password": skip_password()}
