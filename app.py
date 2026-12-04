"""bw-gateway: minimal HTTP gateway in front of Bitwarden Secrets Manager.

Holds the real machine-account access token on this VM only. Each agent gets
its own gateway key, sent in a request header, and may read only the secrets
its key is scoped to. The machine-account token never leaves this VM.
"""
import fnmatch
import hashlib
import hmac
import logging
import os
import re
import threading
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple
from uuid import UUID

from bitwarden_sdk import BitwardenClient, ClientSettings, DeviceType
from fastapi import Body, FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse, PlainTextResponse

import grants
import tenants

logging.basicConfig(level=logging.INFO)
log = logging.getLogger("bw-gateway")

# Legacy location. The VM now passes config through systemd EnvironmentFile
# (/etc/bw-gateway/env); environment variables win over this file.
CONFIG_FILE = os.environ.get("BW_GATEWAY_CONFIG_FILE", "/opt/bw-gateway/.env")


def load_config() -> Dict[str, str]:
    cfg: Dict[str, str] = {}
    if os.path.exists(CONFIG_FILE):
        with open(CONFIG_FILE) as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                cfg[k.strip()] = v.strip().strip('"').strip("'")
    for k, v in os.environ.items():
        if k.startswith(("BWS_", "GATEWAY_")) and v:
            cfg[k] = v
    return cfg


def _is_placeholder(v: Optional[str]) -> bool:
    return (not v) or v.startswith("PASTE_") or v in ("PLACEHOLDER", "TODO")


def _int(cfg: Dict[str, str], name: str, default: int) -> int:
    try:
        return int(cfg.get(name, default))
    except (TypeError, ValueError):
        log.warning("invalid %s, using default %s", name, default)
        return default


# ---------------------------------------------------------------------------
# Agent keys
# ---------------------------------------------------------------------------

KEY_PREFIX = "GATEWAY_KEY_"
BY_UUID = "by-uuid"
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_UUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")


@dataclass
class Agent:
    name: str
    patterns: List[str] = field(default_factory=list)
    tenant: str = tenants.DEFAULT

    @property
    def qualified(self) -> str:
        """Name unique across tenants (agent names are only unique within one)."""
        return self.name if self.tenant == tenants.DEFAULT else "%s/%s" % (self.tenant, self.name)

    @property
    def by_uuid(self) -> bool:
        """'by-uuid': may read any secret or project whose exact uuid it is
        given, but cannot list or discover anything it was not told."""
        return BY_UUID in self.patterns

    def can_read(self, key: str, secret_id: str, project_ids: List[str]) -> bool:
        for p in self.patterns:
            if p.startswith("project:"):
                if p[len("project:"):].lower() in project_ids:
                    return True
            elif p.startswith("id:") or _UUID.match(p):
                if p.split(":", 1)[-1].lower() == secret_id:
                    return True
            elif fnmatch.fnmatchcase(key, p):
                return True
        return False


def hash_key(raw: str) -> str:
    return hashlib.sha256(raw.encode()).hexdigest()


def load_agents(cfg: Dict[str, str]) -> Dict[str, Agent]:
    """Return {sha256(key): Agent}.

    Each agent is one config line:
        GATEWAY_KEY_<NAME>=<sha256 of the key>:<pattern>,<pattern>,...
    A pattern is a secret name glob (OPENAI_*, GITHUB_TOKEN), a secret
    uuid, project:<project-uuid>, or by-uuid (any secret or project the
    caller names by exact uuid; nothing is listed). Only the hash is stored on the VM.
    """
    agents: Dict[str, Agent] = {}
    for k, v in sorted(cfg.items()):
        if not k.startswith(KEY_PREFIX) or _is_placeholder(v):
            continue
        name = k[len(KEY_PREFIX):].lower()
        digest, _, allow = v.partition(":")
        digest = digest.strip().lower()
        if not _HEX64.match(digest):
            log.error("%s: value must start with a 64-char sha256 hex digest; key ignored", k)
            continue
        patterns = [p.strip() for p in allow.split(",") if p.strip()]
        if not patterns:
            log.warning("%s has no allowed secrets; it can authenticate but read nothing", k)
        if digest in agents:
            log.error("%s reuses the key of agent %s; key ignored", k, agents[digest].name)
            continue
        agents[digest] = Agent(name, patterns)
    legacy = cfg.get("GATEWAY_API_KEY", "")
    if not _is_placeholder(legacy):
        log.warning("GATEWAY_API_KEY (shared full-access key) is still set; "
                    "move each agent to its own GATEWAY_KEY_<NAME> and remove it")
        agents.setdefault(hash_key(legacy), Agent("legacy", ["*"]))
    return agents


# ---------------------------------------------------------------------------
# Rate limiting (in-memory; the service runs as a single process)
# ---------------------------------------------------------------------------


class RateLimiter:
    """Per-key request limit plus a lockout for IPs that keep failing auth."""

    def __init__(self, per_key_per_min: int, fail_limit: int, fail_window: int, block_seconds: int):
        self.per_key_per_min = per_key_per_min
        self.fail_limit = fail_limit
        self.fail_window = fail_window
        self.block_seconds = block_seconds
        self._lock = threading.Lock()
        self._hits: Dict[str, List[float]] = {}
        self._fails: Dict[str, List[float]] = {}
        self._blocked: Dict[str, float] = {}

    def blocked_for(self, ip: str) -> int:
        with self._lock:
            until = self._blocked.get(ip, 0)
            left = until - time.monotonic()
            if left <= 0:
                self._blocked.pop(ip, None)
                return 0
            return int(left) + 1

    def record_failure(self, ip: str) -> None:
        now = time.monotonic()
        with self._lock:
            fails = [t for t in self._fails.get(ip, []) if now - t < self.fail_window]
            fails.append(now)
            if len(fails) >= self.fail_limit:
                self._blocked[ip] = now + self.block_seconds
                self._fails.pop(ip, None)
                log.warning("auth lockout ip=%s for %ss", ip, self.block_seconds)
            else:
                self._fails[ip] = fails

    def allow_request(self, agent: str) -> bool:
        now = time.monotonic()
        with self._lock:
            hits = [t for t in self._hits.get(agent, []) if now - t < 60]
            if len(hits) >= self.per_key_per_min:
                self._hits[agent] = hits
                return False
            hits.append(now)
            self._hits[agent] = hits
            return True


# ---------------------------------------------------------------------------
# Bitwarden access
# ---------------------------------------------------------------------------


class Vault:
    """Bitwarden SDK wrapper: lazy login, one SDK call at a time, cached name index."""

    def __init__(self, index_ttl: int, tenant_id: str = tenants.DEFAULT):
        self.index_ttl = index_ttl
        self.tenant_id = tenant_id
        self.signature = None
        self._lock = threading.Lock()
        self._client: Optional[Tuple[BitwardenClient, str]] = None
        self._index: Optional[List[dict]] = None
        self._index_at = 0.0

    @property
    def logged_in(self) -> bool:
        return self._client is not None

    def reset(self) -> None:
        """Forget the login and the cached index (the tenant's credentials changed)."""
        self._client = None
        self._index = None
        self._index_at = 0.0

    def _credentials(self) -> Tuple[str, str, str]:
        """(token, organization id, server url) of this vault's tenant."""
        t = REGISTRY.get(self.tenant_id)
        if t is None or t.token_from_env:
            cur = load_config()
            token = cur.get("BWS_ACCESS_TOKEN", "")
            org = cur.get("BWS_ORGANIZATION_ID", "")
            server = cur.get("BWS_SERVER_URL", "https://vault.bitwarden.com")
        else:
            org, server, token = t.org_id, t.server_url, ""
            if t.token_enc:
                if MASTER_KEY is None:
                    log.error("tenant %s has a stored token but GATEWAY_MASTER_KEY is not set", t.id)
                    raise HTTPException(status_code=503, detail="machine account token not available")
                try:
                    token = tenants.decrypt_token(MASTER_KEY, t.id, t.token_enc)
                except Exception:
                    log.error("tenant %s: stored token does not decrypt with GATEWAY_MASTER_KEY", t.id)
                    raise HTTPException(status_code=503, detail="machine account token not available")
        if _is_placeholder(token):
            raise HTTPException(status_code=503, detail="machine account token not configured yet")
        if _is_placeholder(org):
            raise HTTPException(status_code=503, detail="organization id not configured yet")
        return token, org, server.rstrip("/")

    def _login(self) -> Tuple[BitwardenClient, str]:
        if self._client is not None:
            return self._client
        token, org, server = self._credentials()
        client = BitwardenClient(
            ClientSettings(
                api_url=server + "/api",
                identity_url=server + "/identity",
                device_type=DeviceType.SDK,
                user_agent="bw-gateway/2.0",
            )
        )
        try:
            client.auth().login_access_token(token)
        except Exception as e:
            log.error("bitwarden login failed: %s", e)
            raise HTTPException(status_code=502, detail="bitwarden login failed")
        self._client = (client, org)
        log.info("logged in to bitwarden org %s (tenant %s)", org, self.tenant_id)
        return self._client

    def _call(self, fn, what: str):
        """Run fn(client, org); on failure re-login once (e.g. expired session)."""
        for attempt in (1, 2):
            client, org = self._login()
            try:
                resp = fn(client, org)
            except Exception as e:
                resp, err = None, str(e)
            else:
                err = resp.error_message if not resp.success else None
            if resp is not None and resp.success:
                return resp.data
            log.warning("%s failed (attempt %d): %s", what, attempt, err)
            self._client = None
        raise HTTPException(status_code=502, detail="%s failed" % what)

    def index(self) -> List[dict]:
        """All secret identifiers [{id, key, project_ids}] visible to the machine account."""
        with self._lock:
            now = time.monotonic()
            if self._index is not None and now - self._index_at < self.index_ttl:
                return self._index
            data = self._call(lambda c, org: c.secrets().list(org), "list secrets")
            self._index = [
                {"id": str(s.id).lower(), "key": s.key,
                 "project_ids": [str(p).lower() for p in (s.project_ids or [])]}
                for s in (data.data or [])
            ]
            self._index_at = now
            return self._index

    def get_many(self, ids: List[str]) -> Dict[str, dict]:
        """Fetch values for ids. Returns {id: {id, key, value, note}}."""
        if not ids:
            return {}
        with self._lock:
            if len(ids) == 1:
                data = self._call(lambda c, org: c.secrets().get(UUID(ids[0])), "get secret")
                items = [data]
            else:
                data = self._call(lambda c, org: c.secrets().get_by_ids([UUID(i) for i in ids]), "get secrets")
                items = data.data or []
        return {
            str(s.id): {"id": str(s.id), "name": s.key, "value": s.value, "note": s.note or ""}
            for s in items
        }


# ---------------------------------------------------------------------------
# App
# ---------------------------------------------------------------------------

_cfg = load_config()
AGENTS = load_agents(_cfg)
LIMITER = RateLimiter(
    per_key_per_min=_int(_cfg, "GATEWAY_RATE_PER_MIN", 60),
    fail_limit=_int(_cfg, "GATEWAY_AUTH_FAIL_LIMIT", 10),
    fail_window=_int(_cfg, "GATEWAY_AUTH_FAIL_WINDOW", 600),
    block_seconds=_int(_cfg, "GATEWAY_AUTH_BLOCK_SECONDS", 900),
)
GRANTS_FILE = _cfg.get("GATEWAY_GRANTS_FILE", grants.GRANTS_FILE_DEFAULT)
INDEX_TTL = _int(_cfg, "GATEWAY_INDEX_TTL", 60)
MASTER_KEY = tenants.parse_master_key(_cfg.get("GATEWAY_MASTER_KEY", ""))
REGISTRY = tenants.Registry(tenants.registry_path(GRANTS_FILE), GRANTS_FILE, _cfg)
# The default tenant's store and vault. Kept as module names: the admin panel
# and single-tenant installs use them as before.
VAULT = Vault(index_ttl=INDEX_TTL)
GRANTS = grants.GrantStore(GRANTS_FILE)
_RUNTIMES: Dict[str, Tuple[Vault, grants.GrantStore]] = {tenants.DEFAULT: (VAULT, GRANTS)}
_RUNTIMES_LOCK = threading.Lock()
TRUSTED_PROXIES = {
    p.strip() for p in _cfg.get("GATEWAY_TRUSTED_PROXIES", "127.0.0.1,::1").split(",") if p.strip()
}
MAX_BATCH = 50

_docs = _cfg.get("GATEWAY_ENABLE_DOCS", "").lower() in ("1", "true", "yes")
app = FastAPI(
    title="bw-gateway",
    docs_url="/docs" if _docs else None,
    redoc_url="/redoc" if _docs else None,
    openapi_url="/openapi.json" if _docs else None,
)
log.info("loaded %d agent key(s): %s", len(AGENTS), ", ".join(sorted(a.name for a in AGENTS.values())))


def runtime(tenant_id: str) -> Tuple[Vault, grants.GrantStore]:
    """The vault and grant store of one tenant. A tenant whose Bitwarden
    credentials changed gets logged out, so the next call uses the new ones."""
    t = REGISTRY.get(tenant_id)
    if t is None:
        raise KeyError(tenant_id)
    with _RUNTIMES_LOCK:
        rt = _RUNTIMES.get(tenant_id)
        if rt is None:
            rt = (Vault(index_ttl=INDEX_TTL, tenant_id=tenant_id), grants.GrantStore(t.grants_file))
            _RUNTIMES[tenant_id] = rt
        vault = rt[0]
        sig = t.credentials_signature()
        if vault.signature is not None and vault.signature != sig:
            with vault._lock:
                vault.reset()
            log.info("tenant %s: bitwarden credentials changed; logging in again", tenant_id)
        vault.signature = sig
        return rt


def vault_of(agent: Agent) -> Vault:
    return runtime(agent.tenant)[0]


def store_of(tenant_id: str) -> grants.GrantStore:
    return runtime(tenant_id)[1]


def find_key(digest: str) -> Optional[Agent]:
    """The agent a key digest belongs to, in any enabled tenant. Every
    candidate is compared in constant time; a later match wins, as before
    (a panel key overrides an env line with the same hash)."""
    agent = None
    for known, a in AGENTS.items():
        if hmac.compare_digest(known, digest):
            agent = a
    for tid, t in sorted(REGISTRY.tenants().items(), key=lambda kv: kv[0] != tenants.DEFAULT):
        if t.disabled:
            continue
        for known, name in grants.panel_keys(store_of(tid).data()).items():
            if hmac.compare_digest(known, digest):
                agent = Agent(name, [], tid)
    return agent


def client_ip(request: Request) -> str:
    """Real client IP. Proxy headers are trusted only when the request comes
    from the local cloudflared: Cf-Connecting-IP first (set by Cloudflare's
    edge), else the rightmost X-Forwarded-For entry."""
    peer = request.client.host if request.client else "unknown"
    if peer in TRUSTED_PROXIES:
        cf = request.headers.get("cf-connecting-ip", "").strip()
        if cf:
            return cf
        xff = request.headers.get("x-forwarded-for", "")
        if xff.strip():
            return xff.split(",")[-1].strip()
    return peer


def authenticate(request: Request) -> Agent:
    ip = client_ip(request)
    wait = LIMITER.blocked_for(ip)
    if wait:
        raise HTTPException(status_code=429, detail="too many failed attempts",
                            headers={"Retry-After": str(wait)})
    if any(q in request.query_params for q in ("key", "api_key", "token", "gateway_key")):
        # URLs end up in proxy and access logs; refuse rather than accept silently.
        LIMITER.record_failure(ip)
        raise HTTPException(status_code=400, detail="send the key in the Authorization: Bearer header, "
                                                    "never in the URL")
    raw = request.headers.get("x-gateway-key", "")
    auth = request.headers.get("authorization", "")
    if not raw and auth[:7].lower() == "bearer ":
        raw = auth[7:].strip()
    agent = None
    if raw:
        agent = find_key(hash_key(raw))
        if agent is not None:
            agent = with_grants(agent)
    if agent is None:
        LIMITER.record_failure(ip)
        log.info("auth failed ip=%s path=%s", ip, request.url.path)
        raise HTTPException(status_code=401, detail="unauthorized",
                            headers={"WWW-Authenticate": "Bearer"})
    if not LIMITER.allow_request(agent.qualified):
        raise HTTPException(status_code=429, detail="rate limit exceeded", headers={"Retry-After": "60"})
    request.state.agent = agent.name
    request.state.tenant = agent.tenant
    request.state.ip = ip
    return agent


def with_grants(agent: Agent) -> Optional[Agent]:
    """Add the uuids bound to this agent in the admin panel. None when the
    panel has disabled the agent (its key then fails like a wrong one)."""
    t = REGISTRY.get(agent.tenant)
    if t is None or t.disabled:
        return None
    entry = grants.agent_entry(store_of(agent.tenant).data(), agent.name)
    if not entry:
        return agent
    if entry.get("disabled"):
        return None
    extra = []
    for target, g in sorted(entry.get("grants", {}).items()):
        extra.append(("project:" if g.get("kind") == "project" else "id:") + target)
    return Agent(agent.name, agent.patterns + extra, agent.tenant)


def visible(agent: Agent) -> List[dict]:
    return [s for s in vault_of(agent).index() if agent.can_read(s["key"], s["id"], s["project_ids"])]


def resolve(agent: Agent, name: str) -> dict:
    """Find one readable secret by name (or by id). Secrets the agent may not
    read look exactly like missing ones."""
    mine = visible(agent)
    matches = [s for s in mine if s["key"] == name] or [s for s in mine if s["id"] == name.lower()]
    if not matches and agent.by_uuid and _UUID.match(name):
        matches = [s for s in vault_of(agent).index() if s["id"] == name.lower()]
    if not matches:
        raise HTTPException(status_code=404, detail="secret not found: %s" % name)
    if len(matches) > 1:
        raise HTTPException(status_code=409, detail="several secrets are named %s; request one by id: %s"
                            % (name, ", ".join(s["id"] for s in matches)))
    return matches[0]


def audit(request: Request, action: str, names: List[str]) -> None:
    log.info("audit tenant=%s agent=%s ip=%s action=%s secrets=%s", request.state.tenant, request.state.agent,
             request.state.ip, action, ",".join(names))


@app.exception_handler(HTTPException)
def _http_error(request: Request, exc: HTTPException):
    return JSONResponse({"error": exc.detail}, status_code=exc.status_code, headers=exc.headers)


@app.middleware("http")
async def _no_store(request: Request, call_next):
    response = await call_next(request)
    response.headers["Cache-Control"] = "no-store"
    return response


HELP = """# bw-gateway 使用说明

用途：用你的网关 key 读取 Bitwarden 机密。这把 key 能读哪些机密由管理员在面板里授权，你自己查清单、按任务需要读取。

每个请求都带请求头 `Authorization: Bearer <网关 key>`。key 只能放在请求头里，不要放进 URL（会被拒绝，400）。

## 推荐流程

1. 先列出这把 key 能读的机密（只有名字和 UUID，不含值，可以放心查看）：
   curl -fsS -H "Authorization: Bearer $BW_GATEWAY_KEY" {base}/v1/secrets
2. 按名字挑出任务需要的那几个，记下 UUID。用不到的不要读。
3. 用 UUID 取值，取值时遵守下面的「安全规则」，让值直接进入目标程序，不经过你的眼睛。

管理员绑定或解绑后清单立即变化。需要的机密不在清单里，就告诉用户缺哪个，不要猜 UUID。
（少数 key 是"按 UUID 读取"模式，清单为空，只能读用户在对话中给出的 UUID；/v1/whoami 的 allow 里有 by-uuid 就是这种。）

## 接口

- 列出能读的机密（JSON {{"secrets":[{{"name","id"}}]}}，不含值）：GET {base}/v1/secrets
- 确认 key 可用、查看这把 key 的名字和授权规则：GET {base}/v1/whoami
- 单个机密的值（text/plain，最适合放进环境变量）：GET {base}/v1/value/<机密UUID>
- 单个机密（JSON {{"id","name","value","note"}}）：GET {base}/v1/secrets/<机密UUID>
- 项目里你能读的全部机密（JSON {{"project","secrets":[{{"id","name","value","note"}}]}}）：GET {base}/v1/projects/<项目UUID>/secrets
- 多个机密（POST，JSON {{"secrets":{{"<UUID>":"<值>"}},"missing":[...]}}，最多 50 个）：
  {base}/v1/secrets/batch ，请求体 {{"names":["<UUID1>","<UUID2>"]}}

除 /v1/secrets 和 /v1/whoami 外，其余接口的响应里都有机密明文，只能按下面的方式使用，不要直接运行后看输出。

## 安全规则（必须遵守）

原则：机密明文只在运行的程序之间传递，不出现在你能看到或会被保存下来的任何地方。你的工具输出会进入对话记录，被看到就等于泄露。

正确做法：在同一条命令或脚本里取值，放进环境变量后直接运行目标程序，命令本身不产生含机密的输出：

  OPENAI_API_KEY="$(curl -fsS -H "Authorization: Bearer $BW_GATEWAY_KEY" {base}/v1/value/<UUID>)" python run.py

或先导出再用（同一个 shell 会话内）：

  export DB_PASSWORD="$(curl -fsS -H "Authorization: Bearer $BW_GATEWAY_KEY" {base}/v1/value/<UUID>)"
  psql ...    # 程序自己从环境变量读

需要从标准输入读密码的程序，用管道传入：

  curl -fsS -H "Authorization: Bearer $BW_GATEWAY_KEY" {base}/v1/value/<UUID> | docker login -u <用户> --password-stdin <仓库>

禁止：

- 不要单独运行取值的 curl 然后看结果；不要 echo、print、cat、printenv、env、set -x 等任何会把值打印出来的操作，也不要为了"确认取到了"而打印值（要确认就只看长度：echo ${{#DB_PASSWORD}}）。
- 不要把明文写进命令行参数（例如 --password=明文、mysql -p明文），参数会进 shell 历史，运行时 ps 也看得到。用 $变量 引用，或用管道 / 标准输入。
- 不要把明文或网关 key 写进文件、代码、提交、日志、笔记或记忆，也不要缓存到磁盘；需要时重新读取。确实要生成配置文件时，用 600 权限，用完删除，并告诉用户文件位置。
- 不要在回复里出现明文或网关 key，也不要复述其中一部分。
- 程序报错时，检查错误信息里有没有带出明文；有的话不要转述原文，只说明出错原因。
- 只读取任务需要的机密，不要为了"看看"而批量读取。

## 返回码

- 200 成功
- 401 key 错误或缺失。不要反复重试，连续失败会导致 IP 被封 15 分钟。
- 404 UUID 不存在或无权读取。核对 /v1/secrets 清单，不要猜测其他 UUID。
- 429 请求过于频繁（每把 key 每分钟 60 次）或 IP 被暂时封禁。按 Retry-After 等待。
- 502/503 网关或 Bitwarden 暂时不可用，稍后重试一次，仍失败就告诉用户。

网关会记录每次读取（哪把 key、什么时间、读了哪个机密，不记录值）。
"""


def base_url(request: Request) -> str:
    host = request.headers.get("host", "127.0.0.1:8080")
    peer = request.client.host if request.client else ""
    proto = request.headers.get("x-forwarded-proto", "") if peer in TRUSTED_PROXIES else ""
    if not proto:
        proto = "http" if host.startswith(("127.0.0.1", "localhost")) else "https"
    return "%s://%s" % (proto, host)


@app.get("/v1/help", response_class=PlainTextResponse)
@app.get("/v1/", response_class=PlainTextResponse, include_in_schema=False)
def help_text(request: Request):
    """Usage guide for agents. No auth, no secrets."""
    return PlainTextResponse(HELP.format(base=base_url(request)), media_type="text/markdown; charset=utf-8")


@app.get("/health")
def health():
    cur = load_config()
    return {
        "status": "ok",
        "token_configured": not _is_placeholder(cur.get("BWS_ACCESS_TOKEN", "")),
        "org_configured": not _is_placeholder(cur.get("BWS_ORGANIZATION_ID", "")),
        "logged_in": VAULT.logged_in,
        "agents": len(set(a.name for a in AGENTS.values()) | set(grants.panel_keys(GRANTS.data()).values())),
        "tenants": len(REGISTRY.tenants()),
    }


@app.get("/v1/whoami")
def whoami(request: Request):
    agent = authenticate(request)
    out = {"agent": agent.name, "allow": agent.patterns}
    if agent.tenant != tenants.DEFAULT:
        out["tenant"] = agent.tenant
    return out


@app.get("/v1/secrets")
def list_secrets(request: Request):
    """Names this key may read. Never includes values."""
    agent = authenticate(request)
    items = visible(agent)
    audit(request, "list", [])
    return {"secrets": [{"name": s["key"], "id": s["id"]} for s in sorted(items, key=lambda s: s["key"])]}


@app.post("/v1/secrets/batch")
def get_batch(request: Request, names: List[str] = Body(..., embed=True)):
    agent = authenticate(request)
    if len(names) > MAX_BATCH:
        raise HTTPException(status_code=400, detail="at most %d names per request" % MAX_BATCH)
    found, missing = {}, []
    for n in dict.fromkeys(names):
        try:
            found[n] = resolve(agent, n)["id"]
        except HTTPException as e:
            if e.status_code not in (404, 409):
                raise
            missing.append(n)
    values = vault_of(agent).get_many(list(dict.fromkeys(found.values())))
    audit(request, "batch", list(found))
    return {"secrets": {n: values[i]["value"] for n, i in found.items() if i in values}, "missing": missing}


@app.get("/v1/projects/{project_id}/secrets")
def get_project(project_id: str, request: Request):
    """Every secret in one Bitwarden project that this key may read, with values."""
    agent = authenticate(request)
    pid = project_id.lower()
    vault = vault_of(agent)
    pool = vault.index() if agent.by_uuid else visible(agent)
    items = [s for s in pool if pid in s["project_ids"]]
    if not items:
        raise HTTPException(status_code=404, detail="project not found: %s" % project_id)
    values = vault.get_many([s["id"] for s in items])
    audit(request, "project:" + pid, [s["key"] for s in items])
    return {"project": pid,
            "secrets": sorted((values[s["id"]] for s in items if s["id"] in values), key=lambda v: v["name"])}


@app.get("/v1/secrets/{name:path}")
def get_secret(name: str, request: Request):
    agent = authenticate(request)
    s = resolve(agent, name)
    secret = vault_of(agent).get_many([s["id"]])[s["id"]]
    audit(request, "get", [s["key"]])
    return secret


@app.get("/v1/value/{name:path}", response_class=PlainTextResponse)
def get_value(name: str, request: Request):
    """Bare value as text/plain, for `export X=$(curl ...)`."""
    agent = authenticate(request)
    s = resolve(agent, name)
    secret = vault_of(agent).get_many([s["id"]])[s["id"]]
    audit(request, "get", [s["key"]])
    return PlainTextResponse(secret["value"])


@app.get("/secrets/by-key/{key:path}")
def legacy_get_by_key(key: str, request: Request):
    """Old route, kept so existing callers keep working. Now scoped like /v1."""
    agent = authenticate(request)
    s = resolve(agent, key)
    secret = vault_of(agent).get_many([s["id"]])[s["id"]]
    audit(request, "get", [s["key"]])
    return {"secret": {"id": secret["id"], "key": secret["name"], "value": secret["value"], "note": secret["note"]}}
