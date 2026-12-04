"""Tenant registry: several independent Bitwarden secret stores behind one gateway.

A tenant is one Bitwarden organization + machine-account token, the Google
account(s) allowed to manage it in the admin panel, and its own grants file
(gateway keys, uuid bindings, panel settings, audit log). Tenants never see
each other's keys, bindings or secrets.

Registry file: tenants.json next to GATEWAY_GRANTS_FILE (owner-only, 0600).

    {
      "version": 1,
      "tenants": {
        "<id>": {
          "name": "...",
          "owner_emails": ["someone@gmail.com"],
          "bws": {"source": "env"}                      # default tenant: token from /etc/bw-gateway/env
               | {"org_id": "<uuid>", "server_url": "https://vault.bitwarden.com",
                  "token_enc": "v1:<base64url(nonce + AES-GCM ciphertext)>"},
          "disabled": false,
          "created": "<iso time>"
        }
      },
      "log": [{"at", "action", "tenant", "detail"}]
    }

Without tenants.json the gateway runs exactly as a single-tenant install: one
tenant, "default", built from the env file (BWS_* and
GATEWAY_ADMIN_ALLOWED_EMAILS) and the existing grants file. Nothing is moved or
rewritten: the default tenant keeps using GATEWAY_GRANTS_FILE as is, and other
tenants get <dir of that file>/tenants/<id>/grants.json.

Stored machine-account tokens are encrypted with GATEWAY_MASTER_KEY (32 random
bytes, base64url; create one with scripts/master-key.py). The master key lives
in the env file, never next to the data, so a copy of /var/lib/bw-gateway alone
does not reveal any token. The tenant id is bound in as associated data, so a
ciphertext moved to another tenant does not decrypt. This is isolation between
tenants inside the app: whoever is root on the VM can read the master key.
"""
import base64
import copy
import json
import logging
import os
import re
import secrets
import tempfile
import threading
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

import grants

log = logging.getLogger("bw-gateway")

DEFAULT = "default"
TENANT_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,31}$")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
UUID_RE = grants.UUID_RE
DEFAULT_SERVER = "https://vault.bitwarden.com"
LOG_KEEP = 1000


class TenantError(ValueError):
    """A request the registry refuses; the message is shown to the admin."""


# ---------------------------------------------------------------------------
# Token encryption
# ---------------------------------------------------------------------------


def _b64d(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def _b64e(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


def new_master_key() -> str:
    return _b64e(secrets.token_bytes(32))


def parse_master_key(value: str) -> Optional[bytes]:
    """32-byte key from its base64url text; None when unset or malformed."""
    value = (value or "").strip()
    if not value:
        return None
    try:
        key = _b64d(value)
    except Exception:
        key = b""
    if len(key) != 32:
        log.error("GATEWAY_MASTER_KEY must be 32 bytes, base64url encoded; stored tokens stay locked")
        return None
    return key


def _aad(tenant_id: str) -> bytes:
    return ("bw-gateway:tenant:" + tenant_id).encode()


def encrypt_token(master: bytes, tenant_id: str, token: str) -> str:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    nonce = secrets.token_bytes(12)
    return "v1:" + _b64e(nonce + AESGCM(master).encrypt(nonce, token.encode(), _aad(tenant_id)))


def decrypt_token(master: bytes, tenant_id: str, blob: str) -> str:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    if not blob.startswith("v1:"):
        raise ValueError("unknown token format")
    raw = _b64d(blob[3:])
    return AESGCM(master).decrypt(raw[:12], raw[12:], _aad(tenant_id)).decode()


# ---------------------------------------------------------------------------
# Tenants
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Tenant:
    id: str
    name: str
    owner_emails: Tuple[str, ...] = ()
    org_id: str = ""
    server_url: str = DEFAULT_SERVER
    token_enc: str = ""
    token_from_env: bool = False
    disabled: bool = False
    grants_file: str = ""

    @property
    def configured(self) -> bool:
        return self.token_from_env or bool(self.token_enc and self.org_id)

    def credentials_signature(self) -> tuple:
        """Changes whenever the Bitwarden login would change."""
        return (self.org_id, self.server_url, self.token_enc, self.token_from_env)


def grants_path(grants_file: str, tenant_id: str) -> str:
    """The default tenant keeps the existing grants file; others get their own folder."""
    if tenant_id == DEFAULT:
        return grants_file
    return os.path.join(os.path.dirname(grants_file) or ".", "tenants", tenant_id, "grants.json")


def registry_path(grants_file: str) -> str:
    return os.path.join(os.path.dirname(grants_file) or ".", "tenants.json")


def _emails(values) -> Tuple[str, ...]:
    out = []
    for e in values or []:
        e = str(e).strip().lower()
        if e and e not in out:
            out.append(e)
    return tuple(out)


def default_from_env(cfg: Dict[str, str], grants_file: str) -> Tenant:
    """The single tenant of an install that has no tenants.json yet."""
    return Tenant(
        id=DEFAULT, name="默认",
        owner_emails=_emails(cfg.get("GATEWAY_ADMIN_ALLOWED_EMAILS", "").split(",")),
        org_id=cfg.get("BWS_ORGANIZATION_ID", ""),
        server_url=cfg.get("BWS_SERVER_URL", DEFAULT_SERVER).rstrip("/"),
        token_from_env=True, grants_file=grants_file)


def empty() -> dict:
    return {"version": 1, "tenants": {}, "log": []}


class Registry:
    """tenants.json, re-read whenever it changes (same pattern as GrantStore).

    tenants() returns {id: Tenant}. With no file, the one default tenant from the
    env file. The default tenant is always present: if a file leaves it out, it
    is added from the env file, so the existing install can never be locked out
    by a registry edit.
    """

    def __init__(self, path: str, grants_file: str, cfg: Dict[str, str]):
        self.path = path
        self.grants_file = grants_file
        self.cfg = cfg
        self._lock = threading.Lock()
        self._sig = object()
        self._tenants: Dict[str, Tenant] = {}

    def data(self) -> dict:
        return _read_registry(self.path)

    def tenants(self) -> Dict[str, Tenant]:
        with self._lock:
            sig = _signature(self.path)
            if sig != self._sig:
                self._tenants = self._build(_read_registry(self.path) if sig else empty())
                self._sig = sig
            return self._tenants

    def get(self, tenant_id: str) -> Optional[Tenant]:
        return self.tenants().get(tenant_id)

    def for_email(self, email: str) -> Optional[Tenant]:
        email = (email or "").strip().lower()
        if not email:
            return None
        for t in self.tenants().values():
            if email in t.owner_emails:
                return t
        return None

    def _build(self, d: dict) -> Dict[str, Tenant]:
        out: Dict[str, Tenant] = {}
        env_default = default_from_env(self.cfg, self.grants_file)
        for tid, e in sorted(d.get("tenants", {}).items()):
            if not TENANT_RE.match(tid) or not isinstance(e, dict):
                log.error("tenants: ignoring malformed tenant entry %r", tid[:40])
                continue
            bws = e.get("bws") or {}
            from_env = tid == DEFAULT and bws.get("source") == "env"
            out[tid] = Tenant(
                id=tid, name=str(e.get("name") or tid),
                owner_emails=_emails(e.get("owner_emails")),
                org_id=env_default.org_id if from_env else str(bws.get("org_id", "")),
                server_url=(env_default.server_url if from_env
                            else str(bws.get("server_url") or DEFAULT_SERVER).rstrip("/")),
                token_enc="" if from_env else str(bws.get("token_enc", "")),
                token_from_env=from_env,
                disabled=bool(e.get("disabled")),
                grants_file=grants_path(self.grants_file, tid))
        if DEFAULT not in out:
            out[DEFAULT] = env_default
        return out

    # -- write side (admin panel) -------------------------------------------

    def update(self, fn):
        """Run fn(data) on a copy of the file and save it atomically (0600).
        The first write records the current default tenant explicitly."""
        with self._lock:
            d = _read_registry(self.path) if _signature(self.path) else empty()
            d = copy.deepcopy(d)
            if DEFAULT not in d.setdefault("tenants", {}):
                env_default = default_from_env(self.cfg, self.grants_file)
                d["tenants"][DEFAULT] = {"name": env_default.name, "owner_emails": list(env_default.owner_emails),
                                         "bws": {"source": "env"}, "disabled": False,
                                         "created": grants.now_iso()}
            result = fn(d)
            d["log"] = d.get("log", [])[-LOG_KEEP:]
            _write_json(self.path, d)
            self._sig = object()
            return result


def _signature(path: str):
    try:
        st = os.stat(path)
    except FileNotFoundError:
        return None
    return (st.st_mtime_ns, st.st_size, st.st_ino)


def _read_registry(path: str) -> dict:
    try:
        with open(path) as f:
            d = json.load(f)
        if not isinstance(d, dict) or not isinstance(d.get("tenants"), dict):
            raise ValueError("bad layout")
        d.setdefault("log", [])
        return d
    except FileNotFoundError:
        return empty()
    except Exception as e:
        # Fail closed for every tenant but the default one, which still comes
        # from the env file.
        log.error("tenants file %s unreadable (%s); only the default tenant is served", path, e)
        return empty()


def _write_json(path: str, d: dict) -> None:
    folder = os.path.dirname(path) or "."
    os.makedirs(folder, mode=0o700, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".tenants-", dir=folder)
    try:
        with os.fdopen(fd, "w") as f:
            json.dump(d, f, ensure_ascii=False, indent=2, sort_keys=True)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


# ---------------------------------------------------------------------------
# Registry operations (used by the admin panel's tenant page in the next step).
# Each takes the data dict to change.
# ---------------------------------------------------------------------------


def _log(d: dict, action: str, tenant: str, detail: str = "") -> None:
    d.setdefault("log", []).append({"at": grants.now_iso(), "action": action, "tenant": tenant,
                                    "detail": detail})


def _entry(d: dict, tid: str) -> dict:
    e = d.get("tenants", {}).get(tid)
    if e is None:
        raise TenantError("没有这个租户：%s" % tid)
    return e


def _owner_of(d: dict, email: str) -> Optional[str]:
    for tid, e in d.get("tenants", {}).items():
        if email in _emails(e.get("owner_emails")):
            return tid
    return None


def check_emails(d: dict, tid: str, emails: List[str]) -> List[str]:
    out = list(_emails(emails))
    for e in out:
        if not EMAIL_RE.match(e):
            raise TenantError("邮箱格式不对：%s" % e)
        owner = _owner_of(d, e)
        if owner and owner != tid:
            raise TenantError("%s 已绑定租户 %s；一个 Google 账号只能属于一个租户" % (e, owner))
    return out


def create_tenant(d: dict, tid: str, name: str, emails: List[str]) -> None:
    if not TENANT_RE.match(tid):
        raise TenantError("租户 ID 只能用小写字母、数字和 -，最长 32 个字符")
    if tid in d.setdefault("tenants", {}):
        raise TenantError("租户 %s 已存在" % tid)
    d["tenants"][tid] = {"name": name.strip() or tid, "owner_emails": check_emails(d, tid, emails),
                         "bws": {}, "disabled": False, "created": grants.now_iso()}
    _log(d, "create", tid, ",".join(d["tenants"][tid]["owner_emails"]))


def set_emails(d: dict, tid: str, emails: List[str]) -> None:
    e = _entry(d, tid)
    e["owner_emails"] = check_emails(d, tid, emails)
    _log(d, "emails", tid, ",".join(e["owner_emails"]))


def set_disabled(d: dict, tid: str, disabled: bool) -> None:
    if tid == DEFAULT and disabled:
        raise TenantError("默认租户不能停用")
    _entry(d, tid)["disabled"] = bool(disabled)
    _log(d, "disable" if disabled else "enable", tid)


def set_bitwarden(d: dict, tid: str, master: Optional[bytes], org_id: str, token: str,
                  server_url: str = DEFAULT_SERVER) -> None:
    """Store a tenant's organization id and machine-account token (encrypted)."""
    if master is None:
        raise TenantError("服务器未配置 GATEWAY_MASTER_KEY，无法保存 token")
    org_id = org_id.strip().lower()
    if not UUID_RE.match(org_id):
        raise TenantError("组织 ID 应为 UUID")
    token = token.strip()
    if not token:
        raise TenantError("token 不能为空")
    server_url = (server_url or DEFAULT_SERVER).strip().rstrip("/")
    if not server_url.startswith("https://"):
        raise TenantError("Bitwarden 服务器地址必须是 https://")
    e = _entry(d, tid)
    e["bws"] = {"org_id": org_id, "server_url": server_url, "token_enc": encrypt_token(master, tid, token)}
    _log(d, "bitwarden", tid, org_id)  # never the token
