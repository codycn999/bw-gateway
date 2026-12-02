"""Grant store: which secret / project uuids each agent key may read.

Kept in one JSON file (GATEWAY_GRANTS_FILE, default
/var/lib/bw-gateway/grants.json) that the admin panel writes and the gateway
re-reads whenever it changes, so grants and revocations apply at once,
without a restart.

    {
      "version": 1,
      "agents": {
        "<name>": {
          "hash": "<sha256 of the key>",  # only for keys created in the panel
          "key": "<recoverable panel key>",  # absent on older hash-only entries
          "disabled": false,
          "note": "...",
          "created": "<iso time>",
          "grants": {"<uuid>": {"kind": "secret"|"project", "label": "...",
                                "note": "...", "created": "<iso time>"}}
        }
      },
      "settings": {"access_skip_password": true|false,
                   "accent_color": "#b4ed72"},                  # admin panel options
      "log": [{"at", "action", "agent", "target", "detail"}]   # newest last
    }

An entry without "hash" belongs to a key from /etc/bw-gateway/env: the panel
can add grants to it and disable it, but the key itself stays in that file.
New panel keys are retained for copying by an authenticated administrator.
The file is owner-only (0600) and never holds Bitwarden secret values.
"""
import copy
import hashlib
import json
import logging
import os
import re
import tempfile
import threading
import time
from typing import Dict, List, Optional

log = logging.getLogger("bw-gateway")

GRANTS_FILE_DEFAULT = "/var/lib/bw-gateway/grants.json"
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,39}$")
UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
LOG_KEEP = 1000


def now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def empty() -> dict:
    return {"version": 1, "agents": {}, "log": []}


class GrantError(ValueError):
    """A request the store refuses; the message is shown to the admin."""


class GrantStore:
    """Read side (gateway): data() returns the current contents, re-reading the
    file only when its mtime or size changed. Write side (admin panel):
    update(fn) applies fn to a copy and replaces the file atomically."""

    def __init__(self, path: str):
        self.path = path
        self._lock = threading.Lock()
        self._sig = None
        self._data = empty()

    def _signature(self):
        try:
            st = os.stat(self.path)
        except FileNotFoundError:
            return None
        return (st.st_mtime_ns, st.st_size, st.st_ino)

    def data(self) -> dict:
        with self._lock:
            sig = self._signature()
            if sig != self._sig:
                self._data = self._read() if sig else empty()
                self._sig = sig
            return self._data

    def _read(self) -> dict:
        try:
            with open(self.path) as f:
                d = json.load(f)
            if not isinstance(d, dict) or not isinstance(d.get("agents"), dict):
                raise ValueError("bad layout")
            d.setdefault("log", [])
            return d
        except Exception as e:
            # Fail closed: grants from a broken file are not trusted. Keys from
            # the env file keep working with their own patterns.
            log.error("grants file %s unreadable (%s); ignoring panel grants until fixed", self.path, e)
            return empty()

    def update(self, fn, *, actor: str = "admin") -> object:
        """Run fn(data) on a private copy and save it. fn may raise GrantError."""
        with self._lock:
            sig = self._signature()
            cur = self._read() if sig else empty()
            d = copy.deepcopy(cur)
            result = fn(d)
            d["log"] = d.get("log", [])[-LOG_KEEP:]
            self._write(d)
            self._data, self._sig = d, self._signature()
            return result

    def _write(self, d: dict) -> None:
        folder = os.path.dirname(self.path) or "."
        os.makedirs(folder, mode=0o700, exist_ok=True)
        fd, tmp = tempfile.mkstemp(prefix=".grants-", dir=folder)
        try:
            with os.fdopen(fd, "w") as f:
                json.dump(d, f, ensure_ascii=False, indent=2, sort_keys=True)
                f.flush()
                os.fsync(f.fileno())
            os.chmod(tmp, 0o600)
            os.replace(tmp, self.path)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise


# ---------------------------------------------------------------------------
# Operations used by the admin panel. Each takes the data dict to change.
# ---------------------------------------------------------------------------


def _log(d: dict, action: str, agent: str, target: str = "", detail: str = "") -> None:
    d.setdefault("log", []).append({"at": now_iso(), "action": action, "agent": agent,
                                    "target": target, "detail": detail})
    log.info("admin action=%s agent=%s target=%s %s", action, agent, target, detail)


def _entry(d: dict, name: str, create: bool = False) -> dict:
    agents = d.setdefault("agents", {})
    if name not in agents:
        if not create:
            raise GrantError("没有这个网关 key：%s" % name)
        agents[name] = {"disabled": False, "note": "", "created": now_iso(), "grants": {}}
    agents[name].setdefault("grants", {})
    return agents[name]


def check_name(name: str) -> str:
    name = (name or "").strip().lower()
    if not NAME_RE.match(name):
        raise GrantError("名字只能用小写字母、数字、_ 和 -，以字母或数字开头，最长 40 个字符")
    return name


def check_uuid(value: str) -> str:
    value = (value or "").strip().lower()
    if not UUID_RE.match(value):
        raise GrantError("不是合法的 UUID：%s" % value[:60])
    return value


def _save_key(e: dict, digest: str, key: str) -> None:
    if not HEX64_RE.fullmatch(digest):
        raise GrantError("bad digest")
    if key and hashlib.sha256(key.encode()).hexdigest() != digest:
        raise GrantError("key 与哈希不匹配")
    e["hash"] = digest
    e.pop("key", None)
    if key:
        e["key"] = key


def create_agent(d: dict, name: str, digest: str, note: str, env_names, key: str = "") -> None:
    if name in env_names:
        raise GrantError("配置文件里已有同名 key：%s" % name)
    if name in d.get("agents", {}):
        raise GrantError("已有同名网关 key：%s" % name)
    if not HEX64_RE.match(digest):
        raise GrantError("bad digest")
    for other, a in d.get("agents", {}).items():
        if a.get("hash") == digest:
            raise GrantError("key 重复")
    e = _entry(d, name, create=True)
    _save_key(e, digest, key)
    e["note"] = note
    _log(d, "create", name, detail=note)


def rotate_key(d: dict, name: str, digest: str, key: str = "") -> None:
    e = _entry(d, name)
    if not e.get("hash"):
        raise GrantError("这把 key 在配置文件里，只能在 VM 上更换")
    _save_key(e, digest, key)
    e["rotated"] = now_iso()
    _log(d, "rotate", name)


def rename_agent(d: dict, name: str, new_name: str, env_names) -> str:
    """Move a panel key and its complete grant record under a new name."""
    new_name = check_name(new_name)
    if name in env_names:
        raise GrantError("这把 key 在配置文件里，只能在 VM 上修改名称")
    e = _entry(d, name)
    if not e.get("hash"):
        raise GrantError("这把 key 在配置文件里，只能在 VM 上修改名称")
    if new_name == name:
        return new_name
    if new_name in env_names:
        raise GrantError("配置文件里已有同名 key：%s" % new_name)
    if new_name in d["agents"]:
        raise GrantError("已有同名网关 key：%s" % new_name)
    d["agents"][new_name] = d["agents"].pop(name)
    _log(d, "rename", new_name, name, "从 %s 改名为 %s" % (name, new_name))
    return new_name


def set_disabled(d: dict, name: str, disabled: bool, env_names) -> None:
    if name not in d.get("agents", {}) and name not in env_names:
        raise GrantError("没有这个网关 key：%s" % name)
    e = _entry(d, name, create=True)
    e["disabled"] = bool(disabled)
    _log(d, "disable" if disabled else "enable", name)


def set_note(d: dict, name: str, note: str, env_names) -> None:
    if name not in d.get("agents", {}) and name not in env_names:
        raise GrantError("没有这个网关 key：%s" % name)
    _entry(d, name, create=True)["note"] = note
    _log(d, "note", name, detail=note)


def delete_agent(d: dict, name: str) -> None:
    e = _entry(d, name)
    n = len(e.get("grants", {}))
    del d["agents"][name]
    _log(d, "delete", name, detail="同时删除 %d 条授权" % n)


def grant(d: dict, name: str, target: str, kind: str, label: str, note: str, env_names) -> None:
    if name not in d.get("agents", {}) and name not in env_names:
        raise GrantError("没有这个网关 key：%s" % name)
    if kind not in ("secret", "project"):
        raise GrantError("bad kind")
    e = _entry(d, name, create=True)
    if target in e["grants"]:
        raise GrantError("%s 已经绑定给 %s" % (label or target, name))
    e["grants"][target] = {"kind": kind, "label": label, "note": note, "created": now_iso()}
    _log(d, "grant", name, target, "%s %s" % (kind, label))


def revoke(d: dict, name: str, target: str) -> None:
    e = _entry(d, name)
    g = e["grants"].pop(target, None)
    if g is None:
        raise GrantError("%s 没有绑定 %s" % (name, target))
    _log(d, "revoke", name, target, "%s %s" % (g.get("kind", ""), g.get("label", "")))


def set_secret_group(d: dict, name: str, prefix: str, members: List[dict], bind: bool, env_names) -> int:
    """Batch current UUID bindings; the caller resolves members from the vault index.

    Call inside one GrantStore.update so the complete group changes atomically.
    Existing bindings (including their notes/timestamps) are preserved on bind;
    unbind only removes direct secret bindings, never project grants.
    """
    if name not in d.get("agents", {}) and name not in env_names:
        raise GrantError("没有这个网关 key：%s" % name)
    targets = {check_uuid(sec["id"]): sec["key"] for sec in members}
    if not targets:
        raise GrantError("这个分组没有可操作的机密，请刷新页面")
    e = _entry(d, name, create=True)
    if bind and e.get("disabled"):
        raise GrantError("这把 key 已停用，请先重新启用")
    changed = 0
    for target, label in targets.items():
        if bind:
            if target in e["grants"]:
                continue
            grant(d, name, target, "secret", label, "", env_names)
        else:
            if e["grants"].get(target, {}).get("kind") != "secret":
                continue
            revoke(d, name, target)
        changed += 1
    if changed:
        _log(d, "grant_group" if bind else "revoke_group", name, prefix or "（未分组）",
             "%s %d 个机密（当前 UUID）" % ("绑定" if bind else "解绑", changed))
    return changed


def move(d: dict, src: str, dst: str, target: str, env_names) -> None:
    """Rebind: take the grant away from src and give it to dst, in one save."""
    if src == dst:
        raise GrantError("源和目标是同一个网关 key")
    if dst not in d.get("agents", {}) and dst not in env_names:
        raise GrantError("没有这个网关 key：%s" % dst)
    s = _entry(d, src)
    g = s["grants"].get(target)
    if g is None:
        raise GrantError("%s 没有绑定 %s" % (src, target))
    t = _entry(d, dst, create=True)
    if target in t["grants"]:
        raise GrantError("%s 已经绑定了 %s" % (dst, target))
    del s["grants"][target]
    t["grants"][target] = dict(g, created=now_iso(), moved_from=src)
    _log(d, "move", dst, target, "从 %s 转移过来 (%s)" % (src, g.get("label", "")))


def set_setting(d: dict, key: str, value) -> None:
    d.setdefault("settings", {})[key] = value
    _log(d, "setting", "", key, str(value))


def agent_entry(d: dict, name: str) -> Optional[dict]:
    return d.get("agents", {}).get(name)


def panel_keys(d: dict) -> Dict[str, str]:
    """{sha256: name} for keys created in the panel."""
    out = {}
    for name, e in d.get("agents", {}).items():
        h = (e.get("hash") or "").lower()
        if HEX64_RE.match(h):
            out[h] = name
    return out
