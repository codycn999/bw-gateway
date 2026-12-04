#!/usr/bin/env python3
"""Manage tenants (independent Bitwarden secret stores) from the VM.

Usage (on the VM):
    python3 scripts/tenant.py master-key | sudo tee -a /etc/bw-gateway/env >/dev/null   # once
    sudo python3 scripts/tenant.py list
    sudo python3 scripts/tenant.py add <id> <google-email> [display name]
    sudo python3 scripts/tenant.py set-bitwarden <id> <organization-uuid>   # asks for the token
    sudo python3 scripts/tenant.py emails <id> <email>[,<email>...]
    sudo python3 scripts/tenant.py disable <id>   |   enable <id>

Reads GATEWAY_GRANTS_FILE and GATEWAY_MASTER_KEY from /etc/bw-gateway/env
(override with BW_GATEWAY_ENV=<path>). The gateway picks up every change on
its next request; no restart. The machine-account token is read without echo,
stored encrypted with the master key, and never printed.

The default tenant (your existing store) always exists and keeps its token in
the env file. Restart bw-gateway after adding GATEWAY_MASTER_KEY.
"""
import getpass
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import grants  # noqa: E402
import tenants  # noqa: E402


def read_env(path: str) -> dict:
    cfg = {}
    try:
        with open(path) as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#") and "=" in line:
                    k, v = line.split("=", 1)
                    cfg[k.strip()] = v.strip().strip('"').strip("'")
    except FileNotFoundError:
        pass
    for k, v in os.environ.items():
        if k.startswith(("BWS_", "GATEWAY_")) and v:
            cfg[k] = v
    return cfg


def keep_owner(path: str) -> None:
    """Running as root must not leave a file the service user cannot read."""
    try:
        st = os.stat(os.path.dirname(path) or ".")
        if os.geteuid() == 0:
            os.chown(path, st.st_uid, st.st_gid)
    except (OSError, AttributeError):
        pass


def main(argv) -> int:
    if not argv or argv[0] in ("-h", "--help"):
        print(__doc__)
        return 0
    cmd, args = argv[0], argv[1:]
    if cmd == "master-key":
        print("GATEWAY_MASTER_KEY=" + tenants.new_master_key())
        return 0
    cfg = read_env(os.environ.get("BW_GATEWAY_ENV", "/etc/bw-gateway/env"))
    gfile = cfg.get("GATEWAY_GRANTS_FILE", grants.GRANTS_FILE_DEFAULT)
    reg = tenants.Registry(tenants.registry_path(gfile), gfile, cfg)
    if cmd == "list":
        for t in reg.tenants().values():
            print("%-16s %-8s %-10s %s  (%s)" % (
                t.id, "disabled" if t.disabled else "active",
                "token:env" if t.token_from_env else ("token:set" if t.token_enc else "token:none"),
                ",".join(t.owner_emails) or "-", t.name))
        return 0
    try:
        if cmd == "add" and len(args) in (2, 3):
            reg.update(lambda d: tenants.create_tenant(d, args[0], args[2] if len(args) == 3 else "", [args[1]]))
        elif cmd == "emails" and len(args) == 2:
            reg.update(lambda d: tenants.set_emails(d, args[0], args[1].split(",")))
        elif cmd in ("disable", "enable") and len(args) == 1:
            reg.update(lambda d: tenants.set_disabled(d, args[0], cmd == "disable"))
        elif cmd == "set-bitwarden" and len(args) == 2:
            master = tenants.parse_master_key(cfg.get("GATEWAY_MASTER_KEY", ""))
            if master is None:
                sys.exit("GATEWAY_MASTER_KEY is not set; run: tenant.py master-key")
            token = getpass.getpass("machine account access token (not echoed): ")
            reg.update(lambda d: tenants.set_bitwarden(d, args[0], master, args[1], token))
        else:
            print(__doc__)
            return 2
    except tenants.TenantError as e:
        sys.exit(str(e))
    keep_owner(reg.path)
    print("ok")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
