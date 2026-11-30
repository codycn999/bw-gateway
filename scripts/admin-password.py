#!/usr/bin/env python3
"""Set the admin panel password.

Usage (on the VM, as yourself):
    python3 /opt/bw-gateway/scripts/admin-password.py | sudo tee -a /etc/bw-gateway/env >/dev/null
    sudo systemctl restart bw-gateway-admin

Asks for the password twice (nothing is echoed) and prints one line,
GATEWAY_ADMIN_PASSWORD_HASH=scrypt:..., holding only a salted scrypt hash.
If the file already has that line, delete the old one first.
"""
import getpass
import hashlib
import secrets
import sys

N, R, P = 2 ** 15, 8, 1


def make_hash(password: str) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(password.encode(), salt=salt, n=N, r=R, p=P, maxmem=64 * 1024 * 1024, dklen=32)
    return "scrypt:%d:%d:%d:%s:%s" % (N, R, P, salt.hex(), dk.hex())


def main():
    pw = getpass.getpass("admin password (12+ chars): ")
    if len(pw) < 12:
        sys.exit("too short: use at least 12 characters")
    if getpass.getpass("again: ") != pw:
        sys.exit("passwords differ")
    print("GATEWAY_ADMIN_PASSWORD_HASH=" + make_hash(pw))


if __name__ == "__main__":
    main()
