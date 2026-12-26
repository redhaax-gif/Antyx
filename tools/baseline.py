"""Encrypted, user-selected comparison snapshots. Only IDs and outcomes enter the archive."""
import base64
import json
import os
import re
import sys

from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

HEADER = b"Antyx-v1\0"


def validate(data):
    items = json.loads(data)
    if not isinstance(items, dict) or not 1 <= len(items) <= 256:
        raise ValueError
    for name, result in items.items():
        if not re.fullmatch(r"[a-z0-9_.]{1,96}", name) or result not in ("pass", "fail", "unknown", "na"):
            raise ValueError
    return json.dumps(items, separators=(",", ":"), sort_keys=True).encode()


def transform(mode, password, data):
    if not 12 <= len(password) <= 1024 or len(data) > 65536:
        raise ValueError
    offset = len(HEADER) + 16
    if mode == "save":
        salt = os.urandom(16)
        data = validate(data)
    elif mode == "open" and data.startswith(HEADER) and len(data) > offset:
        salt = data[len(HEADER):offset]
    else:
        raise ValueError
    key = Scrypt(salt=salt, length=32, n=2**15, r=8, p=2).derive(password)
    cipher = Fernet(base64.urlsafe_b64encode(key))
    if mode == "save":
        return HEADER + salt + cipher.encrypt(data)
    return validate(cipher.decrypt(data[offset:]))


if __name__ == "__main__":
    try:
        # Anonymous pipe. No password in arguments, environment or temporary files.
        secret = sys.stdin.buffer.readline(1026)
        if not secret.endswith(b"\n"):
            raise ValueError
        sys.stdout.buffer.write(transform(sys.argv[1], secret[:-1], sys.stdin.buffer.read(65537)))
    except Exception:
        sys.exit(1)
