#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""tiffin-totp: TOTP codes from a Dabao (docs/totp.md).

    tiffin-totp add NAME SECRET [--digits 6] [--period 30] [--algo sha1|sha256|sha512] [--issuer X]
    tiffin-totp add NAME --uri 'otpauth://totp/...'
    tiffin-totp code [NAME...]
    tiffin-totp list
    tiffin-totp remove NAME

SECRET is the base32 key a service shows when you set up two-factor login. The device seals it
under its TOTP app's identity; this tool keeps only the sealed blob ($TIFFIN_HOME/totp.json), which
is useless without that app on that device. The current time comes from this computer, because
the Dabao has no battery-backed clock.

The TOTP app is pinned by identity on first use. If two apps claim io.github.0xakuti.tiffin.totp, set
TIFFIN_TOTP_TARGET=io.github.0xakuti.tiffin.totp@<identity prefix> once (see `tiffin list`).
"""
import base64
import json
import os
import struct
import sys
import time
import urllib.parse

import tiffinlib

APP_ID = "io.github.0xakuti.tiffin.totp"
OP_INFO, OP_ENROLL, OP_CODE = 1, 2, 3
STATUS = {0: "ok", 3: "the key service refused (no identity or key)", 4: "bad input",
          5: "this blob is not for this device's TOTP app (or was changed)"}
ALGOS = {"sha1": 1, "sha256": 2, "sha512": 3}
HOME = os.environ.get("TIFFIN_HOME", os.path.join(os.path.expanduser("~"), ".local", "share", "tiffin"))
STORE = os.path.join(HOME, "totp.json")


def die(msg):
    sys.exit(f"tiffin-totp: {msg}")


def load():
    try:
        with open(STORE) as fh:
            return json.load(fh)
    except FileNotFoundError:
        return {"app": None, "accounts": {}}


def save(st):
    os.makedirs(HOME, exist_ok=True)
    tmp = STORE + ".tmp"
    with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as fh:
        json.dump(st, fh, indent=1)
    os.replace(tmp, STORE)


def b32decode(s):
    s = s.strip().replace(" ", "").replace("-", "").upper()
    try:
        return base64.b32decode(s + "=" * (-len(s) % 8))
    except ValueError:
        die("the secret is not valid base32")


def parse_uri(uri):
    u = urllib.parse.urlparse(uri)
    if u.scheme != "otpauth" or u.netloc != "totp":
        die("only otpauth://totp/ URIs are supported")
    q = dict(urllib.parse.parse_qsl(u.query))
    label = urllib.parse.unquote(u.path.lstrip("/"))
    return {"secret": b32decode(q.get("secret", "")), "digits": int(q.get("digits", 6)),
            "period": int(q.get("period", 30)), "algo": q.get("algorithm", "sha1").lower(),
            "issuer": q.get("issuer") or (label.split(":")[0] if ":" in label else "")}


class App:
    def __init__(self, st):
        self.t = tiffinlib.Transport()
        self.st = st

    def call(self, target, payload):
        r = self.t.request(target, payload)
        if not r:
            die("empty reply from the device")
        if r[0] != 0:
            die(STATUS.get(r[0], f"status {r[0]}"))
        return r[1:]

    def target(self):
        """The pinned target, pinning on first use."""
        if self.st.get("app"):
            return self.st["app"]
        first = os.environ.get("TIFFIN_TOTP_TARGET", APP_ID)
        ident = self.call(first, bytes([OP_INFO]))
        if len(ident) != 32:
            die("bad info reply")
        self.st["app"] = f"{APP_ID}@{ident.hex()}"
        print(f"tiffin-totp: pinned {APP_ID} identity {ident[:8].hex()}", file=sys.stderr)
        return self.st["app"]

    def enroll(self, algo, digits, period, secret):
        rec = bytes([algo, digits]) + struct.pack("<H", period) + secret
        return self.call(self.target(), bytes([OP_ENROLL]) + rec)

    def code(self, blob, when=None):
        t = int(time.time() if when is None else when)
        r = self.call(self.target(), bytes([OP_CODE]) + struct.pack("<Q", t) + blob)
        if len(r) != 7:
            die("bad code reply")
        code, digits, left = struct.unpack("<IBH", r)
        return f"{code:0{digits}d}", left


def cmd_add(args):
    if not args:
        die("usage: tiffin-totp add NAME SECRET|--uri URI [--digits N] [--period S] [--algo A] [--issuer X]")
    name, rest = args[0], args[1:]
    opts = {"digits": 6, "period": 30, "algo": "sha1", "issuer": ""}
    secret = None
    while rest:
        a = rest.pop(0)
        if a == "--uri":
            opts.update(parse_uri(rest.pop(0)))
            secret = opts.pop("secret")
        elif a in ("--digits", "--period", "--algo", "--issuer"):
            v = rest.pop(0)
            opts[a[2:]] = int(v) if a in ("--digits", "--period") else v.lower() if a == "--algo" else v
        elif secret is None:
            secret = b32decode(a)
        else:
            die(f"unexpected {a}")
    if secret is None:
        die("no secret")
    if opts["algo"] not in ALGOS or not 6 <= opts["digits"] <= 8 or not 1 <= opts["period"] <= 65535:
        die("unsupported parameters")
    if not 1 <= len(secret) <= 64:
        die("secret must be 1-64 bytes")
    st = load()
    if name in st["accounts"]:
        die(f"{name} exists; remove it first")
    app = App(st)
    blob = app.enroll(ALGOS[opts["algo"]], opts["digits"], opts["period"], secret)
    st["accounts"][name] = {"blob": blob.hex(), "issuer": opts["issuer"], "digits": opts["digits"],
                            "period": opts["period"], "algo": opts["algo"]}
    save(st)
    print(f"added {name}: sealed on the device ({len(blob)} bytes); the secret is not stored here")


def cmd_code(args):
    st = load()
    names = args or sorted(st["accounts"])
    if not names:
        die("no accounts (tiffin-totp add)")
    app = App(st)
    for n in names:
        acct = st["accounts"].get(n) or die(f"no account {n}")
        code, left = app.code(bytes.fromhex(acct["blob"]))
        print(f"{n:24} {code}  ({left:2d}s)")
    save(st)


def cmd_list(args):
    st = load()
    print(f"app: {st.get('app') or 'not pinned yet'}")
    for n, a in sorted(st["accounts"].items()):
        print(f"{n:24} {a['issuer'] or '-':16} {a['algo']} {a['digits']} digits / {a['period']}s")


def cmd_remove(args):
    st = load()
    if len(args) != 1 or args[0] not in st["accounts"]:
        die("usage: tiffin-totp remove NAME (an existing account)")
    del st["accounts"][args[0]]
    save(st)
    print(f"removed {args[0]}")


def main():
    cmds = {"add": cmd_add, "code": cmd_code, "list": cmd_list, "remove": cmd_remove}
    if len(sys.argv) < 2 or sys.argv[1] not in cmds:
        sys.exit(__doc__)
    try:
        cmds[sys.argv[1]](sys.argv[2:])
    except (RuntimeError, OSError) as e:
        die(str(e))


if __name__ == "__main__":
    main()
