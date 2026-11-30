#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""tiffin-totp: TOTP codes from a Dabao (docs/totp.md). Now `tiffin totp`, which this forwards to.

    tiffin-totp add NAME SECRET [--digits 6] [--period 30] [--algo sha1|sha256|sha512]
    tiffin-totp add NAME --uri 'otpauth://totp/...'
    tiffin-totp code [NAME...]          touch PB1 when asked
    tiffin-totp list
    tiffin-totp remove NAME             touch PB1 when asked
    tiffin-totp import                  accounts from tiffin-totp 1.0 ($TIFFIN_HOME/totp.json)

The commands come with the TOTP app (`tiffin install totp`, or `tiffin sync` on a computer where
the app is already on the device): `tiffin totp help`. This program adds two things to them:
`--uri` (an otpauth:// link instead of the secret) and `import` (accounts kept by tiffin-totp 1.0).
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
OP_INFO, OP_ADD, OP_IMPORT, OP_LIST, OP_REMOVE, OP_CODES = 1, 4, 5, 6, 7, 8
ST_TIME = 10
STATUS = {3: "the key service refused (no identity or key)",
          4: "the device refused the request (is the TOTP app 1.1 or newer? `tiffin install totp`)",
          5: "this blob is not for this device's TOTP app (or was changed)",
          6: "an account with this name exists; remove it first",
          7: "no such account (tiffin-totp list)",
          8: "the device has no room for more accounts",
          9: "nobody touched the device",
          11: "the device's storage failed"}
ALGOS = {"sha1": 1, "sha256": 2, "sha512": 3}
ALGO_NAMES = {v: k for k, v in ALGOS.items()}
MAX_NAME = 32
TOUCH_TIMEOUT = 30.0  # the device waits 20 s for a touch
HOME = os.environ.get("TIFFIN_HOME", os.path.join(os.path.expanduser("~"), ".local", "share", "tiffin"))
STORE = os.path.join(HOME, "totp.json")


def die(msg):
    sys.exit(f"tiffin-totp: {msg}")


def load():
    try:
        with open(STORE) as fh:
            return json.load(fh)
    except FileNotFoundError:
        return {"app": None}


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
    return {"secret": b32decode(q.get("secret", "")), "digits": int(q.get("digits", 6)),
            "period": int(q.get("period", 30)), "algo": q.get("algorithm", "sha1").lower()}


def name_bytes(name):
    b = name.encode()
    if not 1 <= len(b) <= MAX_NAME:
        die(f"a name is 1-{MAX_NAME} bytes")
    return bytes([len(b)]) + b


def entries(data, tail):
    """Splits a list or codes reply: (name, tail bytes) per entry."""
    out = []
    while data:
        n = data[0]
        if len(data) < 1 + n + tail:
            die("bad reply from the device")
        out.append((data[1:1 + n].decode("utf-8", "replace"), data[1 + n:1 + n + tail]))
        data = data[1 + n + tail:]
    return out


class App:
    def __init__(self, st):
        self.t = tiffinlib.Transport()
        self.st = st

    def call(self, target, payload, touch=False):
        if touch:
            print("touch PB1 on the Dabao (or press PROG) ...", file=sys.stderr, flush=True)
        try:
            r = self.t.request(target, payload, TOUCH_TIMEOUT if touch else tiffinlib.TIMEOUT)
        except (RuntimeError, OSError) as e:
            if not touch or isinstance(e, tiffinlib.RouterError) or self.t.kind == "board":
                raise
            # a PROG press disconnects USB until it is released, and the reply is lost; the
            # device answers the repeat at once (one press, one repeat)
            r = self.retry(target, payload)
        if not r:
            die("empty reply from the device")
        if r[0] == ST_TIME and len(r) == 9:
            off = struct.unpack("<q", r[1:])[0]
            die(f"this computer's clock is {abs(off)} s {'ahead of' if off > 0 else 'behind'} the time the "
                "device was given first since it started; fix the clock, or replug the Dabao if it was the earlier time "
                "that was wrong")
        if r[0] != 0:
            die(STATUS.get(r[0], f"status {r[0]}"))
        return r[1:]

    def retry(self, target, payload):
        auto = os.environ.get("TIFFIN_TRANSPORT") in (None, "", "auto")
        end = time.monotonic() + 10
        while True:
            time.sleep(0.5)
            try:
                if auto:
                    self.t = tiffinlib.Transport()
                return self.t.request(target, payload, TOUCH_TIMEOUT)
            except tiffinlib.RouterError:
                raise
            except (RuntimeError, OSError):
                if time.monotonic() > end:
                    raise

    def target(self):
        """The pinned target, pinning on first use."""
        if self.st.get("app"):
            return self.st["app"]
        first = os.environ.get("TIFFIN_TOTP_TARGET", APP_ID)
        ident = self.call(first, bytes([OP_INFO]))
        if len(ident) != 32:
            die("bad info reply")
        self.st["app"] = f"{APP_ID}@{ident.hex()}"
        save(self.st)
        print(f"tiffin-totp: pinned {APP_ID} identity {ident[:8].hex()}", file=sys.stderr)
        return self.st["app"]

    def import_blob(self, name, blob):
        self.call(self.target(), bytes([OP_IMPORT]) + name_bytes(name) + blob)

    def list(self):
        """[(name, algo, digits, period)]"""
        r = self.call(self.target(), bytes([OP_LIST]))
        return [(n, ALGO_NAMES.get(t[0], "?"), t[1], struct.unpack("<H", t[2:])[0]) for n, t in entries(r, 4)]


def hint_import(st):
    if st.get("accounts"):
        print(f"tiffin-totp: {len(st['accounts'])} account(s) from tiffin-totp 1.0 are not on the device yet: "
              "run `tiffin-totp import`", file=sys.stderr)


def translate_add(args):
    """`add NAME --uri URI ...` as `add NAME SECRET --digits --period --algo`."""
    out, rest = [], list(args)
    while rest:
        a = rest.pop(0)
        if a == "--uri":
            if not rest:
                die("--uri needs an otpauth:// link")
            u = parse_uri(rest.pop(0))
            out += [base64.b32encode(u["secret"]).decode().rstrip("="), "--digits", str(u["digits"]),
                    "--period", str(u["period"]), "--algo", u["algo"]]
        elif a == "--issuer":
            rest.pop(0)  # tiffin-totp 1.0 kept it; the name says enough
        else:
            out.append(a)
    # the name first, then the secret: `add NAME --uri URI` puts the options after the name
    return out


def forward(argv):
    from tiffin_cli import cli
    _, rec = cli.app_by_command("totp")
    if rec is None:
        die("this computer isn't set up for the TOTP app yet: run `tiffin sync` "
            "(or `tiffin install totp` if it isn't on the device)")
    hint_import(load())
    cli.main(["totp"] + argv)


def cmd_import(args):
    st = load()
    old = st.get("accounts") or {}
    if not old:
        die(f"nothing to import: {STORE} has no tiffin-totp 1.0 accounts")
    app = App(st)
    on_device = {n for n, *_ in app.list()}
    for name in sorted(old):
        if name in on_device:
            print(f"{name}: already on the device")
        else:
            app.import_blob(name, bytes.fromhex(old[name]["blob"]))
            print(f"{name}: imported")
        # the blob opens only in this app on this device: keep it aside, in case
        st.setdefault("imported", {})[name] = old.pop(name)
        save(st)
    print("done: the accounts are on the device; the 1.0 blobs stay in totp.json under \"imported\"")


def main():
    if len(sys.argv) < 2 or sys.argv[1] not in ("add", "code", "list", "remove", "import"):
        sys.exit(__doc__)
    try:
        if sys.argv[1] == "import":
            return cmd_import(sys.argv[2:])
        args = sys.argv[2:]
        forward([sys.argv[1]] + (translate_add(args) if sys.argv[1] == "add" else args))
    except (RuntimeError, OSError) as e:
        die(str(e))


if __name__ == "__main__":
    main()
