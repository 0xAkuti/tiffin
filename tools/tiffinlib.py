# SPDX-License-Identifier: Apache-2.0
"""Host library for Tiffin: USB router frames (docs/usb-router.md) and app manifests
(docs/app-identity.md). Used by `tools/tiffin` and `tools/age-plugin-tiffin`.

Standard library only, except manifest signature checking, which needs the `cryptography`
package (Debian: python3-cryptography); without it `verify_manifest` reports that it could
not check.
"""
import fcntl
import hashlib
import os
import select
import struct
import threading
import subprocess
import time
import zlib

TIMEOUT = 15.0
FRAME_REQUEST, FRAME_OK, FRAME_ERR = 1, 2, 3
ROUTER = "-"


class RouterError(RuntimeError):
    """The router answered `err <reason>`."""

    def __init__(self, reason):
        hint = {"noapp": " (no such app with usb-frames in the image)",
                "ambiguous": " (two apps claim this id; pin one with app@<identity prefix>)",
                "app": " (the app ended before it answered: `tiffin list` says why)"}.get(reason, "")
        super().__init__(f"USB router: {reason}{hint}")
        self.reason = reason


# --- frames ---

def frame_encode(kind, seq, target, payload):
    t = target.encode("ascii")
    body = b"BF" + bytes([1, kind]) + struct.pack("<IBBH", seq, len(t), 0, len(payload)) + t + payload
    return body + struct.pack("<I", zlib.crc32(body))


def frame_find(buf, seq):
    """(reply frame for seq or None, bytes consumed). Skips noise, stale and corrupt frames."""
    i = 0
    while True:
        i = buf.find(b"BF", i)
        if i < 0 or len(buf) - i < 12:
            return None, max(0, len(buf) - 1) if i < 0 else i
        tlen, plen = buf[i + 8], struct.unpack_from("<H", buf, i + 10)[0]
        n = 12 + tlen + plen + 4
        if len(buf) - i < n:
            return None, i
        f = buf[i:i + n]
        ok = zlib.crc32(f[:-4]) == struct.unpack_from("<I", f, n - 4)[0]
        if ok and f[2] == 1 and f[3] in (FRAME_OK, FRAME_ERR) and struct.unpack_from("<I", f, 4)[0] == seq:
            return f, i + n
        i += n if ok else 2


VENDOR_ID, PRODUCT_ID = 0x1D50, 0x6197  # Xous on a Dabao (bootloader: 0x6196)
USAGE_PAGE = 0xFF42  # the Tiffin frames interface (vendor-defined HID)
DESCRIPTOR_PREFIX = bytes.fromhex("0642ff0901")  # Usage Page 0xFF42, Usage 1
# Xous in wallet mode (docs/eth.md): Ledger's ids, and the frames interface (0) has a
# Ledger's descriptor and carries Ledger's framing too. Told from a real Ledger by the product name.
LEDGER_COMPAT_IDS = (0x2C97, 0x5011)
LEDGER_COMPAT_USAGE_PAGE = 0xFFA0
LEDGER_COMPAT_PREFIX = bytes.fromhex("06a0ff0901")
LEDGER_COMPAT_PRODUCT = "Tiffin Dabao"
# With a smart card reader (and no Ledger channel): ids pcsc-lite's CCID driver lists (pid.codes, the
# USB armory Mk II's token), told from that device by the product name.
READER_IDS = (0x1209, 0x2702)
READER_PRODUCT = "Dabao"
# every (vendor, product, product name) Xous on a Dabao may have; None: any name
DABAO_IDS = ((VENDOR_ID, PRODUCT_ID, None), (*READER_IDS, READER_PRODUCT), (*LEDGER_COMPAT_IDS, LEDGER_COMPAT_PRODUCT))
SYSFS_HIDRAW = "/sys/class/hidraw"


class NoDevice(RuntimeError):
    pass


def find_devices(sysfs=SYSFS_HIDRAW):
    """Transport specs of the Dabao boards running Tiffin plugged into this computer. Linux: hidraw nodes whose
    report descriptor is the Tiffin frames interface; elsewhere: hidapi (`pip install hidapi`)."""
    if os.path.isdir(sysfs):
        found = []
        for n in sorted(os.listdir(sysfs)):
            try:
                with open(os.path.join(sysfs, n, "device", "report_descriptor"), "rb") as fh:
                    head = fh.read(len(DESCRIPTOR_PREFIX))
                if head == DESCRIPTOR_PREFIX or (head == LEDGER_COMPAT_PREFIX and _ledger_compat_hidraw(sysfs, n)):
                    found.append(f"hid:/dev/{n}")
            except OSError:
                pass
        return found
    try:
        import hid
    except ImportError:
        raise NoDevice("finding the device on this system needs hidapi: pip install hidapi")
    found = ["usb:" + d["path"].hex() for ids in ((VENDOR_ID, PRODUCT_ID), READER_IDS) for d in hid.enumerate(*ids)
             if (ids != READER_IDS or d.get("product_string") == READER_PRODUCT)
             and (d.get("usage_page") == USAGE_PAGE or (not d.get("usage_page") and d.get("interface_number") == 0))]
    return found + ["usb:" + d["path"].hex() for d in hid.enumerate(*LEDGER_COMPAT_IDS)
                    if LEDGER_COMPAT_PRODUCT in (d.get("product_string") or "")
                    and (d.get("usage_page") == LEDGER_COMPAT_USAGE_PAGE
                         or (not d.get("usage_page") and d.get("interface_number") == 0))]


def _ledger_compat_hidraw(sysfs, n):
    """The hidraw node is a Dabao's wallet mode frames interface, not a real Ledger's."""
    try:
        with open(os.path.join(sysfs, n, "device", "uevent")) as fh:
            ev = fh.read()
    except OSError:
        return False
    return f"HID_ID=0003:{LEDGER_COMPAT_IDS[0]:08X}:{LEDGER_COMPAT_IDS[1]:08X}" in ev and LEDGER_COMPAT_PRODUCT in ev


class _HidrawConn:
    """Linux hidraw node: 64-byte reports, written with report number 0."""

    def __init__(self, path):
        self.path = path
        try:
            self.fd = os.open(path, os.O_RDWR | os.O_NONBLOCK)
        except PermissionError:
            raise NoDevice(f"no permission to open {path}; `tiffin doctor` shows how to allow it")
        except FileNotFoundError:
            raise NoDevice(f"{path} is gone (device unplugged?)")
        try:
            # one host program at a time on the frames interface
            fcntl.flock(self.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            os.close(self.fd)
            raise RuntimeError(f"{path} is in use by another program")

    def write(self, report):
        os.write(self.fd, b"\0" + report)

    def read(self, timeout):
        if not select.select([self.fd], [], [], timeout)[0]:
            return b""
        try:
            return os.read(self.fd, 4096)
        except BlockingIOError:
            return b""

    def close(self):
        os.close(self.fd)


class _HidapiConn:
    def __init__(self, path):
        import hid
        self.dev = hid.device()
        try:
            self.dev.open_path(path)
        except OSError as e:
            raise NoDevice(f"can't open the Dabao ({e})")

    def write(self, report):
        self.dev.write(b"\0" + report)

    def read(self, timeout):
        return bytes(self.dev.read(64, int(timeout * 1000)))

    def close(self):
        self.dev.close()


class Transport:
    """How to reach the device's USB router. `TIFFIN_TRANSPORT` (or `spec`):

        (unset)              find the Dabao plugged into this computer
        hid:/dev/hidrawN     a Linux hidraw node
        usb:<hex path>       a hidapi device path (as `tiffin doctor` lists it)
        board:/path/board    the board bridge client (remote development)
    """

    def __init__(self, spec=None):
        spec = spec or os.environ.get("TIFFIN_TRANSPORT") or "auto"
        kind, _, arg = spec.partition(":")
        if kind not in ("auto", "hid", "usb", "board") or (kind != "auto" and not arg):
            raise RuntimeError(f"TIFFIN_TRANSPORT must be hid:/dev/hidrawN, usb:PATH or board:/path, not {spec!r}")
        self.kind, self.arg = kind, arg
        self._lock = threading.RLock()

    def resolve(self):
        """Finds the device if the transport is `auto`; returns the spec in use."""
        if self.kind == "auto":
            found = find_devices()
            if not found:
                raise NoDevice("no Dabao running Tiffin found: plug it in and let it boot (`tiffin doctor` helps)")
            if len(found) > 1:
                raise NoDevice(f"several Dabao boards ({', '.join(found)}): choose one with TIFFIN_TRANSPORT")
            self.kind, _, self.arg = found[0].partition(":")
        return f"{self.kind}:{self.arg}"

    def _open(self):
        if self.kind == "hid":
            return _HidrawConn(self.arg)
        return _HidapiConn(bytes.fromhex(self.arg))

    def request(self, target, payload, timeout=TIMEOUT):
        """Sends one frame to `target`; returns the reply payload or raises RouterError. `timeout`
        (s) is how long to wait for the answer over USB (longer for a request that waits for a
        touch); the bridge has its own limit."""
        return self.request_many([(target, payload)], timeout)[0]

    def request_many(self, items, timeout=TIMEOUT):
        """Sends (target, payload) requests in order; returns their reply payloads. Over USB the
        device stays open for all of them; through the bridge this is one `frames` call."""
        # one exchange at a time: a reader would drop another thread's reply (the TUI's refresh
        # and a background Nostr signer share a transport)
        with self._lock:
            return self._request_many(items, timeout)

    def _request_many(self, items, timeout):
        self.resolve()
        seqs = [struct.unpack("<I", os.urandom(4))[0] for _ in items]
        reqs = [frame_encode(FRAME_REQUEST, q, t, p) for q, (t, p) in zip(seqs, items)]
        if self.kind == "board":
            frames = self._board_many(reqs, seqs)
        else:
            conn = self._open()
            try:
                frames = [self._exchange(conn, r, q, timeout) for r, q in zip(reqs, seqs)]
            finally:
                conn.close()
        replies = []
        for f in frames:
            data = f[12 + f[8]:-4]
            if f[3] == FRAME_ERR:
                raise RouterError(data.decode("ascii", "replace"))
            replies.append(data)
        return replies

    @staticmethod
    def _exchange(conn, req, seq, timeout=TIMEOUT):
        """One frame in 64-byte reports (byte 0 = valid bytes, 1-63); waits for its reply."""
        while conn.read(0):
            pass  # drop stale input
        for i in range(0, len(req), 63):
            c = req[i:i + 63]
            conn.write(bytes([len(c)]) + c + bytes(63 - len(c)))
        raw, stream, end = b"", b"", time.monotonic() + timeout
        while time.monotonic() < end:
            raw += conn.read(0.2)
            while len(raw) >= 64:
                r, raw = raw[:64], raw[64:]
                if 1 <= r[0] <= 63:
                    stream += r[1:1 + r[0]]
            f, used = frame_find(stream, seq)
            if f is not None:
                return f
            stream = stream[used:]
        raise RuntimeError("no answer from the device")

    def _board_many(self, reqs, seqs):
        if len(reqs) == 1:
            out = self._gate("frame", reqs[0])
        else:
            out = self._gate("frames", b"".join(reqs))
        lines = [bytes.fromhex(l[6:].strip()) for l in out.split("\n") if l.startswith("FRAME ")]
        if len(lines) != len(reqs):
            raise RuntimeError(f"bridge: {len(lines)} of {len(reqs)} replies ({out.strip().splitlines()[-1:]})")
        frames = []
        for q, f in zip(seqs, lines):
            f = frame_find(f, q)[0]
            if f is None:
                raise RuntimeError("corrupt reply from the device")
            frames.append(f)
        return frames

    def _gate(self, verb, data):
        """One gate call; retried while ssh itself fails (exit 255: the gate never saw it)."""
        for attempt in range(4):
            try:
                p = subprocess.run([self.arg, verb], input=data, capture_output=True, timeout=TIMEOUT + 180)
            except subprocess.TimeoutExpired:
                p = None
            if p is not None and p.returncode != 255:
                break
            if attempt == 3:
                raise RuntimeError("the bridge is unreachable (ssh failed four times)")
            time.sleep(15 * (attempt + 1))
        out = p.stdout.decode("ascii", "replace")
        if p.returncode != 0:
            raise RuntimeError(f"board {verb} failed: {(out + p.stderr.decode('ascii', 'replace')).strip()[-200:]}")
        return out


def device_apps(transport, stopped=None, info=None):
    """The router's app table: list of dicts (pid, status, app_id, version, permissions,
    identity and dev key hex prefixes, runtime: loaded by the app manager, ram: bytes held,
    ram_limit: bytes or None, ram_peak: the most it held, bytes or None, touch_left: seconds left in
    its touch window, or None if none is open). Apps that ended by themselves go into `stopped` if given (dicts:
    app_id, version, why, ram, code, identity, restart_in: seconds or None). `info`, if given, gets
    "room": the RAM a new app could be given now (bytes), "firmware": (version, build), "bench":
    whether it is a bench build (the serial console's touches approve anything), and "bootwait":
    whether boot1 waits at every start. "usb": the USB interfaces apps declared that the device
    has now ("interfaces": dicts interface, what, identity, index, aid), those it gave nothing
    ("off": dicts identity, index, why: conflict or no-room), and "reconnect": whether the stored
    apps now declare a different device. Each app gets "usb", what it has (`USB_TITLE` keys)."""
    text = transport.request(ROUTER, b"apps").decode("ascii", "replace")
    apps = []
    usb, usb_seen = {"interfaces": [], "off": [], "reconnect": False}, False
    for line in text.splitlines():
        f = line.split(" ")
        if f[:2] == ["-", "firmware"] and len(f) in (4, 5):
            if info is not None:
                info["firmware"] = (f[2], f[3])
                info["bench"] = f[4:] == ["bench"]
            continue
        if f[:2] == ["-", "usb"] and len(f) == 3 and f[2] in ("0", "1"):
            usb["reconnect"], usb_seen = f[2] == "1", True
            continue
        if f[:2] == ["-", "usbif"] and len(f) in (6, 7) and f[2].isdigit() and f[5].isdigit():
            usb["interfaces"].append({"interface": int(f[2]), "what": f[3], "identity": f[4], "index": int(f[5]),
                                      "aid": f[6].upper() if len(f) == 7 else None})
            usb_seen = True
            continue
        if f[:2] == ["-", "usboff"] and len(f) == 5 and f[3].isdigit():
            usb["off"].append({"identity": f[2], "index": int(f[3]), "why": f[4]})
            continue
        if f[:2] == ["-", "bootwait"] and len(f) == 3:
            if info is not None:
                info["bootwait"] = f[2] == "1"
            continue
        if f[:2] == ["-", "room"] and len(f) == 3:
            if info is not None:
                info["room"] = int(f[2])
            continue
        if f[:2] == ["-", "stopped"] and len(f) == 9:
            if stopped is not None:
                stopped.append({"app_id": f[2], "version": int(f[3]), "why": f[4], "ram": int(f[5]),
                                "code": int(f[6]), "identity": f[7],
                                "restart_in": int(f[8][8:]) if f[8].startswith("restart:") else None})
            continue
        # optional `name:value` fields after the 7 or 8 fixed ones
        extra = {}
        while len(f) > 7 and ":" in f[-1]:
            k, _, v = f.pop().partition(":")
            extra[k] = v
        ram = "ram:" + extra["ram"] if "ram" in extra else None
        if len(f) in (7, 8):
            a = {"pid": int(f[0]), "status": f[1], "app_id": None if f[2] == "-" else f[2],
                 "version": int(f[3]), "permissions": int(f[4], 16),
                 "identity": f[5], "dev_key": f[6],
                 "runtime": len(f) == 8 and f[7] == "runtime", "ram": None, "ram_limit": None, "ram_peak": None,
                 "touch_left": int(extra["touch"]) if extra.get("touch", "").isdigit() else None}
            if ram:
                r = ram.split(":")
                a["ram"], a["ram_limit"] = int(r[1]), None if r[2] == "-" else int(r[2])
                a["ram_peak"] = int(r[3]) if len(r) > 3 and int(r[3]) else None
            apps.append(a)
    for a in apps:
        a["usb"] = [i["what"] for i in usb["interfaces"] if i["identity"] == a["identity"]]
    if info is not None and usb_seen:
        info["usb"] = usb
    return apps


WHY = {"exited": "exited", "crashed": "crashed", "out-of-ram": "ran out of RAM", "ended": "ended"}


# --- manifests (libs/tiffin-manifest) ---

# format 4, the only one: the fields, the signature, eight wallet path slots of 28 bytes
# (libs/tiffin-manifest `wallet`), then the app's USB declarations (`usb`, 512 bytes)
MANIFEST_FIELDS = 240
WALLET_SLOTS, WALLET_SLOT, WALLET_DEPTH = 8, 28, 6
USB_AREA, USB_MAX = 512, 4
MANIFEST_LEN = MANIFEST_FIELDS + WALLET_SLOTS * WALLET_SLOT + USB_AREA
MANIFEST_FORMAT = 4
CURVES = {1: "secp256k1", 2: "ed25519", 3: "nist256p1"}
PERMS = [("keys", 1), ("usb-frames", 2), ("user-presence", 4), ("storage", 16), ("usb", 64),
         ("host-console", 1 << 8), ("reset", 1 << 9), ("keystore-admin", 1 << 10), ("io", 1 << 11)]
# what each permission lets an app do, for people deciding whether to install it (the web app's
# manifest.ts has the same words): a short title and a line under it. `usb` is shown as the
# interfaces it declares (`USB_TITLE`).
PERM_TITLE = {
    "keys": "Own keys", "usb-frames": "Computer access", "user-presence": "Touch approval",
    "storage": "Storage", "usb": "USB devices",
    "host-console": "Console", "reset": "Restart", "keystore-admin": "All keys", "io": "Pins",
}
PERM_HELP = {
    "keys": "Keys from your recovery phrase that only this app can use",
    "usb-frames": "Programs on this computer can send it requests",
    "user-presence": "Can ask you to touch the Dabao to approve something",
    "storage": "Keeps data on the Dabao, sealed so only it can read it",
    "usb": "Shows up on your computer as its own USB devices",
    "host-console": "Uses the Dabao's console (built-in apps only)",
    "reset": "Can restart the Dabao (built-in apps only)",
    "keystore-admin": "Raw access to the Dabao's keys (built-in apps only)",
    "io": "Uses the Dabao's pins and BIO cores (built-in apps only)",
}
# worth a second look: they reach every key (wallet paths are marked too)
SENSITIVE_PERMS = {"keystore-admin"}


# the USB interfaces an app declares (libs/tiffin-manifest `usb`): HID classes by their byte,
# then the smart card reader's applets and the Ledger channel
USB_CLASSES = {1: "security-key", 2: "vendor-hid", 3: "media-keys", 4: "mouse", 5: "keyboard"}
USB_TITLE = {"security-key": "Security key", "vendor-hid": "Vendor HID", "media-keys": "Media keys", "mouse": "Mouse",
             "keyboard": "Keyboard", "smart-card": "Smart card", "ledger": "Ledger"}
USB_HELP = {
    "security-key": "Signs you in to websites with passkeys",
    "vendor-hid": "Programs made for it can talk to it",
    "media-keys": "Can press volume and media keys on your computer",
    "mouse": "Can move the pointer and click on your computer",
    "keyboard": "Can type on your computer",
    "smart-card": "Programs that use smart cards can reach it",
    "ledger": "The whole Dabao appears as a Ledger to your computer after you plug it back in",
}
# they act on the computer as you would
SENSITIVE_USB = {"keyboard", "mouse", "media-keys"}


def parse_usb(area):
    """The USB declarations: dicts what (`USB_TITLE` keys), aid (hex, smart cards) and descriptor
    (bytes, HID). The class byte is the developer's tool's reading of the report descriptor; the
    signature covers it and the Dabao checks it again."""
    bad = ValueError("unsupported manifest (its USB declarations)")
    n = area[0]
    if n > USB_MAX or any(area[1:4]):
        raise bad
    out, at = [], 4
    for _ in range(n):
        if at + 4 > len(area):
            raise bad
        kind, cls, size = area[at], area[at + 1], struct.unpack_from("<H", area, at + 2)[0]
        body = area[at + 4:at + 4 + size]
        if len(body) != size:
            raise bad
        if kind == 1 and cls in USB_CLASSES and size:
            out.append({"what": USB_CLASSES[cls], "descriptor": bytes(body)})
        elif kind == 2 and cls == 0 and 5 <= size <= 16:
            out.append({"what": "smart-card", "aid": body.hex().upper()})
        elif kind == 3 and cls == 0 and size == 0:
            out.append({"what": "ledger"})
        else:
            raise bad
        at += 4 + size
    if any(area[at:]):
        raise bad
    return out


def usb_line(e):
    """`Title: what it means` for a USB declaration (`!` before one that acts as you would)."""
    line = USB_HELP[e["what"]] + (f" as applet {e['aid']}" if e.get("aid") else "")
    return ("! " if e["what"] in SENSITIVE_USB else "") + f"{USB_TITLE[e['what']]}: {line}"


def perm_line(name):
    """`Title: what it means` for a permission (`!` before a sensitive one)."""
    return ("! " if name in SENSITIVE_PERMS else "") + f"{PERM_TITLE.get(name, name)}: {PERM_HELP.get(name, 'unknown')}"


# Names for wallet paths: purposes and coins per curve. The same file is cargo-tiffin's
# `wallet-paths.json` and the web app's.
_WALLET_NAMES = None


def wallet_names():
    global _WALLET_NAMES
    if _WALLET_NAMES is None:
        import json
        with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "tiffin_cli", "wallet-paths.json")) as f:
            _WALLET_NAMES = json.load(f)
    return _WALLET_NAMES


def wallet_path_str(w):
    """`m/84'/0'`, `ed25519:m/44'/501'` for a wallet path {curve, path}."""
    curve = "" if w["curve"] == "secp256k1" else w["curve"] + ":"
    return curve + "m/" + "/".join(f"{i}'" for i in w["path"])


def wallet_help(w):
    """(title, line) for a wallet path, as cargo-tiffin `wallet_help`."""
    names, ix = wallet_names(), w["path"]
    p = next((p for p in names["purposes"] if p["purpose"] == ix[0]), None)
    if p is None:
        return f"Keys at {wallet_path_str(w)}", "Uses keys of your recovery phrase at a path Tiffin doesn't know"
    if not p.get("coins"):
        return p["title"], p["line"]
    c = next((c for c in names["coins"] if c["curve"] == w["curve"] and c["coin"] == ix[1]), None)
    if c is not None:
        name, noun = c["name"], c.get("noun") or p.get("noun") or "accounts"
        note = f", {c['note']}" if c.get("note") else ""
    else:
        name, noun = f"Coin {ix[1]}", "keys"
        note = ", a coin Tiffin doesn't know" + ("" if w["curve"] == "secp256k1" else f" ({w['curve']})")
    kind = f" ({p['kind']})" if p.get("kind") else ""
    if len(ix) == 2:
        return f"{name} {noun}", f"Uses the {name} {noun}{kind} of your recovery phrase{note}"
    return f"{name} account {ix[2]}", f"Uses {name} account {ix[2]}{kind} of your recovery phrase{note}"


def wallet_line(w):
    """`! Title: what it means (path)`: every wallet path reaches money or an identity."""
    title, line = wallet_help(w)
    return f"! {title}: {line} ({wallet_path_str(w)})"


def access_lines(perms, wallets, usb=()):
    """What an app can do, a line each: its permissions, its USB devices, then its wallet paths."""
    return ([perm_line(n) for n in perm_names(perms) if n != "usb"] + [usb_line(e) for e in usb]
            + [wallet_line(w) for w in wallets])


SYSTEM_PERMS = 0xFF00


def perm_names(bits):
    names = [n for n, b in PERMS if bits & b]
    unknown = bits & ~sum(b for _, b in PERMS)
    return names + ([f"unknown:{unknown:#x}"] if unknown else [])


def parse_wallets(area):
    """The wallet paths, checked as libs/tiffin-manifest does."""
    out = []
    for k in range(WALLET_SLOTS):
        slot = area[k * WALLET_SLOT:(k + 1) * WALLET_SLOT]
        if not any(slot):
            if any(area[(k + 1) * WALLET_SLOT:]):
                raise ValueError("unsupported manifest (an unused wallet path before a used one)")
            break
        curve, depth, r0, r1 = slot[:4]
        ix = list(struct.unpack_from(f"<{WALLET_DEPTH}I", slot, 4))
        ok = (curve in CURVES and r0 == r1 == 0 and 2 <= depth <= WALLET_DEPTH
              and all(i < 1 << 31 for i in ix) and not any(ix[depth:]))
        if not ok:
            raise ValueError("unsupported manifest (a wallet path)")
        out.append({"curve": CURVES[curve], "path": ix[:depth]})
    if any(a["curve"] == b["curve"] and (a["path"][:len(b["path"])] == b["path"] or b["path"][:len(a["path"])] == a["path"])
           for i, a in enumerate(out) for b in out[i + 1:]):
        raise ValueError("unsupported manifest (its wallet paths overlap)")
    return out


def parse_manifest(m):
    fmt = struct.unpack_from("<I", m, 0)[0] if len(m) >= 4 else None
    if fmt != MANIFEST_FORMAT:
        raise ValueError("unsupported manifest (made for an older Tiffin: rebuild the app)" if fmt in (1, 2, 3)
                         else "unsupported manifest")
    if len(m) != MANIFEST_LEN:
        raise ValueError(f"manifest is {len(m)} bytes, not {MANIFEST_LEN}")
    fmt, version, word, id_len = struct.unpack_from("<4I", m, 0)
    # permissions in the low 16 bits, the app's RAM beyond its code and data in 4 KiB pages above
    # (docs/ram.md); the wallet paths after the signature
    perms, ram = word & 0xFFFF, (word >> 16) * 4096
    if not 1 <= id_len <= 64 or not ram or perms & ~sum(b for _, b in PERMS):
        raise ValueError("unsupported manifest")
    app_id = m[16:16 + id_len].decode("ascii")
    d = {"format": fmt, "version": version, "permissions": perms, "ram": ram, "app_id": app_id,
         "dev_pubkey": m[80:112], "code_hash": m[112:176], "signature": m[176:240],
         "wallets": parse_wallets(m[MANIFEST_FIELDS:MANIFEST_FIELDS + WALLET_SLOTS * WALLET_SLOT]),
         "usb": parse_usb(m[MANIFEST_FIELDS + WALLET_SLOTS * WALLET_SLOT:])}
    if bool(perms & dict(PERMS)["usb"]) != bool(d["usb"]):
        raise ValueError("unsupported manifest (its usb permission)")
    d["message"] = (b"tiffin.app.v1\0" + struct.pack("<4I", fmt, version, word, id_len) + m[16:16 + id_len]
                    + d["dev_pubkey"] + d["code_hash"] + m[MANIFEST_FIELDS:])
    d["identity"] = hashlib.sha512(b"tiffin.id.v1\0" + d["dev_pubkey"] + struct.pack("<I", id_len)
                                   + m[16:16 + id_len]).digest()[:32]
    return d


def verify_manifest(d):
    """True / False, or None if the `cryptography` package is missing."""
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError:
        return None
    try:
        Ed25519PublicKey.from_public_bytes(d["dev_pubkey"]).verify(d["signature"], d["message"])
        return True
    except InvalidSignature:
        return False


# --- app manager (docs/hot-install.md) ---

MGR_BEGIN, MGR_CHUNK, MGR_COMMIT, MGR_UNLOAD = 0x10, 0x11, 0x12, 0x13
MGR_STATUS = {1: "bad request", 2: "the app is too large for the Dabao", 3: "the app is damaged (its code doesn't match)",
              4: "the Dabao refused the app (signature, or it is already running)",
              5: "not enough memory on the Dabao: stop an app first", 6: "that app can't be stopped",
              8: "nobody touched the Dabao", 9: "the Dabao is already waiting for a touch",
              10: "refused on the Dabao", 11: "another app on the Dabao already uses this wallet",
              12: "no room on the Dabao for this app's USB devices"}
CHUNK = 2043  # frame payload 2048 minus op and offset


def _mgr(transport, payload):
    return _mgr_reply(transport.request(ROUTER, payload))


def _mgr_reply(r):
    if not r or r[0] != 0:
        raise RuntimeError(f"app manager: {MGR_STATUS.get(r[0] if r else -1, 'no answer')}")
    return r[1:]


def unload_app(transport, pid):
    _mgr(transport, bytes([MGR_UNLOAD, pid]))


MGR_START = 0x2d
MGR_TOUCH_CHECK = 0x2e


def touch_needed(transport, request):
    """What the Dabao would wait for before it runs `request` (a manager request): 0 nothing,
    1 a touch, 2 a hold of PB1 (firmware 2026.12.12.2 on: installing an app it doesn't have, an
    update with new rights, removing an app with wallet paths). Older firmware: 0."""
    r = transport.request(ROUTER, bytes([MGR_TOUCH_CHECK]) + request)
    return r[1] if r and r[0] == 0 and len(r) == 2 else 0


def _touch_first(transport, request, touch):
    """Asks `touch(hold)` to tell the person if the Dabao will wait for a touch before `request`;
    returns the timeout for it."""
    need = touch_needed(transport, request) if touch else 0
    if need:
        touch(need == 2)
    return TOUCH_TIMEOUT if need else TIMEOUT


def start_app(transport, identity):
    """Starts a kept app that isn't running (firmware 2026.12.03.3 on): its whole identity (32
    bytes). Returns its PID."""
    r = transport.request(ROUTER, bytes([MGR_START]) + identity)
    if r == b"\x01":
        raise RuntimeError("app manager: update the firmware to start apps")
    if r == b"\x04":
        raise RuntimeError("app manager: it is already running")
    return _mgr_reply(r)[0]


MGR_LOCK = 0x27


def lock(transport):
    """Closes every touch window on the Dabao (docs/touch.md). Returns how many were open."""
    return _mgr(transport, bytes([MGR_LOCK]))[0]


# --- app store (docs/app-store.md) ---

MGR_CHALLENGE, MGR_FORGET, MGR_STORE_LIST, MGR_PAIR, MGR_OWNER = 0x15, 0x16, 0x17, 0x18, 0x19
MGR_UNPAIR, MGR_STORE_READ = 0x25, 0x26
MGR_PERSIST_STREAM = 0x28
MGR_RENAME, MGR_WIPE_DATA, MGR_USAGE, MGR_BOOT = 0x29, 0x2a, 0x2b, 0x2c
MGR_LOG = 0x2f
# how the Dabao starts (`boot`): boot1 boots straight on, waits at every start, or restart into it now
BOOT_NO_WAIT, BOOT_WAIT, BOOT_RESTART = 0, 1, 2
NAME_LEN = 32  # a paired computer's name: UTF-8, zero-padded
STORE_STATUS = {1: "this computer isn't paired with the Dabao", 2: "no computer is paired with the Dabao yet",
                3: "already paired", 4: "the Dabao refused the app (its signature doesn't check out)",
                5: "a newer version is installed", 6: "no room on the Dabao for this app (remove one first)",
                7: "bad request", 8: "out of order; try again", 9: "the upload was damaged; try again",
                10: "the Dabao's storage failed", 11: "not installed", 12: "the Dabao is already set up",
                13: "the words didn't match; nothing was changed", 14: "the Dabao isn't set up yet",
                15: "this backup belongs to another Dabao, or is damaged",
                16: "that isn't this Dabao's recovery phrase",
                17: "another app on the Dabao already uses this wallet",
                18: "another installed app already has this USB device"}
OWNER_PERSIST, OWNER_REMOVE, OWNER_SETUP, OWNER_RESET, OWNER_BACKUP, OWNER_RESTORE, OWNER_UNPAIR = 1, 2, 3, 4, 5, 6, 7
OWNER_RENAME, OWNER_WIPE_DATA, OWNER_BOOT, OWNER_VERIFY_PHRASE, OWNER_LOG = 8, 9, 10, 11, 12
MAX_HOST_PART = 8192
STORE_READ_MAX = 1024  # bytes one MGR_STORE_READ answers (a frame takes 2048)


def owner_message(op, challenge, digest):
    return b"tiffin.owner.v1\0" + bytes([op]) + challenge + digest


def _store(transport, payload, timeout=TIMEOUT):
    return _store_reply(transport.request(ROUTER, payload, timeout))


def _store_reply(r):
    """The payload of an app store reply, or RuntimeError with what went wrong."""
    if r[:1] == b"\x07" and len(r) == 5:
        code = struct.unpack("<I", r[1:5])[0]
        raise RuntimeError(STORE_STATUS.get(code, f"the Dabao said no (store error {code})"))
    if not r or r[0] != 0:
        raise RuntimeError(MGR_STATUS.get(r[0] if r else -1, "no answer from the Dabao"))
    return r[1:]


def owners(transport):
    """The paired computers' public keys."""
    return [k for k, _ in named_owners(transport)]


def named_owners(transport):
    """[(public key, name)] of the paired computers; the name is "" if none was given (or the
    firmware keeps no names)."""
    r = _store(transport, bytes([MGR_OWNER]))
    at = 4 + 32 * 4
    return [(r[4 + 32 * i:36 + 32 * i], _name_of(r[at + NAME_LEN * i:at + NAME_LEN * (i + 1)])) for i in range(r[0])]


def _name_of(b):
    return b.split(b"\0", 1)[0].decode("utf-8", "replace")


def name_bytes(name):
    """A computer's name as the Dabao keeps it: UTF-8, at most 32 bytes (cut at a character),
    zero-padded; control characters dropped."""
    text = "".join(c for c in (name or "").strip() if c.isprintable())
    b = text.encode()
    while len(b) > NAME_LEN:
        text = text[:-1]
        b = text.encode()
    return b.ljust(NAME_LEN, b"\0")


def pair(transport, pubkey, name=""):
    """Pairs a computer under a name; the device waits for a hold of PB1 (2 s)."""
    try:
        _store(transport, bytes([MGR_PAIR]) + pubkey + name_bytes(name), TOUCH_TIMEOUT)
    except RuntimeError as e:
        if str(e) != MGR_STATUS[1]:
            raise
        # firmware from before names
        _store(transport, bytes([MGR_PAIR]) + pubkey, TOUCH_TIMEOUT)


def rename(transport, pubkey, name, sign):
    """Names a paired computer (signed by a paired computer)."""
    nb = name_bytes(name)
    challenge = _store(transport, bytes([MGR_CHALLENGE]))[:32]
    sig = sign(owner_message(OWNER_RENAME, challenge, hashlib.sha512(pubkey + nb).digest()))
    _store(transport, bytes([MGR_RENAME]) + pubkey + nb + sig)


def wipe_data(transport, identity, sign):
    """Deletes an app's data on the Dabao (signed, then a touch of PB1). The app must not be running."""
    challenge = _store(transport, bytes([MGR_CHALLENGE]))[:32]
    sig = sign(owner_message(OWNER_WIPE_DATA, challenge, hashlib.sha512(identity).digest()))
    _store(transport, bytes([MGR_WIPE_DATA]) + identity + sig, TOUCH_TIMEOUT)


def boot(transport, mode, sign):
    """Changes how the Dabao starts (signed, then a 2-second hold of PB1); whether boot1 now
    waits. BOOT_RESTART: it restarts into boot1 a moment after answering."""
    challenge = _store(transport, bytes([MGR_CHALLENGE]))[:32]
    sig = sign(owner_message(OWNER_BOOT, challenge, hashlib.sha512(b"tiffin.boot.v1" + bytes([mode])).digest()))
    return _store(transport, bytes([MGR_BOOT, mode]) + sig, TOUCH_TIMEOUT)[0] == 1


def usage(transport):
    """What uses the Dabao's RAM and storage: {ram: (total, free), rram: (total, firmware),
    store: (total, used), data: (slots, used, slot bytes), apps: {identity prefix (16 hex digits):
    store bytes}, app_data: {identity (hex): slots}}, sizes in bytes."""
    out = {"apps": {}, "app_data": {}}
    for line in _store(transport, bytes([MGR_USAGE])).decode("ascii", "replace").splitlines():
        f = line.split()
        if len(f) == 3 and f[0] == "app":
            out["apps"][f[1]] = int(f[2])
        elif len(f) == 3 and f[0] == "appdata":
            out["app_data"][f[1]] = int(f[2])
        elif len(f) >= 3 and f[0] in ("ram", "rram", "store", "data") and all(x.isdigit() for x in f[1:]):
            out[f[0]] = tuple(int(x) for x in f[1:])
    return out


def read_log(transport, sign, since=0):
    """The Dabao's diagnostics log (its last 8 KiB of log lines) from position `since` on, read by a
    paired computer: (bytes, the position after them). Stops at the end the first reply names."""
    out, at, stop = b"", since, None
    while True:
        challenge = _store(transport, bytes([MGR_CHALLENGE]))[:32]
        pos = at.to_bytes(4, "little")
        sig = sign(owner_message(OWNER_LOG, challenge, hashlib.sha512(b"tiffin.log.v1" + pos).digest()))
        r = _store(transport, bytes([MGR_LOG]) + pos + sig)
        start, end, data = int.from_bytes(r[:4], "little"), int.from_bytes(r[4:8], "little"), r[8:]
        stop = end if stop is None else stop
        out, at = out + data, start + len(data)
        if not data or at >= stop:
            return out, at


def unpair(transport, pubkey, sign):
    challenge = _store(transport, bytes([MGR_CHALLENGE]))[:32]
    sig = sign(owner_message(OWNER_UNPAIR, challenge, hashlib.sha512(pubkey).digest()))
    _store(transport, bytes([MGR_UNPAIR]) + pubkey + sig)


def upload(transport, image, host=b""):
    """Uploads a runtime image to load into RAM (`start_uploaded`)."""
    data = image + host
    reqs = [bytes([MGR_BEGIN]) + struct.pack("<II", len(data), len(image))]
    reqs += [bytes([MGR_CHUNK]) + struct.pack("<I", off) + data[off:off + CHUNK] for off in range(0, len(data), CHUNK)]
    for r in transport.request_many([(ROUTER, q) for q in reqs]):
        if not r or r[0] != 0:
            raise RuntimeError(MGR_STATUS.get(r[0] if r else -1, "no answer from the Dabao"))


def upload_kept(transport, image, manifest, sign, host=b"", touch=None):
    """Uploads an app straight into the Dabao's store (nothing of it held in RAM there); the
    owner signs first. `touch(hold)` is called if the Dabao waits for one first (a new app, or
    new rights)."""
    data = image + host
    challenge = _store(transport, bytes([MGR_CHALLENGE]))[:32]
    digest = hashlib.sha512(manifest + data).digest()
    sig = sign(owner_message(OWNER_PERSIST, challenge, digest))
    req = bytes([MGR_PERSIST_STREAM]) + sig + digest + manifest + struct.pack("<II", len(data), len(image))
    _store_reply(transport.request(ROUTER, req, _touch_first(transport, req, touch)))
    reqs = [(ROUTER, bytes([MGR_CHUNK]) + struct.pack("<I", off) + data[off:off + CHUNK])
            for off in range(0, len(data), CHUNK)]
    for r in transport.request_many(reqs):
        _store_reply(r)


def start_uploaded(transport, manifest, touch=None):
    """Starts what was uploaded (`upload` or `upload_kept`). `touch(hold)`: as in `upload_kept`,
    for an app loaded into RAM."""
    req = bytes([MGR_COMMIT]) + manifest
    r = _mgr_reply(transport.request(ROUTER, req, _touch_first(transport, req, touch)))
    return r[0], r[1:33]


def forget_app(transport, identity, sign, touch=None):
    """Removes an app from the store; `touch(hold)` as in `upload_kept` (an app with wallet paths)."""
    challenge = _store(transport, bytes([MGR_CHALLENGE]))[:32]
    sig = sign(owner_message(OWNER_REMOVE, challenge, hashlib.sha512(identity).digest()))
    req = bytes([MGR_FORGET]) + identity + sig
    _store(transport, req, _touch_first(transport, req, touch))


def stored_apps(transport):
    """List of dicts: slot, app_id, version, identity (bytes), dev_pubkey (bytes), dev_key
    (prefix hex), bytes (image), host_bytes."""
    out, first = [], 0
    while True:
        # a reply that didn't fit in one frame ends with "+": ask again after the last slot
        lines = _store(transport, bytes([MGR_STORE_LIST, first])).decode("ascii", "replace").splitlines()
        for line in lines:
            f = line.split(" ")
            if len(f) == 7:
                out.append({"slot": int(f[0]), "app_id": f[1], "version": int(f[2]), "identity": bytes.fromhex(f[3]),
                            "dev_pubkey": bytes.fromhex(f[4]), "dev_key": f[4][:16], "bytes": int(f[5]),
                            "host_bytes": int(f[6])})
        if not lines or lines[-1] != "+" or not out or out[-1]["slot"] + 1 <= first:
            return out
        first = out[-1]["slot"] + 1


def stored_host_part(transport, entry):
    """The host part the device keeps with a stored app (bytes; empty if none)."""
    out = b""
    off, end = entry["bytes"], entry["bytes"] + min(entry["host_bytes"], MAX_HOST_PART)
    reqs = [(ROUTER, bytes([MGR_STORE_READ, entry["slot"]]) + struct.pack("<I", o)) for o in range(off, end, STORE_READ_MAX)]
    for r in transport.request_many(reqs) if reqs else []:
        if not r or r[0] != 0:
            raise RuntimeError("couldn't read the app's details from the Dabao")
        out += r[1:]
    return out[:end - off]


# --- device setup: the master secret and recovery words (docs/recovery.md) ---

MGR_SETUP_STATUS, MGR_SETUP_START, MGR_SETUP, MGR_SETUP_CONFIRM, MGR_RESET = 0x1a, 0x1b, 0x1c, 0x1d, 0x1e
SETUP_GENERATE, SETUP_IMPORT, SETUP_VERIFY = 1, 2, 3
WRONG_PHRASE = 16  # store answer to SETUP_VERIFY: not the device's phrase
ORIGINS = {0: "not set up", 2: "recovery phrase", 3: "recovery phrase"}
TOUCH_TIMEOUT = 40.0  # the device waits 30 s for a touch


def setup_status(transport):
    """How the device's master was made: a key of ORIGINS."""
    return _store(transport, bytes([MGR_SETUP_STATUS]))[0]


class SetupSession:
    """One setup or reset: the device's challenge and one-time key, and ours. Single use."""

    def __init__(self, transport):
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
        r = _store(transport, bytes([MGR_SETUP_START]))
        self.t = transport
        self.challenge, self.device_key = r[:32], r[32:64]
        self._sk = X25519PrivateKey.generate()
        self.host_key = self._sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        self._key = None

    def _session_key(self):
        if self._key is None:
            from cryptography.hazmat.primitives import hashes
            from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey
            from cryptography.hazmat.primitives.kdf.hkdf import HKDF
            shared = self._sk.exchange(X25519PublicKey.from_public_bytes(self.device_key))
            self._key = HKDF(hashes.SHA256(), 32, b"tiffin.setup.v1", self.device_key + self.host_key).derive(shared)
        return self._key

    def setup(self, mode, sign, entropy=None, length=32):
        """Signs and sends the setup (the device asks for a touch). Generate returns the
        device's entropy (not stored until `confirm`); the other modes return None."""
        from cryptography.hazmat.primitives.ciphers.aead import AESGCMSIV
        sealed = b""
        if mode in (SETUP_IMPORT, SETUP_VERIFY):
            length = len(entropy)
            sealed = AESGCMSIV(self._session_key()).encrypt(bytes(12), entropy, None)
        signed = bytes([mode, length]) + self.host_key + self.device_key + sealed
        op = OWNER_VERIFY_PHRASE if mode == SETUP_VERIFY else OWNER_SETUP
        sig = sign(owner_message(op, self.challenge, hashlib.sha512(signed).digest()))
        req = bytes([MGR_SETUP, mode, length]) + self.host_key + sealed.ljust(48, b"\0") + sig
        r = _setup_call(self.t, req, TOUCH_TIMEOUT)
        if mode != SETUP_GENERATE:
            return None
        n = r[0]
        if n != length or len(r) < 1 + n + 16:
            raise RuntimeError("setup: the device's answer is malformed")
        return AESGCMSIV(self._session_key()).decrypt(bytes([1]) + bytes(11), bytes(r[1:1 + n + 16]), None)

    def verify(self, sign, entropy):
        """Whether `entropy` is the device's recovery phrase (the device asks for a touch).
        Changes nothing on the device."""
        try:
            self.setup(SETUP_VERIFY, sign, entropy)
            return True
        except StoreError as e:
            if e.code == WRONG_PHRASE:
                return False
            raise

    def confirm(self, entropy):
        """Stores the generated master on the device: proves we opened its phrase."""
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.kdf.hkdf import HKDF
        proof = HKDF(hashes.SHA256(), 32, self._session_key(), b"tiffin.setup.confirm").derive(entropy)
        _setup_call(self.t, bytes([MGR_SETUP_CONFIRM]) + proof)

    def reset(self, sign):
        """Erases the master and all app data (the device asks for a touch)."""
        sig = sign(owner_message(OWNER_RESET, self.challenge, hashlib.sha512(b"tiffin.reset.v1").digest()))
        _setup_call(self.t, bytes([MGR_RESET]) + sig, TOUCH_TIMEOUT)


class StoreError(RuntimeError):
    """The key service said no: `code` is its store answer (STORE_STATUS)."""

    def __init__(self, code):
        super().__init__(STORE_STATUS.get(code, f"the Dabao said no (error {code})"))
        self.code = code


def _setup_call(transport, payload, timeout=TIMEOUT):
    r = transport.request(ROUTER, payload, timeout)
    if r[:1] == b"\x07" and len(r) == 5:
        raise StoreError(struct.unpack("<I", r[1:5])[0])
    if not r or r[0] != 0:
        raise RuntimeError(MGR_STATUS.get(r[0] if r else -1, "no answer from the Dabao"))
    return r[1:]


# --- app data backup (docs/recovery.md) ---

MGR_BACKUP_BEGIN, MGR_BACKUP_READ, MGR_RESTORE_BEGIN, MGR_RESTORE_WRITE, MGR_RESTORE_COMMIT = 0x20, 0x21, 0x22, 0x23, 0x24
BACKUP_HEADER, BACKUP_CHUNK = 28, 1024 + 16


def backup_parse(data):
    """Chunk count of a backup file, or raises RuntimeError."""
    if len(data) < BACKUP_HEADER or data[:4] != b"TFNB":
        raise RuntimeError("not a Tiffin backup file")
    version, count, chunk = struct.unpack_from("<HHH", data, 4)
    if version != 1 or chunk + 16 != BACKUP_CHUNK or len(data) != BACKUP_HEADER + count * BACKUP_CHUNK:
        raise RuntimeError("a Tiffin backup of another version, or cut short")
    return count


def backup_device(transport, sign):
    """The device's app data, sealed for this device (and its recovery words): the file's bytes."""
    s = SetupSession(transport)
    sig = sign(owner_message(OWNER_BACKUP, s.challenge, hashlib.sha512(b"tiffin.backup.v1").digest()))
    header = _setup_call(transport, bytes([MGR_BACKUP_BEGIN]) + sig)[:BACKUP_HEADER]
    count = struct.unpack_from("<H", header, 6)[0]
    out = [header]
    for r in transport.request_many([(ROUTER, bytes([MGR_BACKUP_READ]) + struct.pack("<H", i)) for i in range(count)]):
        if r[:1] != b"\x00" or len(r) != 1 + BACKUP_CHUNK:
            raise RuntimeError(MGR_STATUS.get(r[0] if r else -1, "the Dabao gave a bad answer"))
        out.append(r[1:])
    data = b"".join(out)
    backup_parse(data)
    return data


def restore_device(transport, data, sign):
    """Replaces the device's app data with a backup's (the device asks for a touch)."""
    count = backup_parse(data)
    _setup_call(transport, bytes([MGR_RESTORE_BEGIN]) + data[:BACKUP_HEADER])
    reqs = [(ROUTER, bytes([MGR_RESTORE_WRITE]) + struct.pack("<H", i) +
             data[BACKUP_HEADER + i * BACKUP_CHUNK:BACKUP_HEADER + (i + 1) * BACKUP_CHUNK]) for i in range(count)]
    for r in transport.request_many(reqs):
        if r[:1] == b"\x07" and len(r) == 5:
            code = struct.unpack("<I", r[1:5])[0]
            raise RuntimeError(STORE_STATUS.get(code, f"the Dabao said no (error {code})"))
        if r[:1] != b"\x00":
            raise RuntimeError(MGR_STATUS.get(r[0] if r else -1, "no answer from the Dabao"))
    s = SetupSession(transport)
    sig = sign(owner_message(OWNER_RESTORE, s.challenge, hashlib.sha512(data).digest()))
    _setup_call(transport, bytes([MGR_RESTORE_COMMIT]) + sig, TOUCH_TIMEOUT)
