#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Stands in for `tools/board frame|frames` with a Dabao running Tiffin: the router's app table, the app
manager (upload, start, unload) and the owner-signed app store, with the device's checks
(manifest and owner signatures, code hash, system permissions, rollback, room in the store). State
lives in $FAKE_STATE (JSON) between calls. Apps answer op 1 with b"\\0hello".

Device setup and app data backup (keystore `setup.rs`, `backup.rs`) too: every setup, reset and
restore is treated as touched; the master it would keep is in the state for tests to compare.
"""
import base64
import hashlib
import json
import os
import struct
import sys
import zlib

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

ST_STORE = 7
FIRMWARE = [{"pid": 8, "app_id": "io.github.0xakuti.tiffin.dabao-console", "version": 1, "perms": 0x702,
             "identity": "2b77a6c74bd780c9" + "0" * 48, "dev": "f8d612f1838b9601", "runtime": False}]


DATA_LEN, CHUNK = 0x10000, 1024
# app data before any test changes it: some "records" and blank slots
INITIAL_DATA = (b"TFND" + bytes(range(256)) * 2)[:DATA_LEN // 2].ljust(DATA_LEN, b"\0")


# the store (keystore appstore.rs, format 3): directory entries, and pages after the directory
# (both ranges together; the fake doesn't split entries between them)
STORE_ENTRIES, STORE_PAGES = 16, 188 + 122


def store_pages(n):
    """Pages an entry takes: a header page, then up to a page of padding and its bytes."""
    return 1 + (4095 + n + 4095) // 4096


def load():
    try:
        with open(os.environ["FAKE_STATE"]) as fh:
            return json.load(fh)
    except FileNotFoundError:
        return {"apps": FIRMWARE, "upload": "", "owners": [], "challenge": None, "store": [None] * STORE_ENTRIES,
                "master": None, "origin": 0, "setup": None, "pending": None, "data": INITIAL_DATA.hex(),
                "export": None, "import": None}


def save(st):
    with open(os.environ["FAKE_STATE"], "w") as fh:
        json.dump(st, fh)


def owned(st, sig, msg):
    """Signed by one of the paired computers."""
    return any(verify(bytes.fromhex(k), sig, msg) for k in st["owners"])


def verify(pk, sig, msg):
    try:
        Ed25519PublicKey.from_public_bytes(pk).verify(sig, msg)
        return True
    except InvalidSignature:
        return False


def manifest(m):
    fmt, version, word, n = struct.unpack_from("<4I", m, 0)
    app_id, dev, code, sig = m[16:16 + n], m[80:112], m[112:176], m[176:240]
    # wallet paths, then USB declarations after the signature, signed after the code hash
    msg = b"tiffin.app.v1\0" + struct.pack("<4I", fmt, version, word, n) + app_id + dev + code + m[240:976]
    ident = hashlib.sha512(b"tiffin.id.v1\0" + dev + struct.pack("<I", n) + app_id).digest()[:32]
    # libs/tiffin-manifest: RAM in 4 KiB pages above 16 bits of permissions
    perms, ram = word & 0xFFFF, (word >> 16) * 4096
    wallets = []
    for i in range(8):  # tiffin-manifest wallet slots: curve, depth, 2 zero bytes, 6 indexes
        s = m[240 + 28 * i:268 + 28 * i]
        if any(s):
            wallets.append((s[0], struct.unpack_from("<6I", s, 4)[:s[1]]))
    # libs/tiffin-manifest usb: count, 3 zero bytes, then kind, class, length u16, body
    usb, at = [], 468
    for _ in range(m[464] if len(m) > 464 else 0):
        size = struct.unpack_from("<H", m, at + 2)[0]
        usb.append((m[at], m[at + 1], m[at + 4:at + 4 + size].hex()))
        at += 4 + size
    return {"app_id": app_id.decode(), "version": version, "perms": perms, "dev": dev, "code": code,
            "ok": fmt == 4 and len(m) == 976 and ram > 0 and verify(dev, sig, msg), "identity": ident, "ram": ram,
            "wallets": wallets, "usb": usb}


USB_CLASSES = {1: "security-key", 2: "vendor-hid", 3: "media-keys", 4: "mouse", 5: "keyboard"}


def usb_status(st):
    """As usb-bao1x router.rs: the interfaces the running apps declare (here every running app has
    its own, as if installed at boot), unless the test set `usb`."""
    if "usb" in st:
        return st["usb"]
    found = [(a["identity"][:16], i, tuple(e)) for a in st["apps"] for i, e in enumerate(a.get("usb", []))]
    if not found:
        return None
    ifs = [{"interface": 0, "what": "ledger", "identity": o, "index": i, "aid": None} for o, i, e in found if e[0] == 3]
    hid = [(o, i, e) for o, i, e in found if e[0] == 1]
    ifs += [{"interface": n + 1, "what": USB_CLASSES[e[1]], "identity": o, "index": i, "aid": None}
            for n, (o, i, e) in enumerate(hid)]
    ifs += [{"interface": len(hid) + 1, "what": "smart-card", "identity": o, "index": i, "aid": e[2].upper()}
            for o, i, e in found if e[0] == 2]
    return {"reconnect": False, "interfaces": ifs, "off": []}


def covers(a, b):
    """Wallet path `a` is `b` or above it (same curve)."""
    return a[0] == b[0] and b[1][:len(a[1])] == a[1]


def wallet_taken(st, m):
    """As keystore tiffin.rs: another app, running or installed, has an overlapping wallet path."""
    others = [[tuple(w) for w in a.get("wallets", [])] for a in st["apps"] if a["identity"] != m["identity"].hex()]
    others += [manifest(bytes.fromhex(s["manifest"]))["wallets"] for s in st["store"]
               if s and s["identity"] != m["identity"].hex()]
    return any(covers(w, o) or covers(o, w) for ws in others for o in ws for w in m["wallets"])


def touch_needed(st, p):
    """As usb-bao1x manager.rs `touch_needed` for installs and removals: 0 none, 2 a hold."""
    def install(man, ram):
        new = manifest(man)
        old = [manifest(bytes.fromhex(s["manifest"])) for s in st["store"] if s and s["identity"] == new["identity"].hex()]
        if not old:
            return 2
        o = max(old, key=lambda x: x["version"])
        adds = (new["perms"] & ~o["perms"] or any(not any(covers(x, w) for x in o["wallets"]) for w in new["wallets"])
                or any(e not in o["usb"] for e in new["usb"]))
        return 2 if adds or (ram and new["version"] < o["version"]) else 0
    op, body = p[0], p[1:]
    if op == 0x28 and len(body) == 128 + 976 + 8:
        return install(body[128:1104], False)
    if op == 0x12 and st.get("loaded"):
        return install(body, True)
    if op == 0x16 and len(body) == 96:
        return 2 if any(s and s["identity"] == body[:32].hex() and manifest(bytes.fromhex(s["manifest"]))["wallets"]
                        for s in st["store"]) else 0
    return 0


def store_err(code):
    return bytes([ST_STORE]) + struct.pack("<I", code)


def start(st, image, man):
    m = manifest(man)
    if hashlib.sha512(b"tiffin.code.v1\0" + image[4:]).digest() != m["code"]:
        return b"\x03"
    if not m["ok"] or m["perms"] & 0xFF00 or any(a["identity"] == m["identity"].hex() for a in st["apps"]):
        return b"\x04"
    if wallet_taken(st, m):
        return b"\x0b"
    pid = next(p for p in range(9, 32) if all(a["pid"] != p for a in st["apps"]))
    st["apps"].append({"pid": pid, "app_id": m["app_id"], "version": m["version"], "perms": m["perms"],
                       "identity": m["identity"].hex(), "dev": m["dev"][:8].hex(), "runtime": True,
                       "ram_limit": m["ram"], "wallets": m["wallets"], "usb": m["usb"]})
    st.setdefault("stopped", [])[:] = [s for s in st.get("stopped", []) if s["identity"] != m["identity"].hex()[:16]]
    return bytes([0, pid]) + m["identity"]


def hkdf(salt, ikm, info=b""):
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    return HKDF(hashes.SHA256(), 32, salt, info).derive(ikm)


def master_of(entropy):
    """As the key service: the master of Tiffin's keys from the phrase's BIP39 seed."""
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "tools"))
    from tiffin_cli import bip39
    seed = hashlib.pbkdf2_hmac("sha512", " ".join(bip39.to_words(entropy)).encode(), b"mnemonic", 2048)
    return hkdf(b"tiffin.master.v2", seed)


def setup_op(st, op, body):
    """0x1a-0x1e: as keystore setup.rs and the manager (touch assumed; mode 3 verifies a phrase)."""
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
    from cryptography.hazmat.primitives.ciphers.aead import AESGCMSIV
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    if op == 0x1a:
        return bytes([0, st["origin"]])
    if op == 0x1b:
        sk = X25519PrivateKey.generate()
        pub = sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        st["setup"] = {"challenge": os.urandom(32).hex(), "secret": sk.private_bytes_raw().hex(), "public": pub.hex()}
        st["pending"] = None
        return b"\x00" + bytes.fromhex(st["setup"]["challenge"]) + pub
    if op == 0x1d:
        p, st["pending"] = st["pending"], None
        if p is None:
            return store_err(13)
        if st["origin"]:
            return store_err(12)
        entropy, key = bytes.fromhex(p["entropy"]), bytes.fromhex(p["key"])
        if body[:32] != hkdf(key, entropy, b"tiffin.setup.confirm"):
            return store_err(13)
        st["master"], st["origin"] = master_of(entropy).hex(), 2
        return b"\x00"
    s, st["setup"], st["pending"] = st["setup"], None, None  # single use
    if s is None:
        return store_err(8)
    if not st["owners"]:
        return store_err(2)
    ch, dev = bytes.fromhex(s["challenge"]), bytes.fromhex(s["public"])
    if op == 0x1e:
        msg = b"tiffin.owner.v1\0\x04" + ch + hashlib.sha512(b"tiffin.reset.v1").digest()
        if len(body) != 64 or not owned(st, body, msg):
            return store_err(1)
        st["master"], st["origin"], st["data"] = None, 0, bytes(DATA_LEN).hex()
        return b"\x00"
    if op != 0x1c or len(body) != 146:
        return b"\x01"
    mode, n, host, sealed, sig = body[0], body[1], body[2:34], body[34:82], body[82:146]
    ok_len = 16 <= n <= 32 and n % 4 == 0
    signed = bytes([mode, n]) + host + dev + (sealed[:n + 16] if mode in (2, 3) and ok_len else b"")
    # firmware before 2026.12.10.1 checks a verify's signature as a setup's (and so refuses it)
    knows_verify = [int(x) for x in st.get("firmware", "2026.12.03").split(".")] >= [2026, 12, 10, 1]
    owner_op = b"\x0b" if mode == 3 and knows_verify else b"\x03"
    if not owned(st, sig, b"tiffin.owner.v1\0" + owner_op + ch + hashlib.sha512(signed).digest()):
        return store_err(1)
    if mode == 3 and not st["origin"]:
        return store_err(14)
    if mode != 3 and st["origin"]:
        return store_err(12)
    if not ok_len:
        return store_err(7)
    shared = X25519PrivateKey.from_private_bytes(bytes.fromhex(s["secret"])).exchange(X25519PublicKey.from_public_bytes(host))
    key = hkdf(b"tiffin.setup.v1", shared, dev + host)
    if mode == 1:
        entropy = os.urandom(n)
        st["pending"] = {"entropy": entropy.hex(), "key": key.hex()}
        return bytes([0, n]) + AESGCMSIV(key).encrypt(bytes([1]) + bytes(11), entropy, None)
    if mode in (2, 3):
        try:
            entropy = AESGCMSIV(key).decrypt(bytes(12), sealed[:n + 16], None)
        except Exception:
            return store_err(7)
        if mode == 3:  # verify: changes nothing
            return b"\x00" if master_of(entropy).hex() == st["master"] else store_err(16)
        st["master"], st["origin"] = master_of(entropy).hex(), 3
        return b"\x00"
    return store_err(7)


def backup_op(st, op, body):
    """0x20-0x24: as keystore backup.rs (touch assumed)."""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCMSIV
    key = hkdf(b"tiffin.backup.v1\0\x01", bytes.fromhex(st["master"])) if st["master"] else None

    def challenge():
        s, st["setup"], st["pending"] = st["setup"], None, None
        return bytes.fromhex(s["challenge"]) if s else None

    def signed(op_byte, digest, sig):
        ch = challenge()
        if ch is None:
            return store_err(8)
        if not st["owners"]:
            return store_err(2)
        if not owned(st, sig, b"tiffin.owner.v1\0" + bytes([op_byte]) + ch + digest):
            return store_err(1)
        return None

    count = DATA_LEN // CHUNK
    if op == 0x20:
        st["export"] = st["import"] = None
        err = signed(5, hashlib.sha512(b"tiffin.backup.v1").digest(), body[:64])
        if err:
            return err
        if key is None:
            return store_err(14)
        bid = os.urandom(16)
        header = b"TFNB" + struct.pack("<HHHH", 1, count, CHUNK, 0) + bid
        data = bytes.fromhex(st["data"])
        st["export"] = (header + b"".join(
            AESGCMSIV(key).encrypt(bid[:8] + struct.pack("<I", i), data[i * CHUNK:(i + 1) * CHUNK],
                                   header + struct.pack("<H", i)) for i in range(count))).hex()
        return b"\x00" + header
    if op == 0x21:
        i = struct.unpack("<H", body[:2])[0]
        if not st["export"] or i >= count:
            return store_err(8)
        e = bytes.fromhex(st["export"])
        return b"\x00" + e[28 + i * 1040:28 + (i + 1) * 1040]
    if op == 0x22:
        st["export"] = None
        h = body[:28]
        if h[:4] != b"TFNB" or struct.unpack_from("<HHHH", h, 4) != (1, count, CHUNK, 0):
            st["import"] = None
            return store_err(7)
        if key is None:
            return store_err(14)
        st["import"] = {"file": h.hex(), "next": 0}
        return b"\x00"
    if op == 0x23:
        m, i = st["import"], struct.unpack("<H", body[:2])[0]
        if not m or i != m["next"]:
            st["import"] = None
            return store_err(8)
        h, c = bytes.fromhex(m["file"])[:28], body[2:]
        try:
            AESGCMSIV(key).decrypt(h[12:20] + struct.pack("<I", i), c, h + struct.pack("<H", i))
        except Exception:
            st["import"] = None
            return store_err(15)
        m["file"] += c.hex()
        m["next"] += 1
        return b"\x00"
    if op == 0x24:
        m, st["import"] = st["import"], None
        if not m or m["next"] != count:
            return store_err(8)
        f = bytes.fromhex(m["file"])
        err = signed(6, hashlib.sha512(f).digest(), body[:64])
        if err:
            return err
        h = f[:28]
        st["data"] = b"".join(AESGCMSIV(key).decrypt(h[12:20] + struct.pack("<I", i), f[28 + i * 1040:28 + (i + 1) * 1040],
                                                    h + struct.pack("<H", i)) for i in range(count)).hex()
        return b"\x00"
    return b"\x01"


def persist(st, sig, man, up):
    """Keeps the uploaded app (`up`: image, then host part) in the store, signed by an owner."""
    if not st["owners"]:
        return store_err(2)
    ch, st["challenge"] = st["challenge"], None  # single use
    if ch is None:
        return store_err(8)
    msg = b"tiffin.owner.v1\0\x01" + bytes.fromhex(ch) + hashlib.sha512(man + up).digest()
    if not owned(st, sig, msg):
        return store_err(1)
    m = manifest(man)
    image_len = st.get("upload_image", len(up))
    code = hashlib.sha512(b"tiffin.code.v1\0" + up[4:image_len]).digest()
    if not m["ok"] or m["perms"] & 0xFF00 or code != m["code"]:
        return store_err(4)
    old = [i for i, s in enumerate(st["store"]) if s and s["identity"] == m["identity"].hex()]
    if old and st["store"][old[0]]["version"] > m["version"]:
        return store_err(5)
    if wallet_taken(st, m):
        return store_err(17)
    free = [i for i, s in enumerate(st["store"]) if s is None]
    used = sum(store_pages(s["image_len"] + s["host_len"]) for i, s in enumerate(st["store"]) if s and i not in old)
    if not free or used + store_pages(len(up)) > STORE_PAGES:
        return store_err(6)
    st["store"][free[0]] = {"app_id": m["app_id"], "version": m["version"], "identity": m["identity"].hex(),
                            "dev": m["dev"].hex(), "image": up.hex(), "manifest": man.hex(),
                            "image_len": image_len, "host_len": len(up) - image_len}
    for i in old:
        st["store"][i] = None
    return b"\x00"


def router(st, p):
    if p == b"apps":
        # as usb-bao1x router.rs: RAM held (here: 100 KiB) and the limit, then apps that ended
        lines = [f"{a['pid']} verified {a['app_id']} {a['version']} {a['perms']:x} {a['identity'][:16]} "
                 f"{a['dev']}{' runtime' if a['runtime'] else ' boot'} ram:{100 * 1024}:{a.get('ram_limit') or '-'}:{150 * 1024}"
                 f"{' touch:' + str(a['touch']) if a.get('touch') else ''}\n"
                 for a in st["apps"]]
        lines += [f"- stopped {s['app_id']} {s['version']} {s['why']} {s['ram']} {s['code']} {s['identity']} "
                  f"{s['restart']}\n" for s in st.get("stopped", [])]
        lines += [f"- firmware {st.get('firmware', '2026.12.03')} {'default' if 'usb' in st else 'ledger'}{' bench' if st.get('bench') else ''}\n",
                  f"- bootwait {int(st.get('bootwait', True))}\n"]
        usb = usb_status(st)
        if usb is not None:
            lines.append(f"- usb {int(usb['reconnect'])}\n")
            lines += [f"- usbif {i['interface']} {i['what']} {i['identity']} {i['index']}"
                      f"{' ' + i['aid'] if i['aid'] else ''}\n" for i in usb["interfaces"]]
            lines += [f"- usboff {o['identity']} {o['index']} {o['why']}\n" for o in usb["off"]]
        # as manager.rs ram_room: free RAM less what running apps may still take and the reserve
        promised = sum(max((a.get("ram_limit") or 0) - 100 * 1024, 0) for a in st["apps"])
        lines.append(f"- room {max(600 * 1024 - promised - 64 * 1024, 0)}\n")
        return "".join(lines).encode()
    op, body = p[0], p[1:]
    if 0x1a <= op <= 0x1e:
        return setup_op(st, op, body)
    if 0x20 <= op <= 0x24:
        return backup_op(st, op, body)
    if op == 0x2e:  # what a request would wait for
        return bytes([0, touch_needed(st, body)]) if body and body[0] != 0x2e else b"\x01"
    need = touch_needed(st, p)
    if need:  # the device waits for a hold of PB1; given here unless `no_touch`
        if st.get("no_touch"):
            return b"\x08"
        st.setdefault("holds", []).append(op)
    up = bytes.fromhex(st["upload"])
    if op == 0x10:
        total, image_len = struct.unpack("<II", body[:8])
        st["upload"], st["upload_image"], st["stream"], st["loaded"] = "00" * total, image_len, None, True
        return b"\x00"
    if op == 0x28:  # as usb-bao1x manager.rs: a kept app streamed into the store
        n = 976
        total, image_len = struct.unpack("<II", body[128 + n:136 + n])
        st["stream"] = {"sig": body[:64].hex(), "hash": body[64:128].hex(), "man": body[128:128 + n].hex(),
                        "total": total, "image_len": image_len}
        st["upload"], st["loaded"] = "", None
        return b"\x00"
    if op == 0x11:
        off = struct.unpack("<I", body[:4])[0]
        data = body[4:]
        if st.get("stream"):
            if off != len(up):
                st["stream"] = None
                return b"\x01"
            up += data
            st["upload"] = up.hex()
            s = st["stream"]
            if len(up) < s["total"]:
                return b"\x00"
            st["stream"] = None
            if hashlib.sha512(bytes.fromhex(s["man"]) + up).digest() != bytes.fromhex(s["hash"]):
                return store_err(9)
            st["upload_image"], st["streamed"] = s["image_len"], len(up)
            return persist(st, bytes.fromhex(s["sig"]), bytes.fromhex(s["man"]), up)
        up = up[:off] + data + up[off + len(data):]
        st["upload"] = up.hex()
        return b"\x00"
    if op == 0x12:
        if st.pop("loaded", None):  # an upload: loaded into RAM
            return start(st, up[:st.get("upload_image", len(up))], body)
        stored = [s for s in st["store"] if s and s["manifest"] == body.hex()]
        if not stored:
            return b"\x01"
        return start(st, bytes.fromhex(stored[0]["image"])[:stored[0]["image_len"]], body)
    if op == 0x13:
        hit = [a for a in st["apps"] if a["pid"] == body[0] and a["runtime"]]
        if not hit:
            return b"\x06"
        st["apps"].remove(hit[0])
        return b"\x00"
    if op == 0x2d:  # start a kept app that isn't running
        stored = [x for x in st["store"] if x and x["identity"] == body.hex()]
        if len(body) != 32 or not stored:
            return b"\x01"
        x = stored[0]
        return start(st, bytes.fromhex(x["image"])[:x["image_len"]], bytes.fromhex(x["manifest"]))
    if op == 0x27:  # lock: close the touch windows
        n = sum(1 for a in st["apps"] if a.pop("touch", None))
        return bytes([0, n])
    if op == 0x15:
        st["challenge"] = os.urandom(32).hex()
        return b"\x00" + bytes.fromhex(st["challenge"])
    if op == 0x19:  # keys, then their names (32 bytes each)
        names = st.setdefault("names", {})
        keys = b"".join(bytes.fromhex(k) for k in st["owners"]).ljust(128, b"\0")
        return (b"\x00" + bytes([len(st["owners"]), 0, 0, 0]) + keys
                + b"".join(bytes.fromhex(names.get(k, "00" * 32)) for k in st["owners"]).ljust(128, b"\0"))
    if op == 0x18:  # pair: the device waits for a hold of PB1 (always given here)
        if len(body) not in (32, 64):
            return b"\x01"
        if st.get("no_touch"):
            return b"\x08"
        key = body[:32].hex()
        if key not in st["owners"]:
            if len(st["owners"]) >= 4:
                return store_err(6)
            st["owners"].append(key)
            st.setdefault("names", {})[key] = body[32:64].ljust(32, b"\0").hex()
        return b"\x00"
    if op == 0x29:  # rename a paired computer
        if len(body) != 128:
            return b"\x01"
        key, name, sig = body[:32], body[32:64], body[64:128]
        ch, st["challenge"] = st["challenge"], None
        if ch is None:
            return store_err(8)
        if not owned(st, sig, b"tiffin.owner.v1\0\x08" + bytes.fromhex(ch) + hashlib.sha512(key + name).digest()):
            return store_err(1)
        if key.hex() not in st["owners"]:
            return store_err(11)
        st.setdefault("names", {})[key.hex()] = name.hex()
        return b"\x00"
    if op == 0x2a:  # wipe an app's data: owner-signed, then a touch; never while it runs
        if len(body) != 96:
            return b"\x01"
        ident, sig = body[:32], body[32:96]
        ch, st["challenge"] = st["challenge"], None
        if ch is None:
            return store_err(8)
        if st.get("no_touch"):
            return b"\x08"
        if not owned(st, sig, b"tiffin.owner.v1\0\x09" + bytes.fromhex(ch) + hashlib.sha512(ident).digest()):
            return store_err(1)
        if any(a["identity"] == ident.hex() for a in st["apps"]):
            return store_err(4)
        st.setdefault("app_data", {}).pop(ident.hex(), None)
        return b"\x00"
    if op == 0x2c:  # how it starts: alone, whether boot1 waits; else signed and held
        if not body:
            return bytes([0, int(st.get("bootwait", True))])
        if len(body) != 65 or body[0] > 2:
            return b"\x01"
        ch, st["challenge"] = st["challenge"], None
        if ch is None:
            return store_err(8)
        if st.get("no_touch"):
            return b"\x08"
        if not owned(st, body[1:], b"tiffin.owner.v1\0\x0a" + bytes.fromhex(ch)
                     + hashlib.sha512(b"tiffin.boot.v1" + body[:1]).digest()):
            return store_err(1)
        st["bootwait"] = body[0] != 0
        if body[0] == 2:
            st["restarted_into_boot1"] = True
        return bytes([0, int(st["bootwait"])])
    if op == 0x2f:  # the diagnostics log from a position on (signed), as usb-bao1x manager.rs
        if len(body) != 68:
            return b"\x01"
        ch, st["challenge"] = st["challenge"], None
        if ch is None:
            return store_err(8)
        if not owned(st, body[4:], b"tiffin.owner.v1\0\x0c" + bytes.fromhex(ch)
                     + hashlib.sha512(b"tiffin.log.v1" + body[:4]).digest()):
            return store_err(1)
        log = st.get("log", "INFO:usb_bao1x::manager: app manager ready (manager.rs:1)\r\n").encode()
        log = log[-8192:]
        end = len(st.get("log", "").encode()) or len(log)
        first = end - len(log)
        frm = int.from_bytes(body[:4], "little")
        at = frm if first <= frm <= end else first
        data = log[at - first:at - first + 2000]
        return b"\x00" + at.to_bytes(4, "little") + end.to_bytes(4, "little") + data
    if op == 0x2b:  # usage, as usb-bao1x manager.rs
        stored = [s for s in st["store"] if s]
        used = 1 + sum(store_pages(s["image_len"] + s["host_len"]) for s in stored)
        app_data = st.setdefault("app_data", {})
        lines = [f"ram {2048 * 1024} {600 * 1024}", f"rram {0x3DA000} {0x3DA000 - (STORE_PAGES + 1) * 4096 - DATA_LEN}",
                 f"store {(STORE_PAGES + 1) * 4096} {used * 4096}", f"data 128 {sum(app_data.values())} 512"]
        lines += [f"app {s['identity'][:16]} {store_pages(s['image_len'] + s['host_len']) * 4096}" for s in stored]
        lines += [f"appdata {k} {n}" for k, n in app_data.items()]
        return b"\x00" + "".join(x + "\n" for x in lines).encode()
    if op == 0x25:  # unpair
        key, sig = body[:32], body[32:96]
        ch, st["challenge"] = st["challenge"], None
        if ch is None:
            return store_err(8)
        if not owned(st, sig, b"tiffin.owner.v1\0\x07" + bytes.fromhex(ch) + hashlib.sha512(key).digest()):
            return store_err(1)
        if key.hex() not in st["owners"]:
            return store_err(11)
        st["owners"].remove(key.hex())
        st.setdefault("names", {}).pop(key.hex(), None)
        return b"\x00"
    if op == 0x17:  # as usb-bao1x manager.rs: from a slot on, "+" when more didn't fit
        text = ""
        for i, s in enumerate(st["store"]):
            if s and i >= (body[0] if body else 0):
                line = f"{i} {s['app_id']} {s['version']} {s['identity']} {s['dev']} {s['image_len']} {s['host_len']}\n"
                if 1 + len(text) + len(line) + 2 > 2048:
                    text += "+\n"
                    break
                text += line
        return b"\x00" + text.encode()
    if op == 0x26:  # read a stored app's bytes (image, then host part)
        s = st["store"][body[0]] if body[0] < len(st["store"]) else None
        if s is None:
            return store_err(11)
        off = struct.unpack("<I", body[1:5])[0]
        return b"\x00" + bytes.fromhex(s["image"])[off:off + 1024]
    if op == 0x16:
        if not st["owners"]:
            return store_err(2)
        ch, st["challenge"] = st["challenge"], None  # single use
        if ch is None:
            return store_err(8)
        ident, sig = body[:32], body[32:96]
        msg = b"tiffin.owner.v1\0\x02" + bytes.fromhex(ch) + hashlib.sha512(ident).digest()
        if not owned(st, sig, msg):
            return store_err(1)
        hit = [i for i, s in enumerate(st["store"]) if s and s["identity"] == ident.hex()]
        if not hit:
            return store_err(11)
        for i in hit:
            st["store"][i] = None
        return b"\x00"
    return b"\x01"


def handle(st, target, payload):
    if target == "-":
        return 2, router(st, payload)
    app_id, _, pin = target.partition("@")
    hits = [a for a in st["apps"] if a["app_id"] == app_id and a["identity"].startswith(pin) and a["perms"] & 2]
    if not hits:
        return 3, b"noapp"
    if len(hits) > 1:
        return 3, b"ambiguous"
    if app_id == "com.example.notes":
        return 2, notes(st, payload)
    if app_id == "io.github.0xakuti.tiffin.nostr":
        return 2, nostr_app(payload)
    if app_id == "io.github.0xakuti.tiffin.eth" and payload[:1] == b"\x01":
        return 2, eth_accounts(payload)
    if app_id == "io.github.0xakuti.tiffin.passwords":
        return 2, passwords_app(st, payload)
    if app_id == "io.github.0xakuti.tiffin.dice":
        return 2, dice_app(st, payload)
    if app_id == "io.github.0xakuti.tiffin.blackjack":
        return 2, blackjack_app(st, payload)
    return 2, (b"\x00hello" if payload[:1] == b"\x01" else b"\x01")


def notes(st, p):
    """A small app for declared commands: 1 add (str8 name, data), 2 list (str8 name, u16 length,
    u8 kind), 3 remove (str8 name), 4 time (u64): echoes it."""
    db = st.setdefault("notes", {})
    st["last_payload"] = p.hex()
    op, body = p[0], p[1:]
    if op in (1, 3):
        n = body[0]
        name, data = body[1:1 + n].decode(), body[1 + n:]
        if op == 1:
            if name in db:
                return b"\x06"
            db[name] = data.hex()
            return b"\x00"
        return b"\x00" if db.pop(name, None) is not None else b"\x07"
    if op == 2:
        return b"\x00" + b"".join(bytes([len(k)]) + k.encode() + struct.pack("<HB", len(v) // 2, 2)
                                  for k, v in sorted(db.items()))
    if op == 4:
        return b"\x00" + body[:8]
    return b"\x01"


# the nostr app (tiffin-nostr-core `handle`) with a fixed key; every touch approved by a hold
NOSTR_KEY = bytes(31) + b"\x2a"


def nostr_app(p):
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "tools"))
    from tiffin_cli import nostr
    op, body = p[0], p[1:]
    head = bytes([0, 1]) + struct.pack("<H", 300)
    if op == 1 and not body:
        return b"\x00" + nostr.public_key(NOSTR_KEY)
    if op == 2 and len(body) == 32:
        return head + nostr.schnorr_sign(NOSTR_KEY, body)
    if op in (3, 4) and len(body) > 32:
        try:
            conv = nostr.conversation_key(NOSTR_KEY, body[:32])
            if op == 3:
                return head + base64.b64decode(nostr.nip44_encrypt(conv, body[32:].decode()))
            return head + nostr.nip44_decrypt(conv, base64.b64encode(body[32:]).decode()).encode()
        except (nostr.NostrError, UnicodeDecodeError):
            return b"\x06"
    return b"\x01"


def eth_accounts(p):
    """The eth app's accounts list (tiffin-ledger-eth `tiffin_request`), made-up addresses."""
    if len(p) != 7 or p[1] not in (1, 2) or not 1 <= p[6] <= 10:
        return b"\x01"
    first = struct.unpack_from("<I", p, 2)[0]
    out = b"\x00"
    for n in range(first, first + p[6]):
        path = f"m/44'/60'/{n}'/0/0" if p[1] == 1 else f"m/44'/60'/0'/0/{n}"
        addr = "0x" + hashlib.sha256(path.encode()).hexdigest()[:40]
        out += struct.pack("<I", n) + bytes([len(path)]) + path.encode() + bytes([len(addr)]) + addr.encode()
    return out


def _text(b, i, lo, hi):
    """A length-prefixed UTF-8 text at b[i] (lo-hi bytes): (text, next index), or None."""
    if i >= len(b) or not lo <= b[i] <= hi or i + 1 + b[i] > len(b):
        return None
    try:
        return b[i + 1:i + 1 + b[i]].decode(), i + 1 + b[i]
    except UnicodeDecodeError:
        return None


def _t8(s):
    return bytes([len(s.encode())]) + s.encode()


PW_SETS = [(1, "abcdefghijklmnopqrstuvwxyz"), (2, "ABCDEFGHIJKLMNOPQRSTUVWXYZ"), (4, "0123456789"), (8, "!#$%&*+-=?@^_")]


def _make_password(n, classes):
    import secrets
    sets = [cs for bit, cs in PW_SETS if classes & bit]
    if not sets or classes & ~0x0F or not 8 <= n <= 64:
        return None
    while True:
        pw = "".join(secrets.choice("".join(sets)) for _ in range(n))
        if all(any(c in cs for c in pw) for cs in sets):
            return pw


def passwords_app(st, p):
    """The passwords app (tiffin-passwords-core `handle`); every touch approved."""
    db = st.setdefault("passwords", {})
    op = p[:1]
    if op == b"\x01" and len(p) == 1:
        return b"\x00" + b"".join(_t8(n) + _t8(u) for n, (u, _) in sorted(db.items()))
    if op == b"\x05" and len(p) == 3:
        pw = _make_password(p[1], p[2])
        return b"\x01" if pw is None else b"\x00" + _t8(pw)
    name = _text(p, 1, 1, 24)
    if op == b"\x02" and name:
        user = _text(p, name[1], 0, 40)
        if not user or len(p) < user[1] + 2:
            return b"\x01"
        n, classes, given = p[user[1]], p[user[1] + 1], p[user[1] + 2:]
        if name[0] in db:
            return b"\x02"
        if len(db) >= 30:
            return b"\x04"
        pw = given.decode() if n == 0 and 1 <= len(given) <= 64 else _make_password(n, classes) if not given else None
        if pw is None:
            return b"\x01"
        db[name[0]] = [user[0], pw]
        return b"\x00" + _t8(pw)
    if op in (b"\x03", b"\x04") and name and name[1] == len(p):
        if name[0] not in db:
            return b"\x03"
        if op == b"\x04":
            del db[name[0]]
            return b"\x00"
        return b"\x00" + _t8(db[name[0]][0]) + _t8(db[name[0]][1])
    return b"\x01"


GAME_KEY = 7  # the P-256 scalar of the fake dice and blackjack apps


def _p256():
    from cryptography.hazmat.primitives.asymmetric import ec
    return ec.derive_private_key(GAME_KEY, ec.SECP256R1())


def _p256_public():
    pub = _p256().public_key().public_numbers()
    return pub.x.to_bytes(32, "big") + pub.y.to_bytes(32, "big")


def _p256_sign(msg):
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
    r, s = decode_dss_signature(_p256().sign(msg, ec.ECDSA(hashes.SHA256())))
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def dice_app(st, p):
    """The dice app (tiffin-fair `dice`)."""
    import secrets
    d = st.setdefault("dice", {"session": secrets.token_hex(8), "rolls": 0})
    if p == b"\x01":
        return b"\x00" + _p256_public()
    if len(p) >= 3 and p[0] in (2, 3) and 1 <= p[1] <= 10 and 2 <= p[2] <= 100:
        count, sides, nonce = p[1], p[2], p[3:]
        dice = bytes(secrets.randbelow(sides) + 1 for _ in range(count))
        if p[0] == 3 and not nonce:
            text = " + ".join(map(str, dice)) + (f" = {sum(dice)}" if count > 1 else "")
            return b"\x00" + text.encode()
        if p[0] == 2 and len(nonce) <= 32:
            d["rolls"] += 1
            head = bytes.fromhex(d["session"]) + struct.pack("<I", d["rolls"]) + bytes([sides, count]) + dice
            sig = _p256_sign(b"tiffin.dice.v1\0" + head + bytes([len(nonce)]) + nonce)
            return b"\x00" + head + sig
    return b"\x01"


def _bj_total(cards):
    t = sum(1 if c % 13 == 0 else 10 if c % 13 >= 9 else c % 13 + 1 for c in cards)
    soft = any(c % 13 == 0 for c in cards) and t + 10 <= 21
    return t + 10 if soft else t


def _bj_natural(cards):
    return len(cards) == 2 and _bj_total(cards) == 21


def blackjack_app(st, p):
    """The blackjack app (tiffin-fair `blackjack`): the same deck, signatures and rules. A
    `deck` in the state (52 card numbers) deals that deck next, for tests."""
    import secrets
    g = st.setdefault("blackjack", {"chips": 100, "hands": 0, "hand": None})
    h = g["hand"]
    playing = h is not None and h["outcome"] == 0

    def settle():
        p_, (pn, dn) = _bj_total(h["player"]), (_bj_natural(h["player"]), _bj_natural(h["dealer"]))
        if p_ <= 21 and not pn and not dn:
            while _bj_total(h["dealer"]) < 17:
                h["dealer"].append(h["deck"][h["next"]])
                h["next"] += 1
        d = _bj_total(h["dealer"])
        bet = h["bet"]
        h["outcome"], h["paid"] = ((4, 0) if p_ > 21 else (3, bet) if pn and dn else (2, bet + bet * 3 // 2) if pn
                                   else (4, 0) if dn else (1, 2 * bet) if d > 21 or p_ > d else (3, bet) if p_ == d
                                   else (4, 0))
        g["chips"] += h["paid"]

    if p == b"\x01":
        return b"\x00" + _p256_public()
    if p[:1] == b"\x03" and len(p) == 21:
        bet = struct.unpack_from("<I", p, 1)[0]
        if playing:
            return b"\x02"
        if not 1 <= bet <= g["chips"]:
            return b"\x04"
        deck = g.pop("deck", None) or secrets.SystemRandom().sample(range(52), 52)
        salt = secrets.token_bytes(16)
        commit = hashlib.sha256(b"tiffin.deck.v1\0" + salt + bytes(deck)).digest()
        g["hands"] += 1
        g["chips"] -= bet
        sig = _p256_sign(b"tiffin.blackjack.v1\0" + struct.pack("<I", g["hands"]) + p[5:] + commit)
        h = g["hand"] = {"no": g["hands"], "bet": bet, "seed": p[5:].hex(), "salt": salt.hex(), "deck": deck,
                         "commit": commit.hex(), "sig": sig.hex(), "next": 4, "player": [deck[0], deck[2]],
                         "dealer": [deck[1], deck[3]], "outcome": 0, "paid": 0}
        if _bj_natural(h["player"]) or _bj_natural(h["dealer"]):
            settle()
    elif p in (b"\x04", b"\x05", b"\x06"):
        if not playing:
            return b"\x03"
        if p == b"\x06":
            if len(h["player"]) != 2 or g["chips"] < h["bet"]:
                return b"\x04"
            g["chips"] -= h["bet"]
            h["bet"] *= 2
        if p != b"\x05":
            h["player"].append(h["deck"][h["next"]])
            h["next"] += 1
        if p != b"\x04" or _bj_total(h["player"]) >= 21:
            settle()
    elif p == b"\x07":
        if playing:
            return b"\x02"
        if g["chips"]:
            return b"\x04"
        g["chips"] = 100
    elif p != b"\x02":
        return b"\x01"
    out = b"\x00" + struct.pack("<II", g["chips"], g["hands"])
    if h is None:
        return out + b"\x00"
    over = h["outcome"] != 0
    dealer = h["dealer"] if over else h["dealer"][:1]
    out += bytes([2 if over else 1]) + struct.pack("<IIBI", h["no"], h["bet"], h["outcome"], h["paid"])
    out += bytes.fromhex(h["seed"] + h["commit"] + h["sig"])
    out += bytes([len(h["player"])]) + bytes(h["player"]) + bytes([len(dealer)]) + bytes(dealer)
    return out + (bytes.fromhex(h["salt"]) + bytes(h["deck"]) if over else b"")


MAX_PAYLOAD = 2048  # tiffin-frames


def frame(kind, seq, payload):
    body = b"BF" + bytes([1, kind]) + struct.pack("<IBBH", seq, 0, 0, len(payload)) + payload
    return body + struct.pack("<I", zlib.crc32(body))


def main():
    verb = sys.argv[1]
    data = sys.stdin.buffer.read()
    st = load()
    i, n = 0, 0
    while i < len(data):
        seq, tlen, plen = struct.unpack_from("<I", data, i + 4)[0], data[i + 8], struct.unpack_from("<H", data, i + 10)[0]
        target = data[i + 12:i + 12 + tlen].decode()
        payload = data[i + 12 + tlen:i + 12 + tlen + plen]
        i += 12 + tlen + plen + 4
        kind, reply = handle(st, target, payload)
        # the device answers `toolarge` (a reply this big is a bug on its side)
        assert len(reply) <= MAX_PAYLOAD, f"a {len(reply)}-byte reply doesn't fit in a frame"
        print("FRAME " + frame(kind, seq, reply).hex())
        n += 1
    save(st)
    print(f"OK {verb} frames={n}")


if __name__ == "__main__":
    main()
