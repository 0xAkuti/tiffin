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
    msg = b"tiffin.app.v1\0" + struct.pack("<4I", fmt, version, word, n) + app_id + dev + code
    ident = hashlib.sha512(b"tiffin.id.v1\0" + dev + struct.pack("<I", n) + app_id).digest()[:32]
    # libs/tiffin-manifest: RAM in 4 KiB pages above 16 bits of permissions
    perms, ram = word & 0xFFFF, (word >> 16) * 4096
    return {"app_id": app_id.decode(), "version": version, "perms": perms, "dev": dev, "code": code,
            "ok": fmt == 2 and ram > 0 and verify(dev, sig, msg), "identity": ident, "ram": ram}


def store_err(code):
    return bytes([ST_STORE]) + struct.pack("<I", code)


def start(st, image, man):
    m = manifest(man)
    if hashlib.sha512(b"tiffin.code.v1\0" + image[4:]).digest() != m["code"]:
        return b"\x03"
    if not m["ok"] or m["perms"] & 0xFF00 or any(a["identity"] == m["identity"].hex() for a in st["apps"]):
        return b"\x04"
    pid = next(p for p in range(9, 32) if all(a["pid"] != p for a in st["apps"]))
    st["apps"].append({"pid": pid, "app_id": m["app_id"], "version": m["version"], "perms": m["perms"],
                       "identity": m["identity"].hex(), "dev": m["dev"][:8].hex(), "runtime": True,
                       "ram_limit": m["ram"]})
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
    """0x1a-0x1e: as keystore setup.rs and the manager (touch assumed)."""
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
    signed = bytes([mode, n]) + host + dev + (sealed[:n + 16] if mode == 2 and ok_len else b"")
    if not owned(st, sig, b"tiffin.owner.v1\0\x03" + ch + hashlib.sha512(signed).digest()):
        return store_err(1)
    if st["origin"]:
        return store_err(12)
    if not ok_len:
        return store_err(7)
    shared = X25519PrivateKey.from_private_bytes(bytes.fromhex(s["secret"])).exchange(X25519PublicKey.from_public_bytes(host))
    key = hkdf(b"tiffin.setup.v1", shared, dev + host)
    if mode == 1:
        entropy = os.urandom(n)
        st["pending"] = {"entropy": entropy.hex(), "key": key.hex()}
        return bytes([0, n]) + AESGCMSIV(key).encrypt(bytes([1]) + bytes(11), entropy, None)
    if mode == 2:
        try:
            entropy = AESGCMSIV(key).decrypt(bytes(12), sealed[:n + 16], None)
        except Exception:
            return store_err(7)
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
        lines += [f"- firmware {st.get('firmware', '2026.12.03')} ledger\n", f"- bootwait {int(st.get('bootwait', True))}\n"]
        return "".join(lines).encode()
    op, body = p[0], p[1:]
    if 0x1a <= op <= 0x1e:
        return setup_op(st, op, body)
    if 0x20 <= op <= 0x24:
        return backup_op(st, op, body)
    up = bytes.fromhex(st["upload"])
    if op == 0x10:
        total, image_len = struct.unpack("<II", body[:8])
        st["upload"], st["upload_image"], st["stream"], st["loaded"] = "00" * total, image_len, None, True
        return b"\x00"
    if op == 0x28:  # as usb-bao1x manager.rs: a kept app streamed into the store
        total, image_len = struct.unpack("<II", body[368:376])
        st["stream"] = {"sig": body[:64].hex(), "hash": body[64:128].hex(), "man": body[128:368].hex(),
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
