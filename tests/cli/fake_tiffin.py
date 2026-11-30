#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Stands in for `tools/board frame|frames` with a Dabao running Tiffin: the router's app table, the app
manager (upload, start, unload) and the owner-signed app store, with the device's checks
(manifest and owner signatures, code hash, system permissions, rollback, three slots). State
lives in $FAKE_STATE (JSON) between calls. Apps answer op 1 with b"\\0hello".

Device setup (keystore `setup.rs`) too: every setup and reset is treated as touched; the
master it would keep is in the state for tests to compare.
"""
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


def load():
    try:
        with open(os.environ["FAKE_STATE"]) as fh:
            return json.load(fh)
    except FileNotFoundError:
        return {"apps": FIRMWARE, "upload": "", "owner": None, "challenge": None, "store": [None, None, None],
                "master": None, "origin": 0, "setup": None, "pending": None, "data": "records"}


def save(st):
    with open(os.environ["FAKE_STATE"], "w") as fh:
        json.dump(st, fh)


def verify(pk, sig, msg):
    try:
        Ed25519PublicKey.from_public_bytes(pk).verify(sig, msg)
        return True
    except InvalidSignature:
        return False


def manifest(m):
    fmt, version, perms, n = struct.unpack_from("<4I", m, 0)
    app_id, dev, code, sig = m[16:16 + n], m[80:112], m[112:176], m[176:240]
    msg = b"tiffin.app.v1\0" + struct.pack("<4I", fmt, version, perms, n) + app_id + dev + code
    ident = hashlib.sha512(b"tiffin.id.v1\0" + dev + struct.pack("<I", n) + app_id).digest()[:32]
    return {"app_id": app_id.decode(), "version": version, "perms": perms, "dev": dev, "code": code,
            "ok": verify(dev, sig, msg), "identity": ident}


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
                       "identity": m["identity"].hex(), "dev": m["dev"][:8].hex(), "runtime": True})
    return bytes([0, pid]) + m["identity"]


def hkdf(salt, ikm, info=b""):
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    return HKDF(hashes.SHA256(), 32, salt, info).derive(ikm)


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
        st["master"], st["origin"] = hkdf(b"tiffin.master.v1", entropy).hex(), 2
        return b"\x00"
    s, st["setup"], st["pending"] = st["setup"], None, None  # single use
    if s is None:
        return store_err(8)
    if not st["owner"]:
        return store_err(2)
    owner, ch, dev = bytes.fromhex(st["owner"]), bytes.fromhex(s["challenge"]), bytes.fromhex(s["public"])
    if op == 0x1e:
        msg = b"tiffin.owner.v1\0\x04" + ch + hashlib.sha512(b"tiffin.reset.v1").digest()
        if len(body) != 64 or not verify(owner, body, msg):
            return store_err(1)
        st["master"], st["origin"], st["data"] = None, 0, ""
        return b"\x00"
    if op != 0x1c or len(body) != 146:
        return b"\x01"
    mode, n, host, sealed, sig = body[0], body[1], body[2:34], body[34:82], body[82:146]
    ok_len = 16 <= n <= 32 and n % 4 == 0
    signed = bytes([mode, n]) + host + dev + (sealed[:n + 16] if mode == 2 and ok_len else b"")
    if not verify(owner, sig, b"tiffin.owner.v1\0\x03" + ch + hashlib.sha512(signed).digest()):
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
        st["master"], st["origin"] = hkdf(b"tiffin.master.v1", entropy).hex(), 3
        return b"\x00"
    if mode == 3:
        st["master"], st["origin"] = os.urandom(32).hex(), 4
        return b"\x00"
    return store_err(7)


def router(st, p):
    if p == b"apps":
        return "".join(f"{a['pid']} verified {a['app_id']} {a['version']} {a['perms']:x} {a['identity'][:16]} "
                       f"{a['dev']}{' runtime' if a['runtime'] else ''}\n" for a in st["apps"]).encode()
    op, body = p[0], p[1:]
    if 0x1a <= op <= 0x1e:
        return setup_op(st, op, body)
    up = bytes.fromhex(st["upload"])
    if op == 0x10:
        st["upload"] = "00" * struct.unpack("<I", body[:4])[0]
        return b"\x00"
    if op == 0x11:
        off = struct.unpack("<I", body[:4])[0]
        data = body[4:]
        up = up[:off] + data + up[off + len(data):]
        st["upload"] = up.hex()
        return b"\x00"
    if op == 0x12:
        return start(st, up, body)
    if op == 0x13:
        hit = [a for a in st["apps"] if a["pid"] == body[0] and a["runtime"]]
        if not hit:
            return b"\x06"
        st["apps"].remove(hit[0])
        return b"\x00"
    if op == 0x15:
        st["challenge"] = os.urandom(32).hex()
        return b"\x00" + bytes.fromhex(st["challenge"])
    if op == 0x19:
        return b"\x00" + bytes([1 if st["owner"] else 0, 0, 0, 0]) + bytes.fromhex(st["owner"] or "00" * 32)
    if op == 0x18:
        if st["owner"]:
            return store_err(3)
        st["owner"] = body[:32].hex()
        return b"\x00"
    if op == 0x17:
        return b"\x00" + "".join(
            f"{i} {s['app_id']} {s['version']} {s['identity']} {s['dev']} {len(s['image']) // 2}\n"
            for i, s in enumerate(st["store"]) if s).encode()
    if op in (0x14, 0x16):
        if not st["owner"]:
            return store_err(2)
        ch, st["challenge"] = st["challenge"], None  # single use
        if ch is None:
            return store_err(8)
        if op == 0x14:
            sig, man = body[:64], body[64:304]
            msg = b"tiffin.owner.v1\0\x01" + bytes.fromhex(ch) + hashlib.sha512(man + up).digest()
            if not verify(bytes.fromhex(st["owner"]), sig, msg):
                return store_err(1)
            m = manifest(man)
            if not m["ok"] or m["perms"] & 0xFF00 or hashlib.sha512(b"tiffin.code.v1\0" + up[4:]).digest() != m["code"]:
                return store_err(4)
            old = [i for i, s in enumerate(st["store"]) if s and s["identity"] == m["identity"].hex()]
            if old and st["store"][old[0]]["version"] > m["version"]:
                return store_err(5)
            free = [i for i, s in enumerate(st["store"]) if s is None]
            if not free:
                return store_err(6)
            st["store"][free[0]] = {"app_id": m["app_id"], "version": m["version"], "identity": m["identity"].hex(),
                                    "dev": m["dev"][:8].hex(), "image": up.hex(), "manifest": man.hex()}
            for i in old:
                st["store"][i] = None
            return b"\x00"
        ident, sig = body[:32], body[32:96]
        msg = b"tiffin.owner.v1\0\x02" + bytes.fromhex(ch) + hashlib.sha512(ident).digest()
        if not verify(bytes.fromhex(st["owner"]), sig, msg):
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
    return 2, (b"\x00hello" if payload[:1] == b"\x01" else b"\x01")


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
        print("FRAME " + frame(kind, seq, reply).hex())
        n += 1
    save(st)
    print(f"OK {verb} frames={n}")


if __name__ == "__main__":
    main()
