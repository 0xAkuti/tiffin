#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Stands in for `tools/board frame` with a Dabao running tiffin-age: answers USB router
frames for `io.github.0xakuti.tiffin.age` like the device does (`board frame`), with a fixed test key."""
import os
import struct
import sys
import zlib

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

KEY = X25519PrivateKey.from_private_bytes(bytes(range(32)))
PK = KEY.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
APP_IDENTITY = bytes(range(100, 132))
TARGETS = ("io.github.0xakuti.tiffin.age", "io.github.0xakuti.tiffin.age@" + APP_IDENTITY.hex())


def answer(payload):
    """The age app's reply to one frame payload."""
    if payload == b"\x01":
        return b"\x00" + PK + APP_IDENTITY
    if len(payload) == 65 and payload[0] == 2:
        share, body = payload[1:33], payload[33:]
        shared = KEY.exchange(X25519PublicKey.from_public_bytes(share)) if any(share) else b"\0" * 32
        if not any(shared):
            return b"\x04"  # the key service refuses low-order shares: BadInput
        wrap = HKDF(SHA256(), 32, share + PK, b"age-encryption.org/v1/X25519").derive(shared)
        try:
            key = ChaCha20Poly1305(wrap).decrypt(b"\0" * 12, body, None)
        except InvalidTag:
            return b"\x01"
        # app 2.4: how it was approved and the window's seconds left (FAKE_AGE_HOW="1 300")
        how = os.environ.get("FAKE_AGE_HOW")
        if how:
            h, left = map(int, how.split())
            return b"\x00" + key + bytes([h]) + left.to_bytes(2, "little")
        return b"\x00" + key
    return b"\x04"


def frame(kind, seq, payload):
    body = b"BF" + bytes([1, kind]) + struct.pack("<IBBH", seq, 0, 0, len(payload)) + payload
    return body + struct.pack("<I", zlib.crc32(body))


if __name__ == "__main__":
    assert sys.argv[1:] == ["frame"]
    req = sys.stdin.buffer.read()
    assert req[:2] == b"BF" and zlib.crc32(req[:-4]) == struct.unpack_from("<I", req, len(req) - 4)[0]
    seq, tlen = struct.unpack_from("<I", req, 4)[0], req[8]
    target, payload = req[12:12 + tlen].decode(), req[12 + tlen:-4]
    if target not in TARGETS:
        reply = frame(3, seq, b"noapp")
    else:
        reply = frame(2, seq, answer(payload))
    print("FRAME " + reply.hex())
    print("OK frame bytes=%d" % len(reply))
