#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Stands in for `tools/board console LINE` with a Dabao running bao-age: answers USB router
frames for `org.bao.age` like the device does, with a fixed test key."""
import base64
import sys

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

KEY = X25519PrivateKey.from_private_bytes(bytes(range(32)))
PK = KEY.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
APP_IDENTITY = bytes(range(100, 132))
TARGETS = ("org.bao.age", "org.bao.age@" + APP_IDENTITY.hex())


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
            return b"\x00" + ChaCha20Poly1305(wrap).decrypt(b"\0" * 12, body, None)
        except InvalidTag:
            return b"\x01"
    return b"\x04"


if __name__ == "__main__":
    assert sys.argv[1] == "console"
    words = sys.argv[2].split(" ")
    assert words[0] == "~bao" and len(words) == 4
    print("[console] some unrelated console output")
    if words[2] not in TARGETS:
        print(f"\r\n~bao {words[1]} err noapp\r")
    else:
        r = answer(base64.b64decode(words[3]))
        print(f"\r\n~bao {words[1]} ok {len(r)} {base64.b64encode(r).decode()}\r")
    print("OK console mode=xous bytes=100")
