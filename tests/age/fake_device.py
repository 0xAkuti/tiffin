#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Stands in for `tools/board console LINE` with a Dabao running bao-age: answers
`age recipient` and `age unwrap SHARE BODY` like dabao-console does, with a fixed test key."""
import sys

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

KEY = X25519PrivateKey.from_private_bytes(bytes(range(32)))
PK = KEY.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def bech32(hrp, data):
    acc = bits = 0
    d5 = []
    for b in data:
        acc, bits = acc << 8 | b, bits + 8
        while bits >= 5:
            bits -= 5
            d5.append(acc >> bits & 31)
    if bits:
        d5.append(acc << (5 - bits) & 31)
    chk = 1
    for v in [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp] + d5 + [0] * 6:
        top = chk >> 25
        chk = (chk & 0x1FFFFFF) << 5 ^ v
        for i, g in enumerate((0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)):
            chk ^= g if (top >> i) & 1 else 0
    chk ^= 1
    return hrp + "1" + "".join(CHARSET[v] for v in d5) + "".join(CHARSET[chk >> 5 * (5 - i) & 31] for i in range(6))


def answer(words):
    if words == ["age", "recipient"]:
        return "recipient " + bech32("age", PK)
    if len(words) == 4 and words[:2] == ["age", "unwrap"]:
        share, body = bytes.fromhex(words[2]), bytes.fromhex(words[3])
        shared = KEY.exchange(X25519PublicKey.from_public_bytes(share)) if any(share) else b"\0" * 32
        if not any(shared):
            return "error BadInput"
        wrap = HKDF(SHA256(), 32, share + PK, b"age-encryption.org/v1/X25519").derive(shared)
        try:
            return "file-key " + ChaCha20Poly1305(wrap).decrypt(b"\0" * 12, body, None).hex()
        except InvalidTag:
            return "error NotMine"
    return "error BadInput"


if __name__ == "__main__":
    assert sys.argv[1] == "console"
    line = sys.argv[2]
    print(f"{line}[console] {line}")
    print("age: " + answer(line.split()))
    print()
    print("OK console mode=xous bytes=100")
