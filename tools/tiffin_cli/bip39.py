# SPDX-License-Identifier: Apache-2.0
"""BIP39 words <-> entropy (English list), for device setup (docs/recovery.md).

Only the entropy encoding: no seed derivation and no passphrase. The device turns the entropy
into its master with HKDF and keeps nothing else.
"""
import hashlib
import os
import unicodedata

_LIST = os.path.join(os.path.dirname(os.path.abspath(__file__)), "bip39-english.txt")
# SHA-256 of the canonical english.txt (github.com/bitcoin/bips, bip-0039)
_LIST_SHA256 = "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda"
_words = None


class Bip39Error(ValueError):
    pass


def wordlist():
    global _words
    if _words is None:
        with open(_LIST, "rb") as fh:
            raw = fh.read()
        if hashlib.sha256(raw).hexdigest() != _LIST_SHA256:
            raise Bip39Error(f"{_LIST} is not the BIP39 English word list")
        _words = raw.decode("ascii").split()
    return _words


def entropy_len_ok(n):
    return 16 <= n <= 32 and n % 4 == 0


def to_words(entropy):
    if not entropy_len_ok(len(entropy)):
        raise Bip39Error("entropy must be 16, 20, 24, 28 or 32 bytes")
    bits = len(entropy) * 8
    cs = bits // 32
    n = int.from_bytes(entropy, "big") << cs | hashlib.sha256(entropy).digest()[0] >> (8 - cs)
    total = bits + cs
    wl = wordlist()
    return [wl[(n >> (total - 11 * (i + 1))) & 0x7FF] for i in range(total // 11)]


def normalize(phrase):
    """Words of a phrase as typed: NFKD, lower case, any whitespace."""
    return unicodedata.normalize("NFKD", phrase).lower().split()


def to_entropy(words):
    """Entropy of a list of words; raises Bip39Error naming what is wrong."""
    if len(words) not in (12, 15, 18, 21, 24):
        raise Bip39Error(f"{len(words)} words: a BIP39 phrase has 12, 15, 18, 21 or 24")
    wl = wordlist()
    index = {w: i for i, w in enumerate(wl)}
    # the first four letters name a word in the English list (as on metal backups)
    prefix = {w[:4]: i for i, w in enumerate(wl)}
    n = 0
    for k, w in enumerate(words, 1):
        i = index.get(w)
        if i is None and len(w) == 4:
            i = prefix.get(w)
        if i is None:
            raise Bip39Error(f"word {k} ({w!r}) is not in the BIP39 English list")
        n = n << 11 | i
    total = len(words) * 11
    cs = total // 33
    bits = total - cs
    entropy = (n >> cs).to_bytes(bits // 8, "big")
    if n & ((1 << cs) - 1) != hashlib.sha256(entropy).digest()[0] >> (8 - cs):
        raise Bip39Error("the checksum doesn't match: a word is wrong or out of order")
    return entropy
