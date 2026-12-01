#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""age-plugin-tiffin: decrypt age files with the X25519 identity held by a Dabao (docs/age.md).

Senders need no plugin: the device's recipients are a normal `age1...` X25519 recipient and,
for files that must stay secret against future quantum computers, an `age1pq1...` post-quantum
recipient (ML-KEM-768 + X25519, age v1.3). To decrypt, age runs this plugin, which hands each
X25519 or mlkem768x25519 stanza to the device. The device opens the stanza and returns only the
16-byte file key; the private keys never leave it. One identity file serves both. Since app
2.3 the device gives a file key only after a touch (a double tap refuses).

    age-plugin-tiffin --identity > tiffin.txt     # ask the device; prints identity and recipients
    age -r age1... -o file.age file          # anyone encrypts, plain age
    age -r age1pq1... -o file.age file       # post-quantum (age v1.3 or later)
    age -d -i tiffin.txt file.age > file        # age runs this plugin to decrypt
    age-plugin-tiffin --pq-recipient            # just the post-quantum recipient

Installed with the tiffin CLI as `age-plugin-tiffin` (age finds plugins on PATH). It talks to the
device's age app (`io.github.0xakuti.tiffin.age`) through the USB router; it finds the Dabao plugged into
this computer, or uses TIFFIN_TRANSPORT (see `tiffin --help`).

Standard library only (plus hidapi where Linux hidraw isn't available).
"""
import base64
import os
import sys
import time

import tiffinlib

HRP = "age-plugin-tiffin-"
CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


# --- Bech32 (BIP 173, without the 90 character limit, as age uses it) ---

def _polymod(values):
    gen = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
    chk = 1
    for v in values:
        b = chk >> 25
        chk = (chk & 0x1FFFFFF) << 5 ^ v
        for i in range(5):
            chk ^= gen[i] if (b >> i) & 1 else 0
    return chk


def _expand(hrp):
    return [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]


def _convert(data, frm, to, pad):
    acc = bits = 0
    out = []
    for v in data:
        acc = acc << frm | v
        bits += frm
        while bits >= to:
            bits -= to
            out.append(acc >> bits & (1 << to) - 1)
    if pad and bits:
        out.append(acc << (to - bits) & (1 << to) - 1)
    elif not pad and (bits >= frm or acc & (1 << bits) - 1):
        raise ValueError("bad bech32 padding")
    return out


def bech32_encode(hrp, data):
    d5 = _convert(data, 8, 5, True)
    pm = _polymod(_expand(hrp) + d5 + [0] * 6) ^ 1
    return hrp + "1" + "".join(CHARSET[v] for v in d5) + "".join(CHARSET[pm >> 5 * (5 - i) & 31] for i in range(6))


def bech32_decode(s):
    if s.lower() != s and s.upper() != s:
        raise ValueError("mixed case")
    s = s.lower()
    pos = s.rfind("1")
    if pos < 1 or pos + 7 > len(s):
        raise ValueError("bad bech32")
    hrp, d5 = s[:pos], [CHARSET.index(c) for c in s[pos + 1:]]
    if _polymod(_expand(hrp) + d5) != 1:
        raise ValueError("bad bech32 checksum")
    return hrp, bytes(_convert(d5[:-6], 5, 8, False))


def identity_string(pk, app_identity):
    """The plugin identity: the device's X25519 public key and the age app's identity."""
    return bech32_encode(HRP, pk + app_identity).upper()


def identity_parse(s):
    """(public key, app identity) of a plugin identity."""
    hrp, data = bech32_decode(s)
    if hrp != HRP or len(data) != 64:
        raise ValueError("not an age-plugin-tiffin identity")
    return data[:32], data[32:]


def recipient_key(s):
    hrp, data = bech32_decode(s)
    if hrp != "age" or len(data) != 32:
        raise ValueError("not an age X25519 recipient")
    return data


# --- Transport to the device: USB router frames (docs/usb-router.md) ---

APP_ID = "io.github.0xakuti.tiffin.age"
OP_RECIPIENT, OP_UNWRAP, OP_PQ_RECIPIENT, OP_PQ_UNWRAP = 1, 2, 3, 4
PQ_PK_LEN, PQ_ENC_LEN = 1216, 1120
ST_OK, ST_NOT_MINE = 0, 1
# how a file key was approved (app 2.4 and later): a tap, a hold that opened a touch window, the
# open window (docs/touch.md)
HOW_TOUCH, HOW_OPENED, HOW_WINDOW = 0, 1, 2
ST_NAMES = {3: "NoKey", 4: "BadInput", 5: "nobody touched the Dabao", 6: "refused on the Dabao"}


class Device:
    """The age app behind the USB router (frames and transport: tools/tiffinlib.py)."""

    def __init__(self, spec, target=APP_ID):
        self.transport, self.target = tiffinlib.Transport(spec), target

    def request(self, payload):
        return self.transport.request(self.target, payload)

    def recipient(self):
        """(X25519 public key, app identity) of the age app."""
        r = self.request(bytes([OP_RECIPIENT]))
        if len(r) != 65 or r[0] != ST_OK:
            raise RuntimeError(f"device: {ST_NAMES.get(r[0], r[0]) if r else 'empty reply'}")
        return r[1:33], r[33:]

    def unwrap(self, share, body):
        """(file key, how it was approved, seconds left in the touch window), or None if the
        stanza is not for this device."""
        return self._file_key(self.request(bytes([OP_UNWRAP]) + share + body))

    def window_left(self, identity):
        """Seconds left in the age app's touch window, or None (none open, or not known)."""
        try:
            apps = tiffinlib.device_apps(self.transport)
        except Exception:
            return None
        prefix = identity[:8].hex()
        return next((a["touch_left"] for a in apps if a["identity"] == prefix and a["touch_left"]), None)

    def pq_recipient(self):
        """(post-quantum public key, app identity) of the age app (app 2.2 and later)."""
        r = self.request(bytes([OP_PQ_RECIPIENT]))
        if len(r) != 1 + PQ_PK_LEN + 32 or r[0] != ST_OK:
            if r and r[0] == 4:
                raise RuntimeError("the Dabao's age app is too old for post-quantum recipients: tiffin update age")
            raise RuntimeError(f"device: {ST_NAMES.get(r[0], r[0]) if r else 'empty reply'}")
        return r[1:1 + PQ_PK_LEN], r[1 + PQ_PK_LEN:]

    def pq_unwrap(self, enc, body):
        """The file key from an mlkem768x25519 stanza, or None if it is not for this device."""
        return self._file_key(self.request(bytes([OP_PQ_UNWRAP]) + enc + body))

    @staticmethod
    def _file_key(r):
        if len(r) == 17 and r[0] == ST_OK:
            return r[1:], HOW_TOUCH, 0
        if len(r) == 20 and r[0] == ST_OK:
            return r[1:17], r[17], int.from_bytes(r[18:20], "little")
        if r == bytes([ST_NOT_MINE]):
            return None
        raise RuntimeError(f"device: {ST_NAMES.get(r[0], r[0]) if r else 'empty reply'}")


def device(app_identity=None):
    """The age app; pinned to `app_identity` if given (docs/usb-router.md). Without a pin,
    TIFFIN_AGE_TARGET may name it, e.g. io.github.0xakuti.tiffin.age@1a2b3c4d when two apps claim the id."""
    target = os.environ.get("TIFFIN_AGE_TARGET", APP_ID)
    if app_identity is not None:
        target = f"{APP_ID}@{app_identity.hex()}"
    return Device(os.environ.get("TIFFIN_TRANSPORT"), target)


# --- age plugin protocol (age-plugin specification, identity-v1) ---

def b64d(s):
    if "=" in s or "\n" in s:
        raise ValueError("bad base64")
    return base64.b64decode(s + "=" * (-len(s) % 4), validate=True)


def b64d_canonical(s, n):
    """`n` bytes from unpadded base64 that is exactly how age writes them, else None."""
    try:
        b = b64d(s)
    except ValueError:
        return None
    return b if len(b) == n and b64e(b) == s else None


def b64e(b):
    return base64.b64encode(b).decode().rstrip("=")


def read_stanza(inp):
    """(args, body) of the next stanza; args[0] is its type."""
    line = inp.readline()
    if not line:
        raise EOFError
    line = line.rstrip("\n")
    if not line.startswith("-> "):
        raise ValueError(f"bad stanza line {line!r}")
    args, body = line[3:].split(" "), ""
    while True:
        l = inp.readline()
        if not l.endswith("\n"):
            raise EOFError
        l = l.rstrip("\n")
        body += l
        if len(l) < 64:
            return args, b64d(body)


def write_stanza(out, args, body=b""):
    enc = b64e(body)
    out.write("-> " + " ".join(args) + "\n")
    for i in range(0, len(enc), 64):
        out.write(enc[i:i + 64] + "\n")
    if len(enc) % 64 == 0:
        out.write("\n")
    out.flush()


def send(inp, out, args, body=b""):
    """A phase-2 command; returns age's response type (`ok`, `fail`, ...)."""
    write_stanza(out, args, body)
    return read_stanza(inp)[0][0]


def identity_v1(inp, out):
    identities, stanzas = [], {}
    while True:
        args, body = read_stanza(inp)
        if args[0] == "done":
            break
        if args[0] == "add-identity" and len(args) == 2:
            identities.append(args[1])
        elif args[0] == "recipient-stanza" and len(args) >= 3:
            stanzas.setdefault(int(args[1]), []).append((args[2:], body))
        # anything else (grease, later extensions) is ignored, as the spec asks

    try:
        parsed = [identity_parse(i) for i in identities]
    except ValueError as e:
        send(inp, out, ["error", "identity", "0"], str(e).encode())
        write_stanza(out, ["done"])
        return
    # one Dabao per plugin run: the first identity (age passes ours only)
    pk, app_identity = parsed[0]
    try:
        dev = device(app_identity)
        dev_key, dev_identity = dev.recipient()
    except Exception as e:
        send(inp, out, ["error", "identity", "0"], f"Dabao: {e}".encode())
        write_stanza(out, ["done"])
        return
    if (dev_key, dev_identity) != (pk, app_identity):
        send(inp, out, ["error", "identity", "0"], b"the connected Dabao does not hold this identity")
        write_stanza(out, ["done"])
        return

    asked = False
    for index in sorted(stanzas):
        for pos, (args, body) in enumerate(stanzas[index]):
            # X25519: `-> X25519 <share>`; mlkem768x25519: `-> mlkem768x25519 <enc>`; both with
            # a 32-byte body (age spec). Others aren't ours; malformed ones are skipped.
            if args[0] not in ("X25519", "mlkem768x25519") or len(args) != 2 or len(body) != 32:
                continue
            pq = args[0] == "mlkem768x25519"
            arg = b64d_canonical(args[1], PQ_ENC_LEN if pq else 32)
            if arg is None:
                continue
            if not asked:
                # age shows this while the device waits (it asks only if the stanza is its own)
                send(inp, out, ["msg"], touch_message(dev.window_left(app_identity)))
                asked = True
            try:
                got = dev.pq_unwrap(arg, body) if pq else dev.unwrap(arg, body)
            except Exception as e:
                send(inp, out, ["error", "stanza", str(index), str(pos)], f"Dabao: {e}".encode())
                break
            if got is not None:
                key, how, _ = got
                send(inp, out, ["file-key", str(index)], key)
                if how == HOW_OPENED:
                    send(inp, out, ["msg"], b"Unlocked for 5 minutes: more files decrypt without a touch (tiffin lock ends it)")
                break
    write_stanza(out, ["done"])


def touch_message(left):
    """What age shows before a decryption: `left` seconds of an open touch window, or None."""
    if left:
        mins = f"{(left + 59) // 60} more min" if left > 60 else f"{left} more s"
        return f"The Dabao is unlocked for age ({mins}; tiffin lock ends it)".encode()
    return b"Touch the Dabao to decrypt (hold 2 s: no more touches for 5 minutes; double tap refuses)"


def recipient_v1(inp, out):
    while read_stanza(inp)[0][0] != "done":
        pass
    send(inp, out, ["error", "internal"], b"encrypt to the device's age1... recipient; it needs no plugin")
    write_stanza(out, ["done"])


def main():
    try:
        run(sys.argv[1:])
    except RuntimeError as e:
        hint = ""
        if "ambiguous" in str(e):
            hint = ("\nTwo apps claim io.github.0xakuti.tiffin.age. Pick the one signed by the key you trust, e.g.\n"
                    "TIFFIN_AGE_TARGET=io.github.0xakuti.tiffin.age@<identity prefix> age-plugin-tiffin --identity")
        sys.exit(f"age-plugin-tiffin: {e}{hint}")


def run(args):
    if args == ["--age-plugin=identity-v1"]:
        identity_v1(sys.stdin, sys.stdout)
    elif args == ["--age-plugin=recipient-v1"]:
        recipient_v1(sys.stdin, sys.stdout)
    elif args == ["--identity"]:
        pk, app_identity = device().recipient()
        recipient = bech32_encode("age", pk)
        print(f"# created: {time.strftime('%Y-%m-%dT%H:%M:%S%z')}")
        print(f"# app: {APP_ID}@{app_identity.hex()}")
        print(f"# recipient: {recipient}")
        try:
            pq = bech32_encode("age1pq", device().pq_recipient()[0])
            print(f"# post-quantum recipient: {pq}")
        except RuntimeError as e:
            pq = None
            print(f"age-plugin-tiffin: no post-quantum recipient: {e}", file=sys.stderr)
        print(identity_string(pk, app_identity))
        print(f"Recipient: {recipient}", file=sys.stderr)
        if pq:
            print(f"Post-quantum recipient: {pq}", file=sys.stderr)
    elif args == ["--recipient"]:
        print(bech32_encode("age", device().recipient()[0]))
    elif args == ["--pq-recipient"]:
        print(bech32_encode("age1pq", device().pq_recipient()[0]))
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()
