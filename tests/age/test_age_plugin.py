# SPDX-License-Identifier: Apache-2.0
"""tools/age-plugin-tiffin against an age client emulator.

The emulator encrypts file keys to X25519 recipients as age does (age spec, "X25519 recipient
stanza") and drives the plugin over the identity-v1 protocol. By default the device is a fake
(`fake_device.py`, same X25519 unwrap in Python). With TIFFIN_LIVE=1 the plugin talks to the real
board through tools/board, so the board's unwrap is checked against this independent encryption.

    python3 -m unittest discover -s tests/age -v
    TIFFIN_LIVE=1 python3 -m unittest discover -s tests/age -v

Needs the `cryptography` package (Debian: python3-cryptography).
"""
import base64
import importlib.machinery
import importlib.util
import os
import subprocess
import sys
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

REPO = Path(__file__).resolve().parents[2]
PLUGIN = REPO / "tools" / "age-plugin-tiffin"
FAKE = Path(__file__).resolve().parent / "fake_device.py"
LIVE = os.environ.get("TIFFIN_LIVE") == "1"

loader = importlib.machinery.SourceFileLoader("age_plugin_tiffin", str(PLUGIN))
spec = importlib.util.spec_from_loader("age_plugin_tiffin", loader)
plugin = importlib.util.module_from_spec(spec)
loader.exec_module(plugin)


def raw(pub):
    return pub.public_bytes(Encoding.Raw, PublicFormat.Raw)


def x25519_stanza(recipient_pk, file_key):
    """(args, body) of an age X25519 stanza wrapping file_key to recipient_pk."""
    eph = X25519PrivateKey.generate()
    share = raw(eph.public_key())
    shared = eph.exchange(X25519PublicKey.from_public_bytes(recipient_pk))
    wrap = HKDF(SHA256(), 32, share + recipient_pk, b"age-encryption.org/v1/X25519").derive(shared)
    body = ChaCha20Poly1305(wrap).encrypt(b"\0" * 12, file_key, None)
    return ["X25519", plugin.b64e(share)], body


def transport():
    if LIVE:
        return f"board:{REPO / 'tools' / 'board'}"
    return f"board:{FAKE}"


def run_plugin(identity, files):
    """Runs identity-v1 like an age client. files: list of stanza lists. Returns the plugin's
    phase-2 commands as (args, body)."""
    env = dict(os.environ, TIFFIN_TRANSPORT=transport())
    p = subprocess.Popen([sys.executable, str(PLUGIN), "--age-plugin=identity-v1"], stdin=subprocess.PIPE,
                         stdout=subprocess.PIPE, text=True, env=env)
    plugin.write_stanza(p.stdin, ["add-identity", identity])
    for i, stanzas in enumerate(files):
        for args, body in stanzas:
            plugin.write_stanza(p.stdin, ["recipient-stanza", str(i)] + args, body)
    plugin.write_stanza(p.stdin, ["grease-x", "ignored"], b"grease")
    plugin.write_stanza(p.stdin, ["done"])
    cmds = []
    while True:
        args, body = plugin.read_stanza(p.stdout)
        if args[0] == "done":
            break
        cmds.append((args, body))
        plugin.write_stanza(p.stdin, ["ok"])
    p.stdin.close()
    p.stdout.close()
    assert p.wait(timeout=120) == 0
    return cmds


class AgePlugin(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dev = plugin.Device(transport())
        cls.pk, cls.app_identity = cls.dev.recipient()
        cls.identity = plugin.identity_string(cls.pk, cls.app_identity)

    def test_bech32_roundtrip(self):
        r = plugin.bech32_encode("age", self.pk)
        self.assertTrue(r.startswith("age1"))
        self.assertEqual(plugin.recipient_key(r), self.pk)
        self.assertEqual(plugin.identity_parse(self.identity), (self.pk, self.app_identity))
        self.assertTrue(self.identity.startswith("AGE-PLUGIN-TIFFIN-1"))

    def test_unwraps_own_stanza_among_others(self):
        fk = os.urandom(16)
        other = raw(X25519PrivateKey.generate().public_key())
        cmds = run_plugin(self.identity, [[x25519_stanza(other, os.urandom(16)), x25519_stanza(self.pk, fk)]])
        self.assertEqual(cmds, [(["file-key", "0"], fk)])

    def test_two_files(self):
        a, b = os.urandom(16), os.urandom(16)
        cmds = run_plugin(self.identity, [[x25519_stanza(self.pk, a)], [x25519_stanza(self.pk, b)]])
        self.assertEqual(cmds, [(["file-key", "0"], a), (["file-key", "1"], b)])

    def test_not_for_this_device(self):
        other = raw(X25519PrivateKey.generate().public_key())
        self.assertEqual(run_plugin(self.identity, [[x25519_stanza(other, os.urandom(16))]]), [])

    def test_tampered_body(self):
        args, body = x25519_stanza(self.pk, os.urandom(16))
        body = bytes([body[0] ^ 1]) + body[1:]
        self.assertEqual(run_plugin(self.identity, [[(args, body)]]), [])

    def test_wrong_identity(self):
        other = plugin.identity_string(raw(X25519PrivateKey.generate().public_key()), self.app_identity)
        cmds = run_plugin(other, [[x25519_stanza(self.pk, os.urandom(16))]])
        self.assertEqual(cmds[0][0], ["error", "identity", "0"])
        self.assertEqual(len(cmds), 1)

    def test_wrong_app_identity(self):
        # pinned to an app identity the device doesn't have: the router finds no such app
        other = plugin.identity_string(self.pk, bytes(32))
        cmds = run_plugin(other, [[x25519_stanza(self.pk, os.urandom(16))]])
        self.assertEqual(cmds[0][0], ["error", "identity", "0"])
        self.assertIn(b"noapp", cmds[0][1])
        self.assertEqual(len(cmds), 1)

    def test_low_order_share_refused(self):
        # an all-zero share gives an all-zero shared secret, which age must reject
        cmds = run_plugin(self.identity, [[(["X25519", plugin.b64e(b"\0" * 32)], os.urandom(32))]])
        self.assertEqual(cmds[0][0], ["error", "stanza", "0", "0"])

    def test_stanza_encoding(self):
        # 48 bytes encode to exactly 64 characters: an empty line must follow
        import io
        buf = io.StringIO()
        plugin.write_stanza(buf, ["t"], b"x" * 48)
        self.assertEqual(buf.getvalue().split("\n")[2], "")
        buf.seek(0)
        self.assertEqual(plugin.read_stanza(buf), (["t"], b"x" * 48))
        self.assertEqual(base64.b64decode(plugin.b64e(b"ab") + "=="), b"ab")


if __name__ == "__main__":
    unittest.main()


class HidTransport(unittest.TestCase):
    """The `hid:` transport against a pty acting as a hidraw node (writes: report number 0 +
    64-byte report; reads: 64-byte reports), with the fake device's logic behind it."""

    def test_recipient_over_pty(self):
        import struct
        import threading
        import tty
        import zlib

        sys.path.insert(0, str(FAKE.parent))
        import fake_device

        master, slave = os.openpty()
        tty.setraw(master)
        tty.setraw(slave)

        def reports(stream):
            return b"".join(bytes([len(c)]) + c + bytes(63 - len(c))
                            for c in (stream[i:i + 63] for i in range(0, len(stream), 63)))

        def device():
            raw, stream = b"", b""
            while True:
                raw += os.read(master, 4096)
                while len(raw) >= 65:
                    r, raw = raw[:65], raw[65:]
                    assert r[0] == 0
                    stream += r[2:2 + r[1]]
                if len(stream) >= 12:
                    n = 12 + stream[8] + struct.unpack_from("<H", stream, 10)[0] + 4
                    if len(stream) >= n:
                        req = stream[:n]
                        assert zlib.crc32(req[:-4]) == struct.unpack_from("<I", req, n - 4)[0]
                        seq = struct.unpack_from("<I", req, 4)[0]
                        reply = fake_device.frame(2, seq, fake_device.answer(req[12 + req[8]:-4]))
                        # a stale reply and an empty report first, then the real one
                        os.write(master, reports(fake_device.frame(2, seq ^ 1, b"stale")) + bytes(64))
                        os.write(master, reports(reply))
                        return

        t = threading.Thread(target=device, daemon=True)
        t.start()
        pk, app_identity = plugin.Device(f"hid:{os.ttyname(slave)}").recipient()
        self.assertEqual((pk, app_identity), (fake_device.PK, fake_device.APP_IDENTITY))
        os.close(slave)
        os.close(master)
