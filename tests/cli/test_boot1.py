# SPDX-License-Identifier: Apache-2.0
"""The boot1 client (tools/tiffin_cli/boot1.py) against a stand-in for the Dabao's bootloader.

    python3 -m unittest discover -s tests/cli
"""
import base64
import re
import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))
from tiffin_cli import boot1, ops, ui  # noqa: E402


def uf2(blocks=3, family=0xA7D76373, addr=0x6006_0000):
    out = b""
    for i in range(blocks):
        b = struct.pack("<8I", 0x0A324655, 0x9E5D5157, 0x2000, addr + 256 * i, 256, i, blocks, family)
        out += (b + bytes([i]) * 256).ljust(508, b"\0") + struct.pack("<I", 0x0AB16F30)
    return out


def audit(dev):
    """boot1's audit, trimmed to the lines read (a factory Dabao, or one in developer mode)."""
    key = "key 3/3 (dev )" if dev else "key 2/2 (beta)"
    return "\n".join(["Semver is: v0.10.0-61-g5397e1b48", f'Next stage: arb 0|0, {key}, pq "No PQ sig" -> 0',
                      *(["== IN DEVELOPER MODE =="] if dev else []), "In-system keys have been generated", ""])


class Typist(ui.UI):
    """Types `word` when asked to; `yes` as --yes does."""

    def __init__(self, word=None, yes=False):
        self.word, self.yes, self.asked, self.warned = word, yes, [], []

    def warn(self, msg):
        self.warned.append(msg)

    def type_to_confirm(self, question, word, always_ask=False):
        self.asked.append(question)
        return (self.yes and not always_ask) or self.word == word


class FakeBoot1:
    """boot1's console: `uf2 <base64>` -> `Wrote n to 0xaddr`, bootwait, boot. `drop` answers
    to leave out (by block number) the first time."""

    def __init__(self, drop=()):
        self.inbox, self.out, self.written, self.wait, self.booted = "", "", {}, True, False
        self.drop = set(drop)
        self.audit_text = audit(False)

    def write(self, data):
        self.inbox += data.decode()
        while "\r" in self.inbox:
            line, self.inbox = self.inbox.split("\r", 1)
            self.command(line)

    def command(self, line):
        if line.startswith("uf2 "):
            b = base64.b64decode(line[4:])
            _, _, _, addr, size, n, _, _ = struct.unpack_from("<8I", b)
            if n in self.drop:
                self.drop.discard(n)
                return
            self.written[addr] = b[32:32 + size]
            self.out += f"Wrote {size} to 0x{addr:08x}\n"
        elif line in ("bootwait enable", "bootwait disable"):
            self.wait = line.endswith("enable")
        elif line == "bootwait check":
            self.out += f"bootwait is {'Enable' if self.wait else 'Disable'}\n"
        elif line == "boot":
            self.booted = True
        elif line == "audit":
            self.out += self.audit_text

    def read_until(self, pattern, seconds):
        got, self.out = self.out, ""
        return got

    def close(self):
        pass


class Boot1Test(unittest.TestCase):
    def test_flash_choose_how_it_starts_and_boot(self):
        port = FakeBoot1(drop={1})  # one answer lost: that block goes again
        b = boot1.Boot1(port)
        b.start()
        seen = []
        b.flash(boot1.uf2_blocks(uf2(20)), progress=lambda d, t: seen.append((d, t)))
        self.assertEqual(len(port.written), 20)
        self.assertEqual(port.written[0x6006_0000 + 256], bytes([1]) * 256)
        self.assertEqual(seen[-1], (20, 20))
        self.assertFalse(b.boot_wait(False))
        self.assertTrue(b.boot_wait(True))
        b.boot()
        self.assertTrue(port.booted)

    def test_boot_alone_starts_the_firmware(self):
        port = FakeBoot1()
        boot1.Boot1(port).boot()
        self.assertTrue(port.booted)

    def test_a_block_that_never_takes_stops_before_booting(self):
        class Deaf(FakeBoot1):
            def command(self, line):
                if not line.startswith("uf2 "):
                    super().command(line)
        with self.assertRaisesRegex(boot1.Boot1Error, "block 1 of 2"):
            boot1.Boot1(Deaf()).flash(boot1.uf2_blocks(uf2(2)))

    def test_audit(self):
        self.assertEqual(boot1.parse_audit(audit(False)),
                         {"developer_mode": False, "firmware": "factory", "version": "v0.10.0-61-g5397e1b48"})
        self.assertEqual(boot1.parse_audit(audit(True))["firmware"], "developer")
        self.assertIsNone(boot1.parse_audit("audit: unknown command"))

    def test_developer_mode_needs_a_typed_yes(self):
        def ok(text, typist):
            port = FakeBoot1()
            port.audit_text = text
            return ops.Tiffin.developer_mode_ok(type("T", (), {"ui": typist})(), boot1.Boot1(port))
        t = Typist()
        self.assertTrue(ok(audit(True), t))  # in developer mode already: nothing to ask
        self.assertEqual(t.asked, [])
        for text in (audit(False), "garbled"):  # a factory Dabao, or one that doesn't say
            self.assertFalse(ok(text, Typist(yes=True)))  # --yes doesn't answer it
            self.assertFalse(ok(text, Typist("yes")))
            t = Typist("developer")
            self.assertTrue(ok(text, t))
            self.assertIn("can't be undone", t.warned[-1])
        t = Typist()
        ok("garbled", t)
        self.assertIn("didn't say", t.warned[0])

    def test_a_refusal_writes_nothing(self):
        from unittest import mock
        from tiffin_cli.errors import Cancelled
        for typed, written in (("no", 0), ("developer", 3)):
            port = FakeBoot1()
            me = type("T", (), {"ui": Typist(typed), "_spec": None, "developer_mode_ok": ops.Tiffin.developer_mode_ok})()
            with mock.patch.object(boot1, "find_port", return_value="/dev/fake"), \
                    mock.patch.object(boot1, "SerialPort", return_value=port), mock.patch.dict("os.environ", {"TIFFIN_TRANSPORT": ""}):
                if written:
                    ops.Tiffin.install_firmware(me, uf2(3))
                else:
                    self.assertRaises(Cancelled, ops.Tiffin.install_firmware, me, uf2(3))
            self.assertEqual((len(port.written), port.booted), (written, bool(written)))

    def test_files_are_checked_first(self):
        for bad, why in ((uf2(family=0xE48BFF56), "another chip"), (uf2(addr=0x6000_0000), "boot code"),
                         (uf2()[:-1], "whole UF2"), (b"x" * 512, "not a firmware")):
            with self.assertRaisesRegex(boot1.Boot1Error, why):
                boot1.uf2_blocks(bad)


if __name__ == "__main__":
    unittest.main()
