# SPDX-License-Identifier: Apache-2.0
"""Passkeys and the security key's PIN (`tiffin passkeys`, tiffin_cli/passkeys.py) against the
FIDO app's CTAP stack on this computer, with the fake device listing a running security key app:

    TIFFIN_FIDO_SIM=../tiffin-apps/target/debug/examples/sim python3 -m unittest tests/cli/test_passkeys.py
"""
import contextlib
import io
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent.parent / "tools"))
sys.path.insert(0, str(HERE))

from sim_fido import SIM, SimDevice  # noqa: E402
from test_cli import FAKE, FIDO_HID, TIFFIN, Ed25519PrivateKey, make_package  # noqa: E402
from tiffin_cli import cli, passkeys  # noqa: E402
from tiffin_cli.errors import Cancelled, TiffinError  # noqa: E402
from tiffin_cli.ops import Tiffin  # noqa: E402
from tiffin_cli.ui import UI  # noqa: E402


class Answers(UI):
    """Answers questions from a list; confirms with `yes`."""

    def __init__(self, answers=(), yes=True):
        self.answers, self.yes, self.asked = list(answers), yes, []

    def ask(self, prompt, secret=False):
        self.asked.append((prompt, secret))
        return self.answers.pop(0) if self.answers else None

    def confirm(self, question, danger=False):
        self.asked.append((question, danger))
        return self.yes


@unittest.skipUnless(SIM, "set TIFFIN_FIDO_SIM to the FIDO simulator (and have fido2)")
class PasskeyTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.env = {"TIFFIN_HOME": str(self.tmp / "home"), "TIFFIN_TRANSPORT": f"board:{FAKE}",
                    "FAKE_STATE": str(self.tmp / "device.json")}
        self.patch = mock.patch.dict(os.environ, self.env)
        self.patch.start()
        self.sim = SimDevice()

    def tearDown(self):
        self.sim.close()
        self.patch.stop()

    def install_security_key(self):
        pkg = make_package(self.tmp / "key.tfn", Ed25519PrivateKey.from_private_bytes(b"\x01" * 32),
                           app_id="com.example.key", perms=3, usb=[(1, 1, FIDO_HID)], title="Security key", adapter="browser")
        subprocess.run([sys.executable, str(TIFFIN), "install", str(pkg), "--ram", "--yes"], check=True,
                       capture_output=True)

    def tiffin(self, *answers, yes=True):
        tf = Tiffin(ui=Answers(answers, yes))
        tf.fido_device = lambda: self.sim
        return tf

    def test_needs_the_app(self):
        with self.assertRaisesRegex(TiffinError, "Security key app isn't running"):
            self.tiffin().passkey_status()

    def test_set_a_pin_list_and_remove(self):
        self.install_security_key()
        self.sim.add_passkey("a.example", "ada")
        self.sim.add_passkey("a.example", "bob")
        self.sim.add_passkey("b.example", "cy", "Cy Young")
        tf = self.tiffin()
        self.assertEqual(tf.passkey_status(), {"pin": False, "tries": None, "min_pin": 4})
        with self.assertRaisesRegex(TiffinError, "Set a PIN first"):
            tf.passkeys()
        # a PIN that is too short or typed differently changes nothing
        with self.assertRaisesRegex(TiffinError, "at least 4"):
            self.tiffin("12", "12").set_pin()
        with self.assertRaisesRegex(TiffinError, "differ"):
            self.tiffin("1234", "1235").set_pin()
        self.assertFalse(tf.passkey_status()["pin"])
        self.assertEqual(self.tiffin("1234", "1234").set_pin(), "set")
        self.assertEqual(tf.passkey_status(), {"pin": True, "tries": 8, "min_pin": 4})

        tf = self.tiffin("1234")
        keys, (stored, room) = tf.passkeys()
        self.assertEqual([(p["site"], p["user"], p["name"]) for p in keys],
                         [("a.example", "ada", "Ada"), ("a.example", "bob", "Bob"), ("b.example", "cy", "Cy Young")])
        self.assertEqual(stored, 3)
        self.assertGreater(room, 0)
        # the PIN is asked once a session
        tf.passkeys()
        self.assertEqual(len([q for q in tf.ui.asked if q[1] is True]), 1)
        with self.assertRaisesRegex(TiffinError, "say which user"):
            tf.find_passkey("a.example")
        with self.assertRaisesRegex(TiffinError, "No passkey for c.example"):
            tf.find_passkey("c.example")
        tf.remove_passkey(tf.find_passkey("a.example", "bob"))
        self.assertEqual([p["user"] for p in tf.passkeys()[0]], ["ada", "cy"])
        # saying no keeps it
        tf.ui.yes = False
        with self.assertRaises(Cancelled):
            tf.remove_passkey(tf.find_passkey("b.example"))
        self.assertEqual(len(tf.passkeys()[0]), 2)

    def test_wrong_pin_and_change(self):
        self.install_security_key()
        self.tiffin("1234", "1234").set_pin()
        with self.assertRaises(TiffinError) as e:
            self.tiffin("9999").passkeys()
        self.assertEqual(e.exception.msg, "Wrong PIN")
        self.assertIn("7 tries left", e.exception.hint)
        # the right PIN restores the tries
        self.tiffin("1234").passkeys()
        self.assertEqual(self.tiffin().passkey_status()["tries"], 8)
        # a wrong current PIN stops before the new one is asked
        tf = self.tiffin("0000", "5678", "5678")
        with self.assertRaisesRegex(TiffinError, "Wrong PIN"):
            tf.set_pin()
        self.assertEqual([q for q, _ in tf.ui.asked], ["Current PIN"])
        self.assertEqual(self.tiffin("1234", "5678", "5678").set_pin(), "changed")
        self.tiffin("5678").passkeys()
        with self.assertRaisesRegex(TiffinError, "Wrong PIN"):
            self.tiffin("1234").passkeys()

    def test_cli(self):
        self.install_security_key()
        self.sim.add_passkey("a.example", "ada")

        def run(*args, stdin=""):
            out = io.StringIO()
            with mock.patch.object(passkeys, "open_device", lambda spec: self.sim), \
                    mock.patch("sys.stdin", io.StringIO(stdin)), contextlib.redirect_stdout(out), \
                    contextlib.redirect_stderr(out):
                rc = cli.main(list(args))
            return rc, out.getvalue()

        rc, out = run("passkeys")
        self.assertEqual(rc, 1)
        self.assertIn("Set a PIN first", out)
        rc, out = run("passkeys", "pin", stdin="4321\n4321\n")
        self.assertEqual(rc, 0, out)
        self.assertIn("PIN set", out)
        rc, out = run("passkeys", stdin="4321\n")
        self.assertEqual(rc, 0, out)
        self.assertRegex(out, r"a\.example +ada +Ada")
        self.assertIn("1 stored", out)
        rc, out = run("-y", "passkeys", "remove", "a.example", stdin="4321\n")
        self.assertEqual(rc, 0, out)
        self.assertIn("Passkey for ada at a.example removed", out)
        rc, out = run("passkeys", "--json", stdin="4321\n")
        self.assertIn('"stored": 0', out)


class DabaoIdsTest(unittest.TestCase):
    """The security key is found under every id set Xous on a Dabao has, never another device's."""

    def test_ids(self):
        from types import SimpleNamespace as D
        from tiffin_cli.passkeys import _is_dabao
        self.assertTrue(_is_dabao(D(vid=0x1D50, pid=0x6197, product_name="Dabao")))
        self.assertTrue(_is_dabao(D(vid=0x1209, pid=0x2702, product_name="Dabao")))
        self.assertTrue(_is_dabao(D(vid=0x2C97, pid=0x5011, product_name="Tiffin Dabao")))
        # the USB armory Mk II and a real Ledger share those ids
        self.assertFalse(_is_dabao(D(vid=0x1209, pid=0x2702, product_name="USB armory Mk II")))
        self.assertFalse(_is_dabao(D(vid=0x2C97, pid=0x5011, product_name="Nano S Plus")))


if __name__ == "__main__":
    unittest.main()
