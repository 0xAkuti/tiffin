# SPDX-License-Identifier: Apache-2.0
"""`tiffin ssh-agent` (tools/tiffin_cli/ssh_agent.py) with OpenSSH's own tools: ssh-add lists the
key, ssh-keygen signs through the agent (git's SSH signing) and verifies the signature.

Without TIFFIN_LIVE the device is a stand-in with an Ed25519 key in Python; with TIFFIN_LIVE=1 it
is the board's SSH key app through tools/board (touches: the dev console's `press`).

    python3 -m unittest tests.cli.test_ssh_agent -v
    TIFFIN_LIVE=1 python3 -m unittest tests.cli.test_ssh_agent -v
"""
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "tools"))

import tiffinlib  # noqa: E402
from tiffin_cli import ssh_agent  # noqa: E402

LIVE = os.environ.get("TIFFIN_LIVE") == "1"


class FakeDevice(ssh_agent.Device):
    """The app's two ops with a key in this process."""

    def __init__(self):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
        self.key = Ed25519PrivateKey.generate()
        self.public = self.key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        self.identity = bytes(32)
        self.lock = threading.Lock()

    def sign(self, data):
        return self.key.sign(data)


def press():
    for _ in range(4):
        p = subprocess.run([str(REPO / "tools" / "board"), "console", "press"], capture_output=True, text=True)
        if "simulated" in p.stdout:
            return
        time.sleep(1)
    raise AssertionError("press not taken")


@unittest.skipUnless(shutil.which("ssh-keygen") and shutil.which("ssh-add"), "needs OpenSSH")
class SshAgent(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp(prefix="tiffin-ssh-"))
        if LIVE:
            cls.dev = ssh_agent.Device(tiffinlib.Transport(f"board:{REPO / 'tools' / 'board'}"))
        else:
            cls.dev = FakeDevice()
        cls.sock = str(cls.tmp / "agent.sock")
        threading.Thread(target=ssh_agent.serve, args=(cls.dev, cls.sock, lambda s: None), daemon=True).start()
        for _ in range(50):
            if os.path.exists(cls.sock):
                break
            time.sleep(0.1)
        cls.env = dict(os.environ, SSH_AUTH_SOCK=cls.sock)
        (cls.tmp / "key.pub").write_text(cls.dev.authorized_key() + "\n")

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_socket_is_private(self):
        self.assertEqual(os.stat(self.sock).st_mode & 0o077, 0)

    def test_ssh_add_lists_the_key(self):
        out = subprocess.run(["ssh-add", "-L"], env=self.env, capture_output=True, text=True, timeout=30)
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertEqual(out.stdout.split()[:2], self.dev.authorized_key().split()[:2])

    def test_git_signature_through_the_agent(self):
        msg = self.tmp / "commit"
        msg.write_bytes(b"tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n\nsigned through tiffin ssh-agent\n")
        if LIVE:
            press()
        sign = subprocess.run(["ssh-keygen", "-Y", "sign", "-n", "git", "-f", str(self.tmp / "key.pub"), str(msg)],
                              env=self.env, capture_output=True, text=True, timeout=90)
        self.assertEqual(sign.returncode, 0, sign.stderr)
        (self.tmp / "allowed").write_text("dev@example.com " + " ".join(self.dev.authorized_key().split()[:2]) + "\n")
        verify = subprocess.run(["ssh-keygen", "-Y", "verify", "-f", str(self.tmp / "allowed"), "-I", "dev@example.com",
                                 "-n", "git", "-s", str(msg) + ".sig"], input=msg.read_bytes(), capture_output=True,
                                timeout=30)
        self.assertEqual(verify.returncode, 0, verify.stderr)
        self.assertIn(b"Good", verify.stdout + verify.stderr)

    @unittest.skipUnless(LIVE, "the board waits for a touch")
    def test_no_touch_no_signature(self):
        # nobody presses: the app gives up after 30 s and the agent answers failure
        self.assertEqual(ssh_agent.answer(self.dev, bytes([13]) + ssh_agent.ssh_string(self.dev.key_blob())
                                          + ssh_agent.ssh_string(b"no touch") + bytes(4)), bytes([ssh_agent.FAILURE]))

    @unittest.skipUnless(LIVE, "the board's double tap")
    def test_double_tap_refuses(self):
        subprocess.run([str(REPO / "tools" / "board"), "console", "press", "no"], capture_output=True, timeout=60)
        with self.assertRaises(RuntimeError) as e:
            self.dev.sign(b"refused")
        self.assertIn("refused", str(e.exception))

    def test_other_requests_refused(self):
        # adding a key (17), removing all (19), a sign request for another key
        for msg in (bytes([17]) + ssh_agent.ssh_string(b"ssh-ed25519"), bytes([19]),
                    bytes([13]) + ssh_agent.ssh_string(b"other") + ssh_agent.ssh_string(b"data") + bytes(4)):
            self.assertEqual(ssh_agent.answer(self.dev, msg), bytes([ssh_agent.FAILURE]))


if __name__ == "__main__":
    unittest.main()
