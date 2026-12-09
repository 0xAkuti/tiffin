# SPDX-License-Identifier: Apache-2.0
"""`tiffin ssh-agent` (tools/tiffin_cli/ssh_agent.py) with OpenSSH's own tools: ssh-add lists the
keys, ssh-keygen signs through the agent (git's SSH signing) and verifies the signature, ssh logs
in to sshd.

Without TIFFIN_LIVE the device is a stand-in with an Ed25519 key in Python and, with OpenSSH
10.6 or later, a post-quantum key in a stock ssh-agent; with TIFFIN_LIVE=1 it is the board's SSH
key app through tools/board (touches: the dev console's `press`). The post-quantum tests need
OpenSSH 10.6 (docker/openssh.Dockerfile):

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


def openssh_has_pq():
    """Whether this OpenSSH knows ssh-mldsa44-ed25519 (10.6 and later)."""
    if not shutil.which("ssh"):
        return False
    p = subprocess.run(["ssh", "-Q", "key"], capture_output=True, text=True)
    return "ssh-mldsa44-ed25519" in p.stdout.split()


PQ_OPENSSH = openssh_has_pq()


class FakeDevice(ssh_agent.Device):
    """The app's ops with an Ed25519 key in this process and a post-quantum key in a stock
    OpenSSH ssh-agent (when OpenSSH has the key type)."""

    def __init__(self, tmp):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
        self.key = Ed25519PrivateKey.generate()
        self.public = self.key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        self.identity = bytes(32)
        self.lock = threading.Lock()
        self.stock = None
        if PQ_OPENSSH:
            import base64
            subprocess.run(["ssh-keygen", "-q", "-t", "mldsa44-ed25519", "-N", "", "-f", str(tmp / "pq")], check=True)
            self.stock = str(tmp / "stock.sock")
            self.stock_agent = subprocess.Popen(["ssh-agent", "-D", "-a", self.stock], stdout=subprocess.DEVNULL)
            for _ in range(50):
                if os.path.exists(self.stock):
                    break
                time.sleep(0.1)
            subprocess.run(["ssh-add", "-q", str(tmp / "pq")], env=dict(os.environ, SSH_AUTH_SOCK=self.stock), check=True)
            blob = base64.b64decode((tmp / "pq.pub").read_text().split()[1])
            name, at = ssh_agent.take_string(blob, 0)
            self.pq_public, _ = ssh_agent.take_string(blob, at)

    def sign(self, data, pq=False):
        if pq:
            return self.sign_pq(data)
        return self.key.sign(data)

    def sign_pq(self, data):
        import socket
        import struct
        with socket.socket(socket.AF_UNIX) as c:
            c.connect(self.stock)
            msg = bytes([ssh_agent.SIGN_REQUEST]) + ssh_agent.ssh_string(self.key_blob(pq=True)) \
                + ssh_agent.ssh_string(data) + bytes(4)
            c.sendall(struct.pack(">I", len(msg)) + msg)
            f = c.makefile("rb")
            r = f.read(struct.unpack(">I", f.read(4))[0])
        assert r[0] == ssh_agent.SIGN_RESPONSE, r[:1]
        blob, _ = ssh_agent.take_string(r, 1)
        name, at = ssh_agent.take_string(blob, 0)
        sig, _ = ssh_agent.take_string(blob, at)
        assert name == ssh_agent.PQ and len(sig) == ssh_agent.PQ_SIG_LEN
        return sig


class WindowReplies(unittest.TestCase):
    """How the agent reads app 1.2's answers: a hold opened a window, the window covered it."""

    def device(self, replies):
        class T:
            def request(self, target, payload):
                return replies.pop(0)
        d = ssh_agent.Device.__new__(ssh_agent.Device)
        d.t, d.lock, d.target, d.public = T(), threading.Lock(), "x", bytes(32)
        return d

    def test_window_from_the_reply(self):
        sig = bytes(range(64))
        d = self.device([b"\0" + sig + b"\x01" + (300).to_bytes(2, "little"),
                         b"\0" + sig + b"\x02" + (200).to_bytes(2, "little"), b"\0" + sig, b"\x05"])
        logs = []
        msg = bytes([ssh_agent.SIGN_REQUEST]) + ssh_agent.ssh_string(d.key_blob()) + ssh_agent.ssh_string(b"data")
        self.assertEqual(ssh_agent.answer(d, msg, logs.append)[0], ssh_agent.SIGN_RESPONSE)
        self.assertTrue(d.opened)
        self.assertIn("unlocked for 5 minutes", logs[-1])
        self.assertTrue(290 <= d.unlocked_for() <= 300)
        ssh_agent.answer(d, msg, logs.append)
        self.assertIn("unlocked for 5 more min", logs[-1])
        self.assertFalse(d.opened)
        self.assertTrue(190 <= d.unlocked_for() <= 200)
        # app 1.1: 65 bytes, no window
        self.assertEqual(d.sign(b"x"), sig)
        self.assertEqual(d.unlocked_for(), 0)
        # refused: no signature, no window
        self.assertEqual(ssh_agent.answer(d, msg, logs.append), bytes([ssh_agent.FAILURE]))
        self.assertIn("refused on the Dabao", logs[-1])


class PqReplies(unittest.TestCase):
    """How the agent reads app 1.3's post-quantum key and its signature in two parts."""

    def test_key_and_two_parts(self):
        ident, pk = bytes(range(32)), bytes([7]) * ssh_agent.PQ_PUBLIC_LEN
        sig = bytes(i % 251 for i in range(ssh_agent.PQ_SIG_LEN))
        half = ssh_agent.PQ_SIG_LEN // 2
        sent = []
        replies = [b"\0" + bytes(32) + ident, b"\0" + pk + ident,
                   b"\0\x01" + (300).to_bytes(2, "little") + sig[:half], b"\0" + sig[half:]]

        class T:
            def request(self, target, payload):
                sent.append((target, payload))
                return replies.pop(0)
        d = ssh_agent.Device(T())
        self.assertEqual(d.pq_public, pk)
        self.assertEqual(len(d.blobs()), 2)
        self.assertTrue(d.authorized_key(pq=True).startswith("ssh-mldsa44-ed25519 "))
        self.assertEqual(d.sign(b"data", pq=True), sig)
        self.assertEqual(sent[2][1], b"\x04data")
        self.assertEqual(sent[3][1], b"\x05" + sig[:32])
        self.assertTrue(d.opened)

    def test_app_without_the_key(self):
        replies = [b"\0" + bytes(64), b"\x01"]

        class T:
            def request(self, target, payload):
                return replies.pop(0)
        d = ssh_agent.Device(T())
        self.assertIsNone(d.pq_public)
        self.assertEqual(d.blobs(), [d.key_blob()])
        with self.assertRaises(RuntimeError):
            d.key_blob(pq=True)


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
            cls.dev = FakeDevice(cls.tmp)
        cls.sock = str(cls.tmp / "agent.sock")
        threading.Thread(target=ssh_agent.serve, args=(cls.dev, cls.sock, lambda s: None), daemon=True).start()
        for _ in range(50):
            if os.path.exists(cls.sock):
                break
            time.sleep(0.1)
        cls.env = dict(os.environ, SSH_AUTH_SOCK=cls.sock)
        (cls.tmp / "key.pub").write_text(cls.dev.authorized_key() + "\n")
        if cls.dev.pq_public is not None:
            (cls.tmp / "pq-key.pub").write_text(cls.dev.authorized_key(pq=True) + "\n")

    @classmethod
    def tearDownClass(cls):
        if getattr(cls.dev, "stock", None):
            cls.dev.stock_agent.terminate()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_socket_is_private(self):
        self.assertEqual(os.stat(self.sock).st_mode & 0o077, 0)

    def test_ssh_add_lists_the_keys(self):
        out = subprocess.run(["ssh-add", "-L"], env=self.env, capture_output=True, text=True, timeout=30)
        self.assertEqual(out.returncode, 0, out.stderr)
        lines = out.stdout.splitlines()
        self.assertEqual(lines[0].split()[:2], self.dev.authorized_key().split()[:2])
        if PQ_OPENSSH and self.dev.pq_public is not None:
            self.assertEqual(lines[1].split()[:2], self.dev.authorized_key(pq=True).split()[:2])
        else:
            self.assertEqual(len(lines), 1, "OpenSSH before 10.6 skips the post-quantum key")

    def git_signature(self, pq):
        msg = self.tmp / ("pq-commit" if pq else "commit")
        msg.write_bytes(b"tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n\nsigned through tiffin ssh-agent\n")
        if LIVE:
            press()
        key = self.tmp / ("pq-key.pub" if pq else "key.pub")
        sign = subprocess.run(["ssh-keygen", "-Y", "sign", "-n", "git", "-f", str(key), str(msg)],
                              env=self.env, capture_output=True, text=True, timeout=90)
        self.assertEqual(sign.returncode, 0, sign.stderr)
        allowed = self.tmp / "allowed"
        allowed.write_text("dev@example.com " + " ".join(self.dev.authorized_key(pq=pq).split()[:2]) + "\n")
        verify = subprocess.run(["ssh-keygen", "-Y", "verify", "-f", str(allowed), "-I", "dev@example.com",
                                 "-n", "git", "-s", str(msg) + ".sig"], input=msg.read_bytes(), capture_output=True,
                                timeout=30)
        self.assertEqual(verify.returncode, 0, verify.stderr)
        self.assertIn(b"Good", verify.stdout + verify.stderr)
        if pq:
            self.assertIn(b"MLDSA44-ED25519", verify.stdout + verify.stderr)
        changed = msg.read_bytes() + b"changed"
        verify = subprocess.run(["ssh-keygen", "-Y", "verify", "-f", str(allowed), "-I", "dev@example.com",
                                 "-n", "git", "-s", str(msg) + ".sig"], input=changed, capture_output=True, timeout=30)
        self.assertNotEqual(verify.returncode, 0)

    def test_git_signature_through_the_agent(self):
        self.git_signature(pq=False)

    @unittest.skipUnless(PQ_OPENSSH, "needs OpenSSH 10.6 (docker/openssh.Dockerfile)")
    def test_post_quantum_git_signature(self):
        self.assertIsNotNone(self.dev.pq_public, "the SSH key app has no post-quantum key (1.3 and later)")
        self.git_signature(pq=True)

    @unittest.skipUnless(PQ_OPENSSH and shutil.which("sshd"), "needs OpenSSH 10.6's sshd (docker/openssh.Dockerfile)")
    def test_post_quantum_login(self):
        """ssh logs in to an sshd that takes only ssh-mldsa44-ed25519 user keys."""
        import getpass
        import socket
        d = self.tmp / "sshd"
        d.mkdir(exist_ok=True)
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(d / "host")], check=True)
        (d / "authorized_keys").write_text(self.dev.authorized_key(pq=True) + "\n")
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        (d / "sshd_config").write_text(
            f"ListenAddress 127.0.0.1:{port}\nHostKey {d / 'host'}\nAuthorizedKeysFile {d / 'authorized_keys'}\n"
            "PubkeyAcceptedAlgorithms ssh-mldsa44-ed25519\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n"
            f"StrictModes no\nPidFile none\n")
        sshd_path = shutil.which("sshd")
        server = subprocess.Popen([sshd_path, "-D", "-e", "-f", str(d / "sshd_config")],
                                  stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        try:
            for _ in range(50):
                with socket.socket() as s:
                    if s.connect_ex(("127.0.0.1", port)) == 0:
                        break
                time.sleep(0.1)
            if LIVE:
                press()
            out = subprocess.run(["ssh", "-p", str(port), "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
                                  "-o", "BatchMode=yes", "-o", "IdentitiesOnly=no", "-o", "PubkeyAcceptedAlgorithms=ssh-mldsa44-ed25519",
                                  f"{getpass.getuser()}@127.0.0.1", "echo", "logged-in-pq"],
                                 env=self.env, capture_output=True, text=True, timeout=90)
        finally:
            server.terminate()
            log = server.communicate(timeout=10)[1].decode(errors="replace")
        self.assertEqual(out.returncode, 0, out.stderr + log)
        self.assertEqual(out.stdout.strip(), "logged-in-pq")
        self.assertIn("Accepted publickey", log)
        self.assertIn("MLDSA44-ED25519", log)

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
