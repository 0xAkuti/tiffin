# SPDX-License-Identifier: Apache-2.0
"""`tiffin ssh-agent`: an ssh-agent whose key is the Dabao's SSH key app (docs/ssh.md).

The app (`io.github.0xakuti.tiffin.ssh`) holds an Ed25519 key and (app 1.3) a post-quantum
`ssh-mldsa44-ed25519` key that never leave the Dabao and sign only after a touch. This agent
answers OpenSSH's agent protocol (draft-miller-ssh-agent) on a Unix socket: it lists those keys
and passes signature requests to the device. Anything else (adding keys, locking, extensions) is
refused. OpenSSH before 10.6 skips the post-quantum key.
"""
import os
import socketserver
import struct
import sys
import threading
import time

APP_ID = "io.github.0xakuti.tiffin.ssh"
OP_KEY, OP_SIGN, OP_PQ_KEY, OP_PQ_SIGN, OP_PQ_REST = 1, 2, 3, 4, 5
ED25519, PQ = b"ssh-ed25519", b"ssh-mldsa44-ed25519"
PQ_PUBLIC_LEN, PQ_SIG_LEN = 1344, 2484
STATUS = {1: "the app didn't understand the request", 2: "nobody touched the Dabao",
          3: "the key service refused (is the Dabao set up? tiffin setup)",
          4: "the Dabao is waiting for a touch for something else", 5: "refused on the Dabao"}
# agent protocol messages
FAILURE, IDENTITIES, IDENTITIES_ANSWER, SIGN_REQUEST, SIGN_RESPONSE = 5, 11, 12, 13, 14
MAX_MESSAGE = 256 * 1024
MAX_DATA = 1900


def ssh_string(b):
    return struct.pack(">I", len(b)) + b


def take_string(buf, at):
    n = struct.unpack_from(">I", buf, at)[0]
    if at + 4 + n > len(buf):
        raise ValueError("short string")
    return buf[at + 4:at + 4 + n], at + 4 + n


class Device:
    """The SSH key app behind the USB router, pinned to the identity it had at first contact."""

    # when the app's touch window closes, as its last answer said (docs/touch.md), and whether
    # the last signature opened it
    unlocked_until = 0.0
    opened = False
    # the post-quantum public key (app 1.3 and later), or None
    pq_public = None

    def __init__(self, transport):
        self.t = transport
        self.lock = threading.Lock()
        r = self.t.request(APP_ID, bytes([OP_KEY]))
        if len(r) != 65 or r[0] != 0:
            raise RuntimeError(STATUS.get(r[0], "no answer") if r else "no answer")
        self.public, self.identity = r[1:33], r[33:]
        self.target = f"{APP_ID}@{self.identity.hex()}"
        r = self.t.request(self.target, bytes([OP_PQ_KEY]))
        if len(r) == 1 + PQ_PUBLIC_LEN + 32 and r[0] == 0 and r[1 + PQ_PUBLIC_LEN:] == self.identity:
            self.pq_public = r[1:1 + PQ_PUBLIC_LEN]

    def key_blob(self, pq=False):
        if pq:
            if self.pq_public is None:
                raise RuntimeError("no post-quantum key: the SSH key app is older than 1.3 (tiffin install ssh)")
            return ssh_string(PQ) + ssh_string(self.pq_public)
        return ssh_string(ED25519) + ssh_string(self.public)

    def blobs(self):
        """The keys this agent lists: Ed25519, then the post-quantum one if the app has it."""
        return [self.key_blob()] + ([self.key_blob(pq=True)] if self.pq_public is not None else [])

    def authorized_key(self, comment="dabao", pq=False):
        import base64
        name = (PQ if pq else ED25519).decode()
        return f"{name} {base64.b64encode(self.key_blob(pq)).decode()} {comment}"

    def unlocked_for(self):
        """Seconds left in the app's touch window, as far as this agent knows (0: none)."""
        return max(0, round(self.unlocked_until - time.monotonic()))

    def _approved(self, how, left):
        self.unlocked_until = time.monotonic() + left
        self.opened = how == 1

    def _failed(self, r):
        self.unlocked_until = 0.0
        raise RuntimeError(STATUS.get(r[0], "no answer") if r else "no answer")

    def sign(self, data, pq=False):
        if pq:
            return self.sign_pq(data)
        with self.lock:
            r = self.t.request(self.target, bytes([OP_SIGN]) + data)
        if len(r) not in (65, 68) or r[0] != 0:
            self._failed(r)
        # app 1.2 and later: how it was approved (1: a hold opened a window) and seconds left
        self._approved(*((r[65], int.from_bytes(r[66:68], "little")) if len(r) == 68 else (0, 0)))
        return r[1:65]

    def sign_pq(self, data):
        """A post-quantum signature: the first half after a touch, then the rest."""
        half = PQ_SIG_LEN // 2
        with self.lock:
            r = self.t.request(self.target, bytes([OP_PQ_SIGN]) + data)
            if len(r) != 4 + half or r[0] != 0:
                self._failed(r)
            rest = self.t.request(self.target, bytes([OP_PQ_REST]) + r[4:36])
        if len(rest) != 1 + half or rest[0] != 0:
            self._failed(rest)
        self._approved(r[1], int.from_bytes(r[2:4], "little"))
        return r[4:] + rest[1:]


def answer(dev, msg, log=lambda s: None):
    """The agent's reply (type and contents) to one request."""
    if not msg:
        return bytes([FAILURE])
    if msg[0] == IDENTITIES:
        blobs = dev.blobs()
        return bytes([IDENTITIES_ANSWER]) + struct.pack(">I", len(blobs)) + b"".join(
            ssh_string(b) + ssh_string(b"dabao") for b in blobs)
    if msg[0] == SIGN_REQUEST:
        try:
            blob, at = take_string(msg, 1)
            data, at = take_string(msg, at)
        except (ValueError, struct.error):
            return bytes([FAILURE])
        if blob not in dev.blobs() or not data or len(data) > MAX_DATA:
            return bytes([FAILURE])
        pq = blob != dev.key_blob()
        left = dev.unlocked_for()
        if left:
            log(f"signing (the Dabao is unlocked for {(left + 59) // 60} more min)")
        else:
            log("touch the Dabao to sign (hold 2 s: no more touches for 5 minutes)")
        try:
            sig = dev.sign(data, pq=pq)
        except RuntimeError as e:
            log(f"not signed: {e}")
            return bytes([FAILURE])
        if dev.opened:
            log("unlocked for 5 minutes: signatures need no touch until then (tiffin lock ends it)")
        return bytes([SIGN_RESPONSE]) + ssh_string(ssh_string(PQ if pq else ED25519) + ssh_string(sig))
    return bytes([FAILURE])


def default_socket():
    base = os.environ.get("XDG_RUNTIME_DIR")
    if not base:
        base = f"/tmp/tiffin-ssh-{os.getuid()}"
        os.makedirs(base, mode=0o700, exist_ok=True)
    return os.path.join(base, "tiffin-ssh-agent.sock")


def serve(dev, path, log=lambda s: print(s, file=sys.stderr)):
    """Serves the agent on `path` until interrupted."""
    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            f = self.request.makefile("rb")
            while True:
                head = f.read(4)
                if len(head) < 4:
                    return
                n = struct.unpack(">I", head)[0]
                if n > MAX_MESSAGE:
                    return
                msg = f.read(n)
                if len(msg) < n:
                    return
                out = answer(dev, msg, log)
                self.request.sendall(struct.pack(">I", len(out)) + out)

    class Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
        daemon_threads = True

    if os.path.exists(path):
        os.unlink(path)
    old = os.umask(0o177)  # the socket is this user's only
    try:
        server = Server(path, Handler)
    finally:
        os.umask(old)
    try:
        server.serve_forever()
    finally:
        server.server_close()
        if os.path.exists(path):
            os.unlink(path)
