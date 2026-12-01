# SPDX-License-Identifier: Apache-2.0
"""`tiffin ssh-agent`: an ssh-agent whose key is the Dabao's SSH key app (docs/ssh.md).

The app (`io.github.0xakuti.tiffin.ssh`) holds an Ed25519 key that never leaves the Dabao and
signs only after a touch. This agent answers OpenSSH's agent protocol (draft-miller-ssh-agent)
on a Unix socket: it lists that one key and passes signature requests to the device. Anything
else (adding keys, locking, extensions) is refused.
"""
import os
import socketserver
import struct
import sys
import threading

APP_ID = "io.github.0xakuti.tiffin.ssh"
OP_KEY, OP_SIGN = 1, 2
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

    def __init__(self, transport):
        self.t = transport
        self.lock = threading.Lock()
        r = self.t.request(APP_ID, bytes([OP_KEY]))
        if len(r) != 65 or r[0] != 0:
            raise RuntimeError(STATUS.get(r[0], "no answer") if r else "no answer")
        self.public, self.identity = r[1:33], r[33:]
        self.target = f"{APP_ID}@{self.identity.hex()}"

    def key_blob(self):
        return ssh_string(b"ssh-ed25519") + ssh_string(self.public)

    def authorized_key(self, comment="dabao"):
        import base64
        return f"ssh-ed25519 {base64.b64encode(self.key_blob()).decode()} {comment}"

    def sign(self, data):
        with self.lock:
            r = self.t.request(self.target, bytes([OP_SIGN]) + data)
        if len(r) != 65 or r[0] != 0:
            raise RuntimeError(STATUS.get(r[0], "no answer") if r else "no answer")
        return r[1:]


def answer(dev, msg, log=lambda s: None):
    """The agent's reply (type and contents) to one request."""
    if not msg:
        return bytes([FAILURE])
    if msg[0] == IDENTITIES:
        return bytes([IDENTITIES_ANSWER]) + struct.pack(">I", 1) + ssh_string(dev.key_blob()) + ssh_string(b"dabao")
    if msg[0] == SIGN_REQUEST:
        try:
            blob, at = take_string(msg, 1)
            data, at = take_string(msg, at)
        except (ValueError, struct.error):
            return bytes([FAILURE])
        if blob != dev.key_blob() or not data or len(data) > MAX_DATA:
            return bytes([FAILURE])
        log("touch the Dabao to sign")
        try:
            sig = dev.sign(data)
        except RuntimeError as e:
            log(f"not signed: {e}")
            return bytes([FAILURE])
        return bytes([SIGN_RESPONSE]) + ssh_string(ssh_string(b"ssh-ed25519") + ssh_string(sig))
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
