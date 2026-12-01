# SPDX-License-Identifier: Apache-2.0
"""The Security key app's CTAP stack on this computer (tiffin-apps `libs/tiffin-ctap/examples/sim.rs`),
as a python-fido2 device, for the passkey tests. `TIFFIN_FIDO_SIM` names the simulator; without
it (or without fido2) those tests are skipped."""
import os
import shutil
import struct
import subprocess
import tempfile

SIM = os.environ.get("TIFFIN_FIDO_SIM")

try:
    from fido2.ctap import CtapDevice, CtapError
    from fido2.ctap2 import Ctap2
    from fido2.hid import CTAPHID
except ImportError:
    CtapDevice = object
    SIM = None


def _reports(cid, cmd, data):
    out = cid + bytes([0x80 | cmd]) + struct.pack(">H", len(data)) + data[:57]
    out += bytes(64 - len(out))
    rest, seq = data[57:], 0
    while rest:
        r = cid + bytes([seq]) + rest[:59]
        out += r + bytes(64 - len(r))
        rest, seq = rest[59:], seq + 1
    return out


class SimDevice(CtapDevice):
    def __init__(self):
        self.dir = tempfile.mkdtemp(prefix="tiffin-fido-sim-")
        self.presence = os.path.join(self.dir, "presence")
        self.touch(True)
        self.proc = subprocess.Popen([SIM, self.dir, self.presence], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        nonce = os.urandom(8)
        r = self._exchange(b"\xff\xff\xff\xff", CTAPHID.INIT, nonce)
        self.cid, self._caps = r[8:12], r[16]

    def _exchange(self, cid, cmd, data):
        self.proc.stdin.write(_reports(cid, cmd, data))
        self.proc.stdin.flush()
        raw = self.proc.stdout.read(64)
        n = struct.unpack(">H", raw[5:7])[0]
        raw += self.proc.stdout.read(64 * ((max(n - 57, 0) + 58) // 59))
        payload = (raw[7:64] + b"".join(raw[i + 5:i + 64] for i in range(64, len(raw), 64)))[:n]
        if raw[4] & 0x7F == CTAPHID.ERROR:
            raise CtapError(payload[0])
        return payload

    @property
    def capabilities(self):
        return self._caps

    def call(self, cmd, data=b"", event=None, on_keepalive=None):
        return self._exchange(self.cid, cmd, data)

    def touch(self, yes=True):
        with open(self.presence, "w") as f:
            f.write("yes" if yes else "no")

    def add_passkey(self, site, user, name=""):
        """A passkey as a website makes it (before a PIN is set, none is needed)."""
        Ctap2(self).make_credential(os.urandom(32), {"id": site, "name": site},
                                    {"id": user.encode(), "name": user, "displayName": name or user.title()},
                                    [{"type": "public-key", "alg": -7}], options={"rk": True})

    def close(self):
        if self.proc.poll() is None:
            self.proc.stdin.close()
            self.proc.wait()
        self.proc.stdout.close()
        shutil.rmtree(self.dir, ignore_errors=True)

    @classmethod
    def list_devices(cls):
        return iter([])
