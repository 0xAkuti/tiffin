# SPDX-License-Identifier: Apache-2.0
"""`tiffin leanpq`: the Dabao's post-quantum Ethereum account key (the PQ Account app).

The app holds a leanSPHINCS key as ethereum/lean-sphincs specifies it and signs 40-byte messages after
a touch. The account contract signs a 32-byte hash as that hash followed by eight zero bytes. Signing
takes seconds, so the app answers at once and is asked how far it is; the signature (6,772 bytes)
comes in four parts. A key signs at most 130,687 times; the app counts.
"""
import struct
import time

APP_ID = "io.github.0xakuti.tiffin.leanpq"
OP_STATUS, OP_SIGN, OP_READ = 1, 2, 3
STATUS = {1: "the PQ Account app refused the request", 2: "nobody touched the Dabao",
          3: "the Dabao has no keys yet (tiffin setup)", 4: "the Dabao is waiting for a touch for something else",
          5: "refused on the Dabao", 6: "the Dabao is still making the key", 7: "another program asked for a signature",
          8: "this key has made all the signatures it may"}
NO_SEED, MAKING_KEY, READY, SIGNING, SIGNED = range(5)
PUBLIC_LEN, MESSAGE_LEN, SIG_LEN, PARTS = 40, 40, 6772, 4
STATUS_LEN = 1 + 12 + PUBLIC_LEN + 8
TOUCH_TIMEOUT = 40.0  # the device waits 30 s for a touch
WORK_TIMEOUT = 300.0


class LeanPqError(RuntimeError):
    pass


def message(digest):
    """The message the account checks for a 32-byte hash: the hash, then eight zero bytes."""
    if len(digest) == MESSAGE_LEN:
        return digest
    if len(digest) != 32:
        raise LeanPqError("the Dabao signs a 32-byte hash or a 40-byte message")
    return digest + bytes(8)


class Device:
    """The PQ Account app behind the USB router."""

    def __init__(self, transport):
        self.t = transport
        self.ms = 0

    def _call(self, payload, timeout=15.0):
        r = self.t.request(APP_ID, payload, timeout)
        if not r or r[0] != 0:
            raise LeanPqError(STATUS.get(r[0], "no answer") if r else "no answer")
        return r[1:]

    def status(self):
        """dict: stage, done (0 to 1), ms the last job took, key (or None), used, limit"""
        r = self._call(bytes([OP_STATUS]))
        if len(r) != STATUS_LEN:
            raise LeanPqError("the PQ Account app answered something unexpected")
        stage, done, total, ms = struct.unpack_from("<BIII", r)
        key = r[13:13 + PUBLIC_LEN]
        used, limit = struct.unpack_from("<II", r, 13 + PUBLIC_LEN)
        return {"stage": stage, "done": done / max(total, 1), "ms": ms, "key": key if any(key) else None,
                "used": used, "limit": limit}

    def _wait(self, while_stage, progress):
        end = time.monotonic() + WORK_TIMEOUT
        while True:
            s = self.status()
            if s["stage"] != while_stage:
                return s
            progress(s["done"])
            if time.monotonic() > end:
                raise LeanPqError("the Dabao takes too long")
            time.sleep(0.1)

    def key(self, progress=lambda part: None):
        """The public key (40 bytes); waits for a Dabao that is still making it."""
        s = self._wait(MAKING_KEY, progress)
        if s["key"] is None:
            raise LeanPqError(STATUS[3] if s["stage"] == NO_SEED else STATUS[6])
        return s["key"]

    def sign(self, digest, progress=lambda part: None):
        """The signature of a 32-byte hash (or a 40-byte message), after a touch; `progress` hears how far it is."""
        m = message(digest)
        self.key(progress)
        self._call(bytes([OP_SIGN]) + m, TOUCH_TIMEOUT)
        s = self._wait(SIGNING, progress)
        if s["stage"] != SIGNED:
            raise LeanPqError("the Dabao didn't finish the signature")
        self.ms = s["ms"]
        sig = b"".join(self._call(bytes([OP_READ]) + m + bytes([p])) for p in range(PARTS))
        if len(sig) != SIG_LEN:
            raise LeanPqError("the PQ Account app answered something unexpected")
        return sig
