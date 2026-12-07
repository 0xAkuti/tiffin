# SPDX-License-Identifier: Apache-2.0
"""`tiffin ethpq`: the Dabao's post-quantum Ethereum key (the ethpq app, docs/ethpq.md).

The app holds a leanSPHINCS key (EIP-8141) and signs 32-byte hashes after a touch. Signing takes
seconds, so it answers at once and is asked how far it is; the signature (7,740 bytes) comes in
four parts.

The app has two keys. The reference key signs as Ethereum's reference signer does; the fast key
takes a third of the time, may sign 65,536 times, and is made when first asked for (a minute).
"""
import struct
import time

APP_ID = "io.github.0xakuti.tiffin.ethpq"
OP_STATUS, OP_SIGN, OP_READ = 1, 2, 3
FAST = 0x80  # added to an op: about the fast key
STATUS = {1: "the Ethereum PQ app refused the request", 2: "nobody touched the Dabao",
          3: "the Dabao has no keys yet (tiffin setup)", 4: "the Dabao is waiting for a touch for something else",
          5: "refused on the Dabao", 6: "the Dabao is still making the key", 7: "another program asked for a signature",
          8: "the fast key has signed as often as it may", 9: "the Dabao couldn't count the signature"}
NO_SEED, MAKING_KEY, READY, SIGNING, SIGNED = range(5)
SIG_LEN, PARTS = 7740, 4
TOUCH_TIMEOUT = 40.0  # the device waits 30 s for a touch
WORK_TIMEOUT = 180.0


class EthPqError(RuntimeError):
    pass


class Device:
    """The ethpq app behind the USB router."""

    def __init__(self, transport, fast=False):
        self.t = transport
        self.mode = FAST if fast else 0
        self.left = None  # signatures the fast key has left

    def _call(self, payload, timeout=15.0):
        r = self.t.request(APP_ID, payload, timeout)
        if not r or r[0] != 0:
            raise EthPqError(STATUS.get(r[0], "no answer") if r else "no answer")
        return r[1:]

    def status(self):
        """(stage, how far from 0 to 1, ms the last job took, public key or None)"""
        r = self._call(bytes([OP_STATUS | self.mode]))
        if len(r) != (49 if self.mode else 45):
            raise EthPqError("the Ethereum PQ app answered something unexpected")
        stage, done, total, ms = struct.unpack_from("<BIII", r)
        key = r[13:45]
        if self.mode:
            self.left, = struct.unpack_from("<I", r, 45)
        return stage, done / max(total, 1), ms, key if any(key) else None

    def _wait(self, while_stage, progress):
        end = time.monotonic() + WORK_TIMEOUT
        while True:
            s = self.status()
            if s[0] != while_stage:
                return s
            progress(s[1])
            if time.monotonic() > end:
                raise EthPqError("the Dabao takes too long")
            time.sleep(0.25)

    def key(self, progress=lambda part: None):
        """The public key (32 bytes); waits for a Dabao that is still making it."""
        stage, _, _, key = self._wait(MAKING_KEY, progress)
        if key is None:
            raise EthPqError(STATUS[3] if stage == NO_SEED else STATUS[6])
        return key

    def sign(self, digest, progress=lambda part: None):
        """The signature of a 32-byte hash, after a touch; `progress` hears how far it is after that."""
        if len(digest) != 32:
            raise EthPqError("the Dabao signs a 32-byte hash")
        self.key(progress)
        self._call(bytes([OP_SIGN | self.mode]) + digest, TOUCH_TIMEOUT)
        stage, _, self.ms, _ = self._wait(SIGNING, progress)
        if stage != SIGNED:
            raise EthPqError("the Dabao didn't finish the signature")
        sig = b"".join(self._call(bytes([OP_READ | self.mode]) + digest + bytes([p])) for p in range(PARTS))
        if len(sig) != SIG_LEN:
            raise EthPqError("the Ethereum PQ app answered something unexpected")
        return sig
