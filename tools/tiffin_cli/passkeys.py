# SPDX-License-Identifier: Apache-2.0
"""Passkeys and the PIN of the Security key app, the way a browser manages them: CTAP 2.1
credential management and client PIN over the Dabao's FIDO interface (docs/fido.md).

The device checks the PIN and keeps the passkeys; this side only asks. Listing and removing
passkeys need the PIN; setting the first PIN doesn't, changing it needs the old one. Nothing
here can read a key or sign in.
"""
import os
import struct
import subprocess

from .errors import TiffinError

import tiffinlib


def _is_dabao(desc):
    """The security key is a Dabao's: any ids Xous on a Dabao has (with a reader or a Ledger
    channel too), and the product name where those ids are another device's."""
    name = getattr(desc, "product_name", None)
    return any(desc.vid == v and desc.pid == p and (want is None or name == want) for v, p, want in tiffinlib.DABAO_IDS)
MIN_PIN, MAX_PIN_BYTES = 4, 63


def _fido2():
    try:
        import fido2  # noqa: F401
    except ImportError:
        raise TiffinError("Managing passkeys needs the fido2 package", "pip install fido2")


def pin_problem(pin):
    """Why a new PIN can't be used, or ''."""
    if len(pin) < MIN_PIN:
        return f"A PIN has at least {MIN_PIN} characters"
    if len(pin.encode()) > MAX_PIN_BYTES:
        return "That PIN is too long"
    return ""


def _error(e):
    """A CtapError as words for people."""
    from fido2.ctap import CtapError
    code = e.code
    if code == CtapError.ERR.PIN_INVALID:
        return TiffinError("Wrong PIN")
    if code == CtapError.ERR.PIN_AUTH_BLOCKED:
        return TiffinError("Too many wrong PINs in a row", "unplug the Dabao and plug it back in, then try again")
    if code == CtapError.ERR.PIN_BLOCKED:
        return TiffinError("The PIN is blocked after too many wrong tries",
                           "only erasing the security key helps (in a browser's security key settings)")
    if code == CtapError.ERR.PIN_NOT_SET:
        return TiffinError("The security key has no PIN yet", "tiffin passkeys pin")
    if code == CtapError.ERR.PIN_POLICY_VIOLATION:
        return TiffinError("The Dabao doesn't take that PIN", f"at least {MIN_PIN} characters")
    if code == CtapError.ERR.NO_CREDENTIALS:
        return TiffinError("No such passkey")
    if code in (CtapError.ERR.CHANNEL_BUSY, CtapError.ERR.USER_ACTION_PENDING):
        return TiffinError("The security key is busy", "try again in a moment")
    return TiffinError(f"The security key said no ({code.name if hasattr(code, 'name') else code})")


# --- the FIDO interface ---

def _local_device():
    from fido2.hid import CtapHidDevice
    found = [d for d in CtapHidDevice.list_devices() if _is_dabao(d.descriptor)]
    if not found:
        raise TiffinError("The Dabao's security key isn't there",
                          "is the Security key app running? (tiffin list; tiffin doctor --udev-rule for access)")
    if len(found) > 1:
        raise TiffinError("Several Dabao security keys are plugged in", "unplug all but one")
    return found[0]


def _board_device(board):
    """The board's FIDO interface through the bridge (development): one CTAPHID message per
    `board fido` call."""
    from fido2.ctap import CtapDevice, CtapError
    from fido2.hid import CTAPHID

    def reports(cid, cmd, data):
        out = cid + bytes([0x80 | cmd]) + struct.pack(">H", len(data)) + data[:57]
        out += bytes(64 - len(out))
        rest, seq = data[57:], 0
        while rest:
            r = cid + bytes([seq]) + rest[:59]
            out += r + bytes(64 - len(r))
            rest, seq = rest[59:], seq + 1
        return out

    def exchange(cid, cmd, data):
        p = subprocess.run([board, "fido"], input=reports(cid, cmd, data), capture_output=True, timeout=120)
        text = p.stdout.decode(errors="replace")
        line = [x for x in text.split("\n") if x.startswith("FIDO ")]
        if p.returncode != 0 or not line:
            raise OSError(text.strip().splitlines()[-1] if text.strip() else "the bridge didn't answer")
        raw = bytes.fromhex(line[0][5:])
        while raw and raw[4] == 0x80 | CTAPHID.KEEPALIVE:
            raw = raw[64:]
        n = struct.unpack(">H", raw[5:7])[0]
        payload = raw[7:64] + b"".join(raw[i + 5:i + 64] for i in range(64, len(raw), 64))
        payload = payload[:n]
        if raw[4] & 0x7F == CTAPHID.ERROR:
            raise CtapError(payload[0])
        return payload

    class BoardFido(CtapDevice):
        def __init__(self):
            nonce = os.urandom(8)
            r = exchange(b"\xff\xff\xff\xff", CTAPHID.INIT, nonce)
            if r[:8] != nonce:
                raise OSError("the security key answered another request")
            self.cid, self._caps = r[8:12], r[16]

        @property
        def capabilities(self):
            return self._caps

        def call(self, cmd, data=b"", event=None, on_keepalive=None):
            return exchange(self.cid, cmd, data)

        def close(self):
            pass

        @classmethod
        def list_devices(cls):
            return iter([])

    return BoardFido()


def open_device(spec):
    """The FIDO interface of the Dabao that `spec` (a resolved tiffinlib transport) names."""
    _fido2()
    kind, _, arg = spec.partition(":")
    try:
        return _board_device(arg) if kind == "board" else _local_device()
    except OSError as e:
        raise TiffinError(f"Can't reach the security key ({e})")


class SecurityKey:
    """One session with the security key. A PIN given once is kept as a token (on the device it
    lasts 10 minutes and only allows managing passkeys) for the next calls of this session."""

    def __init__(self, device):
        _fido2()
        from fido2.ctap2 import Ctap2
        self.ctap = Ctap2(device)
        self._token = None  # (protocol, token)
        self.lost = False   # the device went away: open a new session

    def _call(self, fn, *a):
        from fido2.ctap import CtapError
        try:
            return fn(*a)
        except CtapError as e:
            if e.code in (CtapError.ERR.PIN_AUTH_INVALID, CtapError.ERR.PUAT_REQUIRED, CtapError.ERR.PIN_TOKEN_EXPIRED):
                self._token = None  # expired or the app restarted: ask again
            raise _error(e)
        except OSError as e:
            self.lost = True
            raise TiffinError(f"Can't reach the security key ({e})")

    def _pin(self):
        from fido2.ctap2.pin import ClientPin
        return ClientPin(self.ctap)

    def status(self):
        """{'pin': bool, 'tries': int or None, 'max_passkeys': int or None}."""
        info = self._call(self.ctap.get_info)
        pin = bool(info.options.get("clientPin"))
        tries = self._call(self._pin().get_pin_retries)[0] if pin else None
        return {"pin": pin, "tries": tries, "min_pin": info.min_pin_length or MIN_PIN}

    def unlocked(self):
        return self._token is not None

    def unlock(self, pin):
        from fido2.ctap2.pin import ClientPin
        cp = self._pin()
        try:
            token = self._call(cp.get_pin_token, pin, ClientPin.PERMISSION.CREDENTIAL_MGMT)
        except TiffinError as e:
            if e.msg == "Wrong PIN":
                self._wrong(e)
            raise
        self._token = (cp.protocol, token)

    def _wrong(self, e):
        """Adds how many tries are left to a wrong PIN."""
        try:
            tries = self._pin().get_pin_retries()[0]
        except Exception:
            return
        e.hint = f"{tries} tries left before the PIN is blocked" if tries > 1 else \
            "1 try left: after one more wrong PIN only erasing the security key helps"
        e.args = (e.msg, e.hint)

    def _cm(self):
        from fido2.ctap2 import CredentialManagement
        if self._token is None:
            raise TiffinError("The PIN is needed")
        return CredentialManagement(self.ctap, *self._token)

    def passkeys(self):
        """[{'site', 'user', 'name', 'id' (hex)}], by site, and (stored, room left)."""
        from fido2.ctap2 import CredentialManagement as CM
        cm = self._cm()
        meta = self._call(cm.get_metadata)
        out = []
        if meta.get(CM.RESULT.EXISTING_CRED_COUNT):
            for rp in self._call(cm.enumerate_rps):
                site = rp[CM.RESULT.RP]["id"]
                for c in self._call(cm.enumerate_creds, rp[CM.RESULT.RP_ID_HASH]):
                    user = c[CM.RESULT.USER]
                    uid = user.get("id", b"")
                    out.append({"site": site, "user": user.get("name") or uid.hex(),
                                "name": user.get("displayName") or "",
                                "id": c[CM.RESULT.CREDENTIAL_ID]["id"].hex()})
        out.sort(key=lambda p: (p["site"], p["user"]))
        return out, (meta.get(CM.RESULT.EXISTING_CRED_COUNT, 0), meta.get(CM.RESULT.MAX_REMAINING_COUNT, 0))

    def remove(self, cred_id_hex):
        cm = self._cm()
        self._call(cm.delete_cred, {"type": "public-key", "id": bytes.fromhex(cred_id_hex)})

    def set_pin(self, new):
        self._call(self._pin().set_pin, new)

    def change_pin(self, old, new):
        try:
            self._call(self._pin().change_pin, old, new)
        except TiffinError as e:
            if e.msg == "Wrong PIN":
                self._wrong(e)
            raise
        self._token = None
