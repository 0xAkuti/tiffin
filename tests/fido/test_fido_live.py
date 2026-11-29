"""Live test of the Tiffin FIDO app (docs/fido.md) on the board, through the bridge.

Drives the board's FIDO HID interface with python-fido2 (an independent CTAP2 client and
WebAuthn server), one CTAPHID message per `tools/board fido` call; presses are the dev
console's `press` command. Needs dev firmware with the FIDO app installed:

    TIFFIN_FIDO_BOARD=tools/board uv run --no-project --with pytest --with fido2 \\
        python -m pytest -v tests/fido
"""

import os
import struct
import subprocess
import time

import pytest

BOARD = os.environ.get("TIFFIN_FIDO_BOARD")
pytestmark = pytest.mark.skipif(not BOARD, reason="set TIFFIN_FIDO_BOARD=tools/board (live test)")

fido2 = pytest.importorskip("fido2")
from fido2.client import DefaultClientDataCollector, Fido2Client, UserInteraction  # noqa: E402
from fido2.ctap import CtapDevice, CtapError  # noqa: E402
from fido2.ctap2 import Ctap2  # noqa: E402
from fido2.hid import CTAPHID, CAPABILITY  # noqa: E402
from fido2.server import Fido2Server  # noqa: E402
from fido2.webauthn import (  # noqa: E402
    PublicKeyCredentialRpEntity,
    PublicKeyCredentialUserEntity,
    UserVerificationRequirement,
)

BROADCAST = b"\xff\xff\xff\xff"


def reports(cid, cmd, data):
    out = cid + bytes([0x80 | cmd]) + struct.pack(">H", len(data)) + data[:57]
    out += bytes(64 - len(out))
    rest, seq = data[57:], 0
    while rest:
        r = cid + bytes([seq]) + rest[:59]
        out += r + bytes(64 - len(r))
        rest, seq = rest[59:], seq + 1
    return out


def board(*args, stdin=b""):
    p = subprocess.run([BOARD, *args], input=stdin, capture_output=True, timeout=120)
    return p.returncode, p.stdout.decode(errors="replace")


def press():
    rc, out = board("console", "press")
    assert rc == 0 and "simulated" in out, out


class BridgeDevice(CtapDevice):
    """CtapDevice over the bridge's `fido` verb."""

    def __init__(self):
        nonce = os.urandom(8)
        resp = self._exchange(BROADCAST, CTAPHID.INIT, nonce)
        assert resp[:8] == nonce
        self.cid = resp[8:12]
        self._caps = resp[16]

    @property
    def capabilities(self):
        return self._caps

    def _exchange(self, cid, cmd, data):
        rc, out = board("fido", stdin=reports(cid, cmd, data))
        line = [l for l in out.split("\n") if l.startswith("FIDO ")]
        assert rc == 0 and line, out
        raw = bytes.fromhex(line[0][5:])
        rcmd = raw[4] & 0x7F
        n = struct.unpack(">H", raw[5:7])[0]
        payload = raw[7:64]
        for i in range(64, len(raw), 64):
            payload += raw[i + 5:i + 64]
        payload = payload[:n]
        if rcmd == CTAPHID.ERROR:
            raise CtapError(payload[0])
        assert rcmd == cmd, (rcmd, cmd)
        return payload

    def call(self, cmd, data=b"", event=None, on_keepalive=None):
        return self._exchange(self.cid, cmd, data)

    def close(self):
        pass

    @classmethod
    def list_devices(cls):
        return iter([])


@pytest.fixture(scope="module")
def dev():
    return BridgeDevice()


@pytest.fixture(scope="module")
def ctap(dev):
    return Ctap2(dev)


RP = {"id": "example.com", "name": "Example"}
USER = {"id": b"user-1", "name": "ada"}
ES256 = [{"type": "public-key", "alg": -7}]


def test_init_and_ping(dev):
    assert dev.capabilities & CAPABILITY.CBOR and dev.capabilities & CAPABILITY.NMSG
    data = os.urandom(300)
    assert dev.call(CTAPHID.PING, data) == data


def test_get_info(ctap):
    info = ctap.info
    assert info.versions == ["FIDO_2_0"]
    assert info.aaguid.hex() == "abab1c57c060444c9356e6d16be6966c"
    assert info.options == {"rk": False, "up": True, "plat": False}
    assert info.max_msg_size == 1024


def test_webauthn_register_and_sign_in(dev):
    """The whole WebAuthn ceremony: python-fido2's client and server check client data,
    rp id, the packed self attestation and the assertion signature."""
    server = Fido2Server(PublicKeyCredentialRpEntity(name="Example", id="example.com"), attestation="direct")
    client = Fido2Client(dev, DefaultClientDataCollector("https://example.com"), UserInteraction())
    user = PublicKeyCredentialUserEntity(id=b"user-2", name="grace")

    opts, state = server.register_begin(user, user_verification=UserVerificationRequirement.DISCOURAGED)
    press()
    reg = client.make_credential(opts.public_key)
    auth_data = server.register_complete(state, reg)
    cred = auth_data.credential_data
    assert cred.aaguid.hex() == "abab1c57c060444c9356e6d16be6966c"
    assert len(cred.credential_id) == 49

    opts, state = server.authenticate_begin([cred], user_verification=UserVerificationRequirement.DISCOURAGED)
    press()
    result = client.get_assertion(opts.public_key)
    server.authenticate_complete(state, [cred], result.get_response(0))


def test_silent_probe_and_other_sites(ctap):
    press()
    att = ctap.make_credential(os.urandom(32), RP, USER, ES256)
    cred = {"type": "public-key", "id": att.auth_data.credential_data.credential_id}
    # no press needed with up=false, and the flags say so
    a = ctap.get_assertion("example.com", os.urandom(32), [cred], options={"up": False})
    assert a.auth_data.flags & 0x01 == 0
    # another site doesn't know it, and asks for no press
    t = time.monotonic()
    with pytest.raises(CtapError) as e:
        ctap.get_assertion("evil.example", os.urandom(32), [cred])
    assert e.value.code == CtapError.ERR.NO_CREDENTIALS and time.monotonic() - t < 10
    # a changed id isn't ours
    bad = dict(cred, id=cred["id"][:-1] + bytes([cred["id"][-1] ^ 1]))
    with pytest.raises(CtapError) as e:
        ctap.get_assertion("example.com", os.urandom(32), [bad])
    assert e.value.code == CtapError.ERR.NO_CREDENTIALS
    # excluded: refuses to register again for this site
    press()
    with pytest.raises(CtapError) as e:
        ctap.make_credential(os.urandom(32), RP, USER, ES256, exclude_list=[cred])
    assert e.value.code == CtapError.ERR.CREDENTIAL_EXCLUDED


def test_unsupported(ctap):
    for opts, code in (({"rk": True}, CtapError.ERR.UNSUPPORTED_OPTION), ({"uv": True}, CtapError.ERR.UNSUPPORTED_OPTION)):
        with pytest.raises(CtapError) as e:
            ctap.make_credential(os.urandom(32), RP, USER, ES256, options=opts)
        assert e.value.code == code
    with pytest.raises(CtapError) as e:
        ctap.make_credential(os.urandom(32), RP, USER, [{"type": "public-key", "alg": -8}])
    assert e.value.code == CtapError.ERR.UNSUPPORTED_ALGORITHM
    with pytest.raises(CtapError) as e:
        ctap.reset()
    assert e.value.code == CtapError.ERR.NOT_ALLOWED


def test_no_press_no_credential(ctap):
    """Without a press the request times out after 30 s (the gate counts the keepalives)."""
    t = time.monotonic()
    with pytest.raises(CtapError) as e:
        ctap.make_credential(os.urandom(32), RP, USER, ES256)
    assert e.value.code == CtapError.ERR.USER_ACTION_TIMEOUT
    assert 28 < time.monotonic() - t < 45
