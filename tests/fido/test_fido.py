"""Tests of the Tiffin FIDO app (docs/fido.md) with python-fido2, an independent CTAP2 client
and WebAuthn server: security-key credentials, passkeys with a PIN, credential management.

Against the CTAP stack on this computer (tiffin-apps `libs/tiffin-ctap/examples/sim.rs`; a
fresh device each run, touches answered by a file):

    TIFFIN_FIDO_SIM=../tiffin-apps/target/debug/examples/sim uv run --no-project \\
        --with pytest --with fido2 python -m pytest -v tests/fido

Against the board, through the bridge (dev firmware with the FIDO app; touches are the dev
console's `press`; one CTAPHID message per `tools/board fido` call):

    TIFFIN_FIDO_BOARD=tools/board uv run --no-project --with pytest --with fido2 \\
        python -m pytest -v tests/fido

Credentials are device-bound: never the flags BE or BS. On the board nothing is reset: the tests delete the passkeys they make, and if the device has
no PIN yet they set TIFFIN_FIDO_PIN (default 4321). A device with another PIN skips the PIN
tests after one wrong try (8 allowed; the next right PIN restores them).
"""

import os
import shutil
import struct
import subprocess
import tempfile
import time

import pytest

BOARD = os.environ.get("TIFFIN_FIDO_BOARD")
SIM = os.environ.get("TIFFIN_FIDO_SIM")
PIN = os.environ.get("TIFFIN_FIDO_PIN", "4321")
pytestmark = pytest.mark.skipif(
    not (BOARD or SIM), reason="set TIFFIN_FIDO_SIM=path/to/sim or TIFFIN_FIDO_BOARD=tools/board"
)

fido2 = pytest.importorskip("fido2")
from fido2.client import ClientError, DefaultClientDataCollector, Fido2Client, UserInteraction  # noqa: E402
from fido2.ctap import CtapDevice, CtapError  # noqa: E402
from fido2.ctap2 import Ctap2, CredentialManagement  # noqa: E402
from fido2.ctap2.pin import ClientPin, PinProtocolV1, PinProtocolV2  # noqa: E402
from fido2.hid import CAPABILITY, CTAPHID  # noqa: E402
from fido2.server import Fido2Server  # noqa: E402
from fido2.webauthn import (  # noqa: E402
    PublicKeyCredentialRpEntity,
    PublicKeyCredentialUserEntity,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)

BROADCAST = b"\xff\xff\xff\xff"
RP = {"id": "example.com", "name": "Example"}
USER = {"id": b"user-1", "name": "ada"}
ES256 = [{"type": "public-key", "alg": -7}]
# passkeys the tests make, so they can be found and deleted on a real device
TEST_RP = "tiffin-test.example"


def reports(cid, cmd, data):
    out = cid + bytes([0x80 | cmd]) + struct.pack(">H", len(data)) + data[:57]
    out += bytes(64 - len(out))
    rest, seq = data[57:], 0
    while rest:
        r = cid + bytes([seq]) + rest[:59]
        out += r + bytes(64 - len(r))
        rest, seq = rest[59:], seq + 1
    return out


def parse(raw, cmd):
    """The payload of the response message in `raw` (reports), skipping keepalives."""
    while raw and raw[4] == 0x80 | CTAPHID.KEEPALIVE:
        raw = raw[64:]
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


class Device(CtapDevice):
    def __init__(self):
        nonce = os.urandom(8)
        resp = self._exchange(BROADCAST, CTAPHID.INIT, nonce)
        assert resp[:8] == nonce
        self.cid = resp[8:12]
        self._caps = resp[16]

    @property
    def capabilities(self):
        return self._caps

    def call(self, cmd, data=b"", event=None, on_keepalive=None):
        return self._exchange(self.cid, cmd, data)

    def close(self):
        pass

    @classmethod
    def list_devices(cls):
        return iter([])


def board(*args, stdin=b""):
    p = subprocess.run([BOARD, *args], input=stdin, capture_output=True, timeout=120)
    return p.returncode, p.stdout.decode(errors="replace")


class BridgeDevice(Device):
    """The board's FIDO interface, over the bridge's `fido` verb."""

    def _exchange(self, cid, cmd, data):
        rc, out = board("fido", stdin=reports(cid, cmd, data))
        line = [l for l in out.split("\n") if l.startswith("FIDO ")]
        assert rc == 0 and line, out
        return parse(bytes.fromhex(line[0][5:]), cmd)

    def refuse(self):
        """The next request within 30 s is refused, as by a double tap (dev console `press no`)."""
        rc, out = board("console", "press", "no")
        assert rc == 0 and "double tap" in out, out

    def touch(self, yes=True):
        """The next request within 30 s gets a touch (dev console `press`); `False`: none."""
        if yes:
            # the console sometimes drops the line (PROGRESS.md revisit 51): retry until it says so
            for _ in range(4):
                rc, out = board("console", "press")
                if rc == 0 and "simulated" in out:
                    return
                time.sleep(1)
            pytest.fail(f"press not taken: {out}")


class SimDevice(Device):
    """The simulator: the same CTAP stack as the app, on this computer."""

    def __init__(self, path, keep=None):
        self.dir = keep or tempfile.mkdtemp(prefix="tiffin-fido-sim-")
        self.presence = os.path.join(self.dir, "presence")
        self.touch(True)
        self.proc = subprocess.Popen([path, self.dir, self.presence], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        super().__init__()

    def _exchange(self, cid, cmd, data):
        self.proc.stdin.write(reports(cid, cmd, data))
        self.proc.stdin.flush()
        first = self.proc.stdout.read(64)
        n = struct.unpack(">H", first[5:7])[0]
        raw = first + self.proc.stdout.read(64 * ((max(n - 57, 0) + 58) // 59))
        return parse(raw, cmd)

    def touch(self, yes=True):
        with open(self.presence, "w") as f:
            f.write("yes" if yes else "no")

    def restart(self):
        """Stops the app and starts it again: same device, same records."""
        self.proc.stdin.close()
        self.proc.wait()
        return SimDevice(SIM, keep=self.dir)

    def close(self):
        if self.proc.poll() is None:
            self.proc.stdin.close()
            self.proc.wait()


@pytest.fixture(scope="module")
def dev():
    d = SimDevice(SIM) if SIM else BridgeDevice()
    yield d
    d.close()
    if SIM:
        shutil.rmtree(d.dir, ignore_errors=True)


@pytest.fixture(scope="module")
def ctap(dev):
    return Ctap2(dev)


class Pin(UserInteraction):
    def __init__(self, pin):
        self.pin = pin

    def request_pin(self, permissions, rp_id):
        return self.pin


@pytest.fixture(scope="module")
def pin(ctap):
    """The device's PIN: set to PIN if there is none; skip if it is another."""
    cp = ClientPin(ctap)
    if not ctap.get_info().options.get("clientPin"):
        cp.set_pin(PIN)
        return PIN
    try:
        cp.get_pin_token(PIN, ClientPin.PERMISSION.GET_ASSERTION, "example.com")
    except CtapError as e:
        pytest.skip(f"the device has another PIN than TIFFIN_FIDO_PIN ({e})")
    return PIN


def client(dev, pin=None, origin="https://" + TEST_RP):
    return Fido2Client(dev, DefaultClientDataCollector(origin), Pin(pin) if pin else UserInteraction())


def server(rp=TEST_RP):
    return Fido2Server(PublicKeyCredentialRpEntity(name="Tiffin test", id=rp), attestation="direct")


def cred_mgmt(ctap, pin):
    proto = PinProtocolV2()
    token = ClientPin(ctap, proto).get_pin_token(pin, ClientPin.PERMISSION.CREDENTIAL_MGMT)
    return CredentialManagement(ctap, proto, token)


def delete_test_passkeys(ctap, pin):
    cm = cred_mgmt(ctap, pin)
    if not cm.get_metadata()[CredentialManagement.RESULT.EXISTING_CRED_COUNT]:
        return
    for rp in cm.enumerate_rps():
        if rp[CredentialManagement.RESULT.RP]["id"] == TEST_RP:
            for c in cm.enumerate_creds(rp[CredentialManagement.RESULT.RP_ID_HASH]):
                cm.delete_cred(c[CredentialManagement.RESULT.CREDENTIAL_ID])


def test_init_and_ping(dev):
    assert dev.capabilities & CAPABILITY.CBOR and dev.capabilities & CAPABILITY.NMSG
    data = os.urandom(300)
    assert dev.call(CTAPHID.PING, data) == data


def test_get_info(ctap):
    info = ctap.get_info()
    assert info.versions == ["FIDO_2_0", "FIDO_2_1_PRE", "FIDO_2_1"]
    assert info.extensions == ["hmac-secret"]
    assert info.aaguid.hex() == "abab1c57c060444c9356e6d16be6966c"
    o = info.options
    assert (o["rk"], o["up"], o["plat"], o["credMgmt"], o["pinUvAuthToken"], o["makeCredUvNotRqd"]) == (
        True, True, False, True, True, True)
    assert "clientPin" in o
    assert info.pin_uv_protocols == [2, 1]
    assert info.max_msg_size == 1024
    assert info.min_pin_length == 4
    assert info.remaining_disc_creds > 0


def test_security_key_ceremony(dev):
    """Register and sign in without a passkey (the second-factor case): no PIN needed even if
    one is set; python-fido2 checks client data, the packed self attestation, the signature."""
    s, c = server(), client(dev)
    user = PublicKeyCredentialUserEntity(id=b"user-2", name="grace")
    opts, state = s.register_begin(user, user_verification=UserVerificationRequirement.DISCOURAGED,
                                   resident_key_requirement=ResidentKeyRequirement.DISCOURAGED)
    dev.touch()
    reg = c.make_credential(opts.public_key)
    auth = s.register_complete(state, reg)
    cred = auth.credential_data
    assert cred.aaguid.hex() == "abab1c57c060444c9356e6d16be6966c"
    assert len(cred.credential_id) == 49 and cred.credential_id[0] == 2
    assert auth.flags & 0x18 == 0, "device-bound: no BE, no BS"

    opts, state = s.authenticate_begin([cred], user_verification=UserVerificationRequirement.DISCOURAGED)
    dev.touch()
    result = c.get_assertion(opts.public_key)
    s.authenticate_complete(state, [cred], result.get_response(0))
    assert result.get_response(0).response.authenticator_data.flags & 0x18 == 0


def _prf(result):
    """(first, second) of a client's prf results (bytes or base64url, by fido2 version)."""
    import base64
    r = result.client_extension_results["prf"]["results"]
    # fido2 2.2 reports a missing second output as an empty value
    dec = lambda v: None if not v else v if isinstance(v, bytes) else base64.urlsafe_b64decode(v + "=" * (-len(v) % 4))
    return dec(r.get("first")), dec(r.get("second"))


def test_prf_hmac_secret(dev, ctap, pin):
    """WebAuthn's prf extension through python-fido2 (hmac-secret on the device): the same
    salts give the same secrets, other salts others, and the PIN gives another set."""
    s, c = server(), client(dev)
    user = PublicKeyCredentialUserEntity(id=b"prf-user", name="prf")
    opts, state = s.register_begin(user, user_verification=UserVerificationRequirement.DISCOURAGED,
                                   resident_key_requirement=ResidentKeyRequirement.DISCOURAGED,
                                   extensions={"prf": {}})
    dev.touch()
    reg = c.make_credential(opts.public_key)
    assert reg.client_extension_results["prf"]["enabled"] is True
    cred = s.register_complete(state, reg).credential_data

    def get(salts, cl=c, uv=UserVerificationRequirement.DISCOURAGED):
        opts, state = s.authenticate_begin([cred], user_verification=uv, extensions={"prf": {"eval": salts}})
        dev.touch()
        r = cl.get_assertion(opts.public_key)
        s.authenticate_complete(state, [cred], r.get_response(0))
        return _prf(r.get_response(0))

    a, b = b"a" * 32, b"b" * 32
    first, second = get({"first": a, "second": b})
    assert len(first) == len(second) == 32 and first != second
    assert get({"first": a}) == (first, None)
    assert get({"first": b})[0] == second
    with_pin = get({"first": a}, client(dev, pin), UserVerificationRequirement.REQUIRED)[0]
    assert with_pin != first, "another secret with the PIN (CTAP: CredRandomWithUV)"


def _ssh_string(b):
    return struct.pack(">I", len(b)) + b


def _ssh_mpint(n):
    b = n.to_bytes((n.bit_length() + 8) // 8, "big") if n else b""
    return _ssh_string(b)


def test_openssh_ecdsa_sk_key_and_git_signature(dev, ctap, tmp_path):
    """What `ssh-keygen -t ecdsa-sk` and `ssh-keygen -Y sign` (git's SSH signing, and the same
    signature an SSH server checks at login) ask of a security key, done here over CTAP the
    way OpenSSH's sk-usbhid does it, and checked by OpenSSH itself (`ssh-keygen -Y verify`)."""
    import base64
    import hashlib

    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

    keygen = shutil.which("ssh-keygen")
    if not keygen:
        pytest.skip("no ssh-keygen")
    app = b"ssh:"
    # enroll: application "ssh:", user id 32 zero bytes named "openssh", ES256, not resident
    dev.touch()
    att = ctap.make_credential(hashlib.sha256(os.urandom(32)).digest(), {"id": "ssh:"},
                               {"id": bytes(32), "name": "openssh"}, ES256)
    cred = att.auth_data.credential_data
    q = b"\x04" + cred.public_key[-2] + cred.public_key[-3]
    key = (_ssh_string(b"sk-ecdsa-sha2-nistp256@openssh.com") + _ssh_string(b"nistp256") + _ssh_string(q)
           + _ssh_string(app))

    # sign as `ssh-keygen -Y sign -n git` does: the security key signs SHA-256 of the SSHSIG data
    message = b"tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n\nsigned by a Dabao\n"
    signed = (b"SSHSIG" + _ssh_string(b"git") + _ssh_string(b"") + _ssh_string(b"sha512")
              + _ssh_string(hashlib.sha512(message).digest()))
    dev.touch()
    a = ctap.get_assertion("ssh:", hashlib.sha256(signed).digest(),
                           [{"type": "public-key", "id": cred.credential_id}])
    assert a.auth_data.flags & 0x01, "user present"
    r, s_ = decode_dss_signature(a.signature)
    sig = (_ssh_string(b"sk-ecdsa-sha2-nistp256@openssh.com") + _ssh_string(_ssh_mpint(r) + _ssh_mpint(s_))
           + bytes([a.auth_data.flags]) + struct.pack(">I", a.auth_data.counter))
    blob = (b"SSHSIG" + struct.pack(">I", 1) + _ssh_string(key) + _ssh_string(b"git") + _ssh_string(b"")
            + _ssh_string(b"sha512") + _ssh_string(sig))
    b64 = base64.b64encode(blob).decode()
    armored = "-----BEGIN SSH SIGNATURE-----\n" + "\n".join(b64[i:i + 70] for i in range(0, len(b64), 70))
    (tmp_path / "msg.sig").write_text(armored + "\n-----END SSH SIGNATURE-----\n")
    (tmp_path / "allowed").write_text("dev@example.com sk-ecdsa-sha2-nistp256@openssh.com "
                                      + base64.b64encode(key).decode() + "\n")

    def verify(data):
        return subprocess.run([keygen, "-Y", "verify", "-f", str(tmp_path / "allowed"), "-I", "dev@example.com",
                               "-n", "git", "-s", str(tmp_path / "msg.sig")], input=data, capture_output=True)
    ok = verify(message)
    assert ok.returncode == 0, ok.stderr.decode() + ok.stdout.decode()
    assert b"Good" in ok.stdout + ok.stderr
    assert verify(message + b"x").returncode != 0, "OpenSSH must refuse another message"


@pytest.mark.skipif(not BOARD, reason="the simulator has no double tap")
def test_double_tap_refuses(ctap, dev):
    """A double tap of the touch pad says no: CTAP's OPERATION_DENIED, at once."""
    import hashlib
    dev.refuse()
    start = time.time()
    with pytest.raises(CtapError) as e:
        ctap.make_credential(hashlib.sha256(b"refused").digest(), RP, USER, ES256)
    assert e.value.code == CtapError.ERR.OPERATION_DENIED
    assert time.time() - start < 20, "refused at once, not after the touch timeout"


def test_silent_probe_and_other_sites(ctap, dev):
    dev.touch()
    att = ctap.make_credential(os.urandom(32), RP, USER, ES256)
    cred = {"type": "public-key", "id": att.auth_data.credential_data.credential_id}
    a = ctap.get_assertion("example.com", os.urandom(32), [cred], options={"up": False})
    assert a.auth_data.flags & 0x01 == 0
    t = time.monotonic()
    with pytest.raises(CtapError) as e:
        ctap.get_assertion("evil.example", os.urandom(32), [cred])
    assert e.value.code == CtapError.ERR.NO_CREDENTIALS and time.monotonic() - t < 10
    bad = dict(cred, id=cred["id"][:-1] + bytes([cred["id"][-1] ^ 1]))
    with pytest.raises(CtapError) as e:
        ctap.get_assertion("example.com", os.urandom(32), [bad])
    assert e.value.code == CtapError.ERR.NO_CREDENTIALS
    dev.touch()
    with pytest.raises(CtapError) as e:
        ctap.make_credential(os.urandom(32), RP, USER, ES256, exclude_list=[cred])
    assert e.value.code == CtapError.ERR.CREDENTIAL_EXCLUDED


def test_unsupported(ctap):
    with pytest.raises(CtapError) as e:
        ctap.make_credential(os.urandom(32), RP, USER, ES256, options={"uv": True})
    assert e.value.code == CtapError.ERR.UNSUPPORTED_OPTION
    with pytest.raises(CtapError) as e:
        ctap.make_credential(os.urandom(32), RP, USER, [{"type": "public-key", "alg": -8}])
    assert e.value.code == CtapError.ERR.UNSUPPORTED_ALGORITHM


def test_passkey_needs_the_pin(ctap, pin):
    """With a PIN set, a discoverable credential needs it."""
    with pytest.raises(CtapError) as e:
        ctap.make_credential(os.urandom(32), {"id": TEST_RP, "name": "t"}, USER, ES256, options={"rk": True})
    assert e.value.code == CtapError.ERR.PUAT_REQUIRED


def test_passkey_ceremony(dev, ctap, pin):
    """A passkey through the WebAuthn client and server: PIN, discoverable sign-in (no
    credential list), user verified, the user handle back."""
    s, c = server(), client(dev, pin)
    user = PublicKeyCredentialUserEntity(id=b"passkey-user", name="ada@tiffin-test.example", display_name="Ada")
    opts, state = s.register_begin(user, resident_key_requirement=ResidentKeyRequirement.REQUIRED,
                                   user_verification=UserVerificationRequirement.REQUIRED)
    dev.touch()
    reg = c.make_credential(opts.public_key)
    auth = s.register_complete(state, reg)
    assert auth.flags & 0x04, "user verified"
    cred = auth.credential_data

    opts, state = s.authenticate_begin(user_verification=UserVerificationRequirement.REQUIRED)
    assert not opts.public_key.allow_credentials
    dev.touch()
    result = c.get_assertion(opts.public_key)
    r = result.get_response(0)
    s.authenticate_complete(state, [cred], r)
    assert r.response.user_handle == b"passkey-user"
    assert r.response.authenticator_data.flags & 0x18 == 0, "device-bound"
    # a program can't check quietly (no touch, no PIN) whether the site has a passkey here
    t = time.monotonic()
    with pytest.raises(CtapError) as e:
        ctap.get_assertion(TEST_RP, os.urandom(32), options={"up": False})
    assert e.value.code == CtapError.ERR.NO_CREDENTIALS and time.monotonic() - t < 10
    delete_test_passkeys(ctap, pin)


def test_two_accounts_and_credential_management(dev, ctap, pin):
    s, c = server(), client(dev, pin)
    creds = []
    for uid, name in ((b"acct-1", "first"), (b"acct-2", "second")):
        opts, state = s.register_begin(PublicKeyCredentialUserEntity(id=uid, name=name),
                                       resident_key_requirement=ResidentKeyRequirement.REQUIRED,
                                       user_verification=UserVerificationRequirement.REQUIRED)
        dev.touch()
        creds.append(s.register_complete(state, c.make_credential(opts.public_key)).credential_data)

    # one touch, both accounts (getNextAssertion), newest first, with names (user verified)
    opts, state = s.authenticate_begin(user_verification=UserVerificationRequirement.REQUIRED)
    dev.touch()
    result = c.get_assertion(opts.public_key)
    got = [a.user for a in result.get_assertions()]
    assert [u["id"] for u in got] == [b"acct-2", b"acct-1"]
    assert [u["name"] for u in got] == ["second", "first"]
    s.authenticate_complete(state, creds, result.get_response(1))

    cm = cred_mgmt(ctap, pin)
    R = CredentialManagement.RESULT
    before = cm.get_metadata()[R.EXISTING_CRED_COUNT]
    rp = [r for r in cm.enumerate_rps() if r[R.RP]["id"] == TEST_RP]
    assert len(rp) == 1
    listed = cm.enumerate_creds(rp[0][R.RP_ID_HASH])
    assert sorted(x[R.USER]["id"] for x in listed) == [b"acct-1", b"acct-2"]
    first = [x for x in listed if x[R.USER]["id"] == b"acct-1"][0]
    assert first[R.CREDENTIAL_ID]["id"] == creds[0].credential_id
    cm.update_user_info(first[R.CREDENTIAL_ID], {"id": b"acct-1", "name": "renamed"})
    listed = cm.enumerate_creds(rp[0][R.RP_ID_HASH])
    assert [x[R.USER].get("name") for x in listed if x[R.USER]["id"] == b"acct-1"] == ["renamed"]
    cm.delete_cred(first[R.CREDENTIAL_ID])
    assert cm.get_metadata()[R.EXISTING_CRED_COUNT] == before - 1

    # the deleted one is gone from sign-in
    opts, state = s.authenticate_begin(user_verification=UserVerificationRequirement.REQUIRED)
    dev.touch()
    result = c.get_assertion(opts.public_key)
    assert [a.user["id"] for a in result.get_assertions()] == [b"acct-2"]
    delete_test_passkeys(ctap, pin)
    cm = cred_mgmt(ctap, pin)
    if cm.get_metadata()[R.EXISTING_CRED_COUNT]:
        assert not [r for r in cm.enumerate_rps() if r[R.RP]["id"] == TEST_RP]


def test_wrong_pin_counts_and_the_right_one_restores(ctap, pin):
    cp = ClientPin(ctap)
    assert cp.get_pin_retries()[0] == 8
    with pytest.raises(CtapError) as e:
        cp.get_pin_token(pin + "0", ClientPin.PERMISSION.GET_ASSERTION, TEST_RP)
    assert e.value.code == CtapError.ERR.PIN_INVALID
    assert cp.get_pin_retries()[0] == 7
    cp = ClientPin(ctap, PinProtocolV1())
    cp.get_pin_token(pin, ClientPin.PERMISSION.GET_ASSERTION, TEST_RP)
    assert cp.get_pin_retries()[0] == 8


def test_change_pin_and_back(ctap, pin):
    cp = ClientPin(ctap)
    cp.change_pin(pin, "98765")
    with pytest.raises(CtapError):
        cp.get_pin_token(pin, ClientPin.PERMISSION.GET_ASSERTION, TEST_RP)
    cp.get_pin_token("98765", ClientPin.PERMISSION.GET_ASSERTION, TEST_RP)
    cp.change_pin("98765", pin)
    cp.get_pin_token(pin, ClientPin.PERMISSION.GET_ASSERTION, TEST_RP)


def test_no_touch_no_credential(dev, ctap):
    """Without a touch the request times out (30 s on the device)."""
    dev.touch(False)
    t = time.monotonic()
    try:
        with pytest.raises(CtapError) as e:
            ctap.make_credential(os.urandom(32), RP, USER, ES256)
    finally:
        dev.touch(True) if SIM else None
    assert e.value.code == CtapError.ERR.USER_ACTION_TIMEOUT
    if BOARD:
        assert 28 < time.monotonic() - t < 45


@pytest.mark.skipif(not SIM, reason="the simulator only: restarts and resets the device")
def test_passkeys_survive_a_restart_and_reset_removes_everything(dev, ctap, pin):
    s, c = server(), client(dev, pin)
    opts, state = s.register_begin(PublicKeyCredentialUserEntity(id=b"keep", name="keep"),
                                   resident_key_requirement=ResidentKeyRequirement.REQUIRED,
                                   user_verification=UserVerificationRequirement.REQUIRED)
    passkey = s.register_complete(state, c.make_credential(opts.public_key)).credential_data
    plain = ctap.make_credential(os.urandom(32), RP, USER, ES256).auth_data.credential_data

    d2 = dev.restart()
    try:
        c2 = client(d2, pin)
        opts, state = s.authenticate_begin(user_verification=UserVerificationRequirement.REQUIRED)
        s.authenticate_complete(state, [passkey], c2.get_assertion(opts.public_key).get_response(0))
        ctap2 = Ctap2(d2)
        ctap2.reset()
        info = ctap2.get_info()
        assert not info.options["clientPin"]
        for rp, cr in (("example.com", plain), (TEST_RP, passkey)):
            with pytest.raises(CtapError) as e:
                ctap2.get_assertion(rp, os.urandom(32), [{"type": "public-key", "id": cr.credential_id}])
            assert e.value.code == CtapError.ERR.NO_CREDENTIALS
        with pytest.raises(ClientError):
            client(d2).get_assertion(s.authenticate_begin()[0].public_key)
    finally:
        d2.close()
