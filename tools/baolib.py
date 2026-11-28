# SPDX-License-Identifier: Apache-2.0
"""Host library for Bao: USB router frames (docs/usb-router.md) and app manifests
(docs/app-identity.md). Used by `tools/bao` and `tools/age-plugin-bao`.

Standard library only, except manifest signature checking, which needs the `cryptography`
package (Debian: python3-cryptography); without it `verify_manifest` reports that it could
not check.
"""
import fcntl
import hashlib
import os
import select
import struct
import subprocess
import time
import zlib

TIMEOUT = 15.0
DEFAULT_TRANSPORT = "hid:/dev/dabao-frames"
FRAME_REQUEST, FRAME_OK, FRAME_ERR = 1, 2, 3
ROUTER = "-"


class RouterError(RuntimeError):
    """The router answered `err <reason>`."""

    def __init__(self, reason):
        hint = {"noapp": " (no such app with usb-frames in the image)",
                "ambiguous": " (two apps claim this id; pin one with app@<identity prefix>)"}.get(reason, "")
        super().__init__(f"USB router: {reason}{hint}")
        self.reason = reason


# --- frames ---

def frame_encode(kind, seq, target, payload):
    t = target.encode("ascii")
    body = b"BF" + bytes([1, kind]) + struct.pack("<IBBH", seq, len(t), 0, len(payload)) + t + payload
    return body + struct.pack("<I", zlib.crc32(body))


def frame_find(buf, seq):
    """(reply frame for seq or None, bytes consumed). Skips noise, stale and corrupt frames."""
    i = 0
    while True:
        i = buf.find(b"BF", i)
        if i < 0 or len(buf) - i < 12:
            return None, max(0, len(buf) - 1) if i < 0 else i
        tlen, plen = buf[i + 8], struct.unpack_from("<H", buf, i + 10)[0]
        n = 12 + tlen + plen + 4
        if len(buf) - i < n:
            return None, i
        f = buf[i:i + n]
        ok = zlib.crc32(f[:-4]) == struct.unpack_from("<I", f, n - 4)[0]
        if ok and f[2] == 1 and f[3] in (FRAME_OK, FRAME_ERR) and struct.unpack_from("<I", f, 4)[0] == seq:
            return f, i + n
        i += n if ok else 2


class Transport:
    """`hid:/dev/hidrawN` (Linux hidraw, the Dabao's Bao frames interface) or
    `board:/path/to/board` (the bridge client, `board frame`)."""

    def __init__(self, spec=None):
        spec = spec or os.environ.get("BAO_TRANSPORT", DEFAULT_TRANSPORT)
        kind, _, arg = spec.partition(":")
        if kind not in ("hid", "board") or not arg:
            raise RuntimeError(f"BAO_TRANSPORT must be hid:/dev/hidrawN or board:/path, not {spec!r}")
        self.kind, self.arg = kind, arg

    def request(self, target, payload):
        """Sends one frame to `target`; returns the reply payload or raises RouterError."""
        seq = struct.unpack("<I", os.urandom(4))[0]
        req = frame_encode(FRAME_REQUEST, seq, target, payload)
        reply = self._board(req, seq) if self.kind == "board" else self._hid(req, seq)
        if reply is None:
            raise RuntimeError("no answer from the device")
        data = reply[12 + reply[8]:-4]
        if reply[3] == FRAME_ERR:
            raise RouterError(data.decode("ascii", "replace"))
        return data

    def request_many(self, items):
        """Sends (target, payload) requests in order; returns their reply payloads. Through the
        bridge this is one `frames` call instead of one SSH connection per frame."""
        if self.kind != "board":
            return [self.request(t, p) for t, p in items]
        seqs = [struct.unpack("<I", os.urandom(4))[0] for _ in items]
        reqs = [frame_encode(FRAME_REQUEST, q, t, p) for q, (t, p) in zip(seqs, items)]
        out = self._gate("frames", b"".join(reqs))
        frames = [bytes.fromhex(l[6:].strip()) for l in out.split("\n") if l.startswith("FRAME ")]
        if len(frames) != len(items):
            raise RuntimeError(f"bridge: {len(frames)} of {len(items)} replies ({out.strip().splitlines()[-1:]})")
        replies = []
        for q, f in zip(seqs, frames):
            f = frame_find(f, q)[0]
            if f is None:
                raise RuntimeError("corrupt reply from the device")
            data = f[12 + f[8]:-4]
            if f[3] == FRAME_ERR:
                raise RouterError(data.decode("ascii", "replace"))
            replies.append(data)
        return replies

    def _gate(self, verb, data):
        """One gate call; retried while ssh itself fails (exit 255: the gate never saw it)."""
        for attempt in range(4):
            try:
                p = subprocess.run([self.arg, verb], input=data, capture_output=True, timeout=TIMEOUT + 180)
            except subprocess.TimeoutExpired:
                p = None
            if p is not None and p.returncode != 255:
                break
            if attempt == 3:
                raise RuntimeError("the bridge is unreachable (ssh failed four times)")
            time.sleep(15 * (attempt + 1))
        out = p.stdout.decode("ascii", "replace")
        if p.returncode != 0:
            raise RuntimeError(f"board {verb} failed: {(out + p.stderr.decode('ascii', 'replace')).strip()[-200:]}")
        return out

    def _board(self, req, seq):
        out = self._gate("frame", req)
        for line in out.split("\n"):
            if line.startswith("FRAME "):
                return frame_find(bytes.fromhex(line[6:].strip()), seq)[0]
        return None

    def _hid(self, req, seq):
        """Linux hidraw: frame bytes in 64-byte reports (byte 0 = valid bytes, 1-63)."""
        fd = os.open(self.arg, os.O_RDWR | os.O_NONBLOCK)
        try:
            try:
                # one host program at a time on the frames interface
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError:
                raise RuntimeError(f"{self.arg} is in use by another program")
            while select.select([fd], [], [], 0)[0]:
                try:
                    if not os.read(fd, 4096):
                        break
                except BlockingIOError:
                    break
            for i in range(0, len(req), 63):
                c = req[i:i + 63]
                # report number 0 (no report IDs), then the 64-byte report
                os.write(fd, b"\0" + bytes([len(c)]) + c + bytes(63 - len(c)))
            raw, stream, end = b"", b"", time.monotonic() + TIMEOUT
            while time.monotonic() < end:
                if not select.select([fd], [], [], 0.2)[0]:
                    continue
                try:
                    raw += os.read(fd, 4096)
                except BlockingIOError:
                    continue
                while len(raw) >= 64:
                    r, raw = raw[:64], raw[64:]
                    if 1 <= r[0] <= 63:
                        stream += r[1:1 + r[0]]
                f, used = frame_find(stream, seq)
                if f is not None:
                    return f
                stream = stream[used:]
            return None
        finally:
            os.close(fd)


def device_apps(transport):
    """The router's app table: list of dicts (pid, status, app_id, version, permissions,
    identity and dev key hex prefixes, runtime: loaded by the app manager)."""
    text = transport.request(ROUTER, b"apps").decode("ascii", "replace")
    apps = []
    for line in text.splitlines():
        f = line.split(" ")
        if len(f) in (7, 8):
            apps.append({"pid": int(f[0]), "status": f[1], "app_id": None if f[2] == "-" else f[2],
                         "version": int(f[3]), "permissions": int(f[4], 16),
                         "identity": f[5], "dev_key": f[6],
                         "runtime": len(f) == 8 and f[7] == "runtime"})
    return apps


# --- manifests (libs/bao-manifest) ---

MANIFEST_LEN = 240
PERMS = [("keys", 1), ("usb-frames", 2), ("user-presence", 4),
         ("host-console", 1 << 8), ("reset", 1 << 9), ("keystore-admin", 1 << 10)]
# what each permission means to an owner deciding whether to install
PERM_HELP = {
    "keys": "its own keys in the key service",
    "usb-frames": "talk to host programs through the USB router",
    "user-presence": "ask for a touch",
    "host-console": "SYSTEM: the USB console, type into the host",
    "reset": "SYSTEM: reset the chip",
    "keystore-admin": "SYSTEM: raw key store access (wrap oracle, other key slots)",
}
SYSTEM_PERMS = 0xFF00


def perm_names(bits):
    names = [n for n, b in PERMS if bits & b]
    unknown = bits & ~sum(b for _, b in PERMS)
    return names + ([f"unknown:{unknown:#x}"] if unknown else [])


def parse_manifest(m):
    if len(m) != MANIFEST_LEN:
        raise ValueError(f"manifest is {len(m)} bytes, not {MANIFEST_LEN}")
    fmt, version, perms, id_len = struct.unpack_from("<4I", m, 0)
    if fmt != 1 or not 1 <= id_len <= 64:
        raise ValueError("unsupported manifest")
    app_id = m[16:16 + id_len].decode("ascii")
    d = {"format": fmt, "version": version, "permissions": perms, "app_id": app_id,
         "dev_pubkey": m[80:112], "code_hash": m[112:176], "signature": m[176:240]}
    d["message"] = (b"bao.app.v1\0" + struct.pack("<4I", fmt, version, perms, id_len) + m[16:16 + id_len]
                    + d["dev_pubkey"] + d["code_hash"])
    d["identity"] = hashlib.sha512(b"bao.id.v1\0" + d["dev_pubkey"] + struct.pack("<I", id_len)
                                   + m[16:16 + id_len]).digest()[:32]
    return d


def verify_manifest(d):
    """True / False, or None if the `cryptography` package is missing."""
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError:
        return None
    try:
        Ed25519PublicKey.from_public_bytes(d["dev_pubkey"]).verify(d["signature"], d["message"])
        return True
    except InvalidSignature:
        return False


# --- app manager (docs/hot-install.md) ---

MGR_BEGIN, MGR_CHUNK, MGR_COMMIT, MGR_UNLOAD = 0x10, 0x11, 0x12, 0x13
MGR_STATUS = {1: "bad request", 2: "image too large", 3: "bad image (or the manifest is for other code)",
              4: "refused by the key service (signature, system permissions, or already running)",
              5: "out of memory or process slots", 6: "not an app loaded at runtime"}
CHUNK = 2043  # frame payload 2048 minus op and offset


def _mgr(transport, payload):
    r = transport.request(ROUTER, payload)
    if not r or r[0] != 0:
        raise RuntimeError(f"app manager: {MGR_STATUS.get(r[0] if r else -1, 'no answer')}")
    return r[1:]


def load_app(transport, image, manifest, progress=None):
    """Uploads a runtime image and starts it. Returns (pid, identity)."""
    reqs = [bytes([MGR_BEGIN]) + struct.pack("<I", len(image))]
    reqs += [bytes([MGR_CHUNK]) + struct.pack("<I", off) + image[off:off + CHUNK] for off in range(0, len(image), CHUNK)]
    for r in transport.request_many([(ROUTER, q) for q in reqs]):
        if not r or r[0] != 0:
            raise RuntimeError(f"app manager: {MGR_STATUS.get(r[0] if r else -1, 'no answer')}")
    if progress:
        progress(len(image), len(image))
    r = _mgr(transport, bytes([MGR_COMMIT]) + manifest)
    return r[0], r[1:33]


def unload_app(transport, pid):
    _mgr(transport, bytes([MGR_UNLOAD, pid]))


# --- app store (docs/app-store.md) ---

MGR_PERSIST, MGR_CHALLENGE, MGR_FORGET, MGR_STORE_LIST, MGR_ENROLL, MGR_OWNER = 0x14, 0x15, 0x16, 0x17, 0x18, 0x19
STORE_STATUS = {1: "not signed by the enrolled owner key", 2: "no owner enrolled (bao owner enroll)",
                3: "an owner is already enrolled", 4: "refused (system permissions, or the developer manifest doesn't verify)",
                5: "an older version than the one stored", 6: "the store is full", 7: "bad input",
                8: "out of sequence", 9: "the image written is not the one signed", 10: "RRAM write failed",
                11: "not in the store"}
OWNER_PERSIST, OWNER_REMOVE = 1, 2


def owner_message(op, challenge, digest):
    return b"bao.owner.v1\0" + bytes([op]) + challenge + digest


def _store(transport, payload):
    r = transport.request(ROUTER, payload)
    if r[:1] == b"\x07" and len(r) == 5:
        code = struct.unpack("<I", r[1:5])[0]
        raise RuntimeError(f"app store: {STORE_STATUS.get(code, f'error {code}')}")
    if not r or r[0] != 0:
        raise RuntimeError(f"app manager: {MGR_STATUS.get(r[0] if r else -1, 'no answer')}")
    return r[1:]


def owner_info(transport):
    """(enrolled, public key)."""
    r = _store(transport, bytes([MGR_OWNER]))
    return r[0] == 1, r[4:36]


def enroll_owner(transport, pubkey):
    _store(transport, bytes([MGR_ENROLL]) + pubkey)


def upload(transport, image):
    reqs = [bytes([MGR_BEGIN]) + struct.pack("<I", len(image))]
    reqs += [bytes([MGR_CHUNK]) + struct.pack("<I", off) + image[off:off + CHUNK] for off in range(0, len(image), CHUNK)]
    for r in transport.request_many([(ROUTER, q) for q in reqs]):
        if not r or r[0] != 0:
            raise RuntimeError(f"app manager: {MGR_STATUS.get(r[0] if r else -1, 'no answer')}")


def persist_uploaded(transport, image, manifest, sign):
    """Stores the uploaded image; `sign(message) -> 64-byte signature` with the owner key."""
    challenge = _store(transport, bytes([MGR_CHALLENGE]))[:32]
    sig = sign(owner_message(OWNER_PERSIST, challenge, hashlib.sha512(manifest + image).digest()))
    _store(transport, bytes([MGR_PERSIST]) + sig + manifest)


def start_uploaded(transport, manifest):
    r = _mgr(transport, bytes([MGR_COMMIT]) + manifest)
    return r[0], r[1:33]


def forget_app(transport, identity, sign):
    challenge = _store(transport, bytes([MGR_CHALLENGE]))[:32]
    sig = sign(owner_message(OWNER_REMOVE, challenge, hashlib.sha512(identity).digest()))
    _store(transport, bytes([MGR_FORGET]) + identity + sig)


def stored_apps(transport):
    """List of dicts: slot, app_id, version, identity (full, bytes), dev_key (prefix), bytes."""
    text = _store(transport, bytes([MGR_STORE_LIST])).decode("ascii", "replace")
    out = []
    for line in text.splitlines():
        f = line.split(" ")
        if len(f) == 6:
            out.append({"slot": int(f[0]), "app_id": f[1], "version": int(f[2]), "identity": bytes.fromhex(f[3]),
                        "dev_key": f[4], "bytes": int(f[5])})
    return out
