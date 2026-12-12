# SPDX-License-Identifier: Apache-2.0
"""`tiffin nostr`: the Dabao's Nostr key (the nostr app, docs/nostr.md).

The app holds the recovery phrase's Nostr key (NIP-06) and signs event ids and does NIP-44
encryption after a touch. This module is the computer's side, with nothing to install:

- the public key (hex and `npub`), signing an event read as JSON, NIP-44 encrypt and decrypt;
- a remote signer (NIP-46): Nostr clients send it requests through relays, it asks the Dabao.
  Its own key, for the NIP-46 channel only, is kept on this computer (`nostr-signer.json`); the
  Nostr private key never leaves the Dabao.

secp256k1, BIP340, NIP-44 and the WebSocket client are written out here (Python's standard
library has none of them); the web app's `nostr.ts` is the same. Only the signer's channel key
and the NIP-44 checks of the tests run here: the Dabao signs and decrypts with the Nostr key.
"""
import base64
import hashlib
import hmac
import json
import os
import secrets
import socket
import ssl
import struct
import threading
import time
import urllib.parse

APP_ID = "io.github.0xakuti.tiffin.nostr"
OP_KEY, OP_SIGN, OP_ENCRYPT, OP_DECRYPT = 1, 2, 3, 4
STATUS = {1: "the Nostr app refused the request", 2: "nobody touched the Dabao",
          3: "the Dabao has no Nostr key (set it up, or update its firmware)",
          4: "the Dabao is waiting for a touch for something else", 5: "refused on the Dabao",
          6: "the message isn't for this key, or it was changed"}
MAX_PLAINTEXT = 1792
KIND_NIP46 = 24133
DEFAULT_RELAYS = ["wss://relay.nsec.app", "wss://nos.lol"]
SIGNER_FILE = "nostr-signer.json"


class NostrError(RuntimeError):
    pass


# ---- secp256k1 and BIP340 (for the signer's channel key and checks; small and slow) ----

P = 2**256 - 2**32 - 977
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)


def _add(a, b):
    if a is None:
        return b
    if b is None:
        return a
    if a[0] == b[0] and (a[1] + b[1]) % P == 0:
        return None
    if a == b:
        lam = 3 * a[0] * a[0] * pow(2 * a[1], P - 2, P) % P
    else:
        lam = (b[1] - a[1]) * pow(b[0] - a[0], P - 2, P) % P
    x = (lam * lam - a[0] - b[0]) % P
    return x, (lam * (a[0] - x) - a[1]) % P


def _mul(k, pt=G):
    out = None
    while k:
        if k & 1:
            out = _add(out, pt)
        pt = _add(pt, pt)
        k >>= 1
    return out


def lift_x(x):
    """The point with x coordinate `x` and an even y (BIP340), or None."""
    if not 0 <= x < P:
        return None
    y2 = (pow(x, 3, P) + 7) % P
    y = pow(y2, (P + 1) // 4, P)
    if y * y % P != y2:
        return None
    return x, y if y % 2 == 0 else P - y


def _tagged(tag, *parts):
    t = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(t + t + b"".join(parts)).digest()


def public_key(secret):
    """The x-only public key (32 bytes) of a 32-byte secret key."""
    d = int.from_bytes(secret, "big")
    if not 0 < d < N:
        raise NostrError("not a secp256k1 secret key")
    return _mul(d)[0].to_bytes(32, "big")


def schnorr_sign(secret, msg, aux=None):
    """BIP340 signature of a 32-byte message."""
    d0 = int.from_bytes(secret, "big")
    pt = _mul(d0)
    d = d0 if pt[1] % 2 == 0 else N - d0
    aux = aux if aux is not None else secrets.token_bytes(32)
    t = (d ^ int.from_bytes(_tagged("BIP0340/aux", aux), "big")).to_bytes(32, "big")
    px = pt[0].to_bytes(32, "big")
    k0 = int.from_bytes(_tagged("BIP0340/nonce", t, px, msg), "big") % N
    if not k0:
        raise NostrError("bad nonce")
    r = _mul(k0)
    k = k0 if r[1] % 2 == 0 else N - k0
    rx = r[0].to_bytes(32, "big")
    e = int.from_bytes(_tagged("BIP0340/challenge", rx, px, msg), "big") % N
    return rx + ((k + e * d) % N).to_bytes(32, "big")


def schnorr_verify(pub, msg, sig):
    pt = lift_x(int.from_bytes(pub, "big"))
    if pt is None or len(sig) != 64:
        return False
    r, s = int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")
    if r >= P or s >= N:
        return False
    e = int.from_bytes(_tagged("BIP0340/challenge", sig[:32], pub, msg), "big") % N
    rr = _add(_mul(s), _mul(N - e, pt))
    return rr is not None and rr[1] % 2 == 0 and rr[0] == r


# ---- NIP-44 v2 ----

def _rotl(v, c):
    return ((v << c) & 0xFFFFFFFF) | (v >> (32 - c))


def _chacha_block(key, counter, nonce):
    s = [0x61707865, 0x3320646E, 0x79622D32, 0x6B206574, *struct.unpack("<8I", key), counter, *struct.unpack("<3I", nonce)]
    w = s[:]

    def qr(a, b, c, d):
        w[a] = (w[a] + w[b]) & 0xFFFFFFFF; w[d] = _rotl(w[d] ^ w[a], 16)
        w[c] = (w[c] + w[d]) & 0xFFFFFFFF; w[b] = _rotl(w[b] ^ w[c], 12)
        w[a] = (w[a] + w[b]) & 0xFFFFFFFF; w[d] = _rotl(w[d] ^ w[a], 8)
        w[c] = (w[c] + w[d]) & 0xFFFFFFFF; w[b] = _rotl(w[b] ^ w[c], 7)
    for _ in range(10):
        qr(0, 4, 8, 12); qr(1, 5, 9, 13); qr(2, 6, 10, 14); qr(3, 7, 11, 15)
        qr(0, 5, 10, 15); qr(1, 6, 11, 12); qr(2, 7, 8, 13); qr(3, 4, 9, 14)
    return struct.pack("<16I", *((a + b) & 0xFFFFFFFF for a, b in zip(w, s)))


def chacha20(key, nonce, data):
    out = bytearray()
    for i in range(0, len(data), 64):
        block = _chacha_block(key, i // 64, nonce)
        out += bytes(a ^ b for a, b in zip(data[i:i + 64], block))
    return bytes(out)


def _hkdf_expand(prk, info, n):
    out, t, i = b"", b"", 1
    while len(out) < n:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        out += t
        i += 1
    return out[:n]


def conversation_key(secret, peer):
    """NIP-44's conversation key between `secret` and the x-only public key `peer`."""
    pt = lift_x(int.from_bytes(peer, "big"))
    if pt is None:
        raise NostrError("not a Nostr public key")
    shared = _mul(int.from_bytes(secret, "big"), pt)[0].to_bytes(32, "big")
    return hmac.new(b"nip44-v2", shared, hashlib.sha256).digest()


def padded_len(n):
    if n <= 32:
        return 32
    nxt = 1 << (n - 1).bit_length()
    chunk = 32 if nxt <= 256 else nxt // 8
    return chunk * ((n - 1) // chunk + 1)


def nip44_encrypt(conv, plaintext, nonce=None):
    """The base64 NIP-44 v2 payload of `plaintext` (str)."""
    data = plaintext.encode()
    if not 1 <= len(data) <= 65535:
        raise NostrError("NIP-44 takes 1 to 65535 bytes")
    nonce = nonce or secrets.token_bytes(32)
    keys = _hkdf_expand(conv, nonce, 76)
    padded = struct.pack(">H", len(data)) + data + bytes(padded_len(len(data)) - len(data))
    ct = chacha20(keys[:32], keys[32:44], padded)
    mac = hmac.new(keys[44:], nonce + ct, hashlib.sha256).digest()
    return base64.b64encode(bytes([2]) + nonce + ct + mac).decode()


def nip44_decrypt(conv, payload):
    try:
        raw = base64.b64decode(payload, validate=True)
    except ValueError:
        raise NostrError("not a NIP-44 payload")
    if len(raw) < 99 or raw[0] != 2:
        raise NostrError("not a NIP-44 v2 payload")
    nonce, ct, mac = raw[1:33], raw[33:-32], raw[-32:]
    keys = _hkdf_expand(conv, nonce, 76)
    if not hmac.compare_digest(hmac.new(keys[44:], nonce + ct, hashlib.sha256).digest(), mac):
        raise NostrError("the message isn't for this key, or it was changed")
    padded = chacha20(keys[:32], keys[32:44], ct)
    n = struct.unpack(">H", padded[:2])[0]
    if not n or len(padded) != 2 + padded_len(n):
        raise NostrError("bad NIP-44 padding")
    return padded[2:2 + n].decode()


def payload_bytes(payload):
    """A base64 NIP-44 payload as the bytes the Dabao takes."""
    try:
        return base64.b64decode(payload, validate=True)
    except ValueError:
        raise NostrError("not a NIP-44 payload")


# ---- NIP-19 (npub) ----

_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def _polymod(values):
    gen = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]
    chk = 1
    for v in values:
        b = chk >> 25
        chk = (chk & 0x1FFFFFF) << 5 ^ v
        for i in range(5):
            chk ^= gen[i] if (b >> i) & 1 else 0
    return chk


def _hrp_expand(hrp):
    return [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]


def _bits(data, frm, to, pad=True):
    acc, bits, out = 0, 0, []
    for v in data:
        acc = (acc << frm) | v
        bits += frm
        while bits >= to:
            bits -= to
            out.append((acc >> bits) & ((1 << to) - 1))
    if pad and bits:
        out.append((acc << (to - bits)) & ((1 << to) - 1))
    elif not pad and (bits >= frm or (acc << (to - bits)) & ((1 << to) - 1)):
        raise NostrError("bad bech32 padding")
    return out


def bech32_encode(hrp, data):
    d = _bits(data, 8, 5)
    chk = _polymod(_hrp_expand(hrp) + d + [0] * 6) ^ 1
    return hrp + "1" + "".join(_CHARSET[x] for x in d + [(chk >> 5 * (5 - i)) & 31 for i in range(6)])


def bech32_decode(s):
    s = s.lower()
    hrp, _, rest = s.rpartition("1")
    if not hrp or len(rest) < 6 or any(c not in _CHARSET for c in rest):
        raise NostrError("not a bech32 string")
    d = [_CHARSET.index(c) for c in rest]
    if _polymod(_hrp_expand(hrp) + d) != 1:
        raise NostrError("bad bech32 checksum")
    return hrp, bytes(_bits(d[:-6], 5, 8, pad=False))


def npub(pub):
    return bech32_encode("npub", pub)


def parse_pubkey(s):
    """A public key from hex or `npub`."""
    s = s.strip()
    if s.startswith("npub1"):
        hrp, b = bech32_decode(s)
        if hrp != "npub" or len(b) != 32:
            raise NostrError("not an npub")
        return b
    try:
        b = bytes.fromhex(s)
    except ValueError:
        raise NostrError("a public key is 64 hex digits or an npub")
    if len(b) != 32:
        raise NostrError("a public key is 64 hex digits or an npub")
    return b


# ---- events (NIP-01) ----

def event_id(ev):
    ser = json.dumps([0, ev["pubkey"], ev["created_at"], ev["kind"], ev["tags"], ev["content"]],
                     separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(ser.encode()).digest()


def unsigned_event(ev, pubkey_hex):
    """An event to sign: the fields a client sends, checked, with this key and its id."""
    if not isinstance(ev, dict):
        raise NostrError("an event is a JSON object")
    kind, content, tags = ev.get("kind"), ev.get("content", ""), ev.get("tags", [])
    if not isinstance(kind, int) or not 0 <= kind <= 65535:
        raise NostrError("an event needs a kind (0-65535)")
    if not isinstance(content, str):
        raise NostrError("an event's content is a string")
    if not isinstance(tags, list) or not all(isinstance(t, list) and all(isinstance(x, str) for x in t) for t in tags):
        raise NostrError("an event's tags are lists of strings")
    if ev.get("pubkey") not in (None, pubkey_hex):
        raise NostrError("the event is for another key")
    created = ev.get("created_at", int(time.time()))
    if not isinstance(created, int) or created < 0:
        raise NostrError("created_at is a Unix time")
    out = {"pubkey": pubkey_hex, "created_at": created, "kind": kind, "tags": tags, "content": content}
    out["id"] = event_id(out).hex()
    return out


# ---- the Dabao ----

class Device:
    """The nostr app behind the USB router."""

    def __init__(self, transport, request_timeout=60):
        self.t = transport
        self.timeout = request_timeout
        self.lock = threading.Lock()
        r = self._call(bytes([OP_KEY]), 10)
        if len(r) != 33:
            raise NostrError("the Nostr app answered something unexpected")
        self.public = r[1:]
        self.unlocked_until = 0.0

    def _call(self, payload, timeout=None):
        with self.lock:
            r = self.t.request(APP_ID, payload, timeout or self.timeout)
        if not r or r[0] != 0:
            raise NostrError(STATUS.get(r[0], "no answer") if r else "no answer")
        return r

    def _touched(self, payload):
        r = self._call(payload)
        if len(r) < 4:
            raise NostrError("the Nostr app answered something unexpected")
        self.unlocked_until = time.monotonic() + int.from_bytes(r[2:4], "little")
        self.opened = r[1] == 1
        return r[4:]

    def unlocked_for(self):
        return max(0, round(self.unlocked_until - time.monotonic()))

    def sign_event(self, ev):
        """A complete signed event from a client's unsigned one (after a touch)."""
        out = unsigned_event(ev, self.public.hex())
        sig = self._touched(bytes([OP_SIGN]) + bytes.fromhex(out["id"]))
        if len(sig) != 64 or not schnorr_verify(self.public, bytes.fromhex(out["id"]), sig):
            raise NostrError("the Dabao's signature doesn't check out")
        out["sig"] = sig.hex()
        return out

    def encrypt(self, peer, plaintext):
        data = plaintext.encode()
        if not 1 <= len(data) <= MAX_PLAINTEXT:
            raise NostrError(f"the Dabao encrypts 1 to {MAX_PLAINTEXT} bytes")
        return base64.b64encode(self._touched(bytes([OP_ENCRYPT]) + peer + data)).decode()

    def decrypt(self, peer, payload):
        raw = payload_bytes(payload)
        if len(raw) > 2048 - 33:
            raise NostrError("too long for the Dabao to decrypt")
        try:
            return self._touched(bytes([OP_DECRYPT]) + peer + raw).decode()
        except UnicodeDecodeError:
            raise NostrError("the message isn't text")


# ---- a WebSocket client (RFC 6455, text frames) ----

class WebSocket:
    def __init__(self, url, timeout=10):
        u = urllib.parse.urlsplit(url)
        if u.scheme not in ("ws", "wss") or not u.hostname:
            raise NostrError(f"not a relay address: {url}")
        port = u.port or (443 if u.scheme == "wss" else 80)
        s = socket.create_connection((u.hostname, port), timeout=timeout)
        if u.scheme == "wss":
            s = ssl.create_default_context().wrap_socket(s, server_hostname=u.hostname)
        key = base64.b64encode(secrets.token_bytes(16)).decode()
        path = (u.path or "/") + (f"?{u.query}" if u.query else "")
        s.sendall((f"GET {path} HTTP/1.1\r\nHost: {u.hostname}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                   f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\nUser-Agent: tiffin\r\n\r\n").encode())
        head = b""
        while b"\r\n\r\n" not in head:
            got = s.recv(4096)
            if not got:
                raise NostrError(f"{url} closed the connection")
            head += got
        head, self.buf = head.split(b"\r\n\r\n", 1)
        status = head.split(b"\r\n")[0]
        want = base64.b64encode(hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest())
        if b" 101 " not in status + b" " or want not in head:
            raise NostrError(f"{url} didn't accept a WebSocket ({status.decode(errors='replace')})")
        self.s, self.url, self.wlock = s, url, threading.Lock()
        s.settimeout(None)

    def _send(self, op, data):
        mask = secrets.token_bytes(4)
        n = len(data)
        head = bytes([0x80 | op]) + (bytes([0x80 | n]) if n < 126 else bytes([0xFE]) + struct.pack(">H", n) if n < 65536 else bytes([0xFF]) + struct.pack(">Q", n))
        with self.wlock:
            self.s.sendall(head + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(data)))

    def send(self, text):
        self._send(1, text.encode())

    def _read(self, n):
        while len(self.buf) < n:
            got = self.s.recv(65536)
            if not got:
                raise EOFError
            self.buf += got
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def recv(self):
        """The next text message (None when the relay closes)."""
        msg = b""
        try:
            while True:
                b0, b1 = self._read(2)
                n = b1 & 0x7F
                if n == 126:
                    n = struct.unpack(">H", self._read(2))[0]
                elif n == 127:
                    n = struct.unpack(">Q", self._read(8))[0]
                mask = self._read(4) if b1 & 0x80 else None
                data = self._read(n)
                if mask:
                    data = bytes(b ^ mask[i % 4] for i, b in enumerate(data))
                op = b0 & 0x0F
                if op == 8:
                    return None
                if op == 9:
                    self._send(10, data)
                    continue
                if op in (0, 1, 2):
                    msg += data
                    if b0 & 0x80:
                        return msg.decode(errors="replace")
        except (OSError, EOFError):
            return None

    def close(self):
        try:
            self._send(8, b"")
            self.s.close()
        except OSError:
            pass


# ---- the remote signer (NIP-46) ----

def parse_nostrconnect(uri):
    """(client public key, relays, secret) of a `nostrconnect://` URI a client shows."""
    u = urllib.parse.urlsplit(uri.strip())
    if u.scheme != "nostrconnect":
        raise NostrError("not a nostrconnect:// address")
    q = urllib.parse.parse_qs(u.query)
    relays = q.get("relay", [])
    if not relays or not q.get("secret"):
        raise NostrError("the nostrconnect address has no relay or no secret")
    return parse_pubkey(u.netloc), relays, q["secret"][0]


class Signer:
    """A NIP-46 remote signer: requests from clients on `relays`, answered by the Dabao.

    Clients that connected with the signer's secret (or that this signer connected to through
    their nostrconnect address) are remembered in `state`; others get "unauthorized". Every
    signature and decryption still needs a touch of the Dabao (or its open window)."""

    def __init__(self, device, state, save, log=print):
        self.dev, self.state, self.save, self.log = device, state, save, log
        if "key" not in state:
            state["key"] = secrets.token_bytes(32).hex()
            state["secret"] = secrets.token_hex(16)
            state.setdefault("relays", list(DEFAULT_RELAYS))
            state.setdefault("clients", {})
            save(state)
        self.key = bytes.fromhex(state["key"])
        self.pub = public_key(self.key)
        self.sockets, self.seen, self.lock = {}, set(), threading.Lock()
        self.stopped = threading.Event()

    def uri(self):
        q = "&".join(f"relay={urllib.parse.quote(r, safe=':/')}" for r in self.state["relays"])
        return f"bunker://{self.pub.hex()}?{q}&secret={self.state['secret']}"

    def _event(self, client, content):
        ev = {"pubkey": self.pub.hex(), "created_at": int(time.time()), "kind": KIND_NIP46,
              "tags": [["p", client]], "content": nip44_encrypt(conversation_key(self.key, bytes.fromhex(client)), content)}
        ev["id"] = event_id(ev).hex()
        ev["sig"] = schnorr_sign(self.key, bytes.fromhex(ev["id"])).hex()
        return ev

    def _publish(self, ev, relays=None):
        msg = json.dumps(["EVENT", ev])
        for url in relays or list(self.sockets):
            ws = self.sockets.get(url)
            try:
                if ws is None:
                    ws = WebSocket(url)
                    threading.Thread(target=ws.recv, daemon=True).start()  # answers its pings
                ws.send(msg)
            except (OSError, NostrError) as e:
                self.log(f"couldn't send to {url}: {e}")

    def reply(self, client, rid, result=None, error=None, relays=None):
        body = {"id": rid, "result": result if result is not None else ""}
        if error:
            body["error"] = error
        self._publish(self._event(client, json.dumps(body)), relays)

    def authorize(self, client, how):
        self.state.setdefault("clients", {})[client] = {"since": int(time.time()), "how": how}
        self.save(self.state)

    def connect_to(self, uri):
        """Answers a client's nostrconnect address: it can send requests from now on."""
        client, relays, secret = parse_nostrconnect(uri)
        for r in relays:
            if r not in self.state["relays"]:
                self.state["relays"].append(r)
        self.authorize(client.hex(), "nostrconnect")
        self.reply(client.hex(), secrets.token_hex(8), result=secret, relays=relays)
        return client

    def handle(self, ev):
        """One request event: the reply's (result, error), already sent."""
        client = ev.get("pubkey", "")
        try:
            if not schnorr_verify(bytes.fromhex(client), bytes.fromhex(ev["id"]), bytes.fromhex(ev["sig"])) \
                    or event_id(ev).hex() != ev["id"]:
                return
            req = json.loads(nip44_decrypt(conversation_key(self.key, bytes.fromhex(client)), ev["content"]))
            rid, method, params = req["id"], req["method"], req.get("params", [])
        except (KeyError, ValueError, TypeError, NostrError):
            return
        result, error = None, None
        known = client in self.state.get("clients", {})
        try:
            if method == "connect":
                if len(params) > 1 and params[1] == self.state["secret"]:
                    self.authorize(client, "secret")
                    # the secret works once: a new one for the next client
                    self.state["secret"] = secrets.token_hex(16)
                    self.save(self.state)
                    result = "ack"
                elif known:
                    result = "ack"
                else:
                    error = "unauthorized: use the bunker address with its secret"
            elif not known:
                error = "unauthorized: connect first"
            elif method == "ping":
                result = "pong"
            elif method == "get_public_key":
                result = self.dev.public.hex()
            elif method == "sign_event":
                self.log(f"sign: kind {json.loads(params[0]).get('kind')} for {client[:8]}… touch the Dabao")
                result = json.dumps(self.dev.sign_event(json.loads(params[0])), separators=(",", ":"), ensure_ascii=False)
            elif method == "nip44_encrypt":
                self.log(f"encrypt for {params[0][:8]}… touch the Dabao")
                result = self.dev.encrypt(parse_pubkey(params[0]), params[1])
            elif method == "nip44_decrypt":
                self.log(f"decrypt from {params[0][:8]}… touch the Dabao")
                result = self.dev.decrypt(parse_pubkey(params[0]), params[1])
            elif method in ("nip04_encrypt", "nip04_decrypt"):
                error = "NIP-04 isn't supported: use NIP-44"
            elif method == "get_relays":
                result = json.dumps({r: {"read": True, "write": True} for r in self.state["relays"]})
            else:
                error = f"{method} isn't supported"
        except (NostrError, RuntimeError, OSError, ValueError, IndexError, TypeError) as e:
            error = str(e)
        self.reply(client, rid, result, error)
        return result, error

    def _listen(self, url):
        delay = 2
        while not self.stopped.is_set():
            try:
                ws = WebSocket(url)
                self.sockets[url] = ws
                ws.send(json.dumps(["REQ", "tiffin", {"kinds": [KIND_NIP46], "#p": [self.pub.hex()], "since": int(time.time()) - 10}]))
                self.log(f"listening on {url}")
                delay = 2
                while (msg := ws.recv()) is not None:
                    try:
                        m = json.loads(msg)
                    except ValueError:
                        continue
                    if isinstance(m, list) and len(m) >= 3 and m[0] == "EVENT" and isinstance(m[2], dict):
                        ev = m[2]
                        with self.lock:
                            if ev.get("id") in self.seen:
                                continue
                            self.seen.add(ev.get("id"))
                        threading.Thread(target=self.handle, args=(ev,), daemon=True).start()
            except (OSError, NostrError) as e:
                self.log(f"{url}: {e}")
            self.sockets.pop(url, None)
            if self.stopped.wait(delay):
                return
            delay = min(delay * 2, 60)

    def start(self):
        for url in self.state["relays"]:
            threading.Thread(target=self._listen, args=(url,), daemon=True).start()

    def run(self):
        """Listens until `stop` (or Ctrl-C)."""
        self.start()
        while not self.stopped.wait(3600):
            pass

    def stop(self):
        self.stopped.set()
        for ws in list(self.sockets.values()):
            ws.close()
        self.sockets.clear()


def load_state(home):
    path = os.path.join(home, SIGNER_FILE)
    try:
        with open(path) as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return {}


def save_state(home, state):
    os.makedirs(home, exist_ok=True)
    path = os.path.join(home, SIGNER_FILE)
    fd = os.open(path + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        json.dump(state, fh, indent=1, sort_keys=True)
    os.replace(path + ".tmp", path)
