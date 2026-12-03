# SPDX-License-Identifier: Apache-2.0
"""`tiffin nostr` (tools/tiffin_cli/nostr.py): its crypto against published vectors (BIP340,
NIP-44 v2, NIP-19), and the remote signer (NIP-46) against a stand-in for the Dabao.

    python3 -m unittest discover -s tests/cli
"""
import base64
import hashlib
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))
from tiffin_cli import nostr  # noqa: E402

VECTORS = Path(__file__).parent / "data" / "nip44.vectors.json"


def vectors():
    text = VECTORS.read_bytes()
    assert hashlib.sha256(text).hexdigest() == "269ed0f69e4c192512cc779e78c555090cebc7c785b609e338a62afc3ce25040"
    return json.loads(text)["v2"]


class Crypto(unittest.TestCase):
    def test_bip340(self):
        sk = bytes.fromhex("b7e151628aed2a6abf7158809cf4f3c762e7160f38b4da56a784d9045190cfef")
        msg = bytes.fromhex("243f6a8885a308d313198a2e03707344a4093822299f31d0082efa98ec4e6c89")
        aux = bytes(31) + b"\1"
        pub = nostr.public_key(sk)
        self.assertEqual(pub.hex(), "dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659")
        sig = nostr.schnorr_sign(sk, msg, aux)
        self.assertEqual(sig.hex(), "6896bd60eeae296db48a229ff71dfe071bde413e6d43f917dc8dcf8c78de33418906d11ac976abccb20b091292bff4ea897efcb639ea871cfa95f6de339e4b0a")
        self.assertTrue(nostr.schnorr_verify(pub, msg, sig))
        self.assertFalse(nostr.schnorr_verify(pub, msg[:-1] + b"\0", sig))
        self.assertFalse(nostr.schnorr_verify(pub, msg, sig[:-1] + bytes([sig[-1] ^ 1])))

    def test_nip44(self):
        v = vectors()
        for t in v["valid"]["get_conversation_key"][:5]:
            self.assertEqual(nostr.conversation_key(bytes.fromhex(t["sec1"]), bytes.fromhex(t["pub2"])).hex(), t["conversation_key"])
        for n, want in v["valid"]["calc_padded_len"]:
            self.assertEqual(nostr.padded_len(n), want)
        for t in v["valid"]["encrypt_decrypt"]:
            conv = bytes.fromhex(t["conversation_key"])
            p = nostr.nip44_encrypt(conv, t["plaintext"], bytes.fromhex(t["nonce"]))
            self.assertEqual(p, t["payload"])
            self.assertEqual(nostr.nip44_decrypt(conv, p), t["plaintext"])
        for t in v["invalid"]["decrypt"]:
            with self.assertRaises(nostr.NostrError, msg=t["note"]):
                nostr.nip44_decrypt(bytes.fromhex(t["conversation_key"]), t["payload"])

    def test_npub(self):
        pub = bytes.fromhex("3bf0c63fcb93463407af97a5e5ee64fa883d107ef9e558472c4eb9aaaefa459d")
        n = "npub180cvv07tjdrrgpa0j7j7tmnyl2yr6yr7l8j4s3evf6u64th6gkwsyjh6w6"
        self.assertEqual(nostr.npub(pub), n)
        self.assertEqual(nostr.parse_pubkey(n), pub)
        self.assertEqual(nostr.parse_pubkey(pub.hex()), pub)
        for bad in ("npub1xyz", n[:-1] + "7", "abcd"):
            with self.assertRaises(nostr.NostrError):
                nostr.parse_pubkey(bad)

    def test_unsigned_events_are_checked(self):
        me = "11" * 32
        ev = nostr.unsigned_event({"kind": 1, "content": "hi", "tags": [["t", "x"]], "created_at": 5}, me)
        ser = json.dumps([0, me, 5, 1, [["t", "x"]], "hi"], separators=(",", ":"))
        self.assertEqual(ev["id"], hashlib.sha256(ser.encode()).hexdigest())
        for bad in ({"content": "x"}, {"kind": 1, "tags": [[1]]}, {"kind": 1, "pubkey": "22" * 32}, {"kind": 1, "content": 3}):
            with self.assertRaises(nostr.NostrError):
                nostr.unsigned_event(bad, me)


class FakeDevice:
    """The nostr app's answers, with a key on this computer."""

    def __init__(self):
        self.key = bytes(31) + b"\7"
        self.public = nostr.public_key(self.key)
        self.touches = 0

    def sign_event(self, ev):
        out = nostr.unsigned_event(ev, self.public.hex())
        self.touches += 1
        out["sig"] = nostr.schnorr_sign(self.key, bytes.fromhex(out["id"])).hex()
        return out

    def encrypt(self, peer, text):
        self.touches += 1
        return nostr.nip44_encrypt(nostr.conversation_key(self.key, peer), text)

    def decrypt(self, peer, payload):
        self.touches += 1
        return nostr.nip44_decrypt(nostr.conversation_key(self.key, peer), payload)


class Signer(unittest.TestCase):
    def setUp(self):
        self.saved = []
        self.dev = FakeDevice()
        self.s = nostr.Signer(self.dev, {}, self.saved.append, log=lambda m: None)
        self.sent = []
        self.s._publish = lambda ev, relays=None: self.sent.append((ev, relays))
        self.ck = bytes(31) + b"\x09"
        self.cp = nostr.public_key(self.ck).hex()

    def request(self, method, params, key=None):
        key = key or self.ck
        pub = nostr.public_key(key).hex()
        conv = nostr.conversation_key(key, self.s.pub)
        ev = {"pubkey": pub, "created_at": 1, "kind": 24133, "tags": [["p", self.s.pub.hex()]],
              "content": nostr.nip44_encrypt(conv, json.dumps({"id": "r1", "method": method, "params": params}))}
        ev["id"] = nostr.event_id(ev).hex()
        ev["sig"] = nostr.schnorr_sign(key, bytes.fromhex(ev["id"])).hex()
        self.s.handle(ev)
        reply, _ = self.sent.pop()
        # the reply is signed by the signer, for this client, and readable only by it
        self.assertEqual(reply["pubkey"], self.s.pub.hex())
        self.assertEqual(reply["tags"], [["p", pub]])
        self.assertTrue(nostr.schnorr_verify(self.s.pub, bytes.fromhex(reply["id"]), bytes.fromhex(reply["sig"])))
        return json.loads(nostr.nip44_decrypt(conv, reply["content"]))

    def test_address_and_saved_key(self):
        uri = self.s.uri()
        self.assertTrue(uri.startswith(f"bunker://{self.s.pub.hex()}?relay=wss://relay.nsec.app&relay=wss://nos.lol&secret="))
        self.assertEqual(self.saved[-1]["key"], self.s.key.hex())
        again = nostr.Signer(self.dev, self.saved[-1], self.saved.append)
        self.assertEqual(again.pub, self.s.pub)

    def test_connect_with_the_secret_then_use(self):
        self.assertIn("unauthorized", self.request("get_public_key", [])["error"])
        self.assertIn("unauthorized", self.request("connect", [self.s.pub.hex(), "wrong"])["error"])
        secret = self.s.state["secret"]
        self.assertEqual(self.request("connect", [self.s.pub.hex(), secret])["result"], "ack")
        self.assertNotEqual(self.s.state["secret"], secret)  # once only
        self.assertIn(self.cp, self.saved[-1]["clients"])
        self.assertEqual(self.request("ping", [])["result"], "pong")
        self.assertEqual(self.request("get_public_key", [])["result"], self.dev.public.hex())
        ev = json.loads(self.request("sign_event", [json.dumps({"kind": 1, "content": "x", "tags": [], "created_at": 9})])["result"])
        self.assertTrue(nostr.schnorr_verify(self.dev.public, bytes.fromhex(ev["id"]), bytes.fromhex(ev["sig"])))
        # NIP-44 for a third party, through the Dabao
        other = bytes(31) + b"\x0b"
        ct = self.request("nip44_encrypt", [nostr.public_key(other).hex(), "hello"])["result"]
        self.assertEqual(nostr.nip44_decrypt(nostr.conversation_key(other, self.dev.public), ct), "hello")
        self.assertEqual(self.request("nip44_decrypt", [nostr.public_key(other).hex(), ct])["result"], "hello")
        self.assertIn("NIP-04", self.request("nip04_encrypt", ["00", "x"])["error"])
        self.assertIn("isn't supported", self.request("switch_keys", [])["error"])
        self.assertEqual(self.dev.touches, 3)
        # another client can't use the spent secret
        self.ck = bytes(31) + b"\x0d"
        self.assertIn("unauthorized", self.request("connect", [self.s.pub.hex(), secret])["error"])

    def test_forged_requests_are_ignored(self):
        conv = nostr.conversation_key(self.ck, self.s.pub)
        ev = {"pubkey": self.cp, "created_at": 1, "kind": 24133, "tags": [],
              "content": nostr.nip44_encrypt(conv, json.dumps({"id": "r", "method": "ping", "params": []}))}
        ev["id"] = nostr.event_id(ev).hex()
        ev["sig"] = "00" * 64
        self.s.handle(ev)
        self.assertEqual(self.sent, [])

    def test_nostrconnect(self):
        uri = f"nostrconnect://{self.cp}?relay=wss%3A%2F%2Frelay.example&secret=s3cret&name=App"
        self.s.connect_to(uri)
        ev, relays = self.sent.pop()
        self.assertEqual(relays, ["wss://relay.example"])
        body = json.loads(nostr.nip44_decrypt(nostr.conversation_key(self.ck, self.s.pub), ev["content"]))
        self.assertEqual(body["result"], "s3cret")
        self.assertIn("wss://relay.example", self.s.state["relays"])
        self.assertEqual(self.request("get_public_key", [])["result"], self.dev.public.hex())
        with self.assertRaises(nostr.NostrError):
            nostr.parse_nostrconnect(f"nostrconnect://{self.cp}?secret=x")


if __name__ == "__main__":
    unittest.main()
