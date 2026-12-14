# SPDX-License-Identifier: Apache-2.0
"""The tiffin CLI against a fake device (fake_tiffin.py) and a local web server standing in for
GitHub and an app index.

    python3 -m unittest discover -s tests/cli -v
"""
import hashlib
import http.server
import json
import os
import struct
import subprocess
import sys
import tempfile
import threading
import unittest
import zipfile
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

REPO = Path(__file__).resolve().parents[2]
TIFFIN = REPO / "tools" / "tiffin"
FAKE = Path(__file__).resolve().parent / "fake_tiffin.py"
sys.path.insert(0, str(REPO / "tools"))
import tiffinlib  # noqa: E402


def raw(k):
    return k.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


NOTES_CLI = {
    "name": "notes", "about": "notes kept on the device",
    "errors": {"6": "a note with this name exists", "7": "no such note"},
    "commands": [
        {"name": "add", "help": "add a note", "request": [{"u8": 1}, {"str8": "name"}, {"bytes": "text"}],
         "args": [{"name": "name", "type": "text", "max": 16}, {"name": "text", "type": "text"}],
         "done": "added {name}"},
        {"name": "list", "request": [{"u8": 2}],
         "args": [{"name": "names", "type": "text", "many": True, "filter": "name"}],
         "reply": {"each": [{"str8": "name"}, {"u16": "size"}, {"u8": "kind", "names": {"2": "text"}}],
                   "show": "{name:8}|{size:4}|{kind}", "empty": "no notes"}},
        {"name": "remove", "touch": True, "request": [{"u8": 3}, {"str8": "name"}],
         "args": [{"name": "name", "type": "text"}], "done": "removed {name}"},
        {"name": "when", "request": [{"u8": 4}, {"u64": "@now"}],
         "reply": {"one": [{"u64": "t"}], "show": "{t:012}"}},
        {"name": "key", "request": [{"u8": 1}, {"str8": "name"}, {"u8": "algo"}, {"u16": "period"}, {"bytes": "k"}],
         "args": [{"name": "name", "type": "text"}, {"name": "k", "type": "base32", "max": 8, "secret": True},
                  {"name": "algo", "type": "choice", "option": True, "default": "b", "choices": {"a": 1, "b": 2}},
                  {"name": "period", "type": "int", "option": True, "default": 30, "min": 1, "max": 65535}],
         "done": "key {name} ({algo}, {period})"},
    ]}


# the security key's report descriptor (tiffin-manifest `usb::preset::SECURITY_KEY`)
FIDO_HID = bytes.fromhex("06d0f10901a1010920150026ff007508954081020921150026ff00750895409102c0")


def make_package(path, dev, app_id="com.example.hello", version="1.0.0", perms=3, code=b"code", tamper=None,
                 ram=256 * 1024, cli=None, adapter=None, title="Hello", screen=None, fmt=4, developer=None,
                 wallets=(), area_len=224, page=None, page_url=None, usb=(), usb_perm=None):
    """A package like `cargo tiffin build` writes (manifest format 4; the image is not a real
    program). `wallets`: [(curve, [indexes])], curve 1 secp256k1, 2 ed25519, 3 nist256p1. `usb`:
    [(kind, class, body)], kind 1 HID (class 1 security key ... 5 keyboard), 2 smart card (AID), 3
    Ledger; the usb permission follows them unless `usb_perm` says. `page`: page.html; tamper
    "page" changes it after signing, "no-page" leaves it out."""
    major, minor, patch = map(int, version.split("."))
    app_version = major * 1_000_000 + minor * 1000 + patch
    image = b"TFNI" + struct.pack("<II", 0x10000, 0) + code
    code_hash = hashlib.sha512(b"tiffin.code.v1\0" + image[4:]).digest()
    aid = app_id.encode()
    area = b"".join(bytes([curve, len(ix), 0, 0]) + struct.pack("<6I", *(list(ix) + [0] * 6)[:6]) for curve, ix in wallets)
    area = area.ljust(area_len, b"\0")
    entries = b"".join(bytes([k, c]) + struct.pack("<H", len(b)) + b for k, c, b in usb)
    area += (bytes([len(usb), 0, 0, 0]) + entries).ljust(512, b"\0")
    if usb_perm if usb_perm is not None else usb:
        perms |= 64
    head = struct.pack("<4I", fmt, app_version, perms | (ram // 4096) << 16, len(aid))
    msg = b"tiffin.app.v1\0" + head + aid + raw(dev) + code_hash + area
    man = head + aid.ljust(64, b"\0") + raw(dev) + code_hash + dev.sign(msg) + area
    identity = hashlib.sha512(b"tiffin.id.v1\0" + raw(dev) + struct.pack("<I", len(aid)) + aid).digest()[:32]
    meta = json.dumps({"format": 3, "name": app_id.split(".")[-1], "app_id": app_id, "version": version,
                       "app_version": app_version, "description": "a test app", "ram": ram}).encode()
    host = {"title": title, "about": "a test app"}
    for k, v in (("cli", cli), ("adapter", adapter), ("screen", screen), ("developer", developer)):
        if v is not None:
            host[k] = v
    if page is not None:
        host["page"] = {"sha512": hashlib.sha512(page).hexdigest(), "bytes": len(page)}
        if page_url is not None:
            host["page"]["url"] = page_url
    host_json = json.dumps(host).encode()
    host_sig = dev.sign(b"tiffin.host.v1\0" + identity + struct.pack("<I", app_version) + hashlib.sha512(host_json).digest())
    elf = b"\x7fELF fake"
    sig = dev.sign(b"tiffin.package.v3\0" + b"".join(hashlib.sha512(x).digest()
                                                     for x in (meta, man, image, elf, host_json, host_sig)))
    if tamper == "meta":
        meta = meta.replace(b"a test app", b"a nice app")
    if tamper == "image":
        image = image[:-1] + b"X"
    if tamper == "host":
        host_json = host_json.replace(b"a test app", b"a nice app")
    if tamper == "page":
        page = page.replace(b"hello", b"hullo")
    with zipfile.ZipFile(path, "w") as z:
        for n, d in (("tiffin-package.json", meta), ("manifest.bin", man), ("app.img", image), ("app.elf", elf),
                     ("host.json", host_json), ("host.sig", host_sig), ("package.sig", sig)):
            z.writestr(n, d)
        if page is not None and tamper != "no-page":
            z.writestr("page.html", page)
    return path


class Server:
    """A local web server: /index.json and a GitHub-like releases API."""

    def __init__(self, root):
        handler = lambda *a, **k: http.server.SimpleHTTPRequestHandler(*a, directory=str(root), **k)  # noqa: E731
        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self.httpd.RequestHandlerClass.log_message = lambda *a: None
        self.url = f"http://127.0.0.1:{self.httpd.server_port}"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()


class CliTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.home = self.tmp / "home"
        self.dev = Ed25519PrivateKey.from_private_bytes(b"\x01" * 32)
        self.web = self.tmp / "web"
        (self.web / "dl").mkdir(parents=True)
        self.server = Server(self.web)
        self.env = dict(os.environ, TIFFIN_HOME=str(self.home), TIFFIN_TRANSPORT=f"board:{FAKE}",
                        FAKE_STATE=str(self.tmp / "device.json"), TIFFIN_GITHUB_API=self.server.url)
        self.env.pop("XOUS_CORE", None)

    def tearDown(self):
        self.server.httpd.shutdown()

    def tiffin(self, *args, ok=True, stdin=""):
        p = subprocess.run([sys.executable, str(TIFFIN), *args], capture_output=True, text=True, env=self.env,
                           input=stdin)
        if ok and p.returncode != 0:
            self.fail(f"tiffin {' '.join(args)} failed:\n{p.stdout}{p.stderr}")
        if not ok and p.returncode == 0:
            self.fail(f"tiffin {' '.join(args)} succeeded:\n{p.stdout}")
        return p.stdout + p.stderr

    def device(self):
        return json.loads((self.tmp / "device.json").read_text())

    def release(self, owner, repo, tag, pkgs):
        d = self.web / "repos" / owner / repo / "releases"
        d.mkdir(parents=True, exist_ok=True)
        assets = []
        for p in pkgs:
            (self.web / "dl" / p.name).write_bytes(p.read_bytes())
            assets.append({"name": p.name, "browser_download_url": f"{self.server.url}/dl/{p.name}"})
        rel = json.dumps({"tag_name": tag, "assets": assets})
        (d / "latest").write_text(rel)
        (d / "tags").mkdir(exist_ok=True)
        (d / "tags" / tag).write_text(rel)

    def index(self, apps):
        (self.web / "index.json").write_text(json.dumps({"format": 1, "name": "test", "apps": apps}))
        self.home.mkdir(exist_ok=True)
        (self.home / "config.json").write_text(json.dumps({"indexes": [f"{self.server.url}/index.json"]}))

    # --- packages ---

    def test_info_checks_signatures(self):
        good = make_package(self.tmp / "hello-1.0.0.tfn", self.dev)
        out = self.tiffin("info", str(good))
        self.assertIn("Hello 1.0.0", out)
        self.assertIn("com.example.hello", out)
        self.assertIn("Checked    signed by its developer", out)
        for t in ("meta", "image"):
            bad = make_package(self.tmp / f"bad-{t}.tfn", self.dev, tamper=t)
            self.assertIn("don't install it", self.tiffin("info", str(bad), ok=False))

    def test_page_must_be_the_one_host_json_names(self):
        page = b"<!doctype html><p>hello</p>"
        self.assertIn("Checked    signed by its developer", self.tiffin("info", str(make_package(self.tmp / "p.tfn", self.dev, page=page))))
        for t in ("page", "no-page"):
            bad = make_package(self.tmp / f"bad-{t}.tfn", self.dev, page=page, tamper=t)
            self.assertIn("don't install it", self.tiffin("info", str(bad), ok=False))
        for url in ("https://raw.githubusercontent.com/o/r/v1/page.html", "ipfs://bafkreiabc"):
            self.tiffin("info", str(make_package(self.tmp / "u.tfn", self.dev, page=page, page_url=url)))
        for url in ("http://example.com/page.html", "ipfs://", "file:///etc/passwd"):
            bad = make_package(self.tmp / "bad-url.tfn", self.dev, page=page, page_url=url)
            self.assertIn("don't install it", self.tiffin("info", str(bad), ok=False))

    def test_ram_declared_in_the_manifest(self):
        p = make_package(self.tmp / "hello-1.0.0.tfn", self.dev, ram=320 * 1024)
        out = self.tiffin("info", str(p))
        self.assertIn("up to 320 KiB", out)
        self.assertIn("Checked    signed by its developer", out)
        self.assertNotIn("doesn't say how much RAM", out)
        self.assertIn("unsupported manifest", self.tiffin("info", str(make_package(self.tmp / "o.tfn", self.dev, ram=0)), ok=False))
        # format 4 only
        for fmt in (1, 2, 3, 5):
            bad = make_package(self.tmp / f"f{fmt}.tfn", self.dev, fmt=fmt)
            self.assertIn("unsupported manifest", self.tiffin("info", str(bad), ok=False))
        bad = make_package(self.tmp / "f2.tfn", self.dev, fmt=2, area_len=0)
        self.assertIn("made for an older Tiffin: rebuild the app", self.tiffin("info", str(bad), ok=False))
        bad = make_package(self.tmp / "short.tfn", self.dev, area_len=48)
        self.assertIn("manifest is 800 bytes, not 976", self.tiffin("info", str(bad), ok=False))
        self.tiffin("install", str(p), "--ram", "--yes")
        out = self.tiffin("list")
        self.assertRegex(self.tiffin("list", "-v"), r"Hello +com\.example\.hello +1\.0\.0 .* 100 \(150\) / 320 ")

    def test_install_screen_names_the_wallets(self):
        btc = make_package(self.tmp / "btc-1.0.0.tfn", self.dev, app_id="com.example.btc", perms=3,
                           wallets=[(1, [84, 0]), (1, [44, 60, 2]), (1, [44, 501]), (2, [44, 501]), (2, [44, 784, 0, 0, 0]),
                                    (3, [44, 888]), (1, [83696968, 39]), (2, [7, 1])])
        out = self.tiffin("info", str(btc))
        self.assertIn("Checked    signed by its developer", out)
        self.assertIn("! Bitcoin accounts: Uses the Bitcoin accounts (SegWit) of your recovery phrase (m/84'/0')", out)
        self.assertIn("! Ethereum account 2: Uses Ethereum account 2 of your recovery phrase, on every EVM chain (m/44'/60'/2')", out)
        self.assertIn("! Coin 501 keys: Uses the Coin 501 keys of your recovery phrase, a coin Tiffin doesn't know (m/44'/501')", out)
        self.assertIn("! Solana accounts: Uses the Solana accounts of your recovery phrase (ed25519:m/44'/501')", out)
        self.assertIn("! Sui account 0: Uses Sui account 0 of your recovery phrase (ed25519:m/44'/784'/0'/0'/0')", out)
        self.assertIn("! NEO accounts: Uses the NEO accounts of your recovery phrase (nist256p1:m/44'/888')", out)
        self.assertIn("! Derived seeds: Makes new recovery phrases and keys from yours (m/83696968'/39')", out)
        self.assertIn("! Keys at ed25519:m/7'/1': Uses keys of your recovery phrase at a path Tiffin doesn't know", out)
        info = json.loads(self.tiffin("info", str(btc), "--json"))
        self.assertEqual(info["wallets"][:4], ["m/84'/0'", "m/44'/60'/2'", "m/44'/501'", "ed25519:m/44'/501'"])
        # paths that overlap on a curve, an unknown curve, a short path, the old wallet bits
        for perms, w in ((3, [(1, [84, 0]), (1, [84, 0, 1])]), (3, [(4, [44, 0])]), (3, [(1, [44])]),
                         (3 | 64, [(1, [84, 0])]), (3 | 128, [])):
            bad = make_package(self.tmp / "bad.tfn", self.dev, perms=perms, wallets=w)
            self.assertIn("unsupported manifest", self.tiffin("info", str(bad), ok=False))
        # and the device takes it
        self.tiffin("install", str(btc), "--ram", "--yes")
        self.assertIn("com.example.btc", self.tiffin("list", "-v"))

    def test_wallet_names_match_the_sdk(self):
        here = REPO / "tools" / "tiffin_cli" / "wallet-paths.json"
        sdk = REPO.parent / "tiffin-sdk" / "cargo-tiffin" / "src" / "package" / "wallet-paths.json"
        if not sdk.exists():
            self.skipTest("no tiffin-sdk next to this repository")
        self.assertEqual(json.loads(here.read_text()), json.loads(sdk.read_text()))

    def test_list_shows_apps_that_ended(self):
        p = make_package(self.tmp / "hello-1.0.0.tfn", self.dev, ram=320 * 1024)
        self.tiffin("install", str(p), "--ram", "--yes")
        st = self.device()
        hello = [a for a in st["apps"] if a["app_id"] == "com.example.hello"][0]
        st["apps"].remove(hello)
        st["stopped"] = [{"app_id": "com.example.hello", "version": 1000000, "why": "out-of-ram", "ram": 327680,
                          "code": 0, "identity": hello["identity"][:16], "restart": "restart:2"},
                         {"app_id": "com.example.other", "version": 1000, "why": "exited", "ram": 4096,
                          "code": 3, "identity": "00" * 8, "restart": "-"},
                         {"app_id": "com.example.big", "version": 1000, "why": "not-started", "ram": 0,
                          "code": 5, "identity": "11" * 8, "restart": "-"}]
        (self.tmp / "device.json").write_text(json.dumps(st))
        out = self.tiffin("list")
        self.assertIn("Out of memory, restarting in 2 s", out)
        self.assertRegex(out, r"Other +0\.1\.0 +Stopped")
        self.assertRegex(out, r"Big +0\.1\.0 +Not enough memory to start")

    def test_unlocked_apps_and_lock(self):
        p = make_package(self.tmp / "hello-1.0.0.tfn", self.dev, ram=320 * 1024)
        self.tiffin("install", str(p), "--ram", "--yes")
        st = self.device()
        [a for a in st["apps"] if a["app_id"] == "com.example.hello"][0]["touch"] = 250
        (self.tmp / "device.json").write_text(json.dumps(st))
        out = self.tiffin("list")
        self.assertRegex(out, r"Hello .*unlocked, 5 min")
        self.assertIn("tiffin lock", out)
        hello = [a for a in json.loads(self.tiffin("list", "--json"))["apps"] if a["app_id"] == "com.example.hello"][0]
        self.assertEqual(hello["touch_left"], 250)
        self.assertIn("Locked: 1 app needs a touch again", self.tiffin("lock"))
        self.assertNotIn("unlocked", self.tiffin("list"))
        self.assertIn("Nothing was unlocked", self.tiffin("lock"))

    # --- the computer side: declared commands (docs/app-commands.md) ---

    def notes_pkg(self, version="1.0.0", cli=NOTES_CLI):
        return make_package(self.tmp / f"notes-{version}.tfn", self.dev, app_id="com.example.notes",
                            version=version, cli=cli, ram=256 * 1024)

    def test_declared_commands(self):
        out = self.tiffin("install", str(self.notes_pkg()), "--ram", "--yes")
        self.assertIn("tiffin notes help", out)
        self.assertIn("tiffin notes help", out)
        self.assertIn("tiffin notes add NAME TEXT", self.tiffin("notes", "help"))
        self.assertIn("added groceries", self.tiffin("notes", "add", "groceries", "milk"))
        self.assertEqual(bytes.fromhex(self.device()["last_payload"]), b"\x01\x09groceries" + b"milk")
        self.tiffin("notes", "add", "todo", "call bob")
        self.assertIn("A note with this name exists", self.tiffin("notes", "add", "todo", "x", ok=False))
        out = self.tiffin("notes", "list")
        self.assertIn("groceries|   4|text", out)
        self.assertIn("todo    |   8|text", out)
        out = self.tiffin("notes", "list", "todo")
        self.assertNotIn("groceries", out)
        self.assertIn("Not found: nope", self.tiffin("notes", "list", "nope", ok=False))
        self.assertIn("removed todo", self.tiffin("notes", "remove", "todo"))
        self.assertIn("No such note", self.tiffin("notes", "remove", "todo", ok=False))
        self.assertRegex(self.tiffin("notes", "when"), r"^\d{12}")
        # typed arguments and their encoding
        self.assertIn("key k1 (a, 60)", self.tiffin("notes", "key", "k1", "MFRGG===", "--algo", "a", "--period", "60"))
        self.assertEqual(bytes.fromhex(self.device()["last_payload"]), b"\x01\x02k1\x01\x3c\x00abc")
        self.assertIn("Algo: one of a, b", self.tiffin("notes", "key", "k2", "MFRGG===", "--algo", "c", ok=False))
        self.assertIn("not valid base32", self.tiffin("notes", "key", "k2", "!!", ok=False))
        self.assertIn("Missing TEXT", self.tiffin("notes", "add", "x", ok=False))
        self.assertIn("No command 'edit'", self.tiffin("notes", "edit", ok=False))
        # the same through `tiffin run APP_ID`
        self.assertIn("groceries", self.tiffin("run", "com.example.notes", "list"))
        # removing the app removes its commands
        self.tiffin("remove", "com.example.notes", "--yes")
        self.assertIn("Unknown command 'notes'", self.tiffin("notes", "list", ok=False))

    def test_empty_text_only_with_min_0(self):
        from tiffin_cli.appcli import CommandError, parse_arg
        self.assertEqual(parse_arg({"name": "user", "type": "text", "min": 0, "max": 4}, ""), (b"", ""))
        for a in ({"name": "n", "type": "text"}, {"name": "n", "type": "text", "min": 1, "max": 4}):
            with self.assertRaises(CommandError):
                parse_arg(a, "")

    def test_many_values_only_filter(self):
        from tiffin_cli.appcli import SchemaError, validate
        cmd = {"name": "type", "request": [{"u8": 1}, {"bytes": "text"}],
               "args": [{"name": "text", "type": "text", "many": True}]}
        with self.assertRaisesRegex(SchemaError, "only filter the reply"):
            validate({"name": "typer", "commands": [cmd]})

    def test_malformed_commands_are_refused(self):
        bad = dict(NOTES_CLI, commands=[{"name": "add", "request": [{"u8": "missing"}]}])
        out = self.tiffin("info", str(self.notes_pkg(cli=bad)), ok=False)
        self.assertIn("computer side is malformed", out)
        bad = dict(NOTES_CLI, commands=[{"name": "show", "request": [{"u8": 2}],
                                         "reply": {"each": [{"str8": "n"}], "show": "{n.__class__}"}}])
        self.assertIn("malformed", self.tiffin("info", str(self.notes_pkg(cli=bad)), ok=False))

    def test_commands_named_like_a_tiffin_command(self):
        cli = dict(NOTES_CLI, name="list")
        out = self.tiffin("install", str(self.notes_pkg(cli=cli)), "--ram", "--yes")
        self.assertIn("use `tiffin run com.example.notes`", out)
        self.assertIn("APP", self.tiffin("list"))  # still the built-in list
        self.assertIn("no notes", self.tiffin("run", "com.example.notes", "list"))

    def test_developer_names(self):
        pkg = self.notes_pkg()
        self.release("someone", "notes", "v1.0.0", [pkg])
        self.index([{"name": "notes", "app_id": "com.example.notes", "developer": raw(self.dev).hex(),
                     "developer_name": "Someone Inc.", "developer_url": "https://github.com/someone",
                     "homepage": "https://example.com/notes", "source": "github:someone/notes"}])
        out = self.tiffin("info", "notes")
        self.assertIn("Developer  Someone Inc. (", out)
        self.assertIn("https://github.com/someone", out)
        info = json.loads(self.tiffin("info", "notes", "--json"))
        self.assertEqual((info["developer_named_by"], info["developer_url"]), ("index", "https://github.com/someone"))
        self.assertEqual(info["website"], "https://example.com/notes")  # the index's homepage
        # the package's own name: marked as theirs
        own = make_package(self.tmp / "own.tfn", self.dev, developer="Jane Doe")
        self.assertIn("Jane Doe (their own name;", self.tiffin("info", str(own)))
        bad = make_package(self.tmp / "bad.tfn", self.dev, developer="x" * 49)
        self.assertIn("bad developer name", self.tiffin("info", str(bad), ok=False))

    def test_sync_sets_up_another_computer(self):
        pkg = self.notes_pkg()
        self.release("someone", "notes", "v1.0.0", [pkg])
        self.index([{"name": "notes", "app_id": "com.example.notes", "developer": raw(self.dev).hex(),
                     "source": "github:someone/notes"}])
        self.tiffin("install", "notes", "--ram", "--yes")
        self.tiffin("notes", "add", "a", "b")
        # a second computer: its own state, the same device
        self.env["TIFFIN_HOME"] = str(self.tmp / "home2")
        (self.tmp / "home2").mkdir()
        (self.tmp / "home2" / "config.json").write_text((self.home / "config.json").read_text())
        self.assertIn("Unknown command 'notes'", self.tiffin("notes", "list", ok=False))
        self.assertIn("loaded from another computer\n    tiffin sync", self.tiffin("doctor", ok=False))
        out = self.tiffin("sync")
        self.assertIn("Hello: ready", out)
        self.assertIn("a       |   1|text", self.tiffin("notes", "list"))
        self.assertIn("Hello: ready", self.tiffin("sync"))

    def test_another_computer_learns_installed_apps_from_the_device(self):
        # a host part read in several frames
        errors = dict(NOTES_CLI["errors"], **{str(i): f"error number {i} of a long table" for i in range(8, 120)})
        self.tiffin("install", str(self.notes_pkg(cli=dict(NOTES_CLI, errors=errors))), "--yes")
        self.tiffin("notes", "add", "a", "b")
        stored = [x for x in self.device()["store"] if x][0]
        self.assertGreater(stored["host_len"], 4096)  # host.sig + host.json kept with the app
        # another computer: nothing set up, no package files
        self.env["TIFFIN_HOME"] = str(self.tmp / "home2")
        self.assertIn("a       |   1|text", self.tiffin("notes", "list"))
        self.assertRegex(self.tiffin("list"), r"Hello +1\.0\.0 +Running")
        # a host part changed on the device isn't taken
        st = self.device()
        img = bytearray.fromhex(st["store"][0]["image"])
        img[-3] ^= 1
        st["store"][0]["image"] = img.hex()
        (self.tmp / "device.json").write_text(json.dumps(st))
        self.env["TIFFIN_HOME"] = str(self.tmp / "home3")
        self.assertIn("Unknown command 'notes'", self.tiffin("notes", "list", ok=False))

    def test_commands_of_another_version(self):
        self.tiffin("install", str(self.notes_pkg()), "--ram", "--yes")
        inst = json.loads((self.home / "installed.json").read_text())
        inst["com.example.notes"]["host"]["app_version"] = 999
        (self.home / "installed.json").write_text(json.dumps(inst))
        self.assertIn("another version", self.tiffin("notes", "list", ok=False))

    def test_adapter(self):
        p = make_package(self.tmp / "age.tfn", self.dev, app_id="com.example.age", adapter="age-plugin")
        self.assertIn("Decrypt files with age", self.tiffin("info", str(p)))
        p = make_package(self.tmp / "x.tfn", self.dev, app_id="com.example.x", adapter="ssh-agent")
        self.assertIn("an adapter this CLI doesn't know", self.tiffin("info", str(p), ok=False))

    def test_tampered_package_is_not_installed(self):
        bad = make_package(self.tmp / "bad.tfn", self.dev, tamper="meta")
        self.assertIn("package signature is invalid", self.tiffin("install", str(bad), "--yes", ok=False))
        self.assertEqual(len(self.device()["apps"]) if (self.tmp / "device.json").exists() else 1, 1)

    # --- install, update, remove ---

    def test_install_sets_up_owner_and_keeps_the_app(self):
        pkg = make_package(self.tmp / "hello-1.0.0.tfn", self.dev)
        out = self.tiffin("install", str(pkg), "--yes")
        self.assertIn("isn't paired with the Dabao yet", out)
        self.assertIn("Hello 1.0.0 is installed", out)
        self.assertTrue((self.home / "owner.key").exists())
        st = self.device()
        self.assertEqual([s["app_id"] for s in st["store"] if s], ["com.example.hello"])
        self.assertIn("com.example.hello", [a["app_id"] for a in st["apps"]])
        self.assertIn("Running", self.tiffin("list"))
        self.assertIn("Installed", self.tiffin("list", "-v"))
        self.assertEqual(self.tiffin("dev", "send", "com.example.hello", "01").strip(), b"\x00hello".hex())
        # straight into the store, never uploaded into the device's RAM
        self.assertEqual(st["streamed"], st["store"][0]["image_len"] + st["store"][0]["host_len"])

    def test_stop_and_start_again(self):
        self.tiffin("install", str(make_package(self.tmp / "a.tfn", self.dev, title="Greeter")), "--yes")
        self.assertIn("Greeter stopped until the Dabao restarts", self.tiffin("stop", "hello"))
        self.assertNotIn("com.example.hello", [a["app_id"] for a in self.device()["apps"]])
        self.assertIn("Greeter started", self.tiffin("start", "hello"))
        self.assertIn("com.example.hello", [a["app_id"] for a in self.device()["apps"]])
        self.assertIn("Greeter is already running", self.tiffin("start", "hello", ok=False))
        self.assertIn("isn't installed on the Dabao", self.tiffin("start", "com.example.other", ok=False))
        # loaded until restart: nothing kept to start again
        self.tiffin("remove", "hello", "--yes")
        self.tiffin("install", str(make_package(self.tmp / "a.tfn", self.dev, title="Greeter")), "--ram", "--yes")
        self.tiffin("stop", "hello")
        self.assertIn("isn't installed on the Dabao", self.tiffin("start", "hello", ok=False))

    def test_ram_install_needs_no_owner(self):
        pkg = make_package(self.tmp / "hello-1.0.0.tfn", self.dev)
        self.assertIn("running until the Dabao restarts", self.tiffin("install", str(pkg), "--ram", "--yes"))
        self.assertFalse((self.home / "owner.key").exists())
        self.assertEqual(self.device()["store"], [None] * 16)

    def test_update_replaces_and_downgrade_is_refused(self):
        v1 = make_package(self.tmp / "hello-1.0.0.tfn", self.dev, code=b"v1")
        v2 = make_package(self.tmp / "hello-1.1.0.tfn", self.dev, version="1.1.0", code=b"v2")
        self.tiffin("install", str(v1), "--yes")
        self.tiffin("install", str(v2), "--yes")
        st = self.device()
        self.assertEqual([s["version"] for s in st["store"] if s], [1_001_000])
        self.assertEqual([a["version"] for a in st["apps"] if a["app_id"] == "com.example.hello"], [1_001_000])
        self.assertIn("A newer Hello (1.1.0) is installed", self.tiffin("install", str(v1), "--yes", ok=False))

    def test_other_developer_for_the_same_app_is_refused(self):
        self.tiffin("install", str(make_package(self.tmp / "a.tfn", self.dev)), "--yes")
        evil = Ed25519PrivateKey.from_private_bytes(b"\x02" * 32)
        pkg = make_package(self.tmp / "b.tfn", evil, version="2.0.0")
        out = self.tiffin("install", str(pkg), "--yes", ok=False)
        self.assertIn("another developer than before", out)
        self.assertEqual([s["version"] for s in self.device()["store"] if s], [1_000_000])

    def test_system_permissions_are_refused(self):
        pkg = make_package(self.tmp / "sys.tfn", self.dev, perms=0x103)
        self.assertIn("system permissions", self.tiffin("install", str(pkg), "--yes", ok=False))

    def test_remove(self):
        self.tiffin("install", str(make_package(self.tmp / "a.tfn", self.dev, title="Greeter")), "--yes")
        # the last part of the id names it too; flags before the command too
        self.assertIn("Greeter removed", self.tiffin("-y", "remove", "hello"))
        st = self.device()
        self.assertEqual(st["store"], [None] * 16)
        self.assertNotIn("com.example.hello", [a["app_id"] for a in st["apps"]])
        self.assertIn("isn't on the Dabao", self.tiffin("remove", "com.example.hello", "--yes", ok=False))
        self.assertIn("built into the Dabao", self.tiffin("remove", "io.github.0xakuti.tiffin.dabao-console", "--yes", ok=False))

    def put_data(self, identity_hex, slots):
        st = self.device()
        st.setdefault("app_data", {})[identity_hex] = slots
        (self.tmp / "device.json").write_text(json.dumps(st))

    def test_remove_deletes_its_data_unless_kept(self):
        self.tiffin("install", str(make_package(self.tmp / "a.tfn", self.dev, title="Greeter")), "--yes")
        ident = next(s["identity"] for s in self.device()["store"] if s)
        self.put_data(ident, 3)
        self.assertIn("Greeter removed with its data", self.tiffin("remove", "hello", "--yes"))
        self.assertEqual(self.device()["app_data"], {})
        # kept: it stays, and `usage` shows it as a removed app's data, which remove ID deletes
        self.tiffin("install", str(make_package(self.tmp / "a.tfn", self.dev, title="Greeter")), "--yes")
        self.put_data(ident, 2)
        out = self.tiffin("remove", "hello", "--keep-data", "--yes")
        self.assertIn("Greeter removed", out)
        self.assertNotIn("with its data", out)
        self.assertEqual(self.device()["app_data"], {ident: 2})
        self.assertIn("Removed app " + ident[:16], self.tiffin("usage"))
        self.tiffin("remove", ident[:12], "--yes")
        self.assertEqual(self.device()["app_data"], {})
        # an installed app's data isn't "left": remove ID doesn't touch it
        self.tiffin("install", str(make_package(self.tmp / "a.tfn", self.dev, title="Greeter")), "--yes")
        self.put_data(ident, 1)
        self.tiffin("remove", ident[:12], "--yes", ok=False)
        self.assertEqual(self.device()["app_data"], {ident: 1})
        self.tiffin("remove", "hello", "--yes")
        # no touch: the data stays and it says so
        self.tiffin("install", str(make_package(self.tmp / "a.tfn", self.dev, title="Greeter")), "--yes")
        self.put_data(ident, 1)
        st = self.device()
        st["no_touch"] = True
        (self.tmp / "device.json").write_text(json.dumps(st))
        self.assertIn("Nobody touched the Dabao", self.tiffin("remove", "hello", "--yes", ok=False))
        self.assertEqual(self.device()["app_data"], {ident: 1})

    def test_installs_need_a_hold_unless_nothing_is_new(self):
        self.tiffin("pair")
        holds = lambda: self.device().get("holds", [])  # noqa: E731
        out = self.tiffin("install", str(make_package(self.tmp / "a.tfn", self.dev)), "--yes")
        self.assertIn("Hold your finger on the Dabao's touch pad for 2 seconds to install Hello", out)
        self.assertEqual(holds(), [0x28])
        # an update with nothing new: no touch
        out = self.tiffin("install", str(make_package(self.tmp / "b.tfn", self.dev, version="1.1.0", code=b"c2")), "--yes")
        self.assertNotIn("Hold your finger", out)
        self.assertEqual(holds(), [0x28])
        # a new permission: a hold
        self.tiffin("install", str(make_package(self.tmp / "c.tfn", self.dev, version="1.2.0", perms=7, code=b"c3")), "--yes")
        self.assertEqual(holds(), [0x28, 0x28])
        # into RAM: newer with the same rights, none; an app not installed, a hold at the start
        self.tiffin("install", str(make_package(self.tmp / "d.tfn", self.dev, version="1.3.0", perms=7, code=b"c4")),
                    "--ram", "--yes")
        self.assertEqual(holds(), [0x28, 0x28])
        self.tiffin("install", str(make_package(self.tmp / "e.tfn", self.dev, app_id="com.example.other")), "--ram", "--yes")
        self.assertEqual(holds(), [0x28, 0x28, 0x12])
        # nobody holds: nothing installed
        st = self.device()
        st["no_touch"] = True
        (self.tmp / "device.json").write_text(json.dumps(st))
        out = self.tiffin("install", str(make_package(self.tmp / "f.tfn", self.dev, app_id="com.example.third")), "--yes",
                          ok=False)
        self.assertIn("Nobody touched", out)
        self.assertFalse(any(x and x["app_id"] == "com.example.third" for x in self.device()["store"]))

    def test_wallet_paths_belong_to_one_app(self):
        self.tiffin("pair")
        eth = [(1, [44, 60, 0])]
        self.tiffin("install", str(make_package(self.tmp / "a.tfn", self.dev, app_id="com.example.eth", wallets=eth)),
                    "--yes")
        # the same branch, one below it, or one above it: refused, kept or in RAM
        for i, w in enumerate(([(1, [44, 60, 0])], [(1, [44, 60, 0, 1])], [(1, [44, 60])])):
            pkg = make_package(self.tmp / f"x{i}.tfn", self.dev, app_id=f"com.example.thief{i}", wallets=w)
            for how in ((), ("--ram",)):
                out = self.tiffin("install", str(pkg), *how, "--yes", ok=False)
                self.assertIn("already uses this wallet", out)
        # another curve, or another branch: fine
        self.tiffin("install", str(make_package(self.tmp / "o.tfn", self.dev, app_id="com.example.sol",
                                                wallets=[(2, [44, 60])])), "--yes")
        self.tiffin("install", str(make_package(self.tmp / "n.tfn", self.dev, app_id="com.example.nostr",
                                                wallets=[(1, [44, 1237])])), "--yes")
        # removing an app with wallet paths needs a hold
        st = self.device()
        st["holds"] = []
        (self.tmp / "device.json").write_text(json.dumps(st))
        out = self.tiffin("remove", "com.example.eth", "--yes")
        self.assertIn("to remove", out)
        self.assertEqual(self.device()["holds"], [0x16])

    def test_usage(self):
        self.tiffin("install", str(make_package(self.tmp / "a.tfn", self.dev, title="Greeter")), "--yes")
        u = json.loads(self.tiffin("usage", "--json"))
        self.assertEqual(u["ram"], [2048 * 1024, 600 * 1024])
        greeter = next(r for r in u["apps"] if r["title"] == "Greeter")
        self.assertEqual((greeter["ram"], greeter["stored"] > 0, greeter["data"]), (100 * 1024, True, 0))
        self.assertEqual(u["system"], 2048 * 1024 - 600 * 1024 - 2 * 100 * 1024)  # the console holds 100 KiB too
        # free is what a new app could get: the Greeter may grow to its limit, the system keeps 64 KiB
        kept = greeter["ram_limit"] - 100 * 1024
        self.assertEqual((u["kept"], u["reserve"], u["room"]), (kept, 64 * 1024, 600 * 1024 - kept - 64 * 1024))
        out = self.tiffin("usage")
        self.assertIn("Memory (RAM)", out)
        self.assertIn(f"{(600 * 1024 - kept - 64 * 1024) // 1024} KiB free", out)
        self.assertIn("Firmware (fixed)", out)

    def test_bench_firmware_is_flagged(self):
        self.tiffin("pair")
        self.assertNotIn("bench firmware", self.tiffin("list"))
        st = self.device()
        st["bench"] = True
        (self.tmp / "device.json").write_text(json.dumps(st))
        self.assertIn("runs bench firmware", self.tiffin("list"))
        self.assertIn("runs bench firmware", self.tiffin("firmware", "--from", str(self.tmp / "none.json")))
        self.assertTrue(json.loads(self.tiffin("firmware", "--json", "--from", str(self.tmp / "none.json")))["bench"])
        self.assertIn("runs bench firmware", self.tiffin("setup", "--import", "--yes", stdin=SetupTest.PHRASE + "\n"))

    def test_firmware_status_and_how_it_starts(self):
        self.tiffin("pair")
        out = self.tiffin("firmware", "--from", str(self.tmp / "none.json"))
        self.assertIn("Tiffin 2026.12.03 (wallet build)", out)
        self.assertIn("Couldn't check for updates", out)
        self.assertIn("Waits in its bootloader", out)
        self.tiffin("firmware", "start", "straight")
        self.assertFalse(self.device()["bootwait"])
        self.assertIn("Starts Tiffin straight away", self.tiffin("firmware", "--from", str(self.tmp / "none.json")))
        info = json.loads(self.tiffin("firmware", "--json", "--from", str(self.tmp / "none.json")))
        self.assertEqual((info["version"], info["boot_wait"]), ("2026.12.03", False))
        # a newer release, listed; its file must match the list
        sys.path.insert(0, str(Path(__file__).parent))
        from test_boot1 import uf2
        (self.tmp / "fw.uf2").write_bytes(uf2(4))
        idx = {"format": 1, "releases": [{"version": "2027.01.01", "build": "default", "file": "fw.uf2",
                                          "size": 2048, "sha256": "00" * 32}]}
        (self.tmp / "index.json").write_text(json.dumps(idx))
        self.assertIn("2027.01.01 is out", self.tiffin("firmware", "--from", str(self.tmp / "index.json")))
        # later builds of the same day count, as numbers (.10 after .9)
        idx["releases"] = [dict(idx["releases"][0], version=v) for v in ("2026.12.03.9", "2026.12.03.10", "2026.12.03.x")]
        (self.tmp / "index.json").write_text(json.dumps(idx))
        self.assertIn("2026.12.03.10 is out", self.tiffin("firmware", "--from", str(self.tmp / "index.json")))
        self.assertIn("doesn't match its release", self.tiffin("firmware", "update", "--from", str(self.tmp / "index.json"),
                                                               "--yes", ok=False))

    def test_usb_status_and_pending_reconnect(self):
        self.tiffin("pair")
        st = self.device()
        key = {"interface": 1, "what": "security-key", "identity": "ab" * 8, "index": 0, "aid": None}
        st.update(firmware="2026.12.13.3", usb={"reconnect": True, "interfaces": [key], "off": []})
        (self.tmp / "device.json").write_text(json.dumps(st))
        self.assertIn("Unplug your Dabao", self.tiffin("list"))
        self.assertIn("Unplug your Dabao", self.tiffin("firmware", "--from", "https://localhost:1/none.json"))
        status = json.loads(self.tiffin("firmware", "--json", "--from", str(self.tmp / "none.json")))
        self.assertEqual(status["usb"], {"reconnect": True, "interfaces": [key], "off": []})
        card = {"interface": 2, "what": "smart-card", "identity": "cd" * 8, "index": 1, "aid": "A000000308"}
        card2 = dict(card, identity="ce" * 8, index=0, aid="D27600012401")
        ledger = {"interface": 0, "what": "ledger", "identity": "ef" * 8, "index": 0, "aid": None}
        st["usb"] = {"reconnect": False, "interfaces": [ledger, key, card, card2],
                     "off": [{"identity": "12" * 8, "index": 0, "why": "no-room"}]}
        app = {"pid": 20, "version": 1, "perms": 0, "dev": "00" * 8, "runtime": True}
        st["apps"] += [dict(app, pid=20 + n, app_id=f"com.example.{name}", identity=ident * 32)
                       for n, (name, ident) in enumerate([("piv", "cd"), ("openpgp", "ce"), ("media", "12")])]
        (self.tmp / "device.json").write_text(json.dumps(st))
        out = self.tiffin("list")
        # one row per device, the smart card's applets on one, then what is left off
        self.assertRegex(out, r"Tiffin +Built in")
        self.assertRegex(out, r"Security key +Unknown app")
        self.assertRegex(out, r"Smart card +Piv, Openpgp")
        self.assertIn("Media: not connected, no room left", out)
        self.assertNotIn("Unplug your Dabao", out)
        status = json.loads(self.tiffin("firmware", "--json", "--from", str(self.tmp / "none.json")))
        self.assertEqual(status["usb"], st["usb"])

    def test_usb_declarations_on_the_install_screen(self):
        usb = [(1, 5, b"\x05\x01\x09\x06\xa1\x01\xc0"), (2, 0, bytes.fromhex("A000000308")), (3, 0, b"")]
        pkg = make_package(self.tmp / "usb.tfn", self.dev, usb=usb)
        out = self.tiffin("info", str(pkg))
        self.assertIn("! Keyboard: Can type on your computer", out)
        self.assertIn("Smart card: Programs that use smart cards can reach it as applet A000000308", out)
        self.assertIn("Ledger: The whole Dabao appears as a Ledger", out)
        self.assertNotIn("USB devices:", out)
        info = json.loads(self.tiffin("info", str(pkg), "--json"))
        self.assertIn("usb", info["permissions"])
        self.assertEqual(info["usb"], [{"what": "keyboard"}, {"what": "smart-card", "aid": "A000000308"}, {"what": "ledger"}])
        for bad in (dict(usb=usb, usb_perm=False), dict(usb_perm=True), dict(usb=[(1, 9, b"\x05\x01")]),
                    dict(usb=[(2, 0, b"\xa0\x00")]), dict(usb=[(3, 0, b"\x01")]), dict(usb=[(4, 0, b"")])):
            p = make_package(self.tmp / "bad.tfn", self.dev, **bad)
            self.assertIn("unsupported manifest", self.tiffin("info", str(p), ok=False))
        # an app loaded until restart gets no USB devices of its own
        self.tiffin("pair")
        self.assertIn("Temporary apps get no USB devices", self.tiffin("install", str(pkg), "--ram", "--yes"))

    def test_computers_have_names(self):
        self.tiffin("pair", "--name", "Work laptop")
        self.assertIn("Work laptop", self.tiffin("computers"))
        self.tiffin("computers", "rename", "this", "Home", "desk")
        out = json.loads(self.tiffin("computers", "--json"))
        self.assertEqual([(c["name"], c["this"]) for c in out], [("Home desk", True)])
        self.tiffin("computers", "rename", "home desk", "Ünïcode " + "x" * 40)
        name = json.loads(self.tiffin("computers", "--json"))[0]["name"]
        self.assertTrue(name.startswith("Ünïcode") and len(name.encode()) <= 32)
        self.tiffin("computers", "unpair", name, "--yes")
        self.assertEqual(self.device()["owners"], [])

    def test_a_second_computer_pairs_with_a_hold(self):
        self.tiffin("install", str(make_package(self.tmp / "a.tfn", self.dev)), "--yes")
        first = self.device()["owners"]
        # another computer: its own key, the same Dabao
        (self.home / "owner.key").unlink()
        st = self.device()
        st["no_touch"] = True
        (self.tmp / "device.json").write_text(json.dumps(st))
        pkg = make_package(self.tmp / "b.tfn", self.dev, app_id="com.example.other")
        self.assertIn("Nobody touched the Dabao", self.tiffin("install", str(pkg), "--yes", ok=False))
        self.assertEqual(self.device()["owners"], first)
        st = self.device()
        st["no_touch"] = False
        (self.tmp / "device.json").write_text(json.dumps(st))
        self.assertIn("is installed", self.tiffin("install", str(pkg), "--yes"))
        self.assertEqual(len(self.device()["owners"]), 2)
        out = self.tiffin("computers")
        self.assertIn("this computer", out)
        # it can unpair the first one, then itself
        self.tiffin("computers", "unpair", first[0][:8], "--yes")
        self.assertEqual(len(self.device()["owners"]), 1)
        self.tiffin("computers", "unpair", "this", "--yes")
        self.assertEqual(self.device()["owners"], [])
        self.assertIn("isn't paired", self.tiffin("backup", str(self.tmp / "x"), ok=False))

    def test_store_full(self):
        # sixteen entries at most (small apps: entries are the limit, not pages)
        for i in range(16):
            self.tiffin("install", str(make_package(self.tmp / f"a{i}.tfn", self.dev, app_id=f"com.example.a{i}")), "--yes")
        pkg = make_package(self.tmp / "a16.tfn", self.dev, app_id="com.example.a16")
        self.assertIn("No room on the Dabao for this app", self.tiffin("install", str(pkg), "--yes", ok=False))

    # --- sources ---

    def test_github_release_and_update(self):
        v1 = make_package(self.tmp / "hello-1.0.0.tfn", self.dev, code=b"v1")
        self.release("someone", "hello", "v1.0.0", [v1])
        self.assertIn("release v1.0.0", self.tiffin("install", "github:someone/hello", "--yes"))
        self.assertIn("up to date", self.tiffin("update", "--yes"))
        v2 = make_package(self.tmp / "hello-1.1.0.tfn", self.dev, version="1.1.0", code=b"v2")
        self.release("someone", "hello", "v1.1.0", [v2])
        self.assertIn("Hello 1.1.0 is installed", self.tiffin("update", "--yes"))
        self.assertEqual([s["version"] for s in self.device()["store"] if s], [1_001_000])
        # an older release, even only until the next reboot: refused (same keys as the newer one)
        self.assertIn("A newer Hello", self.tiffin("install", "github:someone/hello@v1.0.0", "--ram", "--yes", ok=False))

    def test_github_release_with_several_apps(self):
        a = make_package(self.tmp / "tiffin-age-1.0.0.tfn", self.dev, app_id="io.github.0xakuti.tiffin.age")
        b = make_package(self.tmp / "tiffin-agent-1.0.0.tfn", self.dev, app_id="io.github.0xakuti.tiffin.agent")
        self.release("o", "apps", "v1", [a, b])
        self.assertIn("several apps", self.tiffin("info", "github:o/apps", ok=False))
        out = self.tiffin("info", "github:o/apps#tiffin-age")
        self.assertIn("io.github.0xakuti.tiffin.age", out)
        self.assertNotIn("io.github.0xakuti.tiffin.agent", out)

    def test_index_search_install_and_pin(self):
        dev = raw(self.dev).hex()
        pkg = make_package(self.tmp / "tiffin-totp-1.0.0.tfn", self.dev, app_id="io.github.0xakuti.tiffin.totp")
        self.release("o", "apps", "v1", [pkg])
        self.index([{"name": "totp", "app_id": "io.github.0xakuti.tiffin.totp", "developer": dev, "description": "one-time codes",
                     "source": "github:o/apps", "package": "tiffin-totp"}])
        self.assertIn("totp", self.tiffin("search", "one-time"))
        self.assertIn("from the index", self.tiffin("install", "totp", "--yes"))
        # the index vouches for another developer than the release has: refused
        self.index([{"name": "totp", "app_id": "io.github.0xakuti.tiffin.totp", "developer": "ab" * 32, "source": "github:o/apps",
                     "package": "tiffin-totp"}])
        self.assertIn("Someone may be impersonating", self.tiffin("install", "totp", "--yes", ok=False))

    def test_plain_http_is_refused(self):
        self.assertIn("only https", self.tiffin("info", "http://example.com/x.tfn", ok=False))


class SetupTest(unittest.TestCase):
    """Device setup and reset (docs/recovery.md) against the fake device's copy of setup.rs."""

    PHRASE = ("hamster diagram private dutch cause delay private meat slide toddler razor book happy fancy gospel "
              "tennis maple dilemma loan word shrug inflict delay length")
    ABANDON = "abandon " * 11 + "about"
    ENTROPY = bytes.fromhex("68a79eaca2324873eacc50cb9c6eca8cc68ea5d936f98787c60c7ebc74e6ce7c")

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.env = dict(os.environ, TIFFIN_HOME=str(self.tmp / "home"), TIFFIN_TRANSPORT=f"board:{FAKE}",
                        FAKE_STATE=str(self.tmp / "device.json"))
        self.old_env = {k: os.environ.get(k) for k in ("TIFFIN_TRANSPORT", "FAKE_STATE")}
        os.environ.update({k: self.env[k] for k in self.old_env})

    def tearDown(self):
        for k, v in self.old_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v

    tiffin = CliTest.tiffin
    device = CliTest.device

    def master_of(self, entropy):
        # HKDF of the phrase's BIP39 seed, computed independently of the fake device
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.kdf.hkdf import HKDF
        from tiffin_cli import bip39
        seed = hashlib.pbkdf2_hmac("sha512", " ".join(bip39.to_words(entropy)).encode(), b"mnemonic", 2048)
        return HKDF(hashes.SHA256(), 32, b"tiffin.master.v2", b"").derive(seed).hex()

    def owner(self):
        from tiffin_cli.state import public_key
        key = Ed25519PrivateKey.from_private_bytes((self.tmp / "home" / "owner.key").read_bytes())
        self.assertEqual(public_key(key), bytes.fromhex(self.device()["owners"][0]))
        return key

    def test_import_words_sets_up_once(self):
        self.assertIn("Not set up", self.tiffin("setup", "status"))
        out = self.tiffin("setup", "--import", "--yes", stdin=self.PHRASE + "\n")
        self.assertIn("from your recovery phrase", out)
        self.assertEqual(self.device()["master"], self.master_of(self.ENTROPY))
        self.assertIn("Recovery phrase", self.tiffin("setup", "status"))
        self.assertIn("already set up", self.tiffin("setup", "--import", "--yes", stdin=self.PHRASE + "\n", ok=False))
        self.assertIn("already set up", self.tiffin("setup", "--new", "--yes", ok=False))

    def test_import_takes_short_phrases_and_prefixes(self):
        words = "legal winner thank year wave sausage worth useful legal winner thank yellow".split()
        self.tiffin("setup", "--import", "--yes", stdin=" ".join(w[:4] for w in words).upper() + "\n")
        self.assertEqual(self.device()["master"], self.master_of(bytes.fromhex("7f" * 16)))

    def test_import_refuses_a_bad_phrase(self):
        bad = self.PHRASE.replace("hamster", "diagram", 1)
        self.assertIn("checksum", self.tiffin("setup", "--import", "--yes", stdin=bad + "\n", ok=False))
        self.assertEqual(self.device()["origin"], 0)

    def test_reset_then_setup_again(self):
        self.tiffin("setup", "--import", "--yes", stdin=self.PHRASE + "\n")
        self.assertIn("Erased", self.tiffin("reset", "--yes"))
        d = self.device()
        self.assertEqual((d["origin"], d["master"], set(bytes.fromhex(d["data"]))), (0, None, {0}))
        self.tiffin("setup", "--import", "--yes", stdin=self.PHRASE + "\n")
        self.assertIn("Recovery phrase", self.tiffin("setup", "status"))
        self.assertIn("unrecognized arguments", self.tiffin("setup", "--no-words", "--yes", ok=False))

    def firmware(self, version):
        st = self.device()
        st["firmware"] = version
        (self.tmp / "device.json").write_text(json.dumps(st))

    def test_verify_phrase(self):
        self.assertIn("isn't set up", self.tiffin("setup", "verify", stdin=self.PHRASE + "\n", ok=False))
        self.tiffin("setup", "--import", "--yes", stdin=self.PHRASE + "\n")
        self.assertIn("Update the firmware", self.tiffin("setup", "verify", stdin=self.PHRASE + "\n", ok=False))
        self.firmware("2026.12.10.1")
        master = self.device()["master"]
        self.assertIn("matches this Dabao", self.tiffin("setup", "verify", stdin=self.PHRASE + "\n"))
        prefixes = " ".join(w[:4] for w in self.PHRASE.split()).upper()
        self.assertIn("matches this Dabao", self.tiffin("setup", "verify", stdin=prefixes + "\n"))
        other = "legal winner thank year wave sausage worth useful legal winner thank yellow"
        self.assertIn("isn't this Dabao's", self.tiffin("setup", "verify", stdin=other + "\n", ok=False))
        bad = self.PHRASE.replace("hamster", "diagram", 1)
        self.assertIn("checksum", self.tiffin("setup", "verify", stdin=bad + "\n", ok=False))
        self.assertIn('"matches": false', self.tiffin("setup", "verify", "--json", stdin=other + "\n"))
        d = self.device()
        self.assertEqual((d["origin"], d["master"]), (3, master))

    def test_verify_phrase_needs_the_owner(self):
        self.tiffin("setup", "--import", "--yes", stdin=self.PHRASE + "\n")
        self.firmware("2026.12.10.1")
        (self.tmp / "home" / "owner.key").write_bytes(b"\x02" * 32)
        self.assertIn("isn't paired", self.tiffin("setup", "verify", stdin=self.PHRASE + "\n", ok=False))

    def test_doctor_reads_the_log(self):
        self.tiffin("setup", "--import", "--yes", stdin=self.PHRASE + "\n")
        self.assertIn("Update the firmware", self.tiffin("doctor", "--log", ok=False))
        self.firmware("2026.12.12.3")
        st = self.device()
        st["log"] = "".join(f"INFO:app: line {i}\r\n" for i in range(1000))  # more than the 8 KiB kept
        (self.tmp / "device.json").write_text(json.dumps(st))
        out = self.tiffin("doctor", "--log")
        self.assertTrue(out.endswith("INFO:app: line 999\n"), out[-40:])
        self.assertNotIn("line 0\n", out)
        self.assertNotIn("\r", out)
        self.assertLessEqual(len(out.encode()), 8192)
        (self.tmp / "home" / "owner.key").write_bytes(b"\x02" * 32)
        self.assertIn("isn't paired", self.tiffin("doctor", "--log", ok=False))

    def test_reset_needs_the_owner(self):
        self.tiffin("setup", "--import", "--yes", stdin=self.PHRASE + "\n")
        (self.tmp / "home" / "owner.key").write_bytes(b"\x02" * 32)
        self.assertIn("isn't paired", self.tiffin("reset", "--yes", ok=False))
        self.assertEqual(self.device()["origin"], 3)

    def test_generated_phrase_is_stored_only_when_confirmed(self):
        from tiffin_cli import bip39
        self.tiffin("setup", "--import", "--yes", stdin=self.PHRASE + "\n")  # makes the owner
        key = self.owner()
        t = tiffinlib.Transport()
        tiffinlib.SetupSession(t).reset(key.sign)
        s = tiffinlib.SetupSession(t)
        entropy = s.setup(tiffinlib.SETUP_GENERATE, key.sign)
        self.assertEqual(len(bip39.to_words(entropy)), 24)
        self.assertEqual(self.device()["origin"], 0)  # nothing stored yet
        with self.assertRaisesRegex(RuntimeError, "didn't match"):
            s.confirm(b"\0" * 32)
        with self.assertRaisesRegex(RuntimeError, "didn't match"):
            s.confirm(entropy)  # one attempt only
        self.assertEqual(self.device()["origin"], 0)
        s = tiffinlib.SetupSession(t)
        entropy = s.setup(tiffinlib.SETUP_GENERATE, key.sign, None, 16)
        self.assertEqual(len(bip39.to_words(entropy)), 12)
        s.confirm(entropy)
        d = self.device()
        self.assertEqual((d["origin"], d["master"]), (2, self.master_of(entropy)))

    def test_setup_needs_the_owner_signature_and_a_fresh_challenge(self):
        self.tiffin("setup", "--import", "--yes", stdin=self.PHRASE + "\n")
        key = self.owner()
        t = tiffinlib.Transport()
        tiffinlib.SetupSession(t).reset(key.sign)
        other = Ed25519PrivateKey.from_private_bytes(b"\x03" * 32)
        with self.assertRaisesRegex(RuntimeError, "isn't paired"):
            tiffinlib.SetupSession(t).setup(tiffinlib.SETUP_IMPORT, other.sign, self.ENTROPY)
        s = tiffinlib.SetupSession(t)
        s.setup(tiffinlib.SETUP_IMPORT, key.sign, self.ENTROPY)
        tiffinlib.SetupSession(t).reset(key.sign)
        with self.assertRaisesRegex(RuntimeError, "out of order"):
            s.setup(tiffinlib.SETUP_IMPORT, key.sign, self.ENTROPY)  # the session was used


    def set_data(self, data):
        st = self.device()
        st["data"] = data.hex()
        (self.tmp / "device.json").write_text(json.dumps(st))

    def test_backup_and_restore(self):
        self.tiffin("setup", "--import", "--yes", stdin=self.PHRASE + "\n")
        before = bytes.fromhex(self.device()["data"])
        path = self.tmp / "app-data.tfb"
        self.assertIn("same recovery phrase", self.tiffin("backup", str(path)))
        file = path.read_bytes()
        self.assertEqual(oct(path.stat().st_mode & 0o777), "0o600")
        self.assertEqual(len(file), 28 + 64 * 1040)
        self.assertNotIn(before[:64], file, "sealed, not the region as is")
        self.assertIn("exists", self.tiffin("backup", str(path), ok=False))
        self.set_data(bytes(0x10000))
        self.assertIn("Restored", self.tiffin("restore", str(path), "--yes"))
        self.assertEqual(bytes.fromhex(self.device()["data"]), before)

    def test_restore_refuses_other_devices_and_damage(self):
        self.tiffin("setup", "--import", "--yes", stdin=self.PHRASE + "\n")
        path = self.tmp / "b.tfb"
        self.tiffin("backup", str(path))
        file = bytearray(path.read_bytes())
        file[28 + 5 * 1040 + 3] ^= 1
        bad = self.tmp / "bad.tfb"
        bad.write_bytes(file)
        self.assertIn("belongs to another Dabao", self.tiffin("restore", str(bad), "--yes", ok=False))
        (self.tmp / "short.tfb").write_bytes(path.read_bytes()[:-1])
        self.assertIn("cut short", self.tiffin("restore", str(self.tmp / "short.tfb"), "--yes", ok=False))
        # the same words on a new device open it; other words don't
        self.tiffin("reset", "--yes")
        self.tiffin("setup", "--import", "--yes", stdin=self.ABANDON + "\n")
        self.assertIn("belongs to another Dabao", self.tiffin("restore", str(path), "--yes", ok=False))
        self.tiffin("reset", "--yes")
        self.tiffin("setup", "--import", "--yes", stdin=self.PHRASE + "\n")
        self.tiffin("restore", str(path), "--yes")

    def test_backup_needs_the_owner_and_keys(self):
        self.tiffin("setup", "--import", "--yes", stdin=self.PHRASE + "\n")
        self.tiffin("reset", "--yes")
        self.assertIn("isn't set up yet", self.tiffin("backup", str(self.tmp / "x"), ok=False))
        (self.tmp / "home" / "owner.key").write_bytes(b"\x02" * 32)
        self.assertIn("isn't paired", self.tiffin("backup", str(self.tmp / "x"), ok=False))


class Bip39Test(unittest.TestCase):
    def test_vectors(self):
        from tiffin_cli import bip39
        for e, m in (("00" * 16, "abandon " * 11 + "about"), ("80" * 16, "letter advice cage absurd amount doctor "
                     "acoustic avoid letter advice cage above"), ("ff" * 32, "zoo " * 23 + "vote"),
                     ("9e885d952ad362caeb4efe34a8e91bd2", "ozone drill grab fiber curtain grace pudding thank cruise "
                      "elder eight picnic")):
            self.assertEqual(" ".join(bip39.to_words(bytes.fromhex(e))), m)
            self.assertEqual(bip39.to_entropy(m.split()), bytes.fromhex(e))
        with self.assertRaises(bip39.Bip39Error):
            bip39.to_entropy(["abandon"] * 12)
        with self.assertRaises(bip39.Bip39Error):
            bip39.to_entropy(["abandon"] * 13)


class Discovery(unittest.TestCase):
    def test_finds_the_frames_interface_in_sysfs(self):
        root = Path(tempfile.mkdtemp())
        for name, desc in (("hidraw0", "06d0f10901"), ("hidraw3", "0642ff0901a101"), ("hidraw4", "")):
            d = root / name / "device"
            d.mkdir(parents=True)
            (d / "report_descriptor").write_bytes(bytes.fromhex(desc))
        self.assertEqual(tiffinlib.find_devices(str(root)), ["hid:/dev/hidraw3"])

    def test_finds_the_ledger_compat_build_not_a_ledger(self):
        root = Path(tempfile.mkdtemp())
        for name, product in (("hidraw1", "Ledger Nano S Plus"), ("hidraw2", "Ledger Tiffin Dabao (Ledger-compatible)")):
            d = root / name / "device"
            d.mkdir(parents=True)
            (d / "report_descriptor").write_bytes(bytes.fromhex("06a0ff0901a101"))
            (d / "uevent").write_text(f"HID_ID=0003:00002C97:00005011\nHID_NAME={product}\n")
        self.assertEqual(tiffinlib.find_devices(str(root)), ["hid:/dev/hidraw2"])

    def test_explicit_transport(self):
        t = tiffinlib.Transport("hid:/dev/hidraw7")
        self.assertEqual(t.resolve(), "hid:/dev/hidraw7")
        with self.assertRaises(RuntimeError):
            tiffinlib.Transport("serial:/dev/x")


if __name__ == "__main__":
    unittest.main()
