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


def make_package(path, dev, app_id="com.example.hello", version="1.0.0", perms=3, code=b"code", tamper=None):
    """A format 2 package like `cargo tiffin build` writes (the image is not a real program)."""
    major, minor, patch = map(int, version.split("."))
    app_version = major * 1_000_000 + minor * 1000 + patch
    image = b"TFNI" + struct.pack("<II", 0x10000, 0) + code
    code_hash = hashlib.sha512(b"tiffin.code.v1\0" + image[4:]).digest()
    aid = app_id.encode()
    head = struct.pack("<4I", 1, app_version, perms, len(aid))
    msg = b"tiffin.app.v1\0" + head + aid + raw(dev) + code_hash
    man = head + aid.ljust(64, b"\0") + raw(dev) + code_hash + dev.sign(msg)
    meta = json.dumps({"format": 2, "name": app_id.split(".")[-1], "app_id": app_id, "version": version,
                       "app_version": app_version, "description": "a test app",
                       "host_tool": {"name": "hello-cli", "install": "pipx install hello-cli"}}).encode()
    elf = b"\x7fELF fake"
    sig = dev.sign(b"tiffin.package.v2\0" + b"".join(hashlib.sha512(x).digest() for x in (meta, man, image, elf)))
    if tamper == "meta":
        meta = meta.replace(b"a test app", b"a nice app")
    if tamper == "image":
        image = image[:-1] + b"X"
    with zipfile.ZipFile(path, "w") as z:
        for n, d in (("tiffin-package.json", meta), ("manifest.bin", man), ("app.img", image), ("app.elf", elf),
                     ("package.sig", sig)):
            z.writestr(n, d)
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

    def tiffin(self, *args, ok=True):
        p = subprocess.run([sys.executable, str(TIFFIN), *args], capture_output=True, text=True, env=self.env)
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
        good = make_package(self.tmp / "hello-1.0.0.tiffin", self.dev)
        out = self.tiffin("info", str(good))
        self.assertIn("com.example.hello 1.0.0", out)
        self.assertIn("checks       ok", out)
        self.assertIn("hello-cli", out)
        for t in ("meta", "image"):
            bad = make_package(self.tmp / f"bad-{t}.tiffin", self.dev, tamper=t)
            self.assertIn("do not install", self.tiffin("info", str(bad), ok=False))

    def test_tampered_package_is_not_installed(self):
        bad = make_package(self.tmp / "bad.tiffin", self.dev, tamper="meta")
        self.assertIn("package signature is invalid", self.tiffin("install", str(bad), "--yes", ok=False))
        self.assertEqual(len(self.device()["apps"]) if (self.tmp / "device.json").exists() else 1, 1)

    # --- install, update, remove ---

    def test_install_sets_up_owner_and_keeps_the_app(self):
        pkg = make_package(self.tmp / "hello-1.0.0.tiffin", self.dev)
        out = self.tiffin("install", str(pkg), "--yes")
        self.assertIn("has no owner yet", out)
        self.assertIn("starts at every boot", out)
        self.assertTrue((self.home / "owner.key").exists())
        st = self.device()
        self.assertEqual([s["app_id"] for s in st["store"] if s], ["com.example.hello"])
        self.assertIn("com.example.hello", [a["app_id"] for a in st["apps"]])
        self.assertIn("kept", self.tiffin("list"))
        self.assertEqual(self.tiffin("send", "com.example.hello", "01").strip(), b"\x00hello".hex())

    def test_ram_install_needs_no_owner(self):
        pkg = make_package(self.tmp / "hello-1.0.0.tiffin", self.dev)
        self.assertIn("until the next reboot", self.tiffin("install", str(pkg), "--ram", "--yes"))
        self.assertFalse((self.home / "owner.key").exists())
        self.assertEqual(self.device()["store"], [None, None, None])

    def test_update_replaces_and_downgrade_is_refused(self):
        v1 = make_package(self.tmp / "hello-1.0.0.tiffin", self.dev, code=b"v1")
        v2 = make_package(self.tmp / "hello-1.1.0.tiffin", self.dev, version="1.1.0", code=b"v2")
        self.tiffin("install", str(v1), "--yes")
        self.tiffin("install", str(v2), "--yes")
        st = self.device()
        self.assertEqual([s["version"] for s in st["store"] if s], [1_001_000])
        self.assertEqual([a["version"] for a in st["apps"] if a["app_id"] == "com.example.hello"], [1_001_000])
        self.assertIn("has a newer version", self.tiffin("install", str(v1), "--yes", ok=False))

    def test_other_developer_for_the_same_app_is_refused(self):
        self.tiffin("install", str(make_package(self.tmp / "a.tiffin", self.dev)), "--yes")
        evil = Ed25519PrivateKey.from_private_bytes(b"\x02" * 32)
        pkg = make_package(self.tmp / "b.tiffin", evil, version="2.0.0")
        out = self.tiffin("install", str(pkg), "--yes", ok=False)
        self.assertIn("installed com.example.hello from developer", out)
        self.assertEqual([s["version"] for s in self.device()["store"] if s], [1_000_000])

    def test_system_permissions_are_refused(self):
        pkg = make_package(self.tmp / "sys.tiffin", self.dev, perms=0x103)
        self.assertIn("system permissions", self.tiffin("install", str(pkg), "--yes", ok=False))

    def test_remove(self):
        self.tiffin("install", str(make_package(self.tmp / "a.tiffin", self.dev)), "--yes")
        self.assertIn("removed", self.tiffin("remove", "com.example.hello", "--yes"))
        st = self.device()
        self.assertEqual(st["store"], [None, None, None])
        self.assertNotIn("com.example.hello", [a["app_id"] for a in st["apps"]])
        self.assertIn("not on the device", self.tiffin("remove", "com.example.hello", "--yes", ok=False))
        self.assertIn("part of the firmware", self.tiffin("remove", "io.github.0xakuti.tiffin.dabao-console", "--yes", ok=False))

    def test_other_owner_is_refused(self):
        self.tiffin("install", str(make_package(self.tmp / "a.tiffin", self.dev)), "--yes")
        (self.home / "owner.key").unlink()
        (self.home / "owner.key").write_bytes(b"\x05" * 32)
        pkg = make_package(self.tmp / "b.tiffin", self.dev, app_id="com.example.other")
        self.assertIn("belongs to owner", self.tiffin("install", str(pkg), "--yes", ok=False))

    def test_store_full(self):
        for i in range(3):
            self.tiffin("install", str(make_package(self.tmp / f"a{i}.tiffin", self.dev, app_id=f"com.example.a{i}")), "--yes")
        pkg = make_package(self.tmp / "a3.tiffin", self.dev, app_id="com.example.a3")
        self.assertIn("the store is full", self.tiffin("install", str(pkg), "--yes", ok=False))

    # --- sources ---

    def test_github_release_and_update(self):
        v1 = make_package(self.tmp / "hello-1.0.0.tiffin", self.dev, code=b"v1")
        self.release("someone", "hello", "v1.0.0", [v1])
        self.assertIn("release v1.0.0", self.tiffin("install", "github:someone/hello", "--yes"))
        self.assertIn("not newer", self.tiffin("update", "--yes"))
        v2 = make_package(self.tmp / "hello-1.1.0.tiffin", self.dev, version="1.1.0", code=b"v2")
        self.release("someone", "hello", "v1.1.0", [v2])
        self.assertIn("1.1.0 is running", self.tiffin("update", "--yes"))
        self.assertEqual([s["version"] for s in self.device()["store"] if s], [1_001_000])
        # an older release, even only until the next reboot: refused (same keys as the newer one)
        self.assertIn("newer version", self.tiffin("install", "github:someone/hello@v1.0.0", "--ram", "--yes", ok=False))

    def test_github_release_with_several_apps(self):
        a = make_package(self.tmp / "tiffin-age-1.0.0.tiffin", self.dev, app_id="io.github.0xakuti.tiffin.age")
        b = make_package(self.tmp / "tiffin-agent-1.0.0.tiffin", self.dev, app_id="io.github.0xakuti.tiffin.agent")
        self.release("o", "apps", "v1", [a, b])
        self.assertIn("several apps", self.tiffin("info", "github:o/apps", ok=False))
        out = self.tiffin("info", "github:o/apps#tiffin-age")
        self.assertIn("io.github.0xakuti.tiffin.age 1.0.0", out)
        self.assertNotIn("io.github.0xakuti.tiffin.agent", out)

    def test_index_search_install_and_pin(self):
        dev = raw(self.dev).hex()
        pkg = make_package(self.tmp / "tiffin-totp-1.0.0.tiffin", self.dev, app_id="io.github.0xakuti.tiffin.totp")
        self.release("o", "apps", "v1", [pkg])
        self.index([{"name": "totp", "app_id": "io.github.0xakuti.tiffin.totp", "developer": dev, "description": "one-time codes",
                     "source": "github:o/apps", "package": "tiffin-totp"}])
        self.assertIn("io.github.0xakuti.tiffin.totp", self.tiffin("search", "one-time"))
        self.assertIn("as the index says", self.tiffin("install", "totp", "--yes"))
        # the index vouches for another developer than the release has: refused
        self.index([{"name": "totp", "app_id": "io.github.0xakuti.tiffin.totp", "developer": "ab" * 32, "source": "github:o/apps",
                     "package": "tiffin-totp"}])
        self.assertIn("Someone may be impersonating", self.tiffin("install", "totp", "--yes", ok=False))

    def test_plain_http_is_refused(self):
        self.assertIn("only https", self.tiffin("info", "http://example.com/x.tiffin", ok=False))


class Discovery(unittest.TestCase):
    def test_finds_the_frames_interface_in_sysfs(self):
        root = Path(tempfile.mkdtemp())
        for name, desc in (("hidraw0", "06d0f10901"), ("hidraw3", "0642ff0901a101"), ("hidraw4", "")):
            d = root / name / "device"
            d.mkdir(parents=True)
            (d / "report_descriptor").write_bytes(bytes.fromhex(desc))
        self.assertEqual(tiffinlib.find_devices(str(root)), ["hid:/dev/hidraw3"])

    def test_explicit_transport(self):
        t = tiffinlib.Transport("hid:/dev/hidraw7")
        self.assertEqual(t.resolve(), "hid:/dev/hidraw7")
        with self.assertRaises(RuntimeError):
            tiffinlib.Transport("serial:/dev/x")


if __name__ == "__main__":
    unittest.main()
