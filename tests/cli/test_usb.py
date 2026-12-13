# SPDX-License-Identifier: Apache-2.0
"""USB status and firmware migration, including pre-unification boards."""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock

from test_boot1 import uf2

TOOLS = Path(__file__).resolve().parents[2] / "tools"
sys.path.insert(0, str(TOOLS))
import tiffinlib  # noqa: E402
from tiffin_cli.ops import Tiffin  # noqa: E402


class AppUsb(unittest.TestCase):
    def test_app_table(self):
        for active in range(4):
            t = Mock()
            t.request.return_value = f"- usb {active} 3 1\n- room 1024\n".encode()
            info = {}
            self.assertEqual(tiffinlib.device_apps(t, info=info), [])
            self.assertEqual(info, {"usb": {"active": active, "next": 3, "reconnect": True}, "room": 1024})
        for row in (b"- firmware 2026.12.12.4 ledger", b"- usb 9 2 0"):
            t.request.return_value = row
            info = {}
            tiffinlib.device_apps(t, info=info)
            self.assertNotIn("usb", info)
        with self.assertRaisesRegex(RuntimeError, "USB interface"):
            tiffinlib._store_reply(bytes([7, 18, 0, 0, 0]))

    def test_one_image(self):
        newest = {"version": "2026.12.13.2", "build": "default", "file": "fw.uf2", "size": 512, "sha256": "0" * 64}
        retired = dict(newest, build="ledger", file="other.uf2")
        with tempfile.TemporaryDirectory() as tmp:
            index = Path(tmp) / "index.json"
            index.write_text(json.dumps({"format": 1, "releases": [retired, newest]}))
            self.assertEqual(Tiffin(tmp).firmware_releases(str(index))[0], [newest])

    def test_bundle_only_unified_release(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            for build, profile in [("ledger", "release"), ("default", "bench"), ("default", "release")]:
                image = bytearray(uf2(3))
                marker = f"tiffin-firmware 2026.12.13.2 {build} {profile}\0".encode()
                image[32:32 + len(marker)] = marker
                for i, name in enumerate(("loader", "xous", "apps")):
                    (d / f"{name}.uf2").write_bytes(image[i * 512:(i + 1) * 512])
                result = subprocess.run([sys.executable, TOOLS / "firmware-release", tmp, "--out", tmp],
                                        capture_output=True, text=True)
                if (build, profile) != ("default", "release"):
                    self.assertNotEqual(result.returncode, 0)
                    self.assertFalse((d / "index.json").exists())
                else:
                    self.assertEqual(result.returncode, 0, result.stderr)
                    entries = json.loads((d / "index.json").read_text())["releases"]
                    self.assertEqual([r["file"] for r in entries], ["tiffin-dabao-2026.12.13.2.uf2"])
