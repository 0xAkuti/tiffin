# SPDX-License-Identifier: Apache-2.0
"""The TUI against the fake device of the CLI tests (tests/cli/fake_tiffin.py), headless.

    python3 -m unittest discover -s tests/tui     (needs textual and cryptography)
"""
import asyncio
import os
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent.parent / "tools"))
sys.path.insert(0, str(HERE.parent / "cli"))

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402
from textual.widgets import Button, DataTable, Input, RichLog, Static  # noqa: E402

from test_cli import FAKE, NOTES_CLI, make_package  # noqa: E402
from tiffin_cli.tui import screens  # noqa: E402
from tiffin_cli.tui.app import TiffinApp  # noqa: E402

PHRASE = ("legal winner thank year wave sausage worth useful legal winner thank yellow")


class TuiTest(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        os.environ["FAKE_STATE"] = str(self.tmp / "device.json")
        self.dev = Ed25519PrivateKey.from_private_bytes(b"\x01" * 32)
        self.app = TiffinApp(str(self.tmp / "home"), f"board:{FAKE}")

    async def settle(self, pilot):
        for _ in range(50):
            await pilot.pause(0.05)
            if not self.app.device_lock.locked() and not [w for w in self.app.workers if w.is_running]:
                await pilot.pause(0.05)
                return

    async def wait_for(self, pilot, kind):
        for _ in range(100):
            if isinstance(self.app.screen, kind):
                return self.app.screen
            await pilot.pause(0.05)
        self.fail(f"no {kind.__name__} dialog (screen: {self.app.screen})")

    async def click(self, pilot, selector):
        for _ in range(100):
            found = self.app.screen.query(selector)
            if found:
                found.first(Button).press()
                await pilot.pause(0.05)
                return
            await pilot.pause(0.05)
        self.fail(f"no {selector} on {self.app.screen}")

    def rows(self, table_id):
        t = self.app.query_one(table_id, DataTable)
        return [[str(c) for c in t.get_row_at(i)] for i in range(t.row_count)]

    def log_text(self):
        return "\n".join(str(line) for line in self.app.query_one("#log", RichLog).lines)

    async def test_apps_install_and_commands(self):
        pkg = make_package(self.tmp / "notes-1.0.0.tfn", self.dev, app_id="com.example.notes", cli=NOTES_CLI)
        async with self.app.run_test(size=(140, 45)) as pilot:
            await self.settle(pilot)
            self.assertIn("io.github.0xakuti.tiffin.dabao-console", [r[1] for r in self.rows("#apps-table")])
            self.assertIn("keys: not set up", str(self.app.query_one("#status", Static).render()))
            # install from a file: facts, install, confirm, become the owner
            self.app.query_one("#store-source", Input).value = str(pkg)
            await self.click(pilot, "#store-show")
            facts = await self.wait_for(pilot, screens.Facts)
            self.assertIn(("ram", "at most 256 KiB on the device"), facts.facts)
            await self.click(pilot, "#keep")
            await self.wait_for(pilot, screens.Confirm)
            await self.click(pilot, "#yes")          # install it?
            await self.wait_for(pilot, screens.Confirm)
            await self.click(pilot, "#yes")          # make this computer the owner?
            await self.settle(pilot)
            apps = {r[1]: r for r in self.rows("#apps-table")}
            self.assertIn("com.example.notes", apps)
            self.assertEqual(apps["com.example.notes"][3], "kept")
            self.assertIn("tiffin notes", apps["com.example.notes"][5])
            self.assertIn("is running", self.log_text())
            # its commands, as a form
            t = self.app.query_one("#apps-table", DataTable)
            t.move_cursor(row=[r[1] for r in self.rows("#apps-table")].index("com.example.notes"))
            await pilot.press("c")
            cmds = await self.wait_for(pilot, screens.Commands)
            cmds.query_one("#arg-name", Input).value = "groceries"
            cmds.query_one("#arg-text", Input).value = "milk"
            await self.click(pilot, "#run")
            await self.settle(pilot)
            out = "\n".join(str(x) for x in cmds.query_one("#output", RichLog).lines)
            self.assertIn("added groceries", out)
            # a missing argument is caught before anything is sent
            cmds.query_one("#arg-text", Input).value = ""
            await self.click(pilot, "#run")
            await self.settle(pilot)
            self.assertNotIn("added groceries\nadded", out)

    async def test_setup_with_your_words(self):
        async with self.app.run_test(size=(140, 45)) as pilot:
            await self.settle(pilot)
            await self.click(pilot, "#dev-setup")
            await self.wait_for(pilot, screens.Choose)
            await self.click(pilot, "#opt-import")
            ask = await self.wait_for(pilot, screens.Ask)
            ask.query_one(Input).value = PHRASE
            await self.click(pilot, "#ok")
            await self.wait_for(pilot, screens.Confirm)  # owner first
            await self.click(pilot, "#yes")
            await self.settle(pilot)
            self.assertIn("recovery words you brought", str(self.app.query_one("#device-info", Static).render()))
            self.assertNotIn("legal winner", self.log_text())

    async def test_doctor(self):
        async with self.app.run_test(size=(140, 45)) as pilot:
            await self.settle(pilot)
            self.app.query_one("TabbedContent").active = "doctor"
            await self.settle(pilot)
            checks = {r[1]: r for r in self.rows("#doctor-table")}
            self.assertIn("device", checks)
            self.assertIn("run `tiffin setup`", checks["keys"][3])


if __name__ == "__main__":
    unittest.main()
