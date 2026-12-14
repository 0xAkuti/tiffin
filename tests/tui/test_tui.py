# SPDX-License-Identifier: Apache-2.0
"""The TUI against the fake device of the CLI tests (tests/cli/fake_tiffin.py), headless.

    python3 -m unittest discover -s tests/tui     (needs textual and cryptography)
"""
import json
import os
import socket
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent.parent / "tools"))
sys.path.insert(0, str(HERE.parent / "cli"))

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402
from textual.widgets import Button, DataTable, Input, ListView, Static  # noqa: E402

from sim_fido import SIM, SimDevice  # noqa: E402
from test_cli import FAKE, FIDO_HID, NOTES_CLI, make_package  # noqa: E402
from tiffin_cli.ops import Tiffin  # noqa: E402
from tiffin_cli.tui import screens  # noqa: E402
from tiffin_cli.tui.app import TiffinApp  # noqa: E402
from tiffin_cli.tui.appview import AppScreen  # noqa: E402
from tiffin_cli.ui import Quiet  # noqa: E402

PHRASE = "legal winner thank year wave sausage worth useful legal winner thank yellow"
SCREEN = {"list": "list", "key": "name",
          "columns": [{"field": "name", "label": "Name"}, {"field": "size", "label": "Size"}],
          "add": "add", "actions": [{"command": "remove", "arg": "name", "label": "Remove",
                                     "confirm": "Remove {name}?"}]}


ETH_CLI = {
    "name": "eth", "about": "the Ethereum accounts of your recovery phrase",
    "errors": {"1": "the Ethereum app refused the request"},
    "commands": [
        {"name": "accounts", "label": "Accounts", "help": "the addresses of your accounts",
         "args": [{"name": "path", "type": "choice", "option": True, "default": "ledger", "choices": {"ledger": 1, "standard": 2}, "label": "Path"},
                  {"name": "first", "type": "int", "option": True, "default": 0, "min": 0, "max": 2147483638},
                  {"name": "count", "type": "int", "option": True, "default": 5, "min": 1, "max": 10}],
         "request": [{"u8": 1}, {"u8": "path"}, {"u32": "first"}, {"u8": "count"}],
         "reply": {"each": [{"u32": "number"}, {"str8": "path"}, {"str8": "address"}], "show": "{number:>3}  {address}  {path}"}}]}
ETH_SCREEN = {"list": "accounts", "key": "address",
              "columns": [{"field": "number", "label": "#"}, {"field": "address", "label": "Address"}, {"field": "path", "label": "Path"}]}


class TuiTest(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        os.environ["FAKE_STATE"] = str(self.tmp / "device.json")
        self.dev = Ed25519PrivateKey.from_private_bytes(b"\x01" * 32)
        self.app = TiffinApp(str(self.tmp / "home"), f"board:{FAKE}")

    def notes(self):
        return make_package(self.tmp / "notes-1.0.0.tfn", self.dev, app_id="com.example.notes", cli=NOTES_CLI,
                            title="Notes", screen=SCREEN)

    async def settle(self, pilot):
        """Waits until the device calls are done (each fake device call is a new Python process)."""
        for _ in range(600):
            await pilot.pause(0.05)
            first = self.app.snap is not None or self.app.missing  # the first look at the device is done
            if first and not self.app.device_lock.locked() and all(w.is_finished for w in self.app.workers):
                await pilot.pause(0.05)
                return
        self.fail("the device calls didn't finish in 30 s")

    async def wait_for(self, pilot, kind):
        for _ in range(100):
            if isinstance(self.app.screen, kind):
                return self.app.screen
            await pilot.pause(0.05)
        self.fail(f"no {kind.__name__} (screen: {self.app.screen})")

    async def click(self, pilot, selector):
        for _ in range(100):
            found = self.app.screen.query(selector)
            if found:
                found.first(Button).press()
                await pilot.pause(0.05)
                return
            await pilot.pause(0.05)
        self.fail(f"no {selector} on {self.app.screen}")

    def cards(self):
        return [str(c.title_text).split("  ")[0] for c in self.app.main.query_one("#app-list", ListView).children]

    def text(self, screen, selector):
        return str(screen.query_one(selector, Static).render())

    async def open_card(self, pilot, title):
        lv = self.app.main.query_one("#app-list", ListView)
        lv.index = self.cards().index(title)
        lv.action_select_cursor()
        return await self.wait_for(pilot, AppScreen)

    async def test_install_from_file_and_use_its_screen(self):
        pkg = self.notes()
        async with self.app.run_test(size=(120, 45)) as pilot:
            await self.settle(pilot)
            self.assertEqual(self.cards(), [])  # the firmware's own apps are not shown
            self.assertIn("Connected", self.text(self.app.main, "#top"))
            await self.click(pilot, "#from-file")
            pick = await self.wait_for(pilot, screens.PickFile)
            pick.query_one("#path", Input).value = str(pkg)
            await self.click(pilot, "#ok")
            preview = await self.wait_for(pilot, screens.Preview)
            self.assertIn(("Memory", "up to 256 KiB besides its code and data"), preview.facts)
            await self.click(pilot, "#keep")
            await self.wait_for(pilot, screens.Confirm)  # pair this computer first
            await self.click(pilot, "#yes")
            await self.settle(pilot)
            self.assertEqual(self.cards(), ["Notes"])
            # its screen: add a row, then remove it
            view = await self.open_card(pilot, "Notes")
            await self.settle(pilot)
            self.assertTrue(view.query_one("#empty").display)
            await self.click(pilot, "#add")
            form = await self.wait_for(pilot, screens.Form)
            form.query_one("#arg-name", Input).value = "groceries"
            form.query_one("#arg-text", Input).value = "milk"
            await self.click(pilot, "#ok")
            await self.settle(pilot)
            t = view.query_one("#rows", DataTable)
            self.assertEqual([str(c) for c in t.get_row_at(0)], ["groceries", "4"])
            await self.click(pilot, "#act-0")
            confirm = await self.wait_for(pilot, screens.Confirm)
            self.assertEqual(confirm.question, "Remove groceries?")
            await self.click(pilot, "#yes")
            await self.settle(pilot)
            self.assertEqual(view.rows, [])

    async def test_remove_with_its_data_names_and_usage(self):
        pkg = self.notes()
        Tiffin(str(self.tmp / "home"), ui=Quiet(yes=True), transport=f"board:{FAKE}").install(str(pkg))
        st = json.loads((self.tmp / "device.json").read_text())
        ident = next(x["identity"] for x in st["store"] if x)
        st["app_data"] = {ident: 2}
        (self.tmp / "device.json").write_text(json.dumps(st))
        async with self.app.run_test(size=(120, 45)) as pilot:
            await self.settle(pilot)
            t = self.app.main.query_one("#computers", DataTable)
            self.assertEqual(str(t.get_row_at(0)[2]), "this computer")
            self.assertEqual(str(t.get_row_at(0)[0]), socket.gethostname().split(".")[0])
            self.assertIn("Tiffin 2026.12.03 (wallet build)", self.text(self.app.main, "#firmware"))
            self.assertFalse(self.app.main.query_one("#straight").value)  # the fake waits in boot1
            await self.click(pilot, "#usage-go")
            await self.settle(pilot)
            self.assertIn("Memory", self.text(self.app.main, "#usage"))
            self.assertIn("Notes", self.text(self.app.main, "#usage"))
            view = await self.open_card(pilot, "Notes")
            await self.settle(pilot)
            await self.click(pilot, "#remove")
            await self.wait_for(pilot, screens.Choose)
            await self.click(pilot, "#opt-remove")
            confirm = await self.wait_for(pilot, screens.Confirm)
            self.assertEqual(confirm.question, "Remove Notes and delete its data?")
            await self.click(pilot, "#yes")
            await self.settle(pilot)
            self.assertEqual(self.cards(), [])
            st = json.loads((self.tmp / "device.json").read_text())
            self.assertEqual(st["app_data"], {})

    async def test_set_up_with_your_phrase(self):
        async with self.app.run_test(size=(120, 45)) as pilot:
            await self.settle(pilot)
            self.assertTrue(self.app.main.query_one("#banner").display)
            await self.click(pilot, "#banner-go")
            await self.wait_for(pilot, screens.Choose)
            await self.click(pilot, "#opt-import")
            ask = await self.wait_for(pilot, screens.Ask)
            ask.query_one(Input).value = PHRASE
            await self.click(pilot, "#ok")
            await self.wait_for(pilot, screens.Confirm)  # pair first
            await self.click(pilot, "#yes")
            await self.settle(pilot)
            self.assertIn("with a recovery phrase", self.text(self.app.main, "#keys"))
            self.assertFalse(self.app.main.query_one("#banner").display)
            self.assertIn("this computer", [str(c) for c in self.app.main.query_one("#computers", DataTable)
                                            .get_row_at(0)])
            self.app.main.query_one("TabbedContent").active = "device"
            self.assertFalse(self.app.main.query_one("#setup").display)
            for firmware, words, said in (("2026.12.10", PHRASE, "Update the firmware"),
                                          ("2026.12.10.1", PHRASE, "matches this Dabao"),
                                          ("2026.12.10.1", "abandon " * 11 + "about", "isn't this Dabao's")):
                st = json.loads((self.tmp / "device.json").read_text())
                st["firmware"] = firmware
                (self.tmp / "device.json").write_text(json.dumps(st))
                await self.click(pilot, "#verify")
                ask = await self.wait_for(pilot, screens.Ask)
                ask.query_one(Input).value = words
                await self.click(pilot, "#ok")
                await self.settle(pilot)
                self.assertIn(said, [n.message for n in self.app._notifications][-1])

    async def test_usb_devices_and_their_apps(self):
        Tiffin(str(self.tmp / "other"), Quiet(yes=True), f"board:{FAKE}").snapshot()  # the fake device's first state
        st = json.loads((self.tmp / "device.json").read_text())
        card = {"interface": 1, "what": "smart-card", "identity": "cd" * 8, "index": 0, "aid": "A000000308"}
        st["usb"] = {"reconnect": True, "interfaces": [card, dict(card, interface=1, identity="ce" * 8)],
                     "off": [{"identity": "12" * 8, "index": 0, "why": "no-room"}]}
        app = {"version": 1, "perms": 0, "dev": "00" * 8, "runtime": True}
        st["apps"] += [dict(app, pid=20 + n, app_id=f"com.example.{name}", identity=ident * 32)
                       for n, (name, ident) in enumerate([("piv", "cd"), ("openpgp", "ce"), ("media", "12")])]
        (self.tmp / "device.json").write_text(json.dumps(st))
        async with self.app.run_test(size=(120, 45)) as pilot:
            await self.settle(pilot)
            t = self.app.main.query_one("#usb-devices", DataTable)
            self.assertEqual([[str(c) for c in t.get_row_at(i)] for i in range(t.row_count)],
                             [["Tiffin", "Built in"], ["Smart card", "Piv, Openpgp"]])
            state = self.text(self.app.main, "#usb-state")
            self.assertIn("Media: not connected, no room left.", state)
            self.assertIn("Unplug your Dabao", state)

    async def test_check_everything(self):
        async with self.app.run_test(size=(120, 45)) as pilot:
            await self.settle(pilot)
            self.app.main.query_one("TabbedContent").active = "device"
            await self.click(pilot, "#doctor")
            await self.settle(pilot)
            checks = self.text(self.app.main, "#checks")
            self.assertIn("Dabao: connected", checks)
            self.assertIn("Keys: Not set up", checks)

    async def test_another_computer_learns_the_apps(self):
        other = Tiffin(str(self.tmp / "other"), Quiet(yes=True), f"board:{FAKE}")
        other.install(str(self.notes()))
        async with self.app.run_test(size=(120, 45)) as pilot:
            await self.settle(pilot)
            self.assertEqual(self.cards(), ["Notes"])
            view = await self.open_card(pilot, "Notes")
            await self.settle(pilot)
            self.assertEqual(view.rows, [])
            self.assertTrue(self.app.main.query_one("#pair").display)  # not paired here

    async def answer(self, pilot, text):
        ask = await self.wait_for(pilot, screens.Ask)
        ask.query_one(Input).value = text
        await self.click(pilot, "#ok")
        for _ in range(100):  # the next question is a new dialog
            if self.app.screen is not ask:
                return
            await pilot.pause(0.05)

    @unittest.skipUnless(SIM, "set TIFFIN_FIDO_SIM to the FIDO simulator (and have fido2)")
    async def test_passkeys_on_the_security_key_screen(self):
        key = make_package(self.tmp / "key.tfn", self.dev, app_id="com.example.key", perms=3, usb=[(1, 1, FIDO_HID)],
                           title="Security key", adapter="browser")
        Tiffin(str(self.tmp / "other"), Quiet(yes=True), f"board:{FAKE}").install(str(key))
        sim = SimDevice()
        self.addCleanup(sim.close)
        sim.add_passkey("a.example", "ada")
        sim.add_passkey("b.example", "bob")
        self.app.tf.fido_device = lambda: sim
        async with self.app.run_test(size=(120, 45)) as pilot:
            await self.settle(pilot)
            view = await self.open_card(pilot, "Security key")
            await self.settle(pilot)
            self.assertIn("No PIN yet", self.text(view, "#pk-status"))
            self.assertFalse(view.query_one("#pk-show").display)
            await self.click(pilot, "#pk-pin")
            await self.answer(pilot, "1234")
            await self.answer(pilot, "1234")
            await self.settle(pilot)
            self.assertIn("PIN set (8 tries left)", self.text(view, "#pk-status"))
            self.assertEqual(str(view.query_one("#pk-pin", Button).label), "Change PIN")
            await self.click(pilot, "#pk-show")
            await self.answer(pilot, "1234")
            await self.settle(pilot)
            t = view.query_one("#pk-rows", DataTable)
            self.assertEqual([str(t.get_row_at(i)[0]) for i in range(t.row_count)], ["a.example", "b.example"])
            t.move_cursor(row=1)
            await self.click(pilot, "#pk-remove")
            confirm = await self.wait_for(pilot, screens.Confirm)
            self.assertIn("bob at b.example", confirm.question)
            await self.click(pilot, "#yes")
            await self.settle(pilot)
            self.assertEqual([str(t.get_row_at(i)[0]) for i in range(t.row_count)], ["a.example"])

    async def test_ethereum_accounts_on_either_path(self):
        pkg = make_package(self.tmp / "eth-2.2.0.tfn", self.dev, app_id="io.github.0xakuti.tiffin.eth", version="2.2.0",
                           cli=ETH_CLI, title="Ethereum", screen=ETH_SCREEN)
        Tiffin(str(self.tmp / "home"), ui=Quiet(yes=True), transport=f"board:{FAKE}").install(str(pkg))
        async with self.app.run_test(size=(140, 45)) as pilot:
            await self.settle(pilot)
            view = await self.open_card(pilot, "Ethereum")
            await self.settle(pilot)
            paths = lambda: [str(view.query_one("#rows", DataTable).get_row_at(i)[2]) for i in range(len(view.rows))]
            self.assertEqual(paths()[:2], ["m/44'/60'/0'/0/0", "m/44'/60'/1'/0/0"])
            view.query_one("#choice-path").value = "standard"
            await pilot.pause(0.2)
            await self.settle(pilot)
            self.assertEqual(paths()[:2], ["m/44'/60'/0'/0/0", "m/44'/60'/0'/0/1"])

    async def test_nostr_key_and_signer(self):
        from tiffin_cli import nostr
        started = []
        orig = nostr.Signer.start
        nostr.Signer.start = lambda s: started.append(s)  # no relays in tests
        self.addCleanup(setattr, nostr.Signer, "start", orig)
        pkg = make_package(self.tmp / "nostr-1.0.0.tfn", self.dev, app_id=nostr.APP_ID, title="Nostr")
        Tiffin(str(self.tmp / "home"), ui=Quiet(yes=True), transport=f"board:{FAKE}").install(str(pkg))
        async with self.app.run_test(size=(140, 45)) as pilot:
            await self.settle(pilot)
            view = await self.open_card(pilot, "Nostr")
            await self.settle(pilot)
            self.assertIn("npub1", self.text(view, "#ns-key"))
            await self.click(pilot, "#ns-start")
            self.assertEqual(len(started), 1)
            self.assertIn("bunker://", self.text(view, "#ns-uri"))
            self.assertTrue((self.tmp / "home" / nostr.SIGNER_FILE).exists())
            # it keeps running on other screens, and shows again
            view.action_back()
            await self.settle(pilot)
            view = await self.open_card(pilot, "Nostr")
            await self.settle(pilot)
            self.assertTrue(view.query_one("#ns-stop").display)
            await self.click(pilot, "#ns-stop")
            self.assertIsNone(self.app.nostr_signer)


if __name__ == "__main__":
    unittest.main()
