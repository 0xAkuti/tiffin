# SPDX-License-Identifier: Apache-2.0
"""tiffin tui: Tiffin as an app in the terminal (https://tiffin.akuti.xyz/docs/reference/cli/).

Three tabs: your apps (each opens its own screen, `appview.py`), getting apps, and your Dabao
(keys, paired computers, backups). Everything goes through the CLI's core (`ops.py`); device
calls run one at a time in a worker thread, and the core's questions become dialogs
(`bridge.py`). The view refreshes by itself while nothing else happens.
"""
import functools
import os
import threading
import time

from rich.text import Text
from textual import on, work
from textual.app import App, ComposeResult
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import Screen
from textual.widgets import (Button, Collapsible, DataTable, Footer, Input, ListItem, ListView, Static, Switch,
                             TabbedContent, TabPane)

from .. import __version__
from ..errors import Cancelled, TiffinError
from ..ops import BENCH_TEXT, RECONNECT, Tiffin
from . import screens
from .appview import AppScreen
from .bridge import TuiUI

CSS = """
#top { height: 1; padding: 0 1; background: $boost; }
Button { padding: 0 2; }
.option { padding: 0 2; }
TabbedContent { height: 1fr; }
TabPane { padding: 0 1; }
ListView { height: 1fr; background: $surface; }
ListItem { padding: 0 1; height: auto; }
ListItem .t { text-style: bold; }
ListItem .s { color: $text-muted; }
.bar { height: auto; padding: 1 0 0 0; }
.bar Button { margin-right: 2; }
.bar Input { width: 1fr; }
.hint { color: $text-muted; }
.empty { color: $text-muted; padding: 2 2; }
.banner { height: auto; padding: 0 1; margin-bottom: 1; background: $warning 20%; }
.banner Static { width: 1fr; padding: 1 0; }
.banner Button { margin: 1 0 0 1; }
.section { text-style: bold; padding: 1 0 0 0; }
.card { height: auto; padding: 1 2; border: round $primary-darken-2; margin-bottom: 1; }
#computers { height: auto; max-height: 8; }
#checks { height: auto; }
#app-page { padding: 0 1; }
#app-top { height: auto; padding-bottom: 1; }
#app-top Static { padding: 0 2; }
#app-about { color: $text-muted; padding-bottom: 1; }
#rows { height: auto; max-height: 1fr; }
#output { height: 1fr; border: round $primary-darken-2; }
.wrap { layout: horizontal; }
Collapsible { margin-top: 1; }
Dialog, Touch { align: center middle; }
.dialog { width: 72; height: auto; max-height: 90%; padding: 1 2; border: round $primary; background: $surface; }
.dialog.wide { width: 100; max-height: 40; }
.dialog.danger { border: round $error; }
.dialog.touch { width: 56; border: round $accent; }
.dialog Select, .dialog Input { width: 100%; max-width: 100%; }
.dialog LoadingIndicator { height: 3; }
.big { text-style: bold; content-align: center middle; width: 100%; padding-bottom: 1; }
.question { text-style: bold; padding-bottom: 1; }
.explain { color: $text-muted; padding-bottom: 1; }
.buttons { height: auto; padding-top: 1; }
.buttons Button { margin-right: 3; }
.option { width: 100%; margin-bottom: 1; }
.facts { height: auto; max-height: 24; }
#tree { height: 16; }
#grid { grid-size: 3; grid-gutter: 0 2; height: auto; padding: 1 0; }
.word { text-style: bold; }
"""

KEYS_LINE = {0: "Not set up. Apps need it for their keys.",
             2: "Set up with a recovery phrase.", 3: "Set up with a recovery phrase.",
             4: "Set up without a recovery phrase."}


class Card(ListItem):
    """An app, or a search result: a name, and a line under it."""

    def __init__(self, kind, rec, title, sub):
        super().__init__()
        self.kind, self.rec, self.title_text, self.sub = kind, rec, title, sub

    def compose(self) -> ComposeResult:
        yield Static(self.title_text, classes="t", markup=True)
        if self.sub:
            yield Static(self.sub, classes="s", markup=False)


def app_card(kind, a):
    version = f"  [dim]{a.get('shown_version', '')}[/dim]"
    if kind == "running":
        notes = []
        if a["place"] == "ram":
            notes.append("until the Dabao restarts")
        if a.get("touch_left"):
            left = a["touch_left"]
            notes.append(f"unlocked for {(left + 59) // 60} min, no touch needed (l locks)" if left > 60
                         else f"unlocked for {left} s (l locks)")
        if a["host"] == "not set up":
            notes.append("open to set it up on this computer")
        elif "missing" in a["host"]:
            notes.append(a["host"].split(" (", 1)[1].rstrip(")"))
        sub = " · ".join([a.get("about") or a.get("use") or ""] + notes).strip(" ·")
    elif kind == "stopped":
        sub = a["status"]
    else:
        sub = "Not running"
    return Card(kind, a, a["title"] + version, sub)


class Main(Screen):
    BINDINGS = [("r", "refresh", "Refresh"), ("l", "lock", "Lock"), ("q", "quit", "Quit")]

    def compose(self) -> ComposeResult:
        yield Static("", id="top")
        with TabbedContent(initial="apps"):
            with TabPane("Apps", id="apps"):
                with Horizontal(classes="banner", id="banner"):
                    yield Static("", id="banner-text")
                    yield Button(compact=True, label="Set up", id="banner-go", variant="warning")
                yield ListView(id="app-list")
                yield Static("No apps yet. Find some under Get apps.", id="apps-empty", classes="empty")
                with Horizontal(classes="bar"):
                    yield Button(compact=True, label="Get apps", id="go-store", variant="primary")
                    yield Button(compact=True, label="Install from file…", id="from-file")
            with TabPane("Get apps", id="store"):
                with Horizontal(classes="bar"):
                    yield Input(placeholder="Search apps", id="search")
                    yield Button(compact=True, label="Search", id="search-go")
                yield ListView(id="hits")
                yield Static("", id="hits-empty", classes="empty")
                with Horizontal(classes="bar"):
                    yield Button(compact=True, label="Install from file…", id="from-file-2")
                with Collapsible(title="App sources", collapsed=True):
                    yield Static("", id="sources", classes="hint")
                    with Horizontal(classes="bar"):
                        yield Input(placeholder="https://…/index.json", id="source-url")
                        yield Button(compact=True, label="Add", id="source-add")
                        yield Button(compact=True, label="Remove", id="source-remove")
            with TabPane("Your Dabao", id="device"):
                with VerticalScroll():
                    yield Static("Setup", classes="section")
                    yield Static("", id="keys", classes="hint")
                    with Horizontal(classes="bar"):
                        yield Button(compact=True, label="Set up", id="setup", variant="primary")
                        yield Button(compact=True, label="Check phrase…", id="verify")
                    yield Static("Computers", classes="section")
                    yield Static("", id="pair-state", classes="hint")
                    yield DataTable(id="computers", cursor_type="row", show_header=False)
                    with Horizontal(classes="bar"):
                        yield Button(compact=True, label="Pair", id="pair", variant="primary")
                        yield Button(compact=True, label="Rename…", id="rename")
                        yield Button(compact=True, label="Unpair", id="unpair")
                    yield Static("USB devices", classes="usb-part section")
                    yield Static("", id="usb-state", classes="usb-part hint")
                    yield DataTable(id="usb-devices", classes="usb-part", cursor_type="none", show_header=False)
                    yield Static("Memory and storage", classes="section")
                    yield Static("What the firmware and each app take.", id="usage", classes="hint")
                    with Horizontal(classes="bar"):
                        yield Button(compact=True, label="Show", id="usage-go")
                        yield Button(compact=True, label="Delete removed apps' data", id="orphans", variant="error")
                    yield Static("Firmware", classes="section")
                    yield Static("", id="firmware", classes="hint")
                    with Horizontal(classes="bar"):
                        yield Button(compact=True, label="Update firmware…", id="fw-update")
                        yield Static("Start Tiffin straight away ", classes="hint")
                        yield Switch(value=True, id="straight", animate=False)
                    yield Static("Backup", classes="section")
                    yield Static("Passkeys, PIN and authenticator accounts.", classes="hint")
                    with Horizontal(classes="bar"):
                        yield Button(compact=True, label="Back up…", id="backup")
                        yield Button(compact=True, label="Restore…", id="restore")
                    yield Static("Problems?", classes="section")
                    with Horizontal(classes="bar"):
                        yield Button(compact=True, label="Check everything", id="doctor")
                    yield Static("", id="checks")
                    yield Static("Erase", classes="section")
                    yield Static("Removes all keys and app data. Apps and paired computers stay.", classes="hint")
                    with Horizontal(classes="bar"):
                        yield Button(compact=True, label="Erase…", id="erase", variant="error")
        yield Footer()

    def computers_table(self):
        """The paired computers' table, with its columns: the first look at the device can fill
        it before on_mount ran."""
        t = self.query_one("#computers", DataTable)
        if not t.columns:
            t.add_columns("Computer", "Key", "")
        return t

    def usb_table(self):
        t = self.query_one("#usb-devices", DataTable)
        if not t.columns:
            t.add_columns("Device", "App")
        return t

    def on_mount(self):
        self.computers_table()
        self.query_one("#orphans").display = False
        self.query_one("#banner").display = False
        self.query_one("#apps-empty").display = False
        self.show_sources()
        self.show(self.app.snap)  # the first look at the device can finish before this screen is up

    def action_refresh(self):
        self.app.action_refresh()

    def action_lock(self):
        app = self.app
        app.op("Locking", app.tf.lock, then=lambda n: app.notify(
            f"Locked: {n} app{'s' if n != 1 else ''} need a touch again" if n else "Nothing was unlocked"))

    async def action_quit(self):
        await self.app.action_quit()

    # --- what the Dabao has ---

    def show(self, s):
        app = self.app
        top = Text()
        top.append("Tiffin  ", "bold")
        if s is not None:
            top.append("● Connected", "green")
            if s.origin == 0:
                top.append("  · not set up", "yellow")
        elif app.missing:
            top.append(f"○ {app.missing}", "yellow")
        else:
            top.append("○ Looking for your Dabao…", "dim")
        if app.busy:
            top.append(f"   ⟳ {app.busy}…", "cyan")
        self.query_one("#top", Static).update(top)
        if s is None:
            return
        # apps
        lv = self.query_one("#app-list", ListView)
        cards = ([app_card("running", a) for a in s.apps if a["place"] != "firmware"]
                 + [app_card("stopped", x) for x in s.stopped] + [app_card("idle", x) for x in s.stored_idle])
        key = [(c.kind, c.title_text, c.sub) for c in cards]
        if key != getattr(self, "_shown", None):  # rebuilding the list would lose the selection
            self._shown = key
            at = lv.index
            lv.clear()
            lv.extend(cards)
            if cards:
                lv.index = min(at or 0, len(cards) - 1)
        self.query_one("#apps-empty").display = not cards
        lv.display = bool(cards)
        banner = self.query_one("#banner")
        banner.display = s.origin == 0
        self.query_one("#banner-text", Static).update("Your Dabao isn't set up yet. Set it up to use apps "
                                                      "that keep keys or data.")
        # the Dabao
        self.query_one("#keys", Static).update(KEYS_LINE.get(s.origin, s.keys_text))
        self.query_one("#setup").display = s.origin == 0
        self.query_one("#verify").display = s.origin != 0
        self.query_one("#erase").display = s.origin != 0
        self.query_one("#pair-state", Static).update(
            "This computer is paired: it can install and remove apps." if s.paired else
            "This computer isn't paired. Pair it to install and remove apps.")
        self.query_one("#pair").display = not s.paired
        t = self.computers_table()
        t.clear()
        for k in s.computers:
            name = s.computer_names.get(k) or ("This computer" if k == s.this_computer else "Unnamed computer")
            t.add_row(name, k[:16], "this computer" if k == s.this_computer else "", key=k)
        t.display = bool(s.computers)
        self.query_one("#unpair").display = bool(s.computers)
        self.query_one("#rename").display = bool(s.computers) and s.paired
        rows, off = s.usb_devices()
        for w in self.query(".usb-part"):
            w.display = bool(rows)
        t = self.usb_table()
        t.clear()
        for r in rows:
            t.add_row(r["title"], ", ".join(r["apps"]) or "Built in")
        self.query_one("#usb-state", Static).update(
            " ".join([f"{o['app']}: not connected, {o['why']}." for o in off]
                     + ([RECONNECT] if s.usb and s.usb["reconnect"] else []))
            or "What your computer sees, and the app behind each.")
        fw = self.query_one("#firmware", Static)
        if s.firmware:
            fw.update(f"Tiffin {s.firmware[0]}" + (" (wallet build)" if s.firmware[1] == "ledger" else "") + ". "
                      + ("It waits in its bootloader at every start until PROG is pressed." if s.boot_wait else
                         "Installing firmware needs a hold of PB1, or PROG held while plugging in.")
                      + (f" {BENCH_TEXT}" if s.bench else ""))
        else:
            fw.update("Firmware from before 2026-12-03: update it to see more.")
        sw = self.query_one("#straight", Switch)
        sw.disabled = s.boot_wait is None or not s.paired
        if s.boot_wait is not None and sw.value != (not s.boot_wait):
            self._quiet_switch = True
            sw.value = not s.boot_wait

    def show_sources(self):
        urls = self.app.tf.home.index_urls()
        self.query_one("#sources", Static).update(
            "Apps are found in these lists:\n" + "\n".join(urls) if urls else "No lists of apps: add one.")

    # --- apps ---

    @on(ListView.Selected, "#app-list")
    def open_app(self, e):
        card = e.item
        a, app = card.rec, self.app
        if card.kind == "running":
            if a["host"] == "not set up":
                app.set_up_from_file(a)
            else:
                app.push_screen(AppScreen(a))
            return

        def chosen(what):
            if what == "start":
                app.op(f"Starting {a['title']}", app.tf.start, a["app_id"],
                       then=lambda r: app.notify(f"{a['title']} started"))
            elif what in ("remove", "remove-keep"):
                app.op(f"Removing {a['title']}", functools.partial(app.tf.remove, keep_data=what == "remove-keep"),
                       a["app_id"], then=lambda r: app.notify(f"{a['title']} removed"))
        kept = card.kind == "idle" or a.get("kept")
        choices = ([("start", "Start it")] if kept else []) + screens.REMOVE_CHOICES
        app.push_screen(screens.Choose(f"{a['title']}: {card.sub}", choices), chosen)

    # --- getting apps ---

    @on(TabbedContent.TabActivated)
    def tab(self, e):
        if e.pane.id == "store" and not self.query_one("#hits", ListView).children:
            self.app.search([])

    def show_hits(self, hits, problems):
        lv = self.query_one("#hits", ListView)
        lv.clear()
        lv.extend(Card("hit", h, h["name"], h.get("description", "")) for _, h in hits)
        empty = self.query_one("#hits-empty", Static)
        if hits:
            empty.display = False
        else:
            empty.display = True
            empty.update("No apps found." if self.app.tf.home.index_urls() else
                         "No lists of apps to search: add one under App sources.")
        if problems and not hits:
            self.app.notify("Couldn't reach the app list; check your connection", severity="warning")

    @on(ListView.Selected, "#hits")
    def hit_selected(self, e):
        self.app.preview(e.item.rec["app_id"])

    @on(Input.Submitted, "#search")
    def search_submitted(self, e):
        self.app.search(e.value.split())

    # --- buttons ---

    @on(Button.Pressed)
    def pressed(self, e):
        app, b = self.app, e.button.id
        if b == "go-store":
            self.query_one(TabbedContent).active = "store"
        elif b in ("from-file", "from-file-2"):
            app.push_screen(screens.PickFile("Install an app from a file", [".tfn"]),
                            lambda path: path and app.preview(path))
        elif b == "search-go":
            app.search(self.query_one("#search", Input).value.split())
        elif b in ("source-add", "source-remove"):
            url = self.query_one("#source-url", Input).value.strip()
            try:
                (app.tf.index_add if b == "source-add" else app.tf.index_remove)(url)
            except TiffinError as err:
                app.failed("App sources", err)
            self.show_sources()
            self.query_one("#hits", ListView).clear()
            app.search([])
        elif b in ("setup", "banner-go"):
            app.setup()
        elif b == "verify":
            app.verify_phrase()
        elif b == "pair":
            app.op("Pairing", app.tf.pair, then=lambda r: app.notify("This computer is paired"))
        elif b == "rename":
            t = self.query_one("#computers", DataTable)
            if t.row_count:
                k = t.coordinate_to_cell_key((t.cursor_row, 0)).row_key.value
                old = (app.snap.computer_names.get(k) if app.snap else "") or ""

                def named(name):
                    if name and name.strip():
                        app.op("Renaming", app.tf.rename, k[:16], name.strip(), then=lambda r: app.notify("Renamed"))
                app.push_screen(screens.Ask("What should the Dabao call this computer?", value=old, ok="Rename"), named)
        elif b == "fw-update":
            app.op("Updating the firmware", app.tf.update_firmware,
                   then=lambda what: app.notify(f"{what} installed; the Dabao is starting" if what else "Up to date"))
        elif b == "usage-go":
            app.op("Reading", app.tf.usage, then=self.show_usage, refresh=False)
        elif b == "orphans":
            left = getattr(self, "_orphans", [])

            def wipe_all():
                for o in left:
                    app.tf.wipe_data(o["identity"])
                return len(left)
            app.push_screen(screens.Confirm(f"Delete the data of {len(left)} removed app{'s' if len(left) != 1 else ''}? "
                                            "It can't come back.", True),
                            lambda yes: yes and app.op("Deleting", wipe_all, then=lambda n: (
                                app.notify("Deleted"), app.op("Reading", app.tf.usage, then=self.show_usage,
                                                              refresh=False))))
        elif b == "unpair":
            t = self.query_one("#computers", DataTable)
            if t.row_count:
                k = t.coordinate_to_cell_key((t.cursor_row, 0)).row_key.value
                which = "this" if k == app.tf.my_key() else k
                app.op("Unpairing", app.tf.unpair, which, then=lambda r: app.notify("Unpaired"))
        elif b == "backup":
            app.backup()
        elif b == "restore":
            app.push_screen(screens.PickFile("Restore a backup", [".tfb"]), lambda path: path and app.op(
                "Restoring", app.tf.restore, path,
                then=lambda r: app.notify("Restored. Unplug the Dabao and plug it back in so apps see their data.",
                                          timeout=15)))
        elif b == "doctor":
            app.op("Checking", app.tf.doctor, then=self.show_checks, refresh=False)
        elif b == "erase":
            app.op("Erasing", app.tf.reset, then=lambda r: app.notify(
                "Erased. Unplug the Dabao and plug it back in, then set it up.", timeout=15))

    @on(Switch.Changed, "#straight")
    def straight_changed(self, e):
        if getattr(self, "_quiet_switch", False):
            self._quiet_switch = False
            return
        app = self.app
        app.op("Changing how it starts", app.tf.set_boot_wait, not e.value,
               then=lambda waits: app.notify("It waits in its bootloader at every start" if waits else
                                             "Tiffin starts straight away"))

    def show_usage(self, u):
        def kib(n):
            return f"{(n + 1023) // 1024} KiB" if n < 1048576 else f"{n / 1048576:.1f} MiB"
        total = u.get("ram", (0, 0))[0]
        st_total, st_used = u.get("store", (0, 0))
        slots, used, slot = u.get("data", (0, 0, 512))
        lines = [f"[b]Memory[/b]  {kib(total - u['room'])} of {kib(total)} used ({kib(u['room'])} free)",
                 f"  Firmware and services  {kib(u['system'] + u['reserve'])}"]
        lines += [f"  {r['title']}  {kib(r['ram'])}" + (f" (up to {kib(r['ram_limit'])})" if r["ram_limit"] else "")
                  for r in u["apps"] if r["ram"]]
        lines += [f"[b]Storage[/b]  apps {kib(st_used)} of {kib(st_total)} · app data {kib(used * slot)} of "
                  f"{kib(slots * slot)}" + (f" · firmware {kib(u['rram'][1])} (fixed)" if "rram" in u else "")]
        for r in u["apps"]:
            parts = ([f"code {kib(r['stored'])}"] if r["stored"] else []) + ([f"data {kib(r['data'])}"] if r["data"] else [])
            if parts:
                lines.append(f"  {r['title']}  " + " · ".join(parts))
        lines += [f"  [yellow]Removed app {o['identity'][:16]}[/yellow]  data {kib(o['data'])}" for o in u["orphans"]]
        self.query_one("#usage", Static).update("\n".join(lines))
        self._orphans = u["orphans"]
        self.query_one("#orphans").display = bool(u["orphans"])

    def show_checks(self, checks):
        if checks is None:
            return
        out = Text()
        for c in checks:
            out.append("✓ " if c.ok else "✗ ", "green" if c.ok else "red")
            out.append(f"{c.name}: ", "bold")
            out.append(c.detail)
            if c.fix:
                out.append(f"  → {c.fix}", "yellow")
            out.append("\n")
        self.query_one("#checks", Static).update(out)


class TiffinApp(App):
    TITLE = "Tiffin"
    CSS = CSS

    def __init__(self, home=None, transport=None):
        super().__init__()
        self.tf = Tiffin(home, TuiUI(self), transport)
        self.main = Main()
        self.snap = None
        self.busy = None
        self.missing = ""           # why there is no Dabao, after a failed look
        self.closing = False
        self.last_refresh = 0.0
        spec = transport or os.environ.get("TIFFIN_TRANSPORT") or ""
        self.every = 30 if spec.startswith("board:") else 5   # through the bridge, every call is slow
        # one device call at a time; the others wait their turn (a thread can't be cancelled)
        self.device_lock = threading.Lock()

    def on_mount(self):
        self.sub_title = f"tiffin {__version__}"
        self.push_screen(self.main)
        self.set_interval(1, self.tick)
        self.action_refresh()

    def later(self, fn, *args, **kw):
        """From a worker: runs `fn` on the app's thread and returns its result; nothing once the
        app is closing (a call into a stopped app would wait forever)."""
        if self.closing or not self.is_running:
            return None
        return self.call_from_thread(fn, *args, **kw)

    async def action_quit(self):
        self.closing = True
        self.exit()

    def on_unmount(self):
        self.closing = True

    def tick(self):
        """Refreshes now and then while nobody is busy and no dialog is open."""
        wait = self.every if self.snap is not None else min(self.every, 3)
        if (self.busy is None and not self.device_lock.locked() and isinstance(self.screen, Main)
                and time.monotonic() - self.last_refresh >= wait):
            self.action_refresh()

    # --- running core calls ---

    @work(thread=True, group="device")
    def op(self, label, fn, *args, then=None, refresh=True):
        """Runs `fn(*args)` (a core call) in a worker; `then(result)` on the app's thread."""
        quiet = label == "refresh"
        if quiet and self.device_lock.locked():
            return  # something else talks to the device; it refreshes when done
        self.device_lock.acquire()
        if not quiet:
            self.later(self.set_busy, label)
        try:
            result = fn(*args)
        except Cancelled:
            result, then = None, None
        except TiffinError as e:
            result, then = None, None
            self.later(self.lost if quiet else self.failed, label, e)
        finally:
            self.device_lock.release()
            self.later(self.hide_touch)
            if not quiet:
                self.later(self.set_busy, None)
        if then:
            self.later(then, result)
        if refresh and not quiet:
            self.later(self.action_refresh)

    def failed(self, label, e):
        self.notify(e.msg + (f"\n{e.hint}" if e.hint else ""), title=label, severity="error", timeout=10)

    def lost(self, label, e):
        self.snap, self.missing = None, e.msg + (f": {e.hint}" if e.hint else "")
        self.main.show(None)

    def set_busy(self, label):
        self.busy = label
        self.main.show(self.snap)

    def action_refresh(self):
        self.last_refresh = time.monotonic()
        self.op("refresh", self.tf.snapshot, then=self.got_snapshot)

    def got_snapshot(self, s):
        if s is not None:
            self.snap, self.missing = s, ""
            self.main.show(s)

    def show_touch(self, what, hold=False):
        if not isinstance(self.screen, screens.Touch):
            self.push_screen(screens.Touch(what, hold))

    def hide_touch(self):
        if isinstance(self.screen, screens.Touch):
            self.pop_screen()

    # --- apps ---

    @work(thread=True, exclusive=True, group="store")
    def search(self, words):
        try:
            hits, problems = self.tf.search(words)
        except TiffinError as e:
            self.later(self.failed, "Search", e)
            return
        self.later(self.main.show_hits, hits, problems)

    def preview(self, spec):
        """Checks a package (file, address or app name), shows it, and installs it if asked."""
        def got(r):
            if r is None:
                return
            res, p, warnings = r
            same = res.pin == p.developer.hex()
            facts = p.facts(res.pin_name if same else None, res.pin_url if same else None,
                            res.homepage if same else None) + [("Note", w) for w in warnings]

            def chosen(how):
                if how:
                    self.op(f"Installing {p.title}", self.tf.install, spec, how == "keep", False, None, False,
                            then=self.installed)
            self.push_screen(screens.Preview(p.title, facts), chosen)
        self.op("Getting the app", self.tf.info, spec, then=got, refresh=False)

    def installed(self, res):
        if res:
            notes = [n for n in res["notes"] if "tiffin " not in n]
            self.notify(f"{res['title']} {res['version']} is ready"
                        + ("" if res["place"] == "kept" else " until the Dabao restarts")
                        + "".join(f"\n{n}" for n in notes), timeout=8)

    def set_up_from_file(self, a):
        """An app loaded from another computer until restart: this one needs its package file."""
        def picked(path):
            if not path:
                return

            def done(result):
                for title, state, detail in result or []:
                    if state == "set up":
                        self.notify(f"{title} is ready")
            self.op(f"Setting up {a['title']}", self.tf.sync, [path], then=done)
        self.push_screen(screens.PickFile(f"{a['title']} was loaded from another computer. Pick its app file "
                                          "to use it here.", [".tfn"]), picked)

    # --- the Dabao ---

    def setup(self):
        if self.snap is not None and self.snap.origin:
            self.notify("Your Dabao is already set up", severity="warning")
            return

        def chosen(mode):
            if mode == "new":
                self.op("Setting up", self.tf.setup_new, 32,
                        then=lambda r: self.notify("Your Dabao is set up. Keep your paper safe."))
            elif mode == "import":
                def phrase(p):
                    if p:
                        self.op("Setting up", self.tf.setup_import, p,
                                then=lambda n: self.notify("Your Dabao is set up from your phrase"))
                self.push_screen(screens.Ask("Your recovery phrase", secret=True, ok="Use it",
                                             explain="12 to 24 words, with spaces between them."), phrase)
        self.push_screen(screens.Choose("Set up your Dabao", [
            ("new", "Make a new recovery phrase (recommended)"),
            ("import", "Use a recovery phrase I have")]), chosen)

    def verify_phrase(self):
        def phrase(p):
            if p:
                self.op("Checking", self.tf.verify_phrase, p, then=lambda ok: self.notify(
                    "Your recovery phrase matches this Dabao" if ok else "That isn't this Dabao's recovery phrase",
                    severity="information" if ok else "error"))
        self.push_screen(screens.Ask("Check your recovery phrase", secret=True, ok="Check",
                                     explain="Type the words from your paper."), phrase)

    def backup(self):
        def picked(path):
            if not path:
                return

            def go(yes=True):
                if yes:
                    self.op("Backing up", self.tf.backup, path, True,
                            then=lambda r: self.notify(f"Saved to {path}"), refresh=False)
            if os.path.exists(os.path.expanduser(path)):
                self.push_screen(screens.Confirm(f"{os.path.basename(path)} exists. Replace it?", yes="Replace"), go)
            else:
                go()
        self.push_screen(screens.PickFile("Save a backup", [".tfb"], save=True,
                                          name=f"dabao-{time.strftime('%Y-%m-%d')}.tfb"), picked)
