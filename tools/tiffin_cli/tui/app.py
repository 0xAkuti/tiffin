# SPDX-License-Identifier: Apache-2.0
"""tiffin tui: the whole CLI as a full-screen terminal interface (docs/tiffin-cli.md, TUI).

Every action goes through the same core as the CLI (`ops.py`); device calls run one at a time
in a worker thread, and the core's questions become dialogs (`bridge.py`).
"""
import os
import threading

from rich.text import Text
from textual import on, work
from textual.app import App, ComposeResult
from textual.containers import Horizontal, Vertical
from textual.widgets import Button, DataTable, Footer, Header, Input, RichLog, Static, TabbedContent, TabPane

import tiffinlib

from .. import __version__
from ..errors import Cancelled, TiffinError
from ..ops import STORE_PLACES, Tiffin, ram_text
from . import screens
from .bridge import TuiUI

CSS = """
Screen { layout: vertical; }
#status { height: 1; padding: 0 1; background: $boost; }
TabbedContent { height: 1fr; }
#log { height: 8; border-top: solid $primary-darken-2; }
DataTable { height: 1fr; }
.bar { height: auto; padding: 0 1; }
.bar Button { margin-right: 1; min-width: 10; }
.bar Input { width: 1fr; }
.hint { color: $text-muted; padding: 0 1; }
.section { padding: 1 1 0 1; text-style: bold; }
#device-info { padding: 1; height: auto; }
Dialog { align: center middle; }
.dialog { width: 72; height: auto; max-height: 90%; padding: 1 2; border: round $primary; background: $surface; }
.dialog.wide { width: 100; }
.dialog.danger { border: round $error; }
.dialog Select, .dialog Input { width: 100%; max-width: 100%; }
.question { text-style: bold; padding-bottom: 1; }
.explain { color: $text-muted; padding-bottom: 1; }
.buttons { height: auto; padding-top: 1; }
.buttons Button { margin-right: 2; }
.option { width: 100%; margin-bottom: 1; }
.facts { height: auto; max-height: 24; }
#grid { grid-size: 3; grid-gutter: 0 2; height: auto; padding: 1 0; }
.word { text-style: bold; }
#form { height: auto; }
#output { height: 10; border: round $primary-darken-2; }
"""


class TiffinApp(App):
    TITLE = "Tiffin"
    CSS = CSS
    BINDINGS = [
        ("r", "refresh", "Refresh"),
        ("c", "commands", "App commands"),
        ("s", "stop", "Stop app"),
        ("x", "remove", "Remove app"),
        ("u", "update", "Update"),
        ("q", "quit", "Quit"),
    ]

    def __init__(self, home=None, transport=None):
        super().__init__()
        self.tf = Tiffin(home, TuiUI(self), transport)
        self.snap = None
        self.rows = []      # the apps table: (kind, record) per row
        self.hits = []      # the store table: index entries per row
        self.busy = None
        self.closing = False
        # one device call at a time; the others wait their turn (a thread can't be cancelled)
        self.device_lock = threading.Lock()

    # --- layout ---

    def compose(self) -> ComposeResult:
        yield Header()
        yield Static("connecting …", id="status")
        with TabbedContent(initial="apps"):
            with TabPane("Apps", id="apps"):
                yield DataTable(id="apps-table", cursor_type="row", zebra_stripes=True)
                with Horizontal(classes="bar"):
                    yield Button("Commands", id="apps-commands", variant="primary")
                    yield Button("Update", id="apps-update")
                    yield Button("Stop", id="apps-stop")
                    yield Button("Remove", id="apps-remove", variant="error")
                    yield Button("Set up this computer", id="apps-sync")
                    yield Button("Refresh", id="apps-refresh")
            with TabPane("Store", id="store"):
                with Horizontal(classes="bar"):
                    yield Input(placeholder="search your app indexes", id="store-search")
                    yield Button("Search", id="store-go", variant="primary")
                yield DataTable(id="store-table", cursor_type="row", zebra_stripes=True)
                with Horizontal(classes="bar"):
                    yield Input(placeholder="install from a .tfn file, https URL or github:OWNER/REPO", id="store-source")
                    yield Button("Show", id="store-show", variant="primary")
                yield Static("Indexes", classes="section")
                yield Static("", id="store-indexes", classes="hint")
                with Horizontal(classes="bar"):
                    yield Input(placeholder="https://…/index.json", id="store-index-url")
                    yield Button("Add", id="store-index-add")
                    yield Button("Remove", id="store-index-remove")
            with TabPane("Device", id="device"):
                yield Static("", id="device-info")
                yield Static("Keys", classes="section")
                with Horizontal(classes="bar"):
                    yield Button("Set up", id="dev-setup", variant="primary")
                    yield Button("Reset", id="dev-reset", variant="error")
                yield Static("App data", classes="section")
                with Horizontal(classes="bar"):
                    yield Input(placeholder="backup file, e.g. ~/dabao.tfb", id="dev-file")
                    yield Button("Back up", id="dev-backup")
                    yield Button("Restore", id="dev-restore", variant="warning")
                yield Static("Owner", classes="section")
                with Horizontal(classes="bar"):
                    yield Button("Make this computer the owner", id="dev-owner")
            with TabPane("Doctor", id="doctor"):
                yield DataTable(id="doctor-table", cursor_type="row", zebra_stripes=True)
                with Horizontal(classes="bar"):
                    yield Button("Check", id="doctor-run", variant="primary")
                    yield Button("Set up this computer", id="doctor-sync")
        yield RichLog(id="log", wrap=True, markup=False, highlight=False)
        yield Footer()

    def on_mount(self):
        self.sub_title = f"tiffin {__version__}"
        self.query_one("#apps-table", DataTable).add_columns("PID", "App", "Version", "Where", "RAM KiB", "Here",
                                                             "Permissions")
        self.query_one("#store-table", DataTable).add_columns("Name", "App", "Developer", "About")
        self.query_one("#doctor-table", DataTable).add_columns("", "Check", "Detail", "Fix")
        self.show_indexes()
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

    def log_line(self, text, style=""):
        self.query_one("#log", RichLog).write(Text(text, style=style))

    # --- running core calls ---

    @work(thread=True, group="device")
    def op(self, label, fn, *args, then=None):
        """Runs `fn(*args)` (a core call) in a worker; `then(result)` on the app's thread."""
        if label == "refresh" and self.device_lock.locked():
            return  # something else talks to the device; it refreshes when done
        self.device_lock.acquire()
        self.later(self.set_status_busy, label)
        try:
            result = fn(*args)
        except Cancelled:
            self.later(self.log_line, f"{label}: cancelled", "dim")
            result = None
            then = None
        except TiffinError as e:
            self.later(self.failed, label, e)
            result = None
            then = None
        finally:
            self.later(self.set_status_busy, None)
            self.device_lock.release()
        if then:
            self.later(then, result)
        if label != "refresh":
            self.later(self.action_refresh)

    def failed(self, label, e):
        self.log_line(f"{label}: {e.msg}" + (f" ({e.hint})" if e.hint else ""), "red")
        self.notify(e.msg + (f"\n{e.hint}" if e.hint else ""), title=label, severity="error", timeout=10)

    def set_status_busy(self, label):
        self.busy = label
        self.render_status()

    def render_status(self):
        s, busy = self.snap, self.busy
        text = Text()
        if s is None:
            text.append("no device yet", "yellow")
        else:
            text.append(f"{s.transport}  ", "dim")
            text.append(f"keys: {s.origin_text}", "green" if s.origin else "yellow")
            text.append(f"  owner: {s.owner[:16] or 'none yet'}", "dim")
            text.append(f"  store: {s.stored_count}/{STORE_PLACES}", "dim")
        if busy:
            text.append(f"   ⟳ {busy} …", "cyan")
        self.query_one("#status", Static).update(text)

    # --- apps ---

    def action_refresh(self):
        self.op("refresh", self.tf.snapshot, then=self.show_snapshot)

    def show_snapshot(self, s):
        if s is None:
            return
        self.snap = s
        self.render_status()
        t = self.query_one("#apps-table", DataTable)
        row = t.cursor_row
        t.clear()
        self.rows = []
        for a in s.apps:
            perms = ", ".join(tiffinlib.perm_names(a["permissions"])) or "-"
            here = Text(a["host"] or "-", "yellow" if a["host"] == "not set up" or "missing" in a["host"] else "")
            t.add_row(str(a["pid"]), a["app_id"] or "?", a["shown_version"], a["place"], ram_text(a), here, perms)
            self.rows.append(("running", a))
        for x in s.stopped:
            why = tiffinlib.WHY.get(x["why"], x["why"])
            then = f"again in {x['restart_in']} s" if x["restart_in"] is not None else "stopped"
            t.add_row("-", x["app_id"], x["shown_version"], Text(f"{why}", "red"), f"{x['ram'] // 1024}", then, "")
            self.rows.append(("stopped", x))
        for x in s.stored_idle:
            t.add_row("-", x["app_id"], x["shown_version"], "kept", "-", "starts at boot", "")
            self.rows.append(("idle", x))
        if self.rows:
            t.move_cursor(row=min(row, len(self.rows) - 1))
        self.query_one("#device-info", Static).update(self.device_text(s))

    def selected(self):
        t = self.query_one("#apps-table", DataTable)
        if not self.rows or t.cursor_row is None or t.cursor_row >= len(self.rows):
            self.notify("select an app first", severity="warning")
            return None, None
        return self.rows[t.cursor_row]

    def action_commands(self):
        kind, a = self.selected()
        if a is None:
            return
        app_id, rec = self.tf.app_by_command(a["app_id"])
        if rec is None:
            self.notify(f"{a['app_id']} has no commands set up on this computer"
                        + (" (Set up this computer)" if a.get("host") == "not set up" else ""), severity="warning")
            return
        self.push_screen(screens.Commands(app_id, rec["host"]["cli"],
                                          lambda argv, out: self.op(f"{app_id} {argv[0]}", self.tf.run_app,
                                                                    app_id, argv, out)))

    def action_stop(self):
        kind, a = self.selected()
        if a is not None:
            self.op(f"stop {a['app_id']}", self.tf.stop, str(a["pid"]) if kind == "running" else a["app_id"],
                    then=lambda r: self.log_line(f"✓ stopped {a['app_id']}", "green"))

    def action_remove(self):
        kind, a = self.selected()
        if a is not None:
            self.op(f"remove {a['app_id']}", self.tf.remove, a["app_id"],
                    then=lambda r: self.log_line(f"✓ {a['app_id']} removed", "green"))

    def action_update(self):
        kind, a = self.selected()
        if a is not None:
            self.op(f"update {a['app_id']}", self.tf.update, a["app_id"], then=self.installed)

    def installed(self, res):
        if res:
            self.log_line(f"✓ {res['app_id']} {res['version']} is running (PID {res['pid']}, {res['seconds']} s)"
                          + ("; it starts at every boot" if res["place"] == "kept" else "; until the next reboot"),
                          "green")
            for n in res["notes"]:
                self.log_line(f"  on this computer: {n}")
            self.notify(f"{res['app_id']} {res['version']} installed")

    def sync(self):
        def done(result):
            for app_id, state, detail in result or []:
                self.log_line(f"{app_id}: {detail}", {"missing": "yellow", "skipped": "red"}.get(state, "green"))
        self.op("set up this computer", self.tf.sync, (), then=done)

    # --- store ---

    @work(thread=True, exclusive=True, group="store")
    def search(self, words):
        try:
            hits, problems = self.tf.search(words)
        except TiffinError as e:
            self.later(self.failed, "search", e)
            return
        self.later(self.show_hits, hits, problems)

    def show_hits(self, hits, problems):
        t = self.query_one("#store-table", DataTable)
        t.clear()
        self.hits = [h for _, h in hits]
        for h in self.hits:
            t.add_row(h["name"], h["app_id"], h["developer"][:16], h.get("description", ""))
        for url, err, have in problems:
            self.log_line(f"index {url}: {err}" + ("; using the last copy" if have else ""), "yellow")
        if not hits:
            self.notify("no apps found" + ("" if self.tf.home.index_urls() else ": add an index below"))

    def show_source(self, spec):
        """Fetches and checks a package, then offers to install it."""
        def got(r):
            if r is None:
                return
            resolved, p, warnings = r

            def chosen(how):
                if how:
                    self.op(f"install {p.app_id}", self.tf.install, spec, how == "keep", then=self.installed)
            self.push_screen(screens.Facts(resolved.label, p.facts(), warnings), chosen)
        self.op(f"check {spec}", self.tf.info, spec, then=got)

    def show_indexes(self):
        urls = self.tf.home.index_urls()
        self.query_one("#store-indexes", Static).update("\n".join(urls) or "none: add one to search for apps")

    # --- device ---

    def device_text(self, s):
        mine = s.my_owner_key
        lines = [f"[b]Device[/b]      {s.transport}",
                 f"[b]Keys[/b]        {s.origin_text}",
                 f"[b]Owner[/b]       {s.owner[:16] or 'none yet'}"
                 + ("  (this computer)" if mine and mine == s.owner else ""),
                 f"[b]This computer[/b] owner key {mine[:16] if mine else 'none (installing an app sets one up)'}",
                 f"[b]Store[/b]       {s.stored_count} of {STORE_PLACES} install places used"]
        if s.origin == 0:
            lines.append("[yellow]Apps can't use keys or keep data until you set up the device's keys.[/yellow]")
        return "\n".join(lines)

    def setup(self):
        def chosen(mode):
            if mode == "new":
                self.op("set up (new words)", self.tf.setup_new, 32,
                        then=lambda r: self.notify("the device has its keys; your paper is the only copy of the words"))
            elif mode == "import":
                def phrase(p):
                    if p:
                        self.op("set up (your words)", self.tf.setup_import, p,
                                then=lambda n: self.notify(f"the device has its keys from your {n} words"))
                self.push_screen(screens.Ask("Your recovery words", secret=True,
                                             explain="12 to 24 BIP39 words (or their first four letters), separated "
                                                     "by spaces. The device keeps only a key derived from them."),
                                 phrase)
            elif mode == "no-words":
                self.op("set up (no words)", self.tf.setup_no_words,
                        then=lambda r: self.notify("the device has its keys (no recovery words)"))
        if self.snap and self.snap.origin:
            self.notify(f"the device is already set up ({self.snap.origin_text}); Reset erases its keys first",
                        severity="warning")
            return
        self.push_screen(screens.Choose("How does the device get its keys?", [
            ("new", "New recovery words, made by the device and shown once (recommended)"),
            ("import", "Recovery words you already have (a BIP39 phrase)"),
            ("no-words", "No recovery words: keys that never leave the device, and no backup")]), chosen)

    def backup_file(self):
        f = self.query_one("#dev-file", Input).value.strip()
        if not f:
            self.notify("type the backup file's name first", severity="warning")
        return os.path.expanduser(f) if f else None

    # --- doctor ---

    def doctor(self):
        self.op("checking", self.tf.doctor, then=self.show_checks)

    def show_checks(self, checks):
        t = self.query_one("#doctor-table", DataTable)
        t.clear()
        for c in checks:
            t.add_row(Text("✓", "green") if c.ok else Text("✗", "red"), c.name, c.detail, c.fix)

    # --- buttons ---

    @on(Button.Pressed)
    def pressed(self, e):
        b = e.button.id
        actions = {
            "apps-commands": self.action_commands, "apps-update": self.action_update,
            "apps-stop": self.action_stop, "apps-remove": self.action_remove, "apps-sync": self.sync,
            "apps-refresh": self.action_refresh, "doctor-run": self.doctor, "doctor-sync": self.sync,
            "dev-setup": self.setup,
        }
        if b in actions:
            actions[b]()
        elif b == "store-go":
            self.search(self.query_one("#store-search", Input).value.split())
        elif b == "store-show":
            spec = self.query_one("#store-source", Input).value.strip()
            if spec:
                self.show_source(os.path.expanduser(spec) if os.path.exists(os.path.expanduser(spec)) else spec)
        elif b in ("store-index-add", "store-index-remove"):
            url = self.query_one("#store-index-url", Input).value.strip()
            try:
                (self.tf.index_add if b.endswith("add") else self.tf.index_remove)(url)
            except TiffinError as err:
                self.failed("indexes", err)
            self.show_indexes()
        elif b == "dev-reset":
            self.op("reset", self.tf.reset, then=lambda r: self.notify(
                "keys and app data erased: replug the device so the apps start fresh, then set it up"))
        elif b == "dev-backup" and (f := self.backup_file()):
            self.op("back up", self.tf.backup, f, then=lambda r: self.notify(f"app data saved to {f} ({r[0] // 1024} KiB, sealed)"))
        elif b == "dev-restore" and (f := self.backup_file()):
            self.op("restore", self.tf.restore, f, then=lambda r: self.notify(
                "app data restored: replug the device so the apps read it again"))
        elif b == "dev-owner":
            self.op("owner", self.tf.ensure_owner, then=lambda r: self.log_line("✓ this computer is the owner", "green"))

    @on(Input.Submitted, "#store-search")
    def search_submitted(self, e):
        self.search(e.value.split())

    @on(Input.Submitted, "#store-source")
    def source_submitted(self, e):
        if e.value.strip():
            self.show_source(os.path.expanduser(e.value.strip()))

    @on(DataTable.RowSelected, "#store-table")
    def hit_selected(self, e):
        if e.cursor_row < len(self.hits):
            self.show_source(self.hits[e.cursor_row]["app_id"])

    @on(DataTable.RowSelected, "#apps-table")
    def app_selected(self, e):
        self.action_commands()

    @on(TabbedContent.TabActivated)
    def tab(self, e):
        if e.pane.id == "doctor" and not self.query_one("#doctor-table", DataTable).row_count:
            self.doctor()
