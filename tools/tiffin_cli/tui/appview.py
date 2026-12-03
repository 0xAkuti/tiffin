# SPDX-License-Identifier: Apache-2.0
"""One app's screen in the TUI.

An app that declares a screen (`host.json` `screen`, docs/app-commands.md) gets one: rows from
its list command, a main action whose results join the rows (with a countdown, such as TOTP
codes), a form to add a row, and actions on a row. An app with commands only gets them as
buttons with forms; one with an adapter, a line on how it is used. Details (version, memory,
what it may do) are folded away.
"""
import functools

from rich.text import Text
from textual import on
from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import Screen
from textual.widgets import Button, Collapsible, DataTable, Footer, RichLog, Select, Static

import tiffinlib

from .. import nostr
from ..appcli import render
from . import screens


class AppScreen(Screen):
    BINDINGS = [("escape", "back", "Back"), ("r", "reload", "Reload")]

    def __init__(self, app_info):
        super().__init__()
        self.info = app_info              # a running app from the snapshot
        self.rows = []                    # the screen's rows (dicts)
        self.merged = set()               # fields filled by the main action
        self.left = {}                    # row key -> seconds left (countdown)
        self.list_values = {}             # the list command's choices, as picked above the rows

    @property
    def website(self):
        """The app's website or repository, as recorded when this computer installed it."""
        return (self.tf.home.installed().get(self.info.get("app_id") or "") or {}).get("website")

    @property
    def tf(self):
        return self.app.tf

    @property
    def host(self):
        return self.tf.host_of(self.info["app_id"])

    def command(self, name):
        return next((c for c in self.host.get("cli", {}).get("commands", []) if c["name"] == name), None)

    # --- layout ---

    def compose(self) -> ComposeResult:
        host, a = self.host, self.info
        with Vertical(id="app-page"):
            with Horizontal(id="app-top"):
                yield Button(compact=True, label="← Back", id="back")
                yield Static(f"[b]{a['title']}[/b]  [dim]{a['shown_version']}[/dim]", markup=True, id="app-title")
            if host.get("about"):
                yield Static(host["about"], id="app-about")
            screen = host.get("screen")
            if screen:
                choices = self.list_choices()
                if choices:
                    with Horizontal(classes="bar"):
                        for arg in choices:
                            self.list_values[arg["name"]] = str(arg.get("default", next(iter(arg["choices"]))))
                            yield Static(f"{arg.get('label') or arg['name'].capitalize()}:", classes="hint")
                            yield Select([(k.capitalize(), k) for k in arg["choices"]], value=self.list_values[arg["name"]],
                                         allow_blank=False, compact=True, id=f"choice-{arg['name']}")
                yield DataTable(id="rows", cursor_type="row", zebra_stripes=True)
                yield Static(screen.get("empty", "Nothing here yet."), id="empty")
                with Horizontal(classes="bar"):
                    if "refresh" in screen:
                        r = screen["refresh"]
                        yield Button(compact=True, label=r.get("label") or self.label_of(r["command"]), id="primary", variant="primary")
                    if "add" in screen:
                        yield Button(compact=True, label=self.label_of(screen["add"]), id="add")
                    for i, act in enumerate(screen.get("actions", [])):
                        yield Button(compact=True, label=act.get("label") or self.label_of(act["command"]), id=f"act-{i}",
                                     variant="error" if act["command"] in ("remove", "delete") else "default")
                if any(c.get("pad") for c in screen["columns"]):
                    yield Static("Select a row and press Enter to copy its code.", classes="hint")
            elif host.get("cli"):
                with Horizontal(classes="bar wrap"):
                    for c in host["cli"]["commands"]:
                        yield Button(compact=True, label=c.get("label") or c["name"].capitalize(), id=f"cmd-{c['name']}")
                yield RichLog(id="output", wrap=True, markup=False, highlight=False)
            else:
                yield Static(a.get("use") or "This app has nothing to show on this computer.", id="use", classes="card")
            if self.is_nostr:
                yield Static("Nostr", classes="section")
                yield Static("", id="ns-key", classes="hint")
                with Horizontal(classes="bar"):
                    yield Button(compact=True, label="Start the signer", id="ns-start", variant="primary")
                    yield Button(compact=True, label="Connect an app (nostrconnect)", id="ns-connect")
                    yield Button(compact=True, label="Stop", id="ns-stop")
                yield Static("Nostr apps log in with a remote signer (bunker): start it here, paste its address in the app. "
                             "Each signature needs a touch of the Dabao.", id="ns-uri", classes="hint")
                yield RichLog(id="ns-log", wrap=True, markup=False, highlight=False)
            if self.is_security_key:
                yield Static("Passkeys", classes="section")
                yield Static("", id="pk-status", classes="hint")
                with Horizontal(classes="bar"):
                    yield Button(compact=True, label="Show passkeys", id="pk-show", variant="primary")
                    yield Button(compact=True, label="Set PIN", id="pk-pin")
                    yield Button(compact=True, label="Remove", id="pk-remove", variant="error")
                yield DataTable(id="pk-rows", cursor_type="row", zebra_stripes=True)
                yield Static("No passkeys yet. Websites make one when you choose to sign in with a passkey.",
                             id="pk-empty", classes="hint")
            with Collapsible(title="Details", collapsed=True):
                perms = "\n            ".join(tiffinlib.perm_line(n) for n in tiffinlib.perm_names(a["permissions"]))
                mem = f"{a['ram'] // 1024} KiB" + (f" of {a['ram_limit'] // 1024} KiB" if a.get("ram_limit") else "") \
                    if a.get("ram") is not None else "-"
                yield Static(f"[b]Version[/b]   {a['shown_version']}\n[b]Status[/b]    {a['status']}\n"
                             f"[b]Memory[/b]    {mem} (most so far: {(a.get('ram_peak') or 0) // 1024} KiB)\n"
                             f"[b]It can[/b]    {perms or 'nothing special'}\n[b]Developer[/b] {a['dev_key']}\n"
                             f"[b]Id[/b]        {a['app_id']}"
                             + (f"\n[b]Website[/b]   {self.website}" if self.website else ""), markup=True)
                with Horizontal(classes="bar"):
                    yield Button(compact=True, label="Update", id="update")
                    yield Button(compact=True, label="Stop", id="stop")
                    yield Button(compact=True, label="Remove app", id="remove", variant="error")
        yield Footer()

    @property
    def is_nostr(self):
        return self.info.get("app_id") == nostr.APP_ID

    def list_choices(self):
        """The list command's choice options (Ethereum's path): picked above the rows."""
        c = self.command((self.host.get("screen") or {}).get("list", "")) or {}
        return [a for a in c.get("args", []) if a.get("type") == "choice" and a.get("option")]

    @property
    def is_security_key(self):
        return bool(self.info.get("permissions", 0) & dict(tiffinlib.PERMS)["fido"])

    def label_of(self, name):
        c = self.command(name) or {}
        return c.get("label") or name.capitalize()

    def on_mount(self):
        if self.is_security_key:
            t = self.query_one("#pk-rows", DataTable)
            t.add_columns("Site", "User", "Name")
            t.display = False
            self.query_one("#pk-empty").display = False
            self.query_one("#pk-remove").display = False
            self.passkeys = []
            self.pk_status()
        if self.is_nostr:
            self.show_signer()
            for line in getattr(self.app, "nostr_lines", []):
                self.query_one("#ns-log", RichLog).write(line)
            self.app.op("Nostr key", self.tf.call, nostr.Device, then=self.got_nostr, refresh=False)
        screen = self.host.get("screen")
        if screen:
            t = self.query_one("#rows", DataTable)
            for c in screen["columns"]:
                t.add_column(c.get("label", ""), key=c["field"])
            self.set_interval(1, self.tick)
            self.reload()

    # --- the screen's data ---

    def run(self, label, name, values, then):
        self.app.op(label, self.tf.run_command, self.info["app_id"], name, values, then=then, refresh=False)

    def action_reload(self):
        self.reload()

    def reload(self):
        screen = self.host.get("screen")
        if screen:
            self.run("loading", screen["list"], dict(self.list_values), self.got_rows)

    def got_rows(self, recs):
        if recs is None:
            return
        key = self.host["screen"]["key"]
        old = {r[key]: r for r in self.rows}
        self.rows = []
        for r in recs:
            keep = {f: old[r[key]][f] for f in self.merged if r[key] in old and f in old[r[key]]}
            self.rows.append({**r, **keep})
        self.draw()

    def merge(self, recs):
        if recs is None:
            return
        screen = self.host["screen"]
        key = screen["key"]
        by_key = {r[key]: r for r in recs}
        count = next((c["field"] for c in screen["columns"] if c.get("countdown")), None)
        for row in self.rows:
            got = by_key.get(row[key])
            if got:
                for f, v in got.items():
                    if f != key:
                        row[f] = v
                        self.merged.add(f)
                if count and isinstance(got.get(count), int):
                    self.left[row[key]] = got[count]
        self.draw()
        if recs:
            self.notify("Select a code and press Enter to copy it", timeout=4)

    def cell(self, row, col):
        v = row.get(col["field"])
        if v is None:
            return ""
        if col.get("countdown"):
            left = self.left.get(row[self.host["screen"]["key"]], 0)
            return Text(f"{left:>2}s", style="dim") if left > 0 else ""
        if col.get("pad") and isinstance(v, int):
            return Text(str(v).zfill(row.get(col["pad"], 0) if isinstance(row.get(col["pad"]), int) else 0),
                        style="bold green")
        return str(v)

    def draw(self):
        screen = self.host["screen"]
        t = self.query_one("#rows", DataTable)
        cur = t.cursor_row
        t.clear()
        for row in self.rows:
            t.add_row(*[self.cell(row, c) for c in screen["columns"]], key=str(row[screen["key"]]))
        if self.rows:
            t.move_cursor(row=min(cur, len(self.rows) - 1))
        self.query_one("#empty").display = not self.rows
        t.display = bool(self.rows)

    def tick(self):
        if not self.left:
            return
        key = self.host["screen"]["key"]
        for k in list(self.left):
            self.left[k] -= 1
            if self.left[k] <= 0:
                del self.left[k]
                for row in self.rows:
                    if row[key] == k:
                        for f in self.merged:
                            row.pop(f, None)
        self.draw()

    def selected_row(self):
        t = self.query_one("#rows", DataTable)
        if not self.rows or t.cursor_row is None or t.cursor_row >= len(self.rows):
            return None
        return self.rows[t.cursor_row]

    @on(DataTable.RowSelected, "#rows")
    def copy(self, e):
        row = self.selected_row()
        screen = self.host["screen"]
        pad_col = next((c for c in screen["columns"] if c.get("pad")), None)
        if row is None or pad_col is None or pad_col["field"] not in row:
            self.notify("Nothing to copy yet" + (f": {screen['refresh'].get('label', 'show the codes')} first"
                                                 if "refresh" in screen else ""), severity="warning")
            return
        code = str(self.cell(row, pad_col))
        self.app.copy_to_clipboard(code)
        self.notify(f"Copied {code}")

    @on(Select.Changed)
    def choice_changed(self, e):
        name = (e.select.id or "").removeprefix("choice-")
        if name in self.list_values and e.value != self.list_values[name]:
            self.list_values[name] = e.value
            self.rows = []
            self.reload()

    # --- Nostr (the key and the remote signer) ---

    def got_nostr(self, dev):
        if dev is None:
            return
        self.nostr_dev = dev
        self.query_one("#ns-key", Static).update(f"Public key: {nostr.npub(dev.public)}")

    # the signer belongs to the TUI, not this screen: it keeps answering on other screens
    @property
    def signer(self):
        return getattr(self.app, "nostr_signer", None)

    def nostr_log(self, msg):
        app = self.app
        lines = app.__dict__.setdefault("nostr_lines", [])
        lines.append(msg)
        del lines[:-200]

        def write():
            for w in app.screen.query("#ns-log"):
                w.write(msg)
        app.call_from_thread(write)

    def show_signer(self):
        running = self.signer is not None
        self.query_one("#ns-start").display = not running
        self.query_one("#ns-stop").display = running
        log = self.query_one("#ns-log", RichLog)
        log.display = running
        if running:
            self.query_one("#ns-uri", Static).update(
                f"Paste this in your Nostr app (remote signer / bunker login):\n{self.signer.uri()}")

    def start_signer(self, connect=None):
        dev = getattr(self, "nostr_dev", None)
        if dev is None:
            self.notify("No Nostr key from the Dabao yet", severity="warning")
            return
        if self.signer is None:
            home = self.tf.home.path
            self.app.nostr_signer = nostr.Signer(dev, nostr.load_state(home), lambda st: nostr.save_state(home, st),
                                                 log=self.nostr_log)
            self.app.nostr_signer.start()
        if connect:
            try:
                self.signer.connect_to(connect)
                self.query_one("#ns-log", RichLog).write("Connected to the app that showed the nostrconnect address.")
            except (nostr.NostrError, OSError) as e:
                self.notify(str(e), severity="error")
        self.show_signer()

    def stop_signer(self):
        if self.signer:
            self.signer.stop()
            self.app.nostr_signer = None
        self.show_signer()
        self.query_one("#ns-uri", Static).update("Signer stopped.")

    # --- passkeys (the security key's PIN and passkeys) ---

    def pk_status(self):
        self.app.op("security key", self.tf.passkey_status, then=self.got_pk_status, refresh=False)

    def got_pk_status(self, st):
        if st is None:
            return
        if st["pin"]:
            text = f"PIN set ({st['tries']} tries left). Browsers ask for it when you sign in with a passkey."
        else:
            text = "No PIN yet. Set one: passkeys are shown only to someone who knows it."
        self.query_one("#pk-status", Static).update(text)
        self.query_one("#pk-pin", Button).label = "Change PIN" if st["pin"] else "Set PIN"
        self.query_one("#pk-show").display = st["pin"]

    def got_passkeys(self, result):
        if result is None:
            return
        self.passkeys, (stored, room) = result
        t = self.query_one("#pk-rows", DataTable)
        t.clear()
        for p in self.passkeys:
            t.add_row(p["site"], p["user"], p["name"], key=p["id"])
        t.display = bool(self.passkeys)
        self.query_one("#pk-empty").display = not self.passkeys
        self.query_one("#pk-remove").display = bool(self.passkeys)
        self.query_one("#pk-show", Button).label = "Reload"
        self.notify(f"{stored} passkeys, room for {room} more", timeout=4)

    def show_passkeys(self):
        self.app.op("passkeys", self.tf.passkeys, then=self.got_passkeys, refresh=False)

    def pin_done(self, done):
        if done:
            self.notify(f"PIN {done}")
        self.pk_status()

    # --- buttons ---

    @on(Button.Pressed)
    def pressed(self, e):
        b = e.button.id
        screen = self.host.get("screen") or {}
        if b == "back":
            self.action_back()
        elif b == "primary":
            r = screen["refresh"]
            self.run(r.get("label") or "refresh", r["command"], {}, self.merge)
        elif b == "add":
            c = self.command(screen["add"])
            self.app.push_screen(screens.Form(c.get("label") or c["name"].capitalize(), c.get("args", []),
                                              submit=c.get("label") or "OK"),
                                 lambda v: v is not None and self.run(c.get("label", c["name"]), c["name"], v, self.done))
        elif b and b.startswith("act-"):
            act = screen["actions"][int(b[4:])]
            row = self.selected_row()
            if row is None:
                self.notify("Select a row first", severity="warning")
                return
            question = render(act.get("confirm") or f"{act.get('label', act['command'])} {{{screen['key']}}}?", row)
            self.app.push_screen(screens.Confirm(question, danger=True, yes=act.get("label") or "OK"),
                                 lambda yes: yes and self.run(act.get("label", act["command"]), act["command"],
                                                              {act["arg"]: str(row[screen["key"]])}, self.done))
        elif b == "ns-start":
            self.start_signer()
        elif b == "ns-stop":
            self.stop_signer()
        elif b == "ns-connect":
            arg = [{"name": "uri", "type": "text", "max": 2000, "label": "nostrconnect:// address", "placeholder": "nostrconnect://…"}]
            self.app.push_screen(screens.Form("Connect a Nostr app", arg, submit="Connect"),
                                 lambda v: v and self.start_signer(connect=v["uri"]))
        elif b == "pk-show":
            self.show_passkeys()
        elif b == "pk-pin":
            self.app.op("PIN", self.tf.set_pin, then=self.pin_done, refresh=False)
        elif b == "pk-remove":
            t = self.query_one("#pk-rows", DataTable)
            if not self.passkeys or t.cursor_row is None or t.cursor_row >= len(self.passkeys):
                self.notify("Select a passkey first", severity="warning")
                return
            self.app.op("remove passkey", self.tf.remove_passkey, self.passkeys[t.cursor_row],
                        then=lambda r: (self.notify("Passkey removed"), self.show_passkeys()), refresh=False)
        elif b and b.startswith("cmd-"):
            self.open_command(b[4:])
        elif b == "update":
            self.app.op(f"update {self.info['title']}", self.tf.update, self.info["app_id"], then=self.app.installed)
        elif b == "stop":
            self.app.op(f"stop {self.info['title']}", self.tf.stop, self.info["app_id"],
                        then=lambda r: (self.notify(f"{self.info['title']} stopped until the Dabao restarts"),
                                        self.action_back()))
        elif b == "remove":
            def chosen(what):
                if what in ("remove", "remove-keep"):
                    self.app.op(f"remove {self.info['title']}",
                                functools.partial(self.tf.remove, keep_data=what == "remove-keep"), self.info["app_id"],
                                then=lambda r: (self.notify(f"{self.info['title']} removed"), self.action_back()))
            self.app.push_screen(screens.Choose(f"Remove {self.info['title']}?", screens.REMOVE_CHOICES), chosen)

    def done(self, result):
        if result is None:
            return
        if isinstance(result, str) and result:
            self.notify(result)
        self.reload()

    def open_command(self, name):
        c = self.command(name)
        out = self.query_one("#output", RichLog)

        def show(result):
            if result is None:
                return
            if isinstance(result, str):
                out.write(result or "Done")
            else:
                reply = c.get("reply") or {}
                for rec in result:
                    out.write(render(reply["show"], rec) if reply.get("show") else
                              "  ".join(f"{k}: {v}" for k, v in rec.items()))
                if not result:
                    out.write(reply.get("empty") or "Nothing")

        def go(values):
            if values is not None:
                self.run(c.get("label") or name, name, values, show)
        if c.get("args"):
            self.app.push_screen(screens.Form(c.get("label") or name.capitalize(), c["args"],
                                              submit=c.get("label") or "Run"), go)
        else:
            go({})

    def action_back(self):
        self.app.pop_screen()
        self.app.action_refresh()
