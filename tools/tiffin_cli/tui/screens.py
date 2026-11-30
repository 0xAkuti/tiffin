# SPDX-License-Identifier: Apache-2.0
"""The TUI's dialogs: questions the core asks (`bridge.py`), the recovery words, an app's commands."""
from textual import on
from textual.app import ComposeResult
from textual.containers import Grid, Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import Button, Input, Label, RichLog, Select, Static


class Dialog(ModalScreen):
    """A centred box; Escape answers `None` (cancel)."""

    BINDINGS = [("escape", "cancel", "Cancel")]

    def action_cancel(self):
        self.dismiss(None)


class Confirm(Dialog):
    def __init__(self, question, danger=False):
        super().__init__()
        self.question, self.danger = question, danger

    def compose(self) -> ComposeResult:
        with Vertical(classes="dialog" + (" danger" if self.danger else "")):
            yield Static(self.question, classes="question")
            with Horizontal(classes="buttons"):
                yield Button("Yes", id="yes", variant="error" if self.danger else "primary")
                yield Button("No", id="no")

    def on_mount(self):
        self.query_one("#no" if self.danger else "#yes", Button).focus()

    @on(Button.Pressed)
    def pressed(self, e):
        self.dismiss(e.button.id == "yes")


class Ask(Dialog):
    """A line of text (`secret`: not shown). Returns the text, or None."""

    def __init__(self, prompt, secret=False, explain=""):
        super().__init__()
        self.prompt, self.secret, self.explain = prompt, secret, explain

    def compose(self) -> ComposeResult:
        with Vertical(classes="dialog"):
            yield Static(self.prompt, classes="question")
            if self.explain:
                yield Static(self.explain, classes="explain")
            yield Input(password=self.secret, id="answer")
            with Horizontal(classes="buttons"):
                yield Button("OK", id="ok", variant="primary")
                yield Button("Cancel", id="cancel")

    def on_mount(self):
        self.query_one(Input).focus()

    @on(Input.Submitted)
    def submitted(self, e):
        self.dismiss(e.value)

    @on(Button.Pressed)
    def pressed(self, e):
        self.dismiss(self.query_one(Input).value if e.button.id == "ok" else None)


class TypeWord(Ask):
    """True only if the user types the word."""

    def __init__(self, question, word):
        super().__init__(question, explain=f"Type {word} to go on.")
        self.word = word

    def dismiss(self, result=None):
        super().dismiss(result is not None and result.strip() == self.word)


class Choose(Dialog):
    def __init__(self, question, options):
        super().__init__()
        self.question, self.options = question, options

    def compose(self) -> ComposeResult:
        with Vertical(classes="dialog"):
            yield Static(self.question, classes="question")
            for key, label in self.options:
                yield Button(label, id=f"opt-{key}", classes="option")
            with Horizontal(classes="buttons"):
                yield Button("Cancel", id="cancel")

    @on(Button.Pressed)
    def pressed(self, e):
        self.dismiss(e.button.id[4:] if e.button.id.startswith("opt-") else None)


class Words(Dialog):
    """The recovery words, once. Nothing of them stays once this closes."""

    BINDINGS = []

    def __init__(self, words):
        super().__init__()
        self.words = words

    def compose(self) -> ComposeResult:
        with Vertical(classes="dialog words"):
            yield Static("Your recovery words. Write them on paper, in order, and keep it safe and offline: anyone "
                         "with them has every key this device makes. They are shown only now.", classes="explain")
            with Grid(id="grid"):
                for i, w in enumerate(self.words):
                    yield Label(f"{i + 1:>2}. {w}", classes="word")
            with Horizontal(classes="buttons"):
                yield Button("I wrote them down", id="done", variant="primary")

    @on(Button.Pressed)
    def pressed(self, e):
        self.words = None
        self.dismiss(True)


class CheckWords(Dialog):
    """Asks for the words at some positions back from the paper."""

    def __init__(self, positions):
        super().__init__()
        self.positions = positions

    def compose(self) -> ComposeResult:
        with Vertical(classes="dialog"):
            yield Static("Check your paper: type these words from it.", classes="question")
            for i in self.positions:
                yield Input(placeholder=f"word {i + 1}", id=f"w{i}")
            with Horizontal(classes="buttons"):
                yield Button("Check", id="ok", variant="primary")

    def on_mount(self):
        self.query(Input).first().focus()

    @on(Input.Submitted)
    def next_field(self, e):
        inputs = list(self.query(Input))
        i = inputs.index(e.input)
        if i + 1 < len(inputs):
            inputs[i + 1].focus()
        else:
            self.finish()

    @on(Button.Pressed)
    def pressed(self, e):
        self.finish()

    def finish(self):
        self.dismiss([self.query_one(f"#w{i}", Input).value for i in self.positions])

    def action_cancel(self):
        self.dismiss(["" for _ in self.positions])


class Facts(Dialog):
    """A package's facts and what to do with it: 'keep', 'ram' or None."""

    def __init__(self, title, facts, warnings, installable=True):
        super().__init__()
        self.title_text, self.facts, self.warnings, self.installable = title, facts, warnings, installable

    def compose(self) -> ComposeResult:
        with Vertical(classes="dialog wide"):
            yield Static(self.title_text, classes="question")
            with VerticalScroll(classes="facts"):
                for label, text in self.facts:
                    yield Static(f"[b]{label:12}[/b] {text}" if label else f"             {text}", markup=True)
                for w in self.warnings:
                    yield Static(f"[yellow]note[/yellow]         {w}", markup=True)
            with Horizontal(classes="buttons"):
                if self.installable:
                    yield Button("Install", id="keep", variant="primary")
                    yield Button("Until reboot", id="ram")
                yield Button("Close", id="close")

    @on(Button.Pressed)
    def pressed(self, e):
        self.dismiss(e.button.id if e.button.id in ("keep", "ram") else None)


class Commands(Dialog):
    """An app's declared commands as forms. `run(argv, out)` runs one in a worker of the app."""

    def __init__(self, app_id, cli, run):
        super().__init__()
        self.app_id, self.cli, self.run = app_id, cli, run

    def compose(self) -> ComposeResult:
        with Vertical(classes="dialog wide"):
            yield Static(f"[b]tiffin {self.cli['name']}[/b]  {self.cli.get('about', '')}", markup=True,
                         classes="question")
            yield Select([(c["name"], c["name"]) for c in self.cli["commands"]], allow_blank=False,
                         value=self.cli["commands"][0]["name"], id="command")
            yield Static("", id="help", classes="explain")
            yield Vertical(id="form")
            with Horizontal(classes="buttons"):
                yield Button("Run", id="run", variant="primary")
                yield Button("Close", id="close")
            yield RichLog(id="output", wrap=True, markup=False, highlight=False)

    async def on_mount(self):
        await self.build(self.cli["commands"][0]["name"])

    def command(self, name):
        return next(c for c in self.cli["commands"] if c["name"] == name)

    @on(Select.Changed, "#command")
    async def changed(self, e):
        await self.build(e.value)

    async def build(self, name):
        c = self.command(name)
        if getattr(self, "built", None) == name:
            return
        self.built = name
        self.query_one("#help", Static).update(c.get("help", "") + ("  (asks for a touch)" if c.get("touch") else ""))
        form = self.query_one("#form", Vertical)
        await form.remove_children()
        widgets = []
        for a in c.get("args", []):
            label = a["name"] + (" (optional)" if "default" in a or a.get("many") else "")
            hint = a.get("help", "") or ("several, separated by spaces" if a.get("many") else "")
            widgets.append(Label(f"{label}" + (f"  — {hint}" if hint else "")))
            if a["type"] == "choice":
                widgets.append(Select([(k, k) for k in a["choices"]], allow_blank=False,
                                      value=a.get("default", next(iter(a["choices"]))), id=f"arg-{a['name']}"))
            else:
                widgets.append(Input(placeholder=str(a.get("default", "")), password=bool(a.get("secret")),
                                     id=f"arg-{a['name']}"))
        await form.mount(*widgets)

    def argv(self):
        c = self.command(self.query_one("#command", Select).value)
        argv = [c["name"]]
        for a in c.get("args", []):
            w = self.query_one(f"#arg-{a['name']}")
            v = str(w.value) if w.value is not Select.BLANK else ""
            if a.get("many"):
                argv += v.split()
            elif a.get("option"):
                if v:
                    argv += [f"--{a['name']}", v]
            elif v:
                argv.append(v)
            elif "default" not in a:
                raise ValueError(f"{a['name']} is needed")
        return argv

    @on(Button.Pressed)
    def pressed(self, e):
        if e.button.id == "close":
            self.dismiss(None)
            return
        try:
            argv = self.argv()
        except ValueError as err:
            self.notify(str(err), severity="warning")
            return
        out = self.query_one("#output", RichLog)
        out.write(f"$ tiffin {self.cli['name']} {' '.join(argv)}" if not any(
            a.get("secret") for a in self.command(argv[0]).get("args", [])) else f"$ tiffin {self.cli['name']} {argv[0]} …")
        self.run(argv, lambda line: self.app.later(out.write, line))
