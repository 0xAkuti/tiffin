# SPDX-License-Identifier: Apache-2.0
"""The TUI's dialogs: questions the core asks (`bridge.py`), touch prompts, the recovery phrase,
forms for an app's commands, a file picker, and an app's details before installing it."""
import os
from pathlib import Path

from textual import on
from textual.app import ComposeResult
from textual.containers import Grid, Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import Button, DirectoryTree, Input, Label, LoadingIndicator, Select, Static


class Dialog(ModalScreen):
    """A centred box; Escape answers `None` (cancel)."""

    BINDINGS = [("escape", "cancel", "Cancel")]

    def action_cancel(self):
        self.dismiss(None)


class Confirm(Dialog):
    def __init__(self, question, danger=False, yes="Yes", no="Cancel"):
        super().__init__()
        self.question, self.danger, self.yes, self.no = question, danger, yes, no

    def compose(self) -> ComposeResult:
        with Vertical(classes="dialog" + (" danger" if self.danger else "")):
            yield Static(self.question, classes="question")
            with Horizontal(classes="buttons"):
                yield Button(compact=True, label=self.yes, id="yes", variant="error" if self.danger else "primary")
                yield Button(compact=True, label=self.no, id="no")

    def on_mount(self):
        self.query_one("#no" if self.danger else "#yes", Button).focus()

    @on(Button.Pressed)
    def pressed(self, e):
        self.dismiss(e.button.id == "yes")


class Ask(Dialog):
    """A line of text (`secret`: not shown). Returns the text, or None."""

    def __init__(self, prompt, secret=False, explain="", value="", ok="OK"):
        super().__init__()
        self.prompt, self.secret, self.explain, self.value, self.ok = prompt, secret, explain, value, ok

    def compose(self) -> ComposeResult:
        with Vertical(classes="dialog"):
            yield Static(self.prompt, classes="question")
            if self.explain:
                yield Static(self.explain, classes="explain")
            yield Input(value=self.value, password=self.secret, id="answer")
            with Horizontal(classes="buttons"):
                yield Button(compact=True, label=self.ok, id="ok", variant="primary")
                yield Button(compact=True, label="Cancel", id="cancel")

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
        super().__init__(question, explain=f"Type {word} to go on.", ok="Erase")
        self.word = word

    def dismiss(self, result=None):
        super().dismiss(result is not None and result.strip() == self.word)


# removing an app: its data goes too unless kept
REMOVE_CHOICES = [("remove", "Remove it and its data"), ("remove-keep", "Remove it, keep its data")]


class Choose(Dialog):
    def __init__(self, question, options):
        super().__init__()
        self.question, self.options = question, options

    def compose(self) -> ComposeResult:
        with Vertical(classes="dialog"):
            yield Static(self.question, classes="question")
            for key, label in self.options:
                yield Button(compact=True, label=label, id=f"opt-{key}", classes="option")
            with Horizontal(classes="buttons"):
                yield Button(compact=True, label="Cancel", id="cancel")

    @on(Button.Pressed)
    def pressed(self, e):
        self.dismiss(e.button.id[4:] if e.button.id.startswith("opt-") else None)


class Touch(ModalScreen):
    """Shown while the Dabao waits for a touch (`hold`: a 2-second hold); the app closes it when
    the operation ends."""

    def __init__(self, what, hold=False):
        super().__init__()
        self.what, self.hold = what, hold

    def compose(self) -> ComposeResult:
        with Vertical(classes="dialog touch"):
            yield Static("Hold your finger on the Dabao" if self.hold else "Touch your Dabao", classes="big")
            yield Static(("Keep it on the touch pad (PB1) for 2 seconds to " if self.hold
                          else "Touch the touch pad (PB1) to ") + f"{self.what}.", classes="explain")
            yield LoadingIndicator()


class Words(Dialog):
    """The recovery phrase, once. Nothing of it stays once this closes."""

    BINDINGS = []

    def __init__(self, words):
        super().__init__()
        self.words = words

    def compose(self) -> ComposeResult:
        with Vertical(classes="dialog words"):
            yield Static("Your recovery phrase", classes="question")
            yield Static("Write it on paper, in order, and keep it safe and offline: anyone with it has every key "
                         "this Dabao makes. It is shown only now.", classes="explain")
            with Grid(id="grid"):
                for i, w in enumerate(self.words):
                    yield Label(f"{i + 1:>2}. {w}", classes="word")
            with Horizontal(classes="buttons"):
                yield Button(compact=True, label="I wrote it down", id="done", variant="primary")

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
            yield Static("Check your paper", classes="question")
            yield Static("Type these words from it.", classes="explain")
            for i in self.positions:
                yield Input(placeholder=f"word {i + 1}", id=f"w{i}")
            with Horizontal(classes="buttons"):
                yield Button(compact=True, label="Check", id="ok", variant="primary")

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


class Preview(Dialog):
    """An app before installing it: its facts, then Install, Until restart, or Close."""

    def __init__(self, title, facts, installable=True):
        super().__init__()
        self.title_text, self.facts, self.installable = title, facts, installable

    def compose(self) -> ComposeResult:
        with Vertical(classes="dialog wide"):
            yield Static(self.title_text, classes="question")
            with VerticalScroll(classes="facts"):
                for label, text in self.facts:
                    yield Static(f"[b]{label:11}[/b] {text}", markup=True)
            with Horizontal(classes="buttons"):
                if self.installable:
                    yield Button(compact=True, label="Install", id="keep", variant="primary")
                    yield Button(compact=True, label="Until restart", id="ram")
                yield Button(compact=True, label="Close", id="close")

    @on(Button.Pressed)
    def pressed(self, e):
        self.dismiss(e.button.id if e.button.id in ("keep", "ram") else None)


class Form(Dialog):
    """A form for an app command's arguments, with its labels. Returns {arg: value}, or None."""

    def __init__(self, title, args, submit="OK", values=None):
        super().__init__()
        self.title_text, self.args, self.submit, self.values = title, args, submit, values or {}

    def compose(self) -> ComposeResult:
        with Vertical(classes="dialog"):
            yield Static(self.title_text, classes="question")
            for a in self.args:
                label = a.get("label") or a["name"].replace("_", " ").capitalize()
                optional = "default" in a or a.get("many")
                yield Label(label + ("  [dim](optional)[/dim]" if optional else ""), markup=True)
                if a["type"] == "choice":
                    yield Select([(k, k) for k in a["choices"]], allow_blank=False,
                                 value=a.get("default", next(iter(a["choices"]))), id=f"arg-{a['name']}")
                else:
                    yield Input(value=str(self.values.get(a["name"], "")),
                                placeholder=a.get("placeholder") or str(a.get("default", "")),
                                password=bool(a.get("secret")), id=f"arg-{a['name']}")
            with Horizontal(classes="buttons"):
                yield Button(compact=True, label=self.submit, id="ok", variant="primary")
                yield Button(compact=True, label="Cancel", id="cancel")

    def on_mount(self):
        first = self.query("Input, Select")
        if first:
            first.first().focus()

    def values_now(self):
        out = {}
        for a in self.args:
            w = self.query_one(f"#arg-{a['name']}")
            v = "" if w.value is Select.BLANK else str(w.value)
            out[a["name"]] = v.split() if a.get("many") else v
        return out

    @on(Input.Submitted)
    def submitted(self, e):
        self.finish()

    @on(Button.Pressed)
    def pressed(self, e):
        if e.button.id == "ok":
            self.finish()
        else:
            self.dismiss(None)

    def finish(self):
        values = self.values_now()
        for a in self.args:
            if not values[a["name"]] and "default" not in a and not a.get("many"):
                self.notify(f"{a.get('label') or a['name']} is needed", severity="warning")
                return
        self.dismiss(values)


class Files(DirectoryTree):
    """Folders and files with one of `suffixes`."""

    def __init__(self, path, suffixes, **kw):
        super().__init__(path, **kw)
        self.suffixes = suffixes

    def filter_paths(self, paths):
        return [p for p in paths if not p.name.startswith(".") and (p.is_dir() or p.suffix in self.suffixes)]


class PickFile(Dialog):
    """Picks a file (`suffixes`), or names a new one (`save`). Returns its path, or None."""

    def __init__(self, title, suffixes, save=False, name=""):
        super().__init__()
        self.title_text, self.suffixes, self.save, self.file_name = title, suffixes, save, name
        downloads = Path.home() / "Downloads"
        self.start = Path.home() if save else (downloads if downloads.is_dir() else Path.cwd())

    def compose(self) -> ComposeResult:
        with Vertical(classes="dialog wide"):
            yield Static(self.title_text, classes="question")
            yield Input(value=str(self.start / self.file_name) if self.save else "", id="path",
                        placeholder="type a path, or pick a file below")
            yield Files(str(self.start), self.suffixes, id="tree")
            with Horizontal(classes="buttons"):
                yield Button(compact=True, label="Save" if self.save else "Open", id="ok", variant="primary")
                yield Button(compact=True, label="Home folder", id="home")
                yield Button(compact=True, label="This folder", id="here")
                yield Button(compact=True, label="Cancel", id="cancel")

    @on(DirectoryTree.FileSelected)
    def chosen(self, e):
        self.query_one("#path", Input).value = str(e.path)
        if not self.save:
            self.dismiss(str(e.path))

    @on(DirectoryTree.DirectorySelected)
    def folder(self, e):
        if self.save:
            self.query_one("#path", Input).value = str(Path(e.path) / (self.file_name or "file"))

    @on(Input.Submitted)
    def typed(self, e):
        self.finish()

    @on(Button.Pressed)
    def pressed(self, e):
        if e.button.id == "ok":
            self.finish()
        elif e.button.id in ("home", "here"):
            self.query_one("#tree", Files).path = str(Path.home() if e.button.id == "home" else Path.cwd())
        else:
            self.dismiss(None)

    def finish(self):
        p = os.path.expanduser(self.query_one("#path", Input).value.strip())
        if not p:
            self.notify("Pick a file first", severity="warning")
        elif not self.save and not os.path.isfile(p):
            self.notify("No such file", severity="warning")
        else:
            self.dismiss(p)
