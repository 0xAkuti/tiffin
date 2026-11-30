# SPDX-License-Identifier: Apache-2.0
"""The core's UI for the TUI: core calls run in worker threads; questions become dialogs on the
app's thread, and the worker waits for the answer."""
import threading

from ..errors import Cancelled
from ..ui import UI
from . import screens


class TuiUI(UI):
    def __init__(self, app):
        self.app = app

    def _modal(self, screen):
        done, box = threading.Event(), {}

        def answer(result):
            box["r"] = result
            done.set()
        self.app.later(self.app.push_screen, screen, answer)
        while not done.wait(0.2):
            if self.app.closing:
                raise Cancelled("the TUI closed")
        return box.get("r")

    def _log(self, text, style=""):
        self.app.later(self.app.log_line, text, style)

    def info(self, msg):
        self._log(msg)

    def warn(self, msg):
        self._log(f"warning: {msg}", "yellow")
        self.app.later(self.app.notify, msg, severity="warning", timeout=8)

    def ok(self, msg):
        self._log(f"✓ {msg}", "green")

    def confirm(self, question, danger=False):
        return bool(self._modal(screens.Confirm(question, danger)))

    def type_to_confirm(self, question, word):
        return bool(self._modal(screens.TypeWord(question, word)))

    def ask(self, prompt, secret=False):
        return self._modal(screens.Ask(prompt, secret))

    def choose(self, question, options):
        return self._modal(screens.Choose(question, options))

    def touch(self, what):
        self._log(f"Touch PB1 on the Dabao (or press PROG) to {what} …", "cyan")
        self.app.later(self.app.notify, f"Touch PB1 on the Dabao (or press PROG) to {what}",
                                  title="The device waits", severity="warning", timeout=30)

    def progress(self, done, total, what):
        if done == 0:
            self._log(f"uploading {what} ({total // 1024} KiB) …", "dim")

    def recovery_words(self, words):
        self._modal(screens.Words(words))

    def check_words(self, positions):
        return self._modal(screens.CheckWords(positions)) or ["" for _ in positions]
