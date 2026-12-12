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
                raise Cancelled("the app closed")
        return box.get("r")

    def info(self, msg):
        pass  # the TUI shows results, not the CLI's running commentary

    def warn(self, msg):
        self.app.later(self.app.notify, msg, severity="warning", timeout=10)

    def ok(self, msg):
        self.app.later(self.app.notify, msg)

    def confirm(self, question, danger=False):
        return bool(self._modal(screens.Confirm(question, danger)))

    def type_to_confirm(self, question, word, always_ask=False):
        return bool(self._modal(screens.TypeWord(question, word)))

    def ask(self, prompt, secret=False):
        return self._modal(screens.Ask(prompt, secret))

    def choose(self, question, options):
        return self._modal(screens.Choose(question, options))

    def touch(self, what, hold=False):
        self.app.later(self.app.show_touch, what, hold)

    def recovery_words(self, words):
        self.app.later(self.app.hide_touch)
        self._modal(screens.Words(words))

    def check_words(self, positions):
        return self._modal(screens.CheckWords(positions)) or ["" for _ in positions]
