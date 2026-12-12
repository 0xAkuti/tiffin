# SPDX-License-Identifier: Apache-2.0
"""How the core talks to the person using it. The CLI (`cli.py`) and the TUI (`tui/`) each
implement this; the core never prints or reads input itself."""


class UI:
    """The default answers everything with "no": a core call that needs a person fails cleanly."""

    def info(self, msg):
        """A line of progress or explanation."""

    def warn(self, msg):
        """Something the user should notice before going on."""

    def ok(self, msg):
        """A step that worked."""

    def confirm(self, question, danger=False):
        """Yes or no. `danger`: say so (the TUI shows it red; the CLI is the same)."""
        return False

    def type_to_confirm(self, question, word, always_ask=False):
        """True only if the user types `word` (for things that erase data). `always_ask`: --yes
        doesn't answer it (things that can't be undone)."""
        return False

    def ask(self, prompt, secret=False):
        """A line of text, or None if there is no one to ask. `secret`: not shown."""
        return None

    def choose(self, question, options):
        """One of `options` [(key, label)], or None."""
        return None

    def touch(self, what, hold=False):
        """The Dabao waits for a touch of its touch pad to `what` (`hold`: a 2-second hold, which
        pairing, erasing and restoring need)."""

    def progress(self, done, total, what):
        """`done` of `total` bytes of `what` (an upload)."""

    def recovery_words(self, words):
        """Shows the recovery words ONCE and returns when the user has written them down. The
        words must not stay on the screen or in any log afterwards."""
        raise NotImplementedError

    def check_words(self, positions):
        """Asks for the words at these 0-based positions; returns what was typed, in order."""
        raise NotImplementedError


class Quiet(UI):
    """For scripts: every question is answered `yes` (--yes); nothing is shown."""

    def __init__(self, yes=False):
        self.yes = yes

    def confirm(self, question, danger=False):
        return self.yes

    def type_to_confirm(self, question, word, always_ask=False):
        return self.yes and not always_ask
