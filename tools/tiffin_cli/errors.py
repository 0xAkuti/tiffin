# SPDX-License-Identifier: Apache-2.0
"""Errors the tiffin core raises; the CLI and the TUI show them."""


class TiffinError(Exception):
    """Something the user should read: `msg`, and optionally what to do about it (`hint`)."""

    def __init__(self, msg, hint=None):
        super().__init__(msg)
        self.msg = msg
        self.hint = hint

    def __str__(self):
        return self.msg + (f" ({self.hint})" if self.hint else "")


class Cancelled(TiffinError):
    """The user said no."""

    def __init__(self, msg="cancelled", hint=None):
        super().__init__(msg, hint)
