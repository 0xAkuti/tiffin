# SPDX-License-Identifier: Apache-2.0
"""`tiffin tui`: everything the CLI does, in a full-screen terminal interface (Textual)."""


def run(home=None, transport=None):
    from .app import TiffinApp
    TiffinApp(home, transport).run()
    return 0
