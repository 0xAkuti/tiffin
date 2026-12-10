# The computer side of apps

Status: works on the Dabao (2026-11-30): the TOTP app's commands, the age and browser adapters,
`tiffin sync` on a second computer. App names, screens and computer sides kept on the device:
tested against the fake device; on the board next.

Most apps have a part on the device and a part on the computer: TOTP needs a way to add accounts
and read codes, and age needs the age plugin. A package now carries its computer side, signed
with it, and `tiffin install` sets up both halves, so apps work right after they're installed.
In most cases this runs no code from the app's developer on the computer.

| What the package declares | What the computer gets | Example |
| --- | --- | --- |
| **Commands** (`cli`) | `tiffin NAME COMMAND ...`, run by the tiffin CLI from the declaration; no program to download | TOTP: `tiffin totp add/code/list/remove` |
| **An adapter** (`adapter`) | a standard integration built into the tiffin CLI, checked at install and by `tiffin doctor` | age: `age-plugin`; fido: `browser` |
| **A page** (`page`) | the app's own page in the web app, in a sandboxed frame that reaches only its app (`docs/app-pages.md`) | Dice, Blackjack, Passwords |
| **A host tool** (`host-tool`, as before) | a hint where to get a program of the developer's own; never run by the CLI | an app with its own GUI |

## Commands

The developer describes each command in `Cargo.toml`: how its arguments are read, how they
become a frame for the app (`docs/usb-router.md`), and how the reply is shown. `cargo tiffin build`
checks the description and puts it in `tiffin-package.json` (`cli`), which the package signature
covers. The tiffin CLI checks it again before running anything.

```toml
[package.metadata.tiffin.cli]
name = "totp"                                   # tiffin totp ...
about = "one-time login codes; the accounts stay on the Dabao"

[package.metadata.tiffin.cli.errors]            # status byte -> message
6 = "an account with this name exists; remove it first"

[[package.metadata.tiffin.cli.commands]]
name = "add"
help = "add an account: a NAME and the base32 SECRET the service shows"
args = [
    { name = "name", type = "text", max = 32 },
    { name = "secret", type = "base32", min = 1, max = 64, secret = true },
    { name = "algo", type = "choice", option = true, default = "sha1", choices = { sha1 = 1, sha256 = 2 } },
    { name = "period", type = "int", option = true, default = 30, min = 1, max = 65535 },
]
request = [{ u8 = 4 }, { str8 = "name" }, { u8 = "algo" }, { u16 = "period" }, { bytes = "secret" }]
done = "added {name}"

[[package.metadata.tiffin.cli.commands]]
name = "code"
touch = true                                    # says "touch PB1"; waits longer; retries after a PROG press
args = [{ name = "names", type = "text", many = true, filter = "name" }]
request = [{ u8 = 8 }, { u64 = "@now" }]
reply = { each = [{ str8 = "name" }, { u32 = "code" }, { u8 = "digits" }, { u16 = "left" }],
          show = "{name:24} {code:0digits}  ({left}s)", empty = "no accounts" }
```

- **Arguments**: `text` (UTF-8, `min`/`max` bytes; empty only with `min = 0`), `int` (`min`/`max`), `base32` and `hex` (bytes,
  `min`/`max`), `choice` (names to numbers). Positional unless `option = true` (`--name VALUE`).
  `default` fills in a missing one. `secret = true` asks for a missing value without showing it.
  `many = true` (the last argument, text) takes the rest. With `filter = FIELD`, those values
  select reply records, and an unknown one is an error.
- **Request**: fields in order, each `{ENCODING = VALUE}`. Numbers: `u8`, `u16`, `u32`, `u64`,
  `i64` (little-endian). Text and bytes: `str8` and `bytes8` (a length byte, then the bytes),
  `bytes` (the rest, last). A value is a constant, an argument's name, or `"@now"` (Unix time,
  `u64`/`i64`). Up to 2048 bytes.
- **Reply**: the app answers a status byte (0: ok; otherwise the `errors` message), then data.
  `each = [...]` repeats a record until the data ends; `one = [...]` is one record, which may end
  with `text` or `bytes` (the rest of the reply, as UTF-8 or hex). A number field
  can map values to words (`names = { 1 = "sha1" }`). Without `reply`, `done` is shown, with
  the arguments.
- **Templates** (`show`, `done`): `{field}`, `{field:24}` (width; text left-aligned, numbers
  right-aligned), `{field:>4}`, `{field:06}` (zeros), `{field:0digits}` (the width from another
  field). Nothing else: no expressions, no attribute access.
- **Limits**: 32 commands, 16 arguments, 32 fields, names `[a-z][a-z0-9-]`, texts up to 300
  characters. A command can't be called `help`. An app can't take the name of a tiffin command
  (`list`, `install` …) or of another installed app's commands: install then says to use
  `tiffin run APP_ID ...`.

Every command goes to the app pinned by identity (`APP_ID@IDENTITY`), not the bare app id. Before
running one, the CLI checks that the device runs the version whose commands it has. If another
computer updated the app, this one learns the new version from the device.

`tiffin APP help` lists the commands. The reference implementation is
`tools/tiffin_cli/appcli.py`. The SDK checks the same rules at build time
(`tiffin-sdk/crates/tiffin-package/src/cli.rs`).

## Adapters

Integrations the tiffin CLI implements once, for any app that names them (`adapter = "..."` in
`[package.metadata.tiffin]`):

| Adapter | Needs on the computer | Used by |
| --- | --- | --- |
| `age-plugin` | `age` and `age-plugin-tiffin` (comes with the CLI) | age: `age -d -i IDENTITY_FILE` |
| `browser` | nothing | fido: websites use it as a security key |

Install and `tiffin doctor` say when something an adapter needs is missing. More adapters can
follow the same way (an ssh agent, PKCS#11). An adapter this CLI doesn't know is shown as a
warning, not run.

## A name, and a screen

Each app gives a `title` for people ("Authenticator", at most 32 characters) and an optional
`about` line (160). Lists, the TUI and install say the title; the app id stays in the details.
Commands, arguments and buttons can have a `label` ("Show codes") and arguments a
`placeholder`.

An app with a list of things can declare a **screen** for the TUI instead of a row of command
buttons (`[package.metadata.tiffin.screen]`, checked by the SDK and the CLI against the
commands):

```toml
[package.metadata.tiffin.screen]
list = "list"                                   # rows: a command with `each` records and no required args
key = "name"                                    # the field that names a row
columns = [
    { field = "name", label = "Account" },
    { field = "code", label = "Code", pad = "digits" },   # zero-padded to another field's width
    { field = "left", label = "", countdown = true },     # seconds; the merged fields clear at 0
]
refresh = { command = "code", label = "Show codes" }    # the main action: its records join the rows by key
add = "add"                                     # a form for the command's arguments
actions = [{ command = "remove", arg = "name", label = "Remove", confirm = "Remove {name}?" }]
empty = "No accounts yet. Add one with the secret the website shows."
```

The TUI shows the rows as a table, the main action as the first button (a touch prompt if the
command needs one), the countdown ticking down, and Enter copies the padded column of the
selected row. `add` opens a form; an action asks `confirm` (with the row's fields) and calls
its command with the row's key as `arg`.

## Install, remove, other computers

- `tiffin install` records the computer side with the app (`$TIFFIN_HOME/installed.json`,
  `host`) and says how to use it. `tiffin remove` removes both.
- **The Dabao keeps each kept app's computer side** (its host part: `host.json` and the
  developer's signature over it, `docs/app-store.md`). Another computer reads it from the
  device, checks the signature with the developer key the store holds for the app, and sets
  itself up: `tiffin totp list` and the TUI work there right away. The developer must match
  the one that computer already trusts for the app id.
- Apps loaded until restart (`--ram`) aren't kept: `tiffin sync PKG.tfn` sets them up from
  their package (it also looks in the download cache, the app's recorded source, and the
  indexes). `tiffin doctor` lists apps that aren't set up here.

## Board results (2026-11-30)

| Check | Result |
| --- | --- |
| `tiffin install` totp 1.2.1, age 1.1.1, fido 1.3.1 | both halves set up; install says how to use each (age: `age`, `age-plugin-tiffin` not on PATH on this machine, reported) |
| `tiffin totp list / add / code / remove` | as tiffin-totp did; a name used twice gives the app's message; `code` and `remove` asked for a touch |
| `tiffin-totp add NAME --uri 'otpauth://…algorithm=SHA256&period=60'` | added as sha256, 6 digits / 60 s |
| a fresh `TIFFIN_HOME` (another computer) | `tiffin totp` unknown, doctor lists 3 apps not set up; `tiffin sync PKG...` set up all three, then `tiffin totp list` worked |

## Not yet

- **Programs of the developer's own on the computer**: still just a hint (`host-tool`). The next
  steps are a package-manager install pinned by hash, behind an explicit warning, and later
  sandboxed WASM host plugins.
- `otpauth://` links (what a QR code holds) are not an argument type yet: give the secret,
  digits, period and algorithm.
