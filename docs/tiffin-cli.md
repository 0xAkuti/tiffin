# tiffin: the CLI and the TUI

Status: working on the board (2026-11-30). The design of the whole app system is in
`docs/apps.md`.

```sh
pipx install git+https://github.com/0xAkuti/tiffin    # tiffin (CLI and TUI), age-plugin-tiffin
tiffin doctor                       # finds the device and checks everything this computer needs
tiffin setup                        # the device's keys, once (docs/recovery.md)
tiffin search [WORDS]               # apps in your indexes
tiffin info totp                    # show and check, without installing
tiffin install totp                 # on the device (starts at every boot), and its commands here
tiffin totp add github              # an app's own commands (docs/app-commands.md)
tiffin list                         # what runs, with each app's RAM (docs/ram.md)
tiffin backup ~/dabao.tfb           # app data (passkeys, PIN, TOTP), sealed to this device
tiffin tui                          # all of this, full screen
```

A source is a `.tfn` file, an https URL, `github:OWNER/REPO[@TAG][#APP]` (a GitHub release's
`.tfn` asset), or an app name from an index. From this checkout, without installing:
`tools/tiffin …`, `tools/age-plugin-tiffin`.

## Commands

| Command | What |
| --- | --- |
| `list` | apps running, kept and stopped: version, where (firmware, kept, ram), RAM held (most) / limit, how this computer uses each, permissions |
| `search [WORDS]`, `info SOURCE` | apps in the indexes; a package's facts and checks |
| `install SOURCE [--ram]` | on the device (kept; `--ram`: until the next reboot) and its computer side here |
| `update [APP_ID...]` | newer releases of apps installed from a source |
| `remove APP_ID`, `stop APP_ID\|PID` | uninstall (its keys stay); stop until the next boot (frees its RAM) |
| `sync [PKG...]` | set up this computer for the apps already on the device |
| `APP COMMAND ...`, `run APP_ID COMMAND ...` | an app's declared commands (`tiffin APP help`) |
| `setup [status] [--new [--12] \| --import \| --no-words]` | the device's keys, once |
| `reset`, `backup FILE`, `restore FILE` | erase keys and app data; save and put back app data |
| `doctor [--udev-rule]` | what this computer and the device need, with fixes |
| `owner [show\|init\|enroll]`, `index [list\|add\|remove URL]` | the owner key; app indexes |
| `tui` | the full-screen interface |
| `dev send TARGET HEX`, `dev package NAME` | developers: one raw frame; a signed package of a demo app from the xous-core build |

Every command: `-y/--yes` answers yes to every question (scripts), `--json` prints data (`list`,
`search`, `info`, `doctor`, `setup status`), `COMMAND --help`. Errors go to stderr with a hint
and exit status 1 (2 for usage errors). Colours follow the terminal and `NO_COLOR`.

## The TUI

`tiffin tui` (Textual) does everything the CLI does:

| Tab | What |
| --- | --- |
| Apps | the `list` table, refreshed after every action; Commands (an app's declared commands as forms: a field per argument, a choice list for choices, hidden input for secrets, the output below), Update, Stop, Remove, Set up this computer |
| Store | search the indexes; select an app (or give a file, URL or `github:` source) to see its facts and checks, then Install or Until reboot; add and remove indexes |
| Device | keys, owner, store use; Set up (new words shown once in a dialog and checked back, your words, or none), Reset (type ERASE), Back up and Restore, become the owner |
| Doctor | the checks, with fixes; Set up this computer |

A status line shows the device, its keys, the owner and what is running. A log at the bottom
keeps every step. Keys: `r` refresh, `c` an app's commands, `s` stop, `x` remove, `u` update,
`q` quit. Device calls run one at a time in a worker. The core's questions (confirm, type ERASE,
the owner key, touch the device) become dialogs.

## How it is built

`tools/tiffin_cli/`: one core for both front ends.

| Module | What |
| --- | --- |
| `ops.py` | every operation (`Tiffin`): snapshot, install, update, remove, stop, sync, app commands, setup, reset, backup, restore, owner, indexes, doctor. Returns values, raises `TiffinError(msg, hint)`, never prints |
| `ui.py` | how the core asks: confirm, type a word, ask, choose, touch, progress, the recovery words |
| `state.py` | `TIFFIN_HOME` (below) |
| `cli.py` | argparse commands and the terminal UI |
| `tui/` | the Textual app (`app.py`), its dialogs (`screens.py`), and the UI bridge from worker threads (`bridge.py`) |
| `appcli.py`, `package.py`, `sources.py`, `bip39.py` | declared commands, packages, sources and indexes, BIP39 |
| `devpkg.py` | `tiffin dev package` |

`tools/tiffinlib.py` is the protocol: transports, frames, the app manager, store, setup and
backup calls.

## Finding the device

No configuration: on Linux the CLI looks for the hidraw node whose report descriptor is the
Tiffin frames interface (usage page 0xFF42); elsewhere it asks hidapi for `1d50:6197` with that
usage page. Linux gives hidraw nodes to root only by default; `tiffin doctor` prints the
one-line udev rule that lets the logged-in user use the device (`TAG+="uaccess"`).
`TIFFIN_TRANSPORT` overrides: `hid:/dev/hidrawN`, `usb:<hidapi path>`, or
`board:/path/to/tools/board` (the development bridge).

## Install

1. **Resolve** the source; downloads go to `$TIFFIN_HOME/cache` (https only, 8 MiB at most).
2. **Check** the package (`tiffin-sdk/docs/package-format.md`): the manifest signature, that
   `app.img` is the signed code, the package signature over metadata and ELF, that the metadata
   matches the manifest, the declared commands. Any failure, or system permissions: refused.
3. **Show** app id, version, description, developer, identity, RAM, each permission in plain
   words, and how the app is used from the computer.
4. **Trust**: the first install of an app id records its developer (`$TIFFIN_HOME/trust.json`);
   a package for that id from another developer is refused (`--force` to accept). An index
   entry names the developer too, and a package signed by anyone else is refused.
5. **Device checks**: not older than the version running or kept (an old version gets the same
   keys, so a known bug in it would leak them); an app in the firmware is updated with the
   firmware. Another developer's app with the same id: warned (host tools see `ambiguous`).
6. **Confirm** (`--yes` to skip).
7. **Owner**: the first kept install asks to make this computer the device's owner, creates
   `$TIFFIN_HOME/owner.key` and enrolls it. A device owned by another key is refused.
8. **Install**: the old version (if running) stops, the image is uploaded, stored (signed by
   the owner over the device's challenge) and started; the device must report the expected
   identity. The computer side is recorded (`docs/app-commands.md`), and the source for
   `tiffin update`.

`tiffin remove` removes a kept app from the store (owner-signed), stops it, and removes its
computer side. Its keys stay in the key service: installing the same app again brings back
access to its sealed data.

## Local state (`TIFFIN_HOME`, default `~/.local/share/tiffin`)

| File | What |
| --- | --- |
| `owner.key` | the owner key (mode 600). Back it up: without it, the device's apps can't be changed |
| `trust.json` | app id → developer key, from the first install |
| `installed.json` | app id → source, version, where, and the app's computer side (`host`: commands, adapter) |
| `config.json` | `indexes`: index URLs |
| `cache/` | downloaded packages and the last copy of each index |

## Tests

- `python3 -m unittest discover -s tests/cli` (35 tests) runs the CLI against a fake device with
  the app manager's and store's checks (`tests/cli/fake_tiffin.py`) and a local web server for
  GitHub releases and an index. Covered: install, update, downgrade, other developer, index
  pin, tampered and malformed packages, system permissions, owner setup and refusal, store
  full, remove, declared RAM and stopped apps, declared commands, `tiffin sync` on a second
  computer, adapters. Also device setup (import, prefixes, bad checksum, a generated phrase
  stored only once confirmed, reset, owner signatures, single-use sessions), app data backup
  and restore, and BIP39 test vectors.
- `python3 -m unittest discover -s tests/tui` (needs textual) drives the TUI headless against
  the same fake: the apps table, an install through the facts and confirm dialogs (becoming
  the owner), an app command through its form, setup with your words, and the doctor tab.

## Board results (2026-11-30, through the bridge)

| Step | Result |
| --- | --- |
| store cleared, firmware with the single manifest format flashed | dabao-console verified; keys kept (recovery words you brought) |
| `tiffin install` totp, age, fido 2.0.0 | kept, running, computer side set up; `tiffin totp list` shows the account kept since before |
| `tiffin tui`, headless through the bridge | the four apps in the table; `totp list` through its form returned the account |

## Limits

- Three kept apps per device; images up to 256 KB.
- hidapi (macOS, Windows) is untested on hardware.
- Anti-rollback for `--ram` is in the CLI only; another host program can load an old version
  until the next reboot (revisit 41).
- The TUI has no live view of an app's own output, and doesn't refresh on its own.
