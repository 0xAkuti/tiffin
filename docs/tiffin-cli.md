# tiffin: the CLI and the TUI

Status: working on the board (2026-11-30). The design of the whole app system is in
`docs/apps.md`.

```sh
uv tool install tiffin              # tiffin (CLI and TUI), age-plugin-tiffin (PyPI)
tiffin doctor                       # finds the device and checks everything this computer needs
tiffin setup                        # the device's keys, once (docs/recovery.md)
tiffin pair                         # let this computer install and remove apps (hold PB1 2 s)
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
| `list` | apps running, kept and stopped: version, where (firmware, kept, ram), RAM held (most) / limit, how this computer uses each, permissions; "unlocked, N min" for an app a hold unlocked (`touch.md`) |
| `lock` | end every touch window: unlocked apps need a touch again (`touch.md`) |
| `search [WORDS]`, `info SOURCE` | apps in the indexes; a package's facts and checks |
| `install SOURCE [--ram]` | on the device (kept; `--ram`: until the next reboot) and its computer side here |
| `update [APP_ID...]` | newer releases of apps installed from a source |
| `remove APP_ID [--keep-data]`, `stop APP_ID\|PID`, `start APP_ID` | uninstall, with its data on the device unless kept (a touch); stop until the next boot (frees its RAM); start a kept app that isn't running |
| `usage` | what uses the device's RAM and storage: the firmware, each app, data left by removed apps |
| `firmware [update [--from LIST\|FILE] [--build B] [--wait] \| start straight\|wait \| boot]` | the firmware's version and updates; whether the bootloader waits at every start; `boot`: start the firmware from a waiting bootloader (`firmware.md`) |
| `sync [PKG...]` | set up this computer for the apps already on the device (also done by itself: below) |
| `APP COMMAND ...`, `run APP_ID COMMAND ...` | an app's declared commands (`tiffin APP help`) |
| `setup [status \| verify] [--new [--12] \| --import]` | the device's keys, once; `verify` checks your recovery phrase (touch) |
| `reset`, `backup FILE`, `restore FILE` | erase keys and app data; save and put back app data |
| `doctor [--udev-rule]` | what this computer and the device need, with fixes |
| `pair [--name NAME]`, `computers [rename\|unpair NAME\|KEY\|this]` | pair this computer under a name (a 2-second hold of PB1); list, rename or unpair paired computers |
| `ssh-agent [--key]` | an ssh-agent with the SSH key app's key (`ssh.md`) |
| `nostr [key \| sign [FILE\|-] \| encrypt\|decrypt NPUB TEXT \| signer [--relay URL]... [--connect URI] [--new]]` | the Nostr app's key; sign an event read as JSON; NIP-44; a remote signer (NIP-46) for Nostr apps (`nostr.md`) |
| `passkeys [remove SITE [USER] \| pin]` | the Security key app's passkeys (site, user, name; asks for its PIN), remove one, set or change the PIN (below) |
| `index [list\|add\|remove URL]` | app indexes |
| `tui` | the full-screen interface |
| `dev send TARGET HEX`, `dev package NAME` | developers: one raw frame; a signed package of a demo app from the xous-core build |

Every command: `-y/--yes` answers yes to every question (scripts), `--json` prints data (`list`,
`search`, `info`, `doctor`, `setup status`, `passkeys`), `COMMAND --help`. Without a terminal,
a question that wants text (a PIN) reads a line from stdin. Errors go to stderr with a hint
and exit status 1 (2 for usage errors). Colours follow the terminal and `NO_COLOR`.

## The TUI

`tiffin tui` (Textual) is Tiffin as an app, on the same core as the CLI:

| Tab | What |
| --- | --- |
| Apps | your apps by name, with a line about each (firmware apps are not shown). Selecting one opens its screen. A banner offers Set up while the Dabao has no keys |
| Get apps | search the indexes, Install from file… (a file browser for `.tfn`), an app's facts before Install or Until restart; App sources (indexes) folded away |
| Your Dabao | Setup (a new phrase shown once and checked back, your phrase, or none), Computers (Pair, Unpair), Backup (Back up…, Restore…, with a file browser), Check everything (the doctor), Erase (type ERASE) |

An app's screen comes from its `host.json`: an app that declares a `screen`
(`docs/app-commands.md`) gets a table of its rows, its main action (for Authenticator, Show
codes with a countdown; Enter copies a code), a form to add a row, and actions on the selected
row with a confirmation. An app with commands only gets them as buttons with forms; one used
through an adapter (a browser, `age`) says how. The Security key app's screen (the app with the
`fido` permission) also has Passkeys: whether a PIN is set and how many tries are left, Set
PIN or Change PIN, Show passkeys (asks for the PIN once per session), and Remove with a
confirmation. A list command's choice options (Ethereum's path: Ledger Live or Standard) are
picked above the table. The Nostr app's screen shows its npub and runs the remote signer: Start
shows the bunker address and a log of requests, Connect an app answers a `nostrconnect://`
address; the signer keeps going on other screens until Stop. Details (version, memory, what it can do),
Update, Stop and Remove app are folded away.

The top line says whether the Dabao is connected and whether it is set up, and what is going
on. When the Dabao waits for a touch, a dialog says so ("Hold your finger on the Dabao" for a
hold) until the operation ends. Results and errors are short notifications. The view refreshes
by itself every 5 s while idle (30 s through the development bridge) and finds the Dabao again
after a replug. Device calls run one at a time in a worker; the core's questions become
dialogs. Keys: `r` refresh, `l` lock (end touch windows), `q` quit, `Esc` back. An unlocked app's line
says for how long.

## How it is built

`tools/tiffin_cli/`: one core for both front ends.

| Module | What |
| --- | --- |
| `ops.py` | every operation (`Tiffin`): snapshot, install, update, remove, stop, sync and learning apps from the device, app commands, setup, reset, backup, restore, pairing, indexes, doctor. Returns values, raises `TiffinError(msg, hint)`, never prints |
| `ui.py` | how the core asks: confirm, type a word, ask, choose, touch, progress, the recovery words |
| `state.py` | `TIFFIN_HOME` (below) |
| `cli.py` | argparse commands and the terminal UI |
| `tui/` | the Textual app (`app.py`), an app's screen (`appview.py`), dialogs and the file picker (`screens.py`), and the UI bridge from worker threads (`bridge.py`) |
| `appcli.py`, `package.py`, `sources.py`, `bip39.py` | declared commands, packages, sources and indexes, BIP39 |
| `passkeys.py` | the security key's passkeys and PIN: CTAP 2.1 credential management and client PIN with python-fido2, over the FIDO interface (or the bridge's `fido` verb) |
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

`tiffin passkeys` talks to the Security key app the way a browser does, over the Dabao's FIDO
interface: python-fido2 lists FIDO devices and the CLI takes the one with `1d50:6197` (the
same udev rule covers it); with `board:` it goes through the bridge's `fido` verb.

## Install

1. **Resolve** the source; downloads go to `$TIFFIN_HOME/cache` (https only, 8 MiB at most).
2. **Check** the package (`tiffin-sdk/docs/package-format.md`): the manifest signature, that
   `app.img` is the signed code, the package signature over metadata and ELF, that the metadata
   matches the manifest, the declared commands. Any failure, or system permissions: refused.
3. **Show** the app's name and version, what it is, its developer, what it can do in plain
   words, its memory, and how it is used from this computer.
4. **Trust**: the first install of an app id records its developer (`$TIFFIN_HOME/trust.json`);
   a package for that id from another developer is refused (`--force` to accept). An index
   entry names the developer too, and a package signed by anyone else is refused.
5. **Device checks**: not older than the version running or kept (an old version gets the same
   keys, so a known bug in it would leak them); an app in the firmware is updated with the
   firmware. Another developer's app with the same id: warned (host tools see `ambiguous`).
6. **Confirm** (`--yes` to skip).
7. **Pairing**: a kept install needs this computer paired with the Dabao. If it isn't, it
   asks, creates `$TIFFIN_HOME/owner.key` if needed, and pairs it: the Dabao waits for a
   2-second hold of PB1 (`docs/app-store.md`). Up to four computers can be paired.
8. **Install**: the old version (if running) stops, the image is uploaded with the app's
   computer side (`host.json`, signed by the developer), stored (signed by this computer's
   key over the device's challenge) and started; the device must report the expected
   identity. The computer side is recorded (`docs/app-commands.md`), and the source for
   `tiffin update`.

**Other computers learn the apps from the Dabao.** The Dabao keeps each installed app's
computer side next to it. Any command that looks at the Dabao (and the TUI's refresh) reads the
ones this computer doesn't know, checks the developer's signature over them (with the
developer key the store holds for the app), and records them: `tiffin totp list` works on a new
computer without installing anything. A developer other than the one this computer knows for
the app is left alone. Apps loaded with `--ram` aren't kept, so `tiffin sync PKG.tfn` sets
them up from their package file.

`tiffin remove` removes a kept app from the store (signed by a paired computer), stops it,
removes its computer side, and deletes its data on the device after a touch of PB1
(`--keep-data` leaves it: installing the same app again brings it back). Its keys can't be
deleted: they come from the recovery phrase, so a reinstall has the same ones, and sealed blobs
kept on a computer open again.

## Local state (`TIFFIN_HOME`, default `~/.local/share/tiffin`)

| File | What |
| --- | --- |
| `owner.key` | this computer's pairing key (mode 600). Losing it: pair again from this or another computer |
| `trust.json` | app id → developer key, from the first install |
| `installed.json` | app id → source, version, where, and the app's computer side (`host`: commands, adapter) |
| `config.json` | `indexes`: index URLs |
| `cache/` | downloaded packages and the last copy of each index |
| `nostr-signer.json` | the Nostr remote signer's channel key (not the Nostr key), its relays and the apps that connected (mode 600; `nostr.md`) |

## Tests

- `python3 -m unittest discover -s tests/cli` (36 tests) runs the CLI against a fake device with
  the app manager's and store's checks (`tests/cli/fake_tiffin.py`) and a local web server for
  GitHub releases and an index. Covered: install, update, downgrade, other developer, index
  pin, tampered and malformed packages, system permissions, pairing (and a refused touch),
  unpairing, store full, remove, declared RAM and stopped apps, declared commands, a second
  computer learning apps from the device (and refusing a tampered computer side), `tiffin
  sync`, adapters. Also device setup (import, prefixes, bad checksum, a generated phrase stored
  only once confirmed, reset, signatures, single-use sessions), app data backup and restore,
  and BIP39 test vectors.
- `TIFFIN_FIDO_SIM=…/examples/sim python3 -m unittest tests/cli/test_passkeys.py` (needs fido2;
  skipped without the simulator) runs `tiffin passkeys` against the FIDO app's CTAP stack on
  this computer: no app, no PIN, setting a PIN (too short, typed differently), listing (PIN
  asked once), a wrong PIN and the tries left, which passkey to remove, saying no, changing the
  PIN, and the CLI's output.
- `python3 -m unittest discover -s tests/tui` (needs textual) drives the TUI headless against
  the same fake: install from a file through the file picker, the preview and pairing; an
  app's screen (add a row through its form, remove it after a confirmation); setup with your
  phrase; Check everything; a second computer seeing an app installed elsewhere; and with
  `TIFFIN_FIDO_SIM`, the Security key screen (set a PIN, show passkeys, remove one).

## Board results (2026-11-30, through the bridge)

| Step | Result |
| --- | --- |
| store cleared, firmware with the single manifest format flashed | dabao-console verified; keys kept (recovery words you brought) |
| `tiffin install` totp, age, fido 2.0.0 | kept, running, computer side set up; `tiffin totp list` shows the account kept since before |
| `tiffin tui`, headless through the bridge | the four apps in the table; `totp list` through its form returned the account |
| `tiffin passkeys` (2026-12-01) | list (empty, then a passkey a test made), a wrong PIN (7 tries left, restored by the right one), remove, change the PIN and back |

## Limits

- Three kept apps per device; images up to 256 KB.
- hidapi (macOS, Windows) is untested on hardware.
- Anti-rollback for `--ram` is in the CLI only; another host program can load an old version
  until the next reboot (revisit 41).
- The TUI has no live view of an app's own output.
