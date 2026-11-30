# tiffin CLI

Status: working on the board (2026-11-28). The design of the whole app system is in
`docs/apps.md`.

```sh
pipx install git+https://github.com/0xAkuti/tiffin    # tiffin, age-plugin-tiffin, tiffin-totp
tiffin doctor                       # finds the device and checks everything the CLI needs
tiffin setup                        # the device's keys, once (docs/recovery.md)
tiffin backup ~/dabao.tfb           # app data (passkeys, PIN, TOTP), sealed to this device
tiffin search [WORDS]               # apps in your indexes
tiffin info totp                    # show and check, without installing
tiffin install totp                 # stays on the device, starts at every boot
tiffin install ./notes-0.1.0.tfn --ram      # until the next reboot
tiffin update                       # newer releases of what you installed from a source
tiffin remove io.github.0xakuti.tiffin.totp
tiffin list
```

A source is a `.tfn` file, an https URL, `github:OWNER/REPO[@TAG][#APP]` (a GitHub
release's `.tfn` asset), or an app name from an index. From this checkout without
installing: `tools/tiffin …` (same for `tools/age-plugin-tiffin`, `tools/tiffin-totp`).

## Finding the device

No configuration: on Linux the CLI looks for the hidraw node whose report descriptor is the
Tiffin frames interface (usage page 0xFF42); elsewhere it asks hidapi for `1d50:6197` with that
usage page. `tiffin doctor` reports what it found. Linux gives hidraw nodes to root only by
default; `tiffin doctor` prints the one-line udev rule that lets the logged-in user use the
device (`TAG+="uaccess"`). `TIFFIN_TRANSPORT` overrides: `hid:/dev/hidrawN`, `usb:<hidapi path>`,
or `board:/path/to/tools/board` (the development bridge).

## Install

1. **Resolve** the source; downloads go to `$TIFFIN_HOME/cache` (https only, 8 MiB at most).
2. **Check** the package (`tiffin-sdk/docs/package-format.md`): the manifest signature, that
   `app.img` is the signed code, the package signature over metadata and ELF, that the metadata
   matches the manifest. Any failure: refused.
3. **Show** app id, version, description, developer fingerprint, identity, each permission in
   plain words, and the host tool the app needs.
4. **Trust**: the first install of an app id records its developer (`$TIFFIN_HOME/trust.json`);
   a package for that id from another developer is refused (`--force` to accept). An index
   entry names the developer too, and a package signed by anyone else is refused.
5. **Device checks**: system permissions are refused (only firmware has them); not older than
   the version running or kept (an old version gets the same keys, so a known bug in it would
   leak them; `--allow-downgrade` for `--ram` only); an app in the firmware is updated with
   the firmware. Another developer's app with the same id: warned (host tools see `ambiguous`).
6. **Confirm** (`--yes` to skip).
7. **Owner**: the first kept install asks to make this computer the device's owner, creates
   `$TIFFIN_HOME/owner.key` and enrolls it. A device owned by another key is refused.
8. **Install**: the old version (if running) stops, the image is uploaded, stored (signed by
   the owner over the device's challenge) and started; the device must report the expected
   identity. The source is recorded for `tiffin update`.

`tiffin remove` removes a kept app from the store (owner-signed) and stops it. Its keys stay in
the key service: installing the same app again brings back access to its sealed data.

**The computer side** (`docs/app-commands.md`): an app's package can declare its commands
(`tiffin totp add ...`) or name a built-in adapter (age, browser). Install sets them up and says
how to use the app, and remove takes them away. On another computer, `tiffin sync` sets up the
apps already on the device, and `tiffin doctor` lists the ones it hasn't set up yet.

`tiffin list` shows each app's RAM: held now, the most held so far (in brackets), and the
limit its manifest declares. Then come the apps that ended by themselves, with the reason
(exited, crashed, ran out of RAM), and whether they start again (`docs/ram.md`).

## Local state (`TIFFIN_HOME`, default `~/.local/share/tiffin`)

| File | What |
| --- | --- |
| `owner.key` | the owner key (mode 600). Back it up: without it, the device's apps can't be changed |
| `trust.json` | app id → developer key, from the first install |
| `installed.json` | app id → source, version, where (kept, ram, firmware), for `tiffin update` |
| `config.json` | `indexes`: index URLs (`tiffin index add/remove`) |
| `cache/` | downloaded packages and the last copy of each index |

## Developer commands

| Command | What |
| --- | --- |
| `tiffin send TARGET HEX` | one raw frame, e.g. `tiffin send com.example.notes 01` |
| `tiffin unload APP_ID\|PID` | stop an installed app until the next boot |
| `tiffin install PKG --bundle` | put an app into the firmware's signed apps bundle and reflash (needs a xous-core checkout and Docker; `--no-flash` writes the bundle only) |
| `tiffin remove APP_ID --bundle` | the same without it (dabao-console only with `--force`: the bridge needs its console) |
| `tiffin package NAME`, `tiffin init NAME...` | packages from the xous-core build (format 1), the bundle's record |

Building and signing apps is `cargo tiffin` (tiffin-sdk). `load` and `keep` from earlier versions
still work (`install --ram`, `install`).

## Tests

`python3 -m unittest discover -s tests/cli` runs the CLI against a fake device with the app
manager's and store's checks (`tests/cli/fake_tiffin.py`) and a local web server for GitHub
releases and an index: install, update, downgrade, other developer, index pin, tampered
packages, system permissions, owner setup and refusal, store full, remove, discovery, and
device setup (import, prefixes, bad checksum, a generated phrase stored only once confirmed,
reset, owner signatures, single-use sessions), app data backup and restore (round trip, damage,
other setups, the same words after a reset), with BIP39 test vectors, and declared RAM and
stopped apps in `tiffin list`, and declared commands (encoding, replies, filters, typed
arguments, malformed declarations refused, a name clash, another version, `tiffin sync` on a
second computer, adapters).

## Board results (2026-11-28, through the bridge)

| Step | Result |
| --- | --- |
| `tiffin install hello-0.1.0.tfn` (built by `cargo tiffin` in its own repository, its own developer key) | kept and running in 25 s; replaced the copy loaded for an earlier test (same identity) |
| `host/hello.py hello / seal / unseal` (the template's host program) | "hello, Tiffin developers"; a sealed note came back |
| reflash without age and TOTP in the firmware | hello started from the store by itself |
| `tiffin search`, `tiffin install totp`, `tiffin install age` (index + GitHub release, served locally) | both kept and running; developer matched the index |
| TOTP blob and age file made by the old firmware apps | opened by the SDK-built apps (same identity, same keys); code matched an independent computation |
| live age tests (`TIFFIN_LIVE=1 tests/age`) against the kept age | 10 of 10 |

## Limits

- Three kept apps per device; images up to 256 KB.
- `--bundle` needs xous-core and Docker; flashing outside the bridge is left to the UF2 drive.
- hidapi (macOS, Windows) is untested on hardware.
- Anti-rollback for `--ram` is in the CLI only; another host program can load an old version
  until the next reboot (revisit 41).
