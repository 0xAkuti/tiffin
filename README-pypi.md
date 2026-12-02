# tiffin

Command-line tool and terminal UI for [Tiffin](https://github.com/0xAkuti/tiffin), an app
platform for the [Dabao](https://baochip.com/dabao-intro/) board (Baochip-1x, Xous). It installs,
removes and runs Tiffin apps on a Dabao over USB.

## Requirements

- A Dabao running Tiffin firmware ([build](https://github.com/0xAkuti/tiffin/blob/main/docs/BUILD.md)).
- Python 3.9 or later.
- Linux: read/write access to the device's hidraw node. `tiffin doctor --udev-rule` prints a udev rule.
- macOS, Windows: hidapi (installed as a dependency).

## Install

```sh
uv tool install tiffin
```

Installs two commands: `tiffin` and `age-plugin-tiffin`.

## Commands

| Command | Description |
| --- | --- |
| `tiffin doctor` | find the device, check host and device requirements |
| `tiffin setup` | create or import the device's recovery phrase (once) |
| `tiffin pair` | authorize this computer to install and remove apps (2 s hold of PB1) |
| `tiffin search`, `tiffin info SOURCE` | list apps in the configured indexes, show a package |
| `tiffin install SOURCE` | install an app; `--ram`: until the next restart only |
| `tiffin remove APP`, `tiffin stop APP` | remove an app, stop it until the next restart |
| `tiffin list` | running and installed apps, RAM per app |
| `tiffin lock` | close all touch windows |
| `tiffin backup FILE`, `tiffin restore FILE` | app data, encrypted to the device |
| `tiffin APP COMMAND` | an app's own commands, e.g. `tiffin totp code` |
| `tiffin tui` | terminal UI for all of the above |

`SOURCE` is an app name from an index, a `.tfn` file, an https URL, or `github:OWNER/REPO`. All
commands take `--help`; `--json` prints machine-readable output.

## Apps

| App | Host side |
| --- | --- |
| Security key (FIDO2) | browsers; `ecdsa-sk` keys for SSH and git signing |
| age | `age-plugin-tiffin --identity > id.txt`, then `age -d -i id.txt`; X25519 and `age1pq1` |
| Authenticator (TOTP) | `tiffin totp add NAME`, `tiffin totp code` |
| SSH key (Ed25519) | `tiffin ssh-agent` |
| Ethereum | Ledger protocol (firmware built with `ledger-compat`) |

Source and releases: [tiffin-apps](https://github.com/0xAkuti/tiffin-apps). The index lists age,
fido, hello and totp; SSH key and Ethereum install from `.tfn` files.

## Touch

Every use of an app's secret waits for a touch on the device:

- PB1: tap approves. A 2 s hold is required for pairing, reset and restore; for age and SSH it
  also approves further requests from that app for 5 minutes.
- PC1: refuses the waiting request. With no request waiting, closes all touch windows.

## Documentation

- [CLI](https://github.com/0xAkuti/tiffin/blob/main/docs/tiffin-cli.md)
- [Touch](https://github.com/0xAkuti/tiffin/blob/main/docs/touch.md)
- [Security model](https://github.com/0xAkuti/tiffin/blob/main/docs/security.md)
- [App SDK](https://github.com/0xAkuti/tiffin-sdk/blob/main/docs/developer-guide.md)

## License

Apache-2.0
