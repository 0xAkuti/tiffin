# tiffin

Host tool for [Tiffin](https://github.com/0xAkuti/tiffin), an app platform for the
[Dabao](https://baochip.com/dabao-intro/) board (Baochip-1x running Xous).

On a Dabao with Tiffin firmware, each app runs as a separate Xous process, isolated by the MMU.
The device's key service derives each app's keys from the device's master secret and the app's
identity (its developer's signing key and app id); no app can use another app's keys. Apps are
signed packages (`.tfn`) installed over USB without reflashing, and kept in the chip's RRAM, from
which their code runs. An app uses a secret only after the owner touches the board.

`tiffin` installs and manages these apps, sets up the device, and provides the computer side of
each app: its commands, the age plugin, the SSH agent. It has a terminal UI and a CLI.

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

## Usage

```sh
tiffin tui
```

| Tab | Contents |
| --- | --- |
| Apps | installed apps; each opens a screen with the app's data and actions (e.g. TOTP accounts and codes) |
| Get apps | search the app indexes, install from an index or a `.tfn` file |
| Your Dabao | setup (recovery phrase), pairing computers, backup and restore, device check, erase |

Keys: `r` refresh, `l` close touch windows, `q` quit.

Everything in the TUI is also a CLI command, for scripts and terminals:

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

`SOURCE` is an app name from an index, a `.tfn` file, an https URL, or `github:OWNER/REPO`. All
commands take `--help`; `--json` prints machine-readable output.

## Apps

From [tiffin-apps](https://github.com/0xAkuti/tiffin-apps):

- **Security key.** A FIDO2 (CTAP 2.1) authenticator on the Dabao's FIDO HID interface.
  Browsers use it for passkeys and security-key logins; it supports a PIN and the hmac-secret
  extension. OpenSSH uses it for `ecdsa-sk` keys: SSH logins and git commit signing.
- **age.** An [age](https://age-encryption.org) identity whose private keys stay on the device:
  X25519, and ML-KEM-768 + X25519 for post-quantum `age1pq1` recipients. `age-plugin-tiffin
  --identity > id.txt` writes the identity file; `age -d -i id.txt` decrypts, and the device
  unwraps each file key after a touch.
- **Authenticator.** TOTP (RFC 6238) accounts stored on the device. The secret never leaves
  it; the device computes the codes after a touch. `tiffin totp add NAME`, `tiffin totp code`.
- **SSH key.** An Ed25519 key generated on the device. `tiffin ssh-agent` runs an ssh-agent
  that forwards each signature request to the device.
- **Ethereum.** Accounts derived from the device's recovery phrase (BIP-44, `m/44'/60'`), the
  same as in other wallets. Signs transactions (legacy, EIP-2930, EIP-1559), personal messages
  and hashed EIP-712 data after a touch. Implements Ledger's Ethereum app protocol over HID
  (firmware built with `ledger-compat`).

Other developers' apps are built with the [Tiffin SDK](https://github.com/0xAkuti/tiffin-sdk) and
installed the same way.

## Touch

The board has two touch pads:

- PB1: a tap approves the waiting request. Pairing, reset and restore require a 2 s hold. For
  age and SSH, a 2 s hold also approves further requests from that app for 5 minutes.
- PC1: refuses the waiting request. With no request waiting, closes all touch windows.

## Documentation

- [CLI and TUI](https://github.com/0xAkuti/tiffin/blob/main/docs/tiffin-cli.md)
- [Touch](https://github.com/0xAkuti/tiffin/blob/main/docs/touch.md)
- [Security model](https://github.com/0xAkuti/tiffin/blob/main/docs/security.md)
- [App SDK](https://github.com/0xAkuti/tiffin-sdk/blob/main/docs/developer-guide.md)

## License

Apache-2.0
