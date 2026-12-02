# tiffin

The command line and terminal UI for [Tiffin](https://github.com/0xAkuti/tiffin): isolated
security apps on the [Dabao](https://baochip.com/dabao-intro/) (Baochip-1x). Install apps on
your Dabao without reflashing, use them from your computer, and keep its keys and data safe.

Each app runs as its own process on the device, with its own keys, and uses a secret only after
you touch the board: a tap of the PB1 pad approves, a touch of PC1 refuses.

## Install

```sh
uv tool install tiffin
```

This gives you two commands: `tiffin`, and `age-plugin-tiffin` for [age](https://age-encryption.org).
To try it without installing: `uvx tiffin doctor`.

You need a Dabao running the Tiffin firmware
([building it](https://github.com/0xAkuti/tiffin/blob/main/docs/BUILD.md)), plugged into this
computer. On Linux, `tiffin doctor --udev-rule` prints the udev rule that lets your user open
it; macOS and Windows use hidapi, installed with the package.

## Use

```sh
tiffin doctor                     # finds the Dabao and checks what this computer needs
tiffin setup                      # the device's keys, once (recovery words shown once, or imported)
tiffin pair                       # let this computer install and remove apps (hold PB1 for 2 s)
tiffin search                     # apps in your indexes
tiffin install totp               # kept on the device, with its commands here
tiffin totp add github            # an app's own commands
tiffin totp code                  # touch PB1 when asked
tiffin list                       # what runs, and the RAM each app holds
tiffin tui                        # all of it, full screen
```

Tiffin's own apps ([tiffin-apps](https://github.com/0xAkuti/tiffin-apps); SSH key and Ethereum
install from a `.tfn` package until they are in the index):

| App | What it does on your computer |
| --- | --- |
| Security key | passkeys and FIDO2 for websites; SSH logins and git signing with `ecdsa-sk` keys |
| age | `age -d -i identity.txt` decrypts with a key that stays on the Dabao, post-quantum (`age1pq1`) too: `age-plugin-tiffin --identity > identity.txt` |
| Authenticator | TOTP codes: `tiffin totp code` |
| SSH key | an `ssh-ed25519` key: `tiffin ssh-agent` |
| Ethereum | your recovery phrase's accounts, signed with a touch; with firmware built with `ledger-compat`, wallets use it as a Ledger |

A 2-second hold of PB1 unlocks age or SSH signing for 5 minutes, so a folder of files or a
rebase doesn't need a touch each; `tiffin lock` or a touch of PC1 ends it.

Install sources: an app name from an index, a `.tfn` package file, an https URL, or
`github:OWNER/REPO` (a release's package). `tiffin install … --ram` runs an app only until the
Dabao restarts. Every command has `--help`; `--json` prints data for scripts.

## More

- [The `tiffin` command](https://github.com/0xAkuti/tiffin/blob/main/docs/tiffin-cli.md)
- [Touches and touch windows](https://github.com/0xAkuti/tiffin/blob/main/docs/touch.md)
- [What it protects against](https://github.com/0xAkuti/tiffin/blob/main/docs/security.md)
- [Writing your own app](https://github.com/0xAkuti/tiffin-sdk/blob/main/docs/developer-guide.md)

Apache-2.0.
