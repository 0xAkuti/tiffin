# Tiffin

An open platform for isolated security apps on the [Dabao](https://baochip.com/dabao-intro/)
(Baochip-1x). Apps (age decryption, TOTP, yours) run as separate Xous processes; the MMU
isolates their memory, and a key service gives each app its own keys, derived from who
signed it and its app id. Anyone can write an app in their own repository with the
[Tiffin SDK](https://github.com/0xAkuti/tiffin-sdk) and publish it; people install it with one command,
without reflashing.

Built for the Dabao Open Hardware Hackathon (deadline 2026-12-15).

What runs on a Dabao today, each app isolated from the others:

- **Security key**: FIDO2 with passkeys and a PIN, for websites, and for SSH logins and git
  signing (`ecdsa-sk`).
- **age**: decrypts files, also post-quantum ones (ML-KEM-768 + X25519, age 1.3's `age1pq1`).
- **Authenticator**: TOTP codes; accounts stay on the device.
- **SSH key**: an `ssh-ed25519` key behind `tiffin ssh-agent`.
- **Yours**: the SDK builds, signs and packages an app in its own repository.

Every secret is used only after a touch of the Dabao's touch pad (a BIO core runs the sensor): a
tap of PB1 approves, a touch of PC1 refuses, and a 2-second hold unlocks age or SSH signing for 5 minutes
(`tiffin lock` ends it; `docs/touch.md`). Kept apps run their code in place from the on-chip RRAM, so
five or six run at once in the chip's 2 MiB of RAM. A malicious app with a valid manifest tries 34
ways to get at the others: all stopped (`docs/malicious-app.md`). What this protects against,
and what it doesn't: `docs/security.md`.

## Use

```sh
uv tool install tiffin                               # tiffin (CLI and TUI), age-plugin-tiffin
tiffin doctor                                        # finds the Dabao plugged into this computer
tiffin search
tiffin install totp                                  # Tiffin's apps: github.com/0xAkuti/tiffin-apps
tiffin totp add github JBSWY3DPEHPK3PXP && tiffin totp code
tiffin install age && age-plugin-tiffin --identity > tiffin.txt
tiffin tui                                           # all of it, full screen
```

Or in the browser, nothing to install: [tiffin-web](https://github.com/0xAkuti/tiffin-web)
(Chrome or Edge, over WebHID) installs and manages apps, runs their screens, decrypts and encrypts
with age, and sets up, pairs and backs up the Dabao.

Make an app: `cargo install --git https://github.com/0xAkuti/tiffin-sdk cargo-tiffin`, then
`cargo tiffin new` (`tiffin-sdk/docs/developer-guide.md`).

## Docs

| Doc | What |
| --- | --- |
| `docs/apps.md` | the app system: SDK, packages, releases, indexes, install, trust |
| `docs/tiffin-cli.md` | the `tiffin` command |
| `docs/app-identity.md` | app identity, manifests, the key service |
| `docs/usb-router.md` | how programs on the computer talk to apps |
| `docs/hot-install.md`, `docs/app-store.md` | installing without reflashing; the owner-signed store |
| `docs/app-data.md` | small sealed records apps keep on the device |
| `docs/recovery.md` | `tiffin setup`: the device's keys, recovery words shown once or imported; app data backups |
| `docs/age.md`, `docs/totp.md`, `docs/fido.md` | the apps: age, TOTP, the FIDO2 security key |
| `docs/ssh.md` | SSH logins and git commit signing with the security key |
| `docs/eth.md`, `docs/nostr.md` | the Ethereum app (the Dabao as a Ledger, your accounts) and the Nostr app (a remote signer) |
| `docs/ethpq.md` | the Ethereum PQ app: post-quantum signatures, on the chip's SHA-3 engine and BIO cores |
| `docs/passwords.md` | the Passwords app: logins kept on the Dabao, passwords made by its random number generator |
| `docs/games.md` | Dice and Blackjack: signed rolls, and a deck the Dabao locks in before dealing |
| `docs/guides/` | using the Dabao with other programs: SSH and git, disk and Bitwarden unlock, Nostr apps, passkey wallets |
| `docs/security.md` | the threat model: what is protected, against whom, and the known gaps |
| `docs/malicious-app.md` | a malicious app against the isolation: 34 attacks stopped |
| `docs/ram.md` | RAM limits per app, code run from the store |
| `docs/demo.md` | the three-minute demo, with the commands |
| `docs/day1.md` | what the xous-core source says about isolation on this chip |
| `docs/BUILD.md` | building the firmware, pins, Tiffin's patches to xous-core |
| `docs/publishing.md` | pushing the repositories |

## Layout

| Path | What |
| --- | --- |
| `tools/tiffin_cli/`, `tools/tiffinlib.py` | the CLI and TUI (one core), the age plugin, and the host library (`pyproject.toml`) |
| `tools/tiffin`, `tools/age-plugin-tiffin` | the same, run from this checkout |
| `tools/tiffin-evil-demo` | the malicious-app demo |
| `bridge/`, `tools/board` | a least-privilege SSH bridge for flashing and testing a Dabao on a remote host |
| `tools/xous-build`, `docker/` | reproducible firmware builds in a pinned container |
| `tests/` | CLI and TUI (fake device), age plugin, bridge, FIDO |

## Tests

```sh
python3 -m unittest discover -s tests/cli      # CLI against a fake device and a local "GitHub"
python3 -m unittest discover -s tests/age      # age plugin against a fake device (TIFFIN_LIVE=1: the board)
uv venv .venv && uv pip install --python .venv/bin/python pyserial==3.5 progressbar2==4.5.0 pytest
.venv/bin/pytest tests/bridge
```

## License

Apache-2.0, matching xous-core.
