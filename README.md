# Tiffin

[![Tiffin: a security device you can install apps on](docs/images/tiffin-cover.jpg)](https://vimeo.com/1255535094/87e7d73bed)

**[Watch the demo](https://vimeo.com/1255535094/87e7d73bed)** · **[Try it in the browser](https://tiffin.akuti.xyz/manage/)** ·
[Docs](https://tiffin.akuti.xyz/docs/) · [The 42 attacks](https://tiffin.akuti.xyz/docs/concepts/malicious-app/)

- Tiffin turns the [Dabao](https://baochip.com/dabao-intro/) (Baochip-1x) into a security device you install
  apps on. Each app runs as its own Xous process, isolated by the MMU, with its own keys. No secret is used until
  you touch the board.
- A malicious app with a valid signature tried 42 ways to get at the other apps. All 42 were stopped on the board.
- It uses the MMU, all four BIO cores (touch pads, Keccak), the SHA-3 engine, RRAM (apps run from it in place),
  the TRNG, key slots and USB.

Built for the Dabao Open Hardware Hackathon 2026. Anyone can write an app with the
[Tiffin SDK](https://github.com/0xAkuti/tiffin-sdk) and publish it; people install it without reflashing.

## Repositories

| Repository | What |
| --- | --- |
| [tiffin](https://github.com/0xAkuti/tiffin) (this one) | CLI and TUI, age plugin, SSH agent, the malicious-app demo, the board bridge, the pinned firmware build |
| [xous-core, branch `tiffin`](https://github.com/0xAkuti/xous-core/tree/tiffin) | The firmware, about 200 commits on Xous: the DMA lockdown, caller checks, key service, runtime installs, apps running from RRAM, touch and Keccak on the BIO, a USB device built from the apps |
| [tiffin-sdk](https://github.com/0xAkuti/tiffin-sdk) | `cargo tiffin`, the manifest format and the app API |
| [tiffin-apps](https://github.com/0xAkuti/tiffin-apps) | The 17 apps and the catalog |
| [tiffin-web](https://github.com/0xAkuti/tiffin-web) | The web manager, the landing page and the docs at [tiffin.akuti.xyz](https://tiffin.akuti.xyz) |

## For judges

| Criterion | Where to look |
| --- | --- |
| Works | [The demo video](https://vimeo.com/1255535094/87e7d73bed): everything live on the board, with real touches |
| New | Isolated apps installed at runtime on a microcontroller, each with its own keys and USB interfaces ([isolation](https://tiffin.akuti.xyz/docs/concepts/isolation/)) |
| Secure | [42 attacks by a malicious app](https://tiffin.akuti.xyz/docs/concepts/malicious-app/), and what Tiffin doesn't protect against ([security model](https://tiffin.akuti.xyz/docs/concepts/security-model/)) |
| Open | Five public repos, a [pinned firmware build](https://tiffin.akuti.xyz/docs/contribute/build-firmware/), the SDK on [crates.io](https://crates.io/crates/cargo-tiffin), the CLI on [PyPI](https://pypi.org/project/tiffin/) |
| Uses the silicon | MMU, all four BIO cores, SHA-3 engine, RRAM execute-in-place, TRNG, key slots, USB ([architecture](https://tiffin.akuti.xyz/docs/concepts/architecture/)) |

## Apps

What runs on a Dabao today, each app isolated from the others:

- **Security key**: FIDO2 with passkeys and a PIN, for websites, and for SSH logins and git
  signing (`ecdsa-sk`).
- **age**: decrypts files, also post-quantum ones (ML-KEM-768 + X25519, age 1.3's `age1pq1`).
- **Authenticator**: TOTP codes; accounts stay on the device.
- **SSH key**: an `ssh-ed25519` key, and a post-quantum `ssh-mldsa44-ed25519` one, behind `tiffin ssh-agent`.
- **OpenPGP card** and **PIV card**: smart cards for GnuPG and OpenSC.
- **PQ Account**: leanSPHINCS signatures (ethereum/lean-sphincs) for a post-quantum Ethereum smart account.
- **Ethereum** (speaks Ledger's protocol), **Nostr**, **Passwords**, **Typer** (a keyboard), **Mouse**,
  **Media keys**, **Dice**, **Blackjack**: 17 apps in all, in the [catalog](https://tiffin.akuti.xyz/apps/).
- **Yours**: the SDK builds, signs and packages an app in its own repository. An app can declare its
  own USB interfaces: a security key, a smart card, a keyboard or mouse, Ledger's channel.

Every secret is used only after a touch of the Dabao's touch pad (a BIO core runs the sensor): a
tap of PB1 approves, a touch of PC1 refuses, and a 2-second hold unlocks age or SSH signing for 5 minutes
(`tiffin lock` ends it; [touches](https://tiffin.akuti.xyz/docs/use/touch/)). Kept apps run their code in place from the on-chip RRAM, so
five or six run at once in the chip's 2 MiB of RAM. A malicious app with a valid manifest tries 42
ways to get at the others: all stopped ([malicious app](https://tiffin.akuti.xyz/docs/concepts/malicious-app/)). What this protects against,
and what it doesn't: [security model](https://tiffin.akuti.xyz/docs/concepts/security-model/).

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

Or in the browser, nothing to install: [the manager](https://tiffin.akuti.xyz/manage/)
(Chrome or Edge, over WebHID) installs and manages apps, runs their screens, decrypts and encrypts
with age, and sets up, pairs and backs up the Dabao.

Make an app: `cargo install cargo-tiffin`, then `cargo tiffin new` ([Build apps](https://tiffin.akuti.xyz/docs/develop/overview/)).

## Docs

The documentation is at [tiffin.akuti.xyz/docs](https://tiffin.akuti.xyz/docs/): using a Dabao, the apps, guides, building
apps, how Tiffin works, the reference and the internals. Its source is in
[tiffin-web](https://github.com/0xAkuti/tiffin-web/tree/main/docs). `docs/BUILD.md` here holds the firmware
build pins and Tiffin's patches to xous-core.

## Layout

| Path | What |
| --- | --- |
| `tools/tiffin_cli/`, `tools/tiffinlib.py` | the CLI and TUI (one core), the age plugin, and the host library (`pyproject.toml`) |
| `tools/tiffin`, `tools/age-plugin-tiffin` | the same, run from this checkout |
| `tools/tiffin-evil-demo` | the malicious-app demo |
| [`bridge/`](bridge/README.md), `tools/board` | a least-privilege SSH bridge for flashing and testing a Dabao on a remote host: how the build machine ran every test on a real board |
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
