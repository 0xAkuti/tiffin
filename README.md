# Bao

An open platform for isolated security apps on the [Dabao](https://baochip.com/dabao-intro/)
(Baochip-1x). Apps (age decryption, TOTP, yours) run as separate Xous processes; the MMU
isolates their memory, and a key service gives each app its own keys, derived from who
signed it and its app id. Anyone can write an app in their own repository with the
[Bao SDK](https://github.com/0xAkuti/bao-sdk) and publish it; people install it with one command,
without reflashing.

Built for the Dabao Open Hardware Hackathon (deadline 2026-12-15).

## Use

```sh
pipx install git+https://github.com/0xAkuti/bao     # the bao CLI, age-plugin-bao, bao-totp
bao doctor                                        # finds the Dabao plugged into this computer
bao search
bao install totp                                  # Bao's apps: github.com/0xAkuti/bao-apps
bao-totp add github JBSWY3DPEHPK3PXP && bao-totp code
bao install age && age-plugin-bao --identity > bao.txt
```

Make an app: `cargo install --git https://github.com/0xAkuti/bao-sdk cargo-bao`, then
`cargo bao new` (`bao-sdk/docs/developer-guide.md`).

## Docs

| Doc | What |
| --- | --- |
| `docs/apps.md` | the app system: SDK, packages, releases, indexes, install, trust |
| `docs/bao-cli.md` | the `bao` command |
| `docs/app-identity.md` | app identity, manifests, the key service |
| `docs/usb-router.md` | how programs on the computer talk to apps |
| `docs/hot-install.md`, `docs/app-store.md` | installing without reflashing; the owner-signed store |
| `docs/age.md`, `docs/totp.md` | the two apps |
| `docs/malicious-app.md` | a malicious app against the isolation: 21 attacks stopped |
| `docs/day1.md` | what the xous-core source says about isolation on this chip |
| `docs/BUILD.md` | building the firmware, pins, Bao's patches to xous-core |
| `docs/publishing.md` | pushing the repositories |

## Layout

| Path | What |
| --- | --- |
| `tools/bao_cli/`, `tools/baolib.py` | the CLI, host tools and the host library (`pyproject.toml`) |
| `tools/bao`, `tools/age-plugin-bao`, `tools/bao-totp` | the same, run from this checkout |
| `tools/bao-evil-demo` | the malicious-app demo |
| `bridge/`, `tools/board` | a least-privilege SSH bridge for flashing and testing a Dabao on a remote host |
| `tools/xous-build`, `docker/` | reproducible firmware builds in a pinned container |
| `tests/` | CLI (fake device), age plugin, bridge |

## Tests

```sh
python3 -m unittest discover -s tests/cli      # CLI against a fake device and a local "GitHub"
python3 -m unittest discover -s tests/age      # age plugin against a fake device (BAO_LIVE=1: the board)
uv venv .venv && uv pip install --python .venv/bin/python pyserial==3.5 progressbar2==4.5.0 pytest
.venv/bin/pytest tests/bridge
```

## License

Apache-2.0, matching xous-core.
