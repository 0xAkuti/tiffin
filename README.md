# Bao

An open platform for isolated security apps on the [Dabao](https://baochip.com/dabao-intro/)
(Baochip-1x). Small apps (age decryption, TOTP, later FIDO2) run as separate Xous processes;
the MMU isolates their memory, and a key service, running as the one process the chip's
COREUSER hardware trusts with key slots, gives each app its own key namespace.

Built for the Dabao Open Hardware Hackathon (deadline 2026-12-15).

## Status

Early. What exists today:

- `bridge/`: a least-privilege SSH bridge for flashing and testing a Dabao on a remote
  board host (serial UF2 upload, no USB mass storage, no shell). Tested end to end against
  a simulated board (`tests/bridge`). Not yet installed on real hardware.
- `docs/day1.md`: what the xous-core source says about isolation on this chip, including a
  likely BIO DMA hole and missing caller checks in the stock keystore and USB services.
- `tools/xous-build`: reproducible xous-core builds in a pinned container (`docs/BUILD.md`).

Not yet written: the key service, the apps, the `bao` CLI.

## Layout

| Path | What |
| --- | --- |
| `bridge/` | Board-host side of the bridge: gate, udev rules, sshd drop-in, installer |
| `tools/board` | Dev-machine client for the bridge |
| `tools/xous-build` | `cargo xtask` inside the pinned builder image |
| `docker/` | Builder image definition |
| `tests/bridge/` | Fake board on a pty, plus gate and client tests |
| `docs/` | Build pins, day-1 findings |

## Tests

```sh
uv venv .venv && uv pip install --python .venv/bin/python pyserial==3.5 progressbar2==4.5.0 pytest
.venv/bin/pytest tests/bridge
```

## License

Apache-2.0, matching xous-core.
