# bao CLI

Status: working on the board through the bridge (2026-11-28).

`tools/bao` manages which apps a Dabao runs. Using an app is the job of that app's own host
tool (`age` with `age-plugin-bao`, later a TOTP client), which talks to it through the USB
router (`docs/usb-router.md`).

```sh
bao list                         # what the device runs, from the router's app table
bao info bao-age.baopkg          # show and check a package
bao install bao-age.baopkg       # check, confirm, rebuild the bundle, flash, verify
bao remove org.bao.probe
bao package bao-age              # developer: package an app from the xous-core build
bao init dabao-console bao-probe bao-age   # record what the device runs today
bao send org.bao.age 01          # developer: one raw frame
bao load bao-age.baopkg          # start an app now without reflashing (docs/hot-install.md)
bao unload org.bao.age
bao owner init && bao owner enroll   # once (docs/app-store.md)
bao keep bao-age.baopkg          # load and keep: starts at every boot, owner-signed
bao forget org.bao.age
```

Host library: `tools/baolib.py` (frames, transport, manifests), shared with
`age-plugin-bao`. Standard library plus `python3-cryptography` for signature checks.

## Packages

A `.baopkg` is a zip: `app.elf`, `app.img` (the runtime image for `bao load`), `manifest.bin`
(the 240-byte developer-signed Bao manifest,
`docs/app-identity.md`) and `bao-package.json` (`{"format": 1, "name": "<program name>"}`).
`bao package NAME` builds one from `xous-core/target/.../release/NAME` and `NAME.baoapp`.

## Install

`bao install` puts an app in the signed apps bundle, so it survives reboots; `bao load` starts
it at once without reflashing, until the next reboot (`docs/hot-install.md`). Installing means
rebuilding the signed apps bundle and flashing it. The loader, kernel and
services stay as they are, and apps keep their keys: keys follow the app identity
(developer key + app id), not the app's position in the bundle.

`bao install PKG`:

1. Checks the developer signature (refuses an invalid one) and shows app id, version,
   developer key fingerprint, identity, code hash and each permission with what it allows.
   System permissions (`host-console`, `reset`, `keystore-admin`) get a warning.
2. Compares with the installed set:
   - same app id, same developer: an update; it keeps its keys. Older versions are refused
     unless `--allow-downgrade` (an old version may have known bugs).
   - same app id, **different developer**: refused unless `--force`. It would be a different
     app (no access to the installed one's keys) that could impersonate it to host programs
     that don't pin the identity.
   - more than 8 apps (the loader's identity table): refused.
3. Asks for confirmation (`--yes` to skip).
4. Builds the bundle with xous-core's tools in the builder image: `xous-create-detached-app`
   (which also checks each manifest's code hash against its ELF) and `xous-sign-image` with
   the owner key (on dabao, the public developer key).
5. Flashes it (with `BAO_TRANSPORT=board:…` through the bridge; otherwise it prints the
   file to flash), waits for the device, and checks that the router lists the app as
   verified with the expected identity.

`bao remove APP_ID` does the same without that app. Its keys stay in the key service and come
back if the same app is installed again. dabao-console can't be removed without `--force`:
the bridge needs its console to reboot the board for flashing.

The installed set (packages and their order) lives in `$BAO_HOME` (default
`~/.local/share/bao`), because the gate can't read the flash back. `bao list` says when the
device and the local set differ.

## Board results (2026-11-28, through the bridge)

| Step | Result |
| --- | --- |
| `bao list` | console, probe, age with developer `f8d612f1838b9601`, identities, permissions |
| `bao remove org.bao.probe` | bundle rebuilt and flashed in 47 s; age moved from PID 10 to 9 and still decrypts with the same key |
| install tampered package (version flipped after signing) | refused: invalid signature |
| install probe v1, then v2 (same developer) | installed and verified; v2 has the same identity and the same X25519 key as v1 (`1480deee…`) |
| install v1 over v2 | refused (downgrade) |
| install the probe signed by another key as `org.bao.probe` | refused, with the reason |
| `bao remove org.bao.dabao-console` | refused |

## Limits

- Needs this repo's xous-core checkout and Docker to build bundles; a released CLI would ship
  the two bundle tools.
- Flashing outside the bridge is left to the user (uf2send or the UF2 drive).
- The owner key is the public developer key on dabao, so anyone who can flash can install
  anything; the checks above protect an owner from mistakes and impostor packages, not from
  someone with the board in hand.
- Anti-rollback here is only in the CLI (local state); the device itself doesn't refuse old
  versions yet.
