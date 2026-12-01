# Apps: how they are made, published and installed

Status: working on the board (2026-11-28) for apps from three repositories, installed by name
from an index through a (locally served) GitHub release. Security-critical: review line by line.

```
 developer                          anywhere (GitHub)                  user's computer + device
 ─────────                          ─────────────────                  ────────────────────────
 cargo tiffin new / build    ──tag──▶  release: app-1.2.0.tfn   ──▶   tiffin install app
   signs with the                    index.json (app → developer)        checks signatures, pins
   developer key                                                         the developer, confirms
                                                                         ── USB ──▶ app manager
                                                                                    key service
                                                                                    app store
```

## The parts

| Repository | What | Who uses it |
| --- | --- | --- |
| `tiffin-sdk` | `tiffin-app` (the device API), `cargo-tiffin` (new, build, sign, verify), package format, builder image | app developers |
| `tiffin-apps` | Tiffin's own apps (age, TOTP, hello) and their index; the example of an app repository | users; developers copy its layout |
| `tiffin` (this) | the `tiffin` CLI and host tools (`pipx install git+…/tiffin`), the bridge, the design docs | users, the board bridge |
| `xous-core` (branch `tiffin`) | the firmware: kernel, key service, USB router, app manager and store, console | device builders |

The firmware holds only the system (console, and on a developer board the probe). Every app
people use is installed: `tiffin install age`.

## Keys

| Key | Held by | Decides |
| --- | --- | --- |
| Developer key (ed25519) | the developer (CI secret for releases) | the app's identity = SHA-512(developer key, app id): its keys, its sealed data, who may publish updates |
| Pairing key (ed25519) | each paired computer, up to four (`$TIFFIN_HOME/owner.key`) | which apps a device keeps (every store change is signed over a fresh challenge); pairing takes a 2-second hold of PB1 |
| Firmware key | the device vendor (public developer key on a Dabao) | what the firmware is, and which apps get system permissions |
| Device master secret | the key service, on the device only | the apps' X25519 and sealing keys (derived per identity and purpose) |

## What is checked where

| Check | `tiffin` CLI | Device |
| --- | --- | --- |
| Manifest signed by the developer key in it | yes | yes, before the app runs |
| The code is what the manifest signs (code hash) | yes (image) | yes (what it loads) |
| Package signature (metadata, ELF) | yes | — |
| No system permissions for installed apps | yes | yes (key service, manager, store) |
| Same developer as before for this app id | yes (`trust.json`, index pin) | identity-based: another developer's app is another app |
| Not older than the installed version | yes (store and running) | yes for the store; **not for RAM loads** (revisit 41) |
| Store changes signed by a paired computer | yes | yes, over a single-use challenge, before writing |
| An app's computer side (host part) signed by its developer | yes, also when learned from the device | kept, not read |
| An app id claimed by two apps | warns | the router answers `ambiguous` unless the host pins the identity |

## Developer flow

```sh
cargo tiffin new notes --id com.example.notes   # template with a release workflow
cargo tiffin keygen                              # once; back it up
cargo tiffin build                               # signed .tfn
tiffin install target/tiffin/notes-0.1.0.tfn --ram   # try it on the device
git tag v0.1.0 && git push --tags             # CI: build --locked, sign, release
```

Optional: an index entry (`cargo tiffin index`) so people can `tiffin install notes`; anyone
can check a release against the source with `cargo tiffin verify`. Details:
`tiffin-sdk/docs/developer-guide.md`.

## User flow

```sh
pipx install git+https://github.com/0xAkuti/tiffin     # tiffin (CLI and TUI), age-plugin-tiffin
tiffin doctor                                        # finds the device; explains a udev rule if needed
tiffin search
tiffin install totp            # or a file, an https URL, github:OWNER/REPO[@TAG][#APP]
tiffin update
tiffin remove io.github.0xakuti.tiffin.totp
```

The first `tiffin install` pairs this computer (after asking, and a 2-second hold of PB1); up to
four computers can be paired, and each can change what the device keeps. Another computer
learns the installed apps from the device: `tiffin totp list` works there without installing.
`--ram` installs until the next reboot without pairing. Installing shows what the app may do
(its permissions in plain words), who made it (developer fingerprint), and whether this
computer has seen that developer for that app before.

## Threats and answers

| Threat | Answer |
| --- | --- |
| A download host or mirror swaps the package | signatures are checked after download; the host only carries bytes |
| Someone publishes `io.github.0xakuti.tiffin.totp` with their own key | a different identity (no access to the real app's keys or data); `tiffin` refuses it where the user installed the real one before or an index names the real developer; host tools pin the identity |
| A malicious index | it can only point to packages; it vouches for a developer key, which must sign the package; a user's own pins win (`--force` to change) |
| A malicious app | its own identity and keys only, no system permissions; `docs/malicious-app.md` (34 attacks stopped) |
| Rollback to a vulnerable version | refused by the store and the CLI; RAM loads by other host programs are not (revisit 41) |
| The developer key leaks | the thief can publish updates users accept; rotation isn't possible (identity = key). Keep it offline or in CI secrets only |
| A pairing key is lost | pair again (a hold on the device) and unpair the lost key from any paired computer |
| Someone takes the device and pairs their computer | they can install and remove apps, not read other apps' keys or data; erasing and restoring need a hold too |
| A program on the computer abuses the device | it can load apps until reboot, and talk to apps; apps must treat frames as untrusted input, and ask for a touch for anything that uses a secret (codes, passkeys, decryptions, signatures). A touch per load is planned (revisit 6) |

## Limits

- Up to 16 apps kept per device in 1244 KiB of store (`docs/app-store.md`); how many run at once
  depends on RAM (`tiffin list` says how much is left; five or six of Tiffin's apps).
- No device-side approval (touch) for installs; a paired computer's signature is the approval.
- Linux finds the device through hidraw (`tiffin doctor` prints the udev rule); macOS and Windows
  use hidapi (installed with the CLI; not yet tried on hardware).
- The repositories are meant for `github.com/0xAkuti`; until they are pushed, `tiffin install` by
  name and `github:` sources have nothing to fetch (`docs/publishing.md`).
