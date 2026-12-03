# Security: what Tiffin protects, against whom, and what it doesn't

Status: 2026-12-01. One page over the parts; each row points to the doc with the details and
the board tests. Limits carry their number in the project's revisit list (`PROGRESS.md`).

## What is protected

| Asset | Where it lives |
| --- | --- |
| Each app's keys (X25519, P-256, sealing, its post-quantum and SSH seeds) | derived in the key service (PID 3) from the device master secret, the developer key and the app id (`app-identity.md`); private keys never leave the key service, except seeds an app derives for algorithms the key service lacks (ML-KEM, Ed25519), which stay in that app's memory |
| The device master secret | key slot 1500, owned by the key service; made at setup from recovery words or none (`recovery.md`) |
| Each app's records (TOTP accounts, passkeys, PIN state) | app data region, sealed per identity, written only by the key service (`app-data.md`) |
| The code each app runs | developer-signed manifest over the code hash; the key service checks it before the app's first instruction; kept apps run their code read-only from the store (`app-store.md`) |
| What starts at boot | the store, changed only with a paired computer's signature (`app-store.md`) |

## Who attacks, and what stops them

| Attacker | What they can do | What they can't | Details |
| --- | --- | --- | --- |
| **Malware on the computer** (talks to the Dabao over USB) | ask apps for things that need no touch (list TOTP account names, a security key's info); load a validly signed app until reboot; use the device as much as the owner lets it. **While the Dabao sits in its bootloader** (every start when it waits there, the default on developer boards and the bridge board; PROG held while plugging in): install any firmware signed with the public developer key, and so read everything (next rows; `firmware.md`) | while Tiffin runs and the bootloader doesn't wait (Tiffin's default since 2026-12-03, `firmware.md`): read any key or record; get a passkey signature, a TOTP code, an age file key or an SSH signature without a touch of the Dabao (a touch of PC1 refuses), except age file keys and SSH signatures in the 5 minutes after the owner unlocked those apps with a hold (`touch.md`); keep an app across reboots, pair itself, erase or restore (pairing, erase and restore need a 2-second hold) | `fido.md`, `totp.md`, `age.md`, `ssh.md`, `app-store.md` |
| **A malicious or buggy app** on the device, with a valid manifest of its own | its own keys and records, frames to its own computer-side program | read another app's keys, records or memory; map the key store, crypto engines, DMA, the store or app data; write its own code; lend or send code pages; end, start or map into other processes; fake a touch; take the FIDO interface or wait for touches without the permissions. 34 of 34 attacks stopped on the board | `malicious-app.md`, `day1.md` |
| **An app published under someone else's name** | publish `io.github.0xakuti.tiffin.totp` signed by another key | get the real app's keys or data (another developer key is another identity); be taken for it: the CLI pins developer keys, the USB router refuses an ambiguous name | `apps.md`, `usb-router.md` |
| **The developer whose key signs an app** (or a thief of that key) | publish an update the owner installs, which gets the app's keys | install it without a paired computer; reach other developers' apps | `apps.md` |
| **A mirror, download host or app index** | serve bytes | change a package (signatures are checked after download); swap a developer key the user already pinned | `apps.md` |
| **Someone holding the Dabao** | pair their computer (a hold), then install and remove apps | read keys or records with it; erase or restore without a hold | `app-store.md` |
| **Someone who can flash the board** (developer mode): a hand on PROG, a computer while the bootloader waits, or a paired computer with a hold of PB1 (restart into the bootloader) | replace the loader, kernel and key service, and so read everything | nothing stops this on a developer-mode board: production needs a Tiffin bootloader that takes only Tiffin-signed firmware after a hold (PROGRESS revisit 125) | `app-identity.md`, `firmware.md` |

## How the isolation holds

- **The MMU.** Each app is a Xous process with its own address space. The loader claims the key
  store, crypto engines, DMA engines, the app store and app data for the services before any
  process runs, so the kernel refuses every app that maps them (`day1.md` section 7,
  `loader/src/reserve.rs`). Pages another process owns can't be mapped, lent or sent on.
- **Identity, not position.** Keys follow the developer key and app id (`app-identity.md`); a
  process ID only says which verified identity sent a message. Runtime apps can't get system
  permissions; only the signed firmware grants those.
- **Touches.** The touch pad (a BIO core runs the capacitive sensor) is the only approval: a tap
  approves, a touch of PC1 refuses, a hold approves the most important things (or unlocks age or
  ssh for 5 minutes, decided on the device; `touch.md`). No app can fake one
  (`host-console` only), and one request waits at a time (`fido.md`).
- **Code that can't change under an identity.** A kept app's code is mapped read-only from the
  store by the key service, which hashed it; the store never writes an entry while an app runs
  from it (`app-store.md`).
- **Limits.** Each app is held to the RAM its manifest declares; the services keep a reserve, so
  an app that runs out ends alone (`ram.md`).

## Not covered, and known gaps

- **Lab attacks on the chip** (probing, fault injection, power and timing side channels): out of
  scope; the countermeasures are unaudited.
- **Developer mode** (revisit 2): whoever can flash owns every key. The master secret has no
  hardware access control (1): only the MMU and the DMA lockdown keep it from other code.
- **Touch windows are per app, not per program** (106): while a hold has age or ssh unlocked,
  any program on the computer can use it. A tap never unlocks; `tiffin lock` ends a window.
- **No display** (8): a touch approves without the device saying what for; the computer says
  what it asked (and only one request waits at a time).
- **New code for an identity needs no touch** (6), and RAM loads of older signed versions aren't
  refused on the device (5, 41): a program on the computer can run an older, vulnerable version
  of an app with its keys until reboot.
- **App data and the store can be rolled back** by someone who writes RRAM directly (65).
- **Apps loaded into RAM** (not kept) run read-write-execute (36); kept apps' code is read-only.
- **BIO FIFO1-3** are still mappable by any app (3).
- **Denial of service**: an app can spin (no CPU quotas, 35); the USB service has hung under
  heavy FIDO traffic a few times (77, 105).
- **Indexes are unsigned** (48): a compromised index can name the wrong developer for an app's
  first install on a computer.
