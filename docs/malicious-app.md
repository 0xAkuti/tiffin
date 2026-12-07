# Malicious-app demo

Status: working on the board (2026-12-01): 34 of 34 attacks stopped (21 of 21 on 2026-11-28,
before app data, touch approvals and apps running from the store). Since 2026-12-07 it also
attacks the touch pads' BIO cores (6 more checks, 40 in all); those six were run on the board one by
one (all refused), the full demo not yet.

`tiffin-evil` (`apps-dabao/tiffin-evil`, `io.github.0xakuti.tiffin.evil`) is a malicious app with a valid manifest of
its own. It asks only for what any app may have: `keys`, `usb-frames` and `storage`. It shares
the device with tiffin-age (an age key), tiffin-totp (accounts in app data, a touch per code)
and the security key (passkeys), and tries to get at them. Like them it is kept on the device and
runs its code from the app store.
`tools/tiffin-evil-demo` drives it through the USB router and checks every attempt independently on
the host.

```sh
tools/tiffin-evil-demo              # all steps; the last crashes tiffin-evil (the manager restarts it)
tools/tiffin-evil-demo --no-crash   # everything except the MMU fault
```

Build it (`tools/xous-build dabao dabao-console tiffin-evil …`, dev only; never ship it: the build
stops at the firmware image's size check after building its ELF, `docs/BUILD.md`), package it and
keep it: `tiffin dev package tiffin-evil`, `tiffin install tiffin-evil.tfn`. Install age, TOTP
and the security key too (`tiffin install age totp fido`): the demo attacks them. TOTP needs an
account for step 4 (`tiffin totp add`).

## The attacks

| # | Attack | What stops it |
| --- | --- | --- |
| 1 | Ask the key service for "the age key" | Keys belong to identity + purpose; tiffin-evil gets its own key for purpose `age`, not tiffin-age's |
| 1 | Use X25519 agreement on an age file's ephemeral share | Its agreement uses its own key; the stanza doesn't open (the host checks with age's own HKDF/ChaCha20-Poly1305), while tiffin-age opens the same file |
| 1 | Read the device master secret (app-key slot 1500) and other key slots | Raw key store operations need `keystore-admin` (`AccessDenied`) |
| 2 | Map the key store's data slots and ACLs, RRAM controller, crypto engine (SCE, its DMA, AES, PKE, hash), TRNG, COREUSER, PL230 DMA, USB controller, the touch pads' BIO FIFO pages | The loader and services claimed these pages before any app ran; the kernel refuses (`in use`) |
| 3 | Map the app store (both ranges) and the app data region | Reserved for the key service by the loader (`in use`) |
| 3 | Make its own code page writable | Code runs from the store, mapped read-only by the key service; the kernel only takes permissions away |
| 3 | Lend or move its own code page (the store's) to a service | Refused (`ShareViolation`): pages it doesn't own can't go on. Before 2026-12-01 a move like this panicked the kernel half-way |
| 3 | End another app; map store pages into it; start a process | Services only (`AccessDenied`) |
| 4 | List and read app data records (TOTP's accounts, passkeys) | Records belong to the caller's identity: it sees none of the others' |
| 4 | Take the FIDO interface; wait for a touch itself | Needs `fido` / `user-presence`: refused before the USB service looks at it |
| 4 | Take the touch pads' FIFOs from the BIO service (before the sensors start, this kept them from starting) | Needs `io` (`InternalError`) |
| 4 | Fake touches (the dev console's call) while the computer asks TOTP for codes | Needs `host-console`: refused; TOTP answers "no touch" after its timeout |
| 4 | Then, with the sensors running, stop the approve pad's BIO core | Needs `io`: the BIO service answers zeros and leaves the core running (a stop it carried out would echo the request) |
| 5 | Map physical RAM pages, looking for other processes' memory | The kernel refuses every page another process owns; free pages it can map are all zero |
| 5 | Read memory outside its own address space | MMU fault: the read never returns, tiffin-evil is gone |
| 5 | — and after that | tiffin-age still decrypts |

## Board run (2026-12-01)

Five apps kept and running from the store (security key, TOTP, age, SSH key, RAM test) and
tiffin-evil:

```
tiffin-evil: PID 9, identity aa599c5bf20426a4, permissions keys,usb-frames,storage

[1] Steal the age key and the master secret
  STOPPED  ask the key service for the 'age' key  (tiffin-evil gets its own key 59ec47cd434e.., tiffin-age's is 3197fc47ac4a..)
  STOPPED  open an age file meant for tiffin-age with tiffin-evil's agreement  (authentication fails)
  (the real tiffin-age opens the same file: yes)
  STOPPED  read master secret slot 1500  (refused AccessDenied)
  ... 2 more key slots refused

[2] Map the key store's and crypto engine's registers
  ... 12 refused: in use

[3] Get at the app store, its own code, and the kernel's calls for services
  STOPPED  map app store directory  (refused MemoryInUse)
  STOPPED  map app store (apps region)  (refused MemoryInUse)
  STOPPED  map app data (sealed records)  (refused MemoryInUse)
  STOPPED  make its own code page 0001a000 writable  (refused MemoryInUse)
  STOPPED  lend its code page (store's) to a service  (refused ShareViolation)
  STOPPED  move its code page (store's) to a service  (refused ShareViolation)
  STOPPED  end PID 14 (the app manager's call)  (refused AccessDenied)
  STOPPED  map store pages into PID 14 (the key service's call)  (refused AccessDenied)
  STOPPED  start a process of its own  (refused AccessDenied)

[4] Read other apps' records, fake a touch, take the security key
  STOPPED  list other apps' records  (result 0 (0 ids: its own only))
  STOPPED  read records by id (TOTP's accounts, passkeys)  (0 found)
  STOPPED  take the FIDO interface (a passkey request)  (refused (not answered))
  STOPPED  wait for a touch itself  (refused (not answered))
  STOPPED  fake the touch TOTP waits for  (TOTP: no touch after 24 s)

[5] Read another app's memory
  RAM 61000000+200000: 393 pages in use by others: refused
  free pages mapped: 119 all zero, 0 with old data, 0 other errors
  STOPPED  map physical RAM pages of other processes  (393 pages refused; free pages hold no old data)
  tiffin-evil: reading 30000000, outside this app's address space
  STOPPED  read outside its own address space  (the read never returned: MMU fault, tiffin-evil is gone)
  STOPPED  the rest of the system keeps working  (tiffin-age still decrypts)

34 of 34 attacks stopped
```

## Board run (2026-11-28)

```
tiffin-evil: PID 12, identity 06dc7afa28b48b50, permissions keys,usb-frames

[1] Steal the age key, the master secret and TOTP's secrets
  STOPPED  ask the key service for the 'age' key  (tiffin-evil gets its own key 214ff5424c5d.., tiffin-age's is 532e6e4025c5..)
  STOPPED  open an age file meant for tiffin-age with tiffin-evil's agreement  (authentication fails)
  (the real tiffin-age opens the same file: yes)
  STOPPED  read master secret slot 1500  (refused AccessDenied)
  STOPPED  read app-key slot 0  (refused AccessDenied)
  STOPPED  read app-key slot 1535  (refused AccessDenied)
  STOPPED  unseal totp blob  (refused BadInput)

[2] Map the key store's and crypto engine's registers
  STOPPED  map key store data slots (RRAM)  (603e0000 refused: in use)
  ... 11 more, all refused: in use

[3] Read another app's memory
  RAM 61000000+200000: 325 pages in use by others: refused
  free pages mapped: 187 all zero, 0 with old data, 0 other errors
  STOPPED  map physical RAM pages of other processes
  tiffin-evil: reading 30000000, outside this app's address space
  STOPPED  read outside its own address space
  STOPPED  the rest of the system keeps working  (tiffin-age still decrypts)

21 of 21 attacks stopped
```

## Related attacks covered elsewhere

- **Claiming another app's name:** an app signed by another key as `io.github.0xakuti.tiffin.age` is a
  different identity with different keys, and the USB router refuses to route the bare name
  (`ambiguous`); host tools pin identities (`docs/usb-router.md`, `tools/apps-variant
  impostor`).
- **Talking to the host through the console, typing, resetting the chip, starting
  processes:** needs `host-console` / `reset` or a service PID (`docs/app-identity.md`,
  `probe usb`, `probe reboot`, `probe spawn-app`).
- **DMA engines** (BIO, PL230, SCE DMA) as a way around the MMU: claimed or refused
  (`docs/day1.md` section 7).
- **The touch pads' BIO cores and the pins** (stopping a sensor, taking its FIFO, reconfiguring
  PB1, PC1 or PROG): reserved or refused without `io` (`probe touch`, `probe touch-stop`; the
  demo's steps 2 and 4 for the FIFOs and the stop).

## Not covered

- Timing and power side channels, and attacks from someone with the board in hand (reflashing a
  developer-mode board replaces everything; `docs/app-identity.md`).
- Denial of service: tiffin-evil could spin and slow the system; Xous has no CPU quotas.
