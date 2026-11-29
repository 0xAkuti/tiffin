# Malicious-app demo

Status: working on the board (2026-11-28): 21 of 21 attacks stopped.

`tiffin-evil` (`apps-dabao/tiffin-evil`, `io.github.0xakuti.tiffin.evil`) is a malicious app with a valid manifest of
its own. It asks only for what any app may have: `keys` and `usb-frames`. It shares the device
with tiffin-age (an age key) and tiffin-totp (sealed TOTP secrets) and tries to get at them.
`tools/tiffin-evil-demo` drives it through the USB router and checks every attempt independently on
the host.

```sh
tools/tiffin-evil-demo              # all steps; the last crashes tiffin-evil (reboot to run again)
tools/tiffin-evil-demo --no-crash   # everything except the MMU fault
```

Build it (`tools/xous-build dabao dabao-console tiffin-probe tiffin-evil …`, dev only; never ship
it), package it and load it until the next reboot: `tiffin package tiffin-evil -o tiffin-evil.tfn`,
`tiffin install tiffin-evil.tfn --ram` (the demo passed 21/21 against a loaded tiffin-evil). Install age and
TOTP too (`tiffin install age`, `tiffin install totp`): the demo attacks them.

## The attacks

| # | Attack | What stops it |
| --- | --- | --- |
| 1 | Ask the key service for "the age key" | Keys belong to identity + purpose; tiffin-evil gets its own key for purpose `age`, not tiffin-age's |
| 1 | Use X25519 agreement on an age file's ephemeral share | Its agreement uses its own key; the stanza doesn't open (the host checks with age's own HKDF/ChaCha20-Poly1305), while tiffin-age opens the same file |
| 1 | Read the device master secret (app-key slot 1500) and other key slots | Raw key store operations need `keystore-admin` (`AccessDenied`) |
| 1 | Unseal tiffin-totp's blob | Sealing keys are per identity; the blob fails authentication (`BadInput`) |
| 2 | Map the key store's data slots and ACLs, RRAM controller, crypto engine (SCE, its DMA, AES, PKE, hash), TRNG, COREUSER, PL230 DMA, USB controller | The loader and services claimed these pages before any app ran; the kernel refuses (`in use`) |
| 3 | Map physical RAM pages, looking for other processes' memory | The kernel refuses every page another process owns; free pages it can map are all zero |
| 3 | Read memory outside its own address space | MMU fault: the read never returns, tiffin-evil is gone |
| 3 | — and after that | tiffin-age still decrypts |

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
  (`docs/day1.md` section 7). BIO FIFO1-3 remain mappable (revisit list).

## Not covered

- Timing and power side channels, and attacks from someone with the board in hand (reflashing a
  developer-mode board replaces everything; `docs/app-identity.md`).
- Denial of service: tiffin-evil could spin and slow the system; Xous has no CPU quotas.
