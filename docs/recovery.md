# Device setup and recovery words

Status: works on the Dabao (2026-11-30): setup in all three ways, reset, and app data backup
and restore, through the development bridge.

Every key on a Tiffin device comes from one master secret: app keys, the FIDO credentials,
and the key that seals app data (`docs/app-identity.md`, Key derivation). `tiffin setup` makes
that master, once, in one of three ways:

| | The device's master | If the device is lost |
| --- | --- | --- |
| `tiffin setup --new` (recommended) | from 24 words the device makes and shows **once** (`--12`: 12 words) | set up a new device with `--import` and the words: same keys |
| `tiffin setup --import` | from a BIP39 phrase you already have (12 to 24 words, or their first four letters) | the same |
| `tiffin setup --no-words` | random, never shown | every key is gone, and nothing can copy them |

```
$ tiffin setup --new
The device makes 24 recovery words and shows them here once. ...
Touch PB1 on the Dabao (or press PROG) to approve ...

     1. hamster        9. slide         17. maple
     2. diagram       10. toddler       18. dilemma
   ...
Write them down, then press Enter (the words are cleared from the screen)
Check your paper: type these words from it.
  word 4: dutch
  word 11: razor
  word 20: word
tiffin: the device has its keys. Your paper is now the only copy of the recovery words.
```

`tiffin setup status` (and `tiffin doctor`, and the TUI's Device tab) says which of these the
device has. The device keeps the origin in a record next to the master, written first; a master
without it doesn't count, so setup can run again.

## Shown once

The device keeps only the phrase's BIP39 seed (PBKDF2, no passphrase), never the words or their
entropy; Tiffin's own keys come from it through `HKDF-SHA256(ikm = seed, salt = "tiffin.master.v2")`.
No command shows the words again, and they can't be read back out of the chip. The seed is the
wallet root, though: whoever takes the device and reads its memory gets every key the phrase
makes, in any wallet.

Generating takes two steps, so a lost reply never leaves a device whose words nobody saw:

1. On the touch, the device makes the entropy and sends it, sealed to the CLI's one-time key.
   Nothing is stored yet; the entropy waits in the key service's memory.
2. The CLI shows the words and asks for three of them back from the paper. Only then does it
   send a proof that it opened the phrase (`HKDF(ikm = entropy, salt = session key,
   info = "tiffin.setup.confirm")`), and the device stores the master. One attempt: a wrong proof
   (or the next `setup` start) drops the phrase, and setup starts over with new words.

The CLI converts between words and entropy (the BIP39 English list, checked against its
SHA-256 when loaded), so the device needs no word list. There is no BIP39 passphrase.

## Checking your words

```
$ tiffin setup verify
Type your recovery phrase (or the first four letters of each word). It isn't shown.
Recovery phrase: 
Touch the Dabao's touch pad to check your recovery phrase (touch PC1 to refuse) …
✓ Your recovery phrase matches this Dabao
```

The phrase travels as an import does (sealed, signed by a paired computer, mode 3), the device
makes its BIP39 seed and compares it with its own in constant time. It answers match or no match
and changes nothing. Each check takes a touch, so a computer can't try phrases on its own: someone
with most of the words on the paper still has to stand at the device for every guess.

## Who may set up, and how the words travel

- **A paired computer, with a touch.** Setup and reset are signed with a paired computer's key
  (`docs/app-store.md`) over a single-use challenge, and the app manager waits for PB1 before
  passing them on: a touch for setup, a 2-second hold for a reset. `tiffin setup` pairs this
  computer first if it isn't.
- **Only on a device with no master.** Setup refuses a device that has one. A reset (signed, a hold of PB1, and typing `ERASE`) erases the master and all app data:
  passkeys and the FIDO PIN, TOTP accounts, and through the master every app key. Installed apps
  and the paired computers stay.
- **Sealed in transit.** `SETUP_START` gives a challenge and the device's one-time X25519 key; the
  CLI makes its own. Both sides derive `HKDF-SHA256(ikm = X25519, salt = "tiffin.setup.v1",
  info = device key || host key)` and seal with AES-256-GCM-SIV: the generated entropy on its way
  to the CLI, an imported phrase's entropy on its way to the device. Another program reading the
  USB interface sees neither. The computer signs `SHA-512(mode || length || host key || device key ||
  sealed import)`, so the request can't be replayed or moved to another session.

| Manager op (router target `-`) | Request | Reply |
| --- | --- | --- |
| `0x1a` status | — | origin: 0 none, 2 generated, 3 imported |
| `0x1b` start | — | challenge (32), device one-time key (32) |
| `0x1c` setup (touch) | mode (1 generate, 2 import, 3 verify), length, host key (32), sealed (48), signature (64) | generate: length, sealed entropy; verify: ok, or store answer 16 (not this device's phrase) |
| `0x1d` confirm | proof (32) | — |
| `0x1e` reset (touch) | signature (64) over `SHA-512("tiffin.reset.v1")` | — |

Owner ops: 3 setup, 4 reset, 11 verify (signs the same parts as setup) (`owner_message`, `docs/app-store.md`). Code: keystore `setup.rs`,
usb-bao1x `manager.rs` (touch: `fido.rs` `presence_wait_self`), CLI `tools/tiffin_cli/cli.py`
(`setup`, `reset`), `tools/tiffinlib.py` (`SetupSession`), `tools/tiffin_cli/bip39.py`.

## Apps

Before setup, key operations answer `NotReady` and app data `NOT_READY`: apps can't make keys or
keep records until someone runs `tiffin setup`. The device no longer makes a master on first
use.

Apps learn how the keys were made from `whoami` (byte 204, SDK `Identity::device_origin`,
`device_has_recovery_words()`). The FIDO app's credentials are device-bound either way (no
flags BE and BS, `docs/fido.md`), although a device set up with the same words signs for them too.

## What the words bring back, and what not

A new device set up with the same words (same developer mode) has the same master, so:

- age decrypts the same files (the identity is derived, not stored);
- security-key logins with non-discoverable credentials work again (the credential ID is the key
  input);
- every app's records could be opened, but they live on the old device's chip: passkeys, the
  FIDO PIN and TOTP accounts are not in the words. Keep a backup of them (below).

## Backing up app data

```
$ tiffin backup ~/dabao-app-data.tfb       # a paired computer; no touch
$ tiffin restore ~/dabao-app-data.tfb      # a paired computer and a hold; replaces all app data
```

A backup is the whole 64 KiB app data region (`docs/app-data.md`), sealed in 64 chunks of 1 KiB
with AES-256-GCM-SIV under `HKDF-SHA256(ikm = master, salt = "tiffin.backup.v1\0" || dev_mode)`,
a key apart from every app key. It opens only on a device with the same master: this one, or one
set up with the same recovery words (and in the same developer mode). For anyone else, including a
device with other words or `--no-words`, it is 65 KiB of noise; it says nothing about which apps
keep records.

- **One snapshot.** `BACKUP_BEGIN` seals the whole region at once in the key service, then the host
  reads the chunks; records written meanwhile aren't half in it. Plaintext never leaves the key
  service.
- **All or nothing.** A restore opens every chunk first (in order, each bound to the backup's id,
  its index and the count, so chunks can't be swapped, mixed or dropped) into memory of the key
  service's own, and writes the region only at the commit: after a 2-second hold of PB1, with a
  paired computer's signature over the whole file. A chunk that doesn't open ends the restore with nothing written
  ("from another device or another setup, or damaged").
- **Signed by a paired computer both ways**, with the setup challenge (ops 5 backup, 6
  restore). The file is written readable by its owner only.

| Manager op | Request | Reply |
| --- | --- | --- |
| `0x20` backup begin | signature (64) of a paired computer | header (28): `TFNB`, version 1, count 64, chunk 1024, 0, id (16) |
| `0x21` backup read | index u16 | sealed chunk (1040) |
| `0x22` restore begin | header (28) | — |
| `0x23` restore write | index u16 (in order), sealed chunk (1040) | — |
| `0x24` restore commit (hold) | signature (64) over SHA-512 of the file | — |

Code: keystore `backup.rs`, `appdata.rs` (`restore` writes only the 1 KiB pieces that differ),
CLI `tiffin backup`/`tiffin restore`, `tools/tiffinlib.py` (`backup_device`, `restore_device`).

What a backup is not:
- **Current.** Passkeys and accounts added after it are missing; a restore drops them.
- **Rollback-proof.** Restoring an old backup brings back its FIDO PIN retry count (and a PIN that
  was changed since). It takes a paired computer and a hold, but a one-way counter would be better
  (PROGRESS.md revisit 65).
- **Atomic against a power cut** during the commit's writes: the region can end part old, part
  restored. Each record is still one whole version; restore again.
- Apps keep what they read before: replug after a restore.

Keys made in developer mode differ from production keys for the same words
(`docs/app-identity.md`): restore into a device in the same mode.

## Limits

- **The words pass through a computer.** The Dabao has no screen, so the words are shown by the
  CLI. Do this on a computer you trust, with nobody watching; the CLI clears the screen (and, in
  most terminals, the scrollback) after you've written them down. Python can't reliably wipe the
  words from its memory.
- **The paper is now a target too.** Without words, stealing the keys takes the device and a
  physical attack on the chip. With words, whoever finds the paper has every key.
- **A touch confirms someone is at the device**, not what they approved: there's no screen to say
  "setup" or "reset". The signature says that.
- **Reset doesn't clear apps' memory.** Running apps may hold old state until they restart:
  replug the device after a reset.
