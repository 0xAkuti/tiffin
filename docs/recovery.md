# Device setup and recovery words

Status: built and tested against a fake device and in host tests (2026-11-30); not yet run on
the board.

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

`tiffin setup status` (and `tiffin doctor`) says which of these the device has. A device set up
before this existed has a random master with no words ("set up before recovery words existed").
It keeps working as it is; to get words it has to be reset, which ends its keys.

## Shown once

The device keeps only `HKDF-SHA256(ikm = entropy, salt = "tiffin.master.v1")`, never the words
or their entropy. No command shows them again, and they can't be read back out of the chip:
whoever takes the device and reads its memory gets the master (this device's keys) but not the
words. If the same phrase also backs a crypto wallet, the wallet's keys aren't exposed either:
they come from the phrase through a different derivation (BIP39's PBKDF2 seed), and the
device's HKDF can't be reversed.

Generating takes two steps, so a lost reply never leaves a device whose words nobody saw:

1. On the touch, the device makes the entropy and sends it, sealed to the CLI's one-time key.
   Nothing is stored yet; the entropy waits in the key service's memory.
2. The CLI shows the words and asks for three of them back from the paper. Only then does it
   send a proof that it opened the phrase (`HKDF(ikm = entropy, salt = session key,
   info = "tiffin.setup.confirm")`), and the device stores the master. One attempt: a wrong proof
   (or the next `setup` start) drops the phrase, and setup starts over with new words.

The CLI converts between words and entropy (the BIP39 English list, checked against its
SHA-256 when loaded), so the device needs no word list. There is no BIP39 passphrase.

## Who may set up, and how the words travel

- **The owner, with a touch.** Setup and reset are signed with the owner key (`docs/app-store.md`)
  over a single-use challenge, and the app manager waits for a touch of PB1 (or a PROG press)
  before passing them on. `tiffin setup` enrolls this computer as the owner first if the device
  has none.
- **Only on a device with no master.** Setup refuses a device that has one, including a legacy
  one. A reset (owner-signed, touch, and typing `ERASE`) erases the master and all app data:
  passkeys and the FIDO PIN, TOTP accounts, and through the master every app key. Installed apps
  and the owner stay.
- **Sealed in transit.** `SETUP_START` gives a challenge and the device's one-time X25519 key; the
  CLI makes its own. Both sides derive `HKDF-SHA256(ikm = X25519, salt = "tiffin.setup.v1",
  info = device key || host key)` and seal with AES-256-GCM-SIV: the generated entropy on its way
  to the CLI, an imported phrase's entropy on its way to the device. Another program reading the
  USB interface sees neither. The owner signs `SHA-512(mode || length || host key || device key ||
  sealed import)`, so the request can't be replayed or moved to another session.

| Manager op (router target `-`) | Request | Reply |
| --- | --- | --- |
| `0x1a` status | — | origin: 0 none, 1 legacy, 2 generated, 3 imported, 4 no words |
| `0x1b` start | — | challenge (32), device one-time key (32) |
| `0x1c` setup (touch) | mode (1 generate, 2 import, 3 no words), length, host key (32), sealed (48), signature (64) | generate: length, sealed entropy |
| `0x1d` confirm | proof (32) | — |
| `0x1e` reset (touch) | signature (64) over `SHA-512("tiffin.reset.v1")` | — |

Owner ops: 3 setup, 4 reset (`owner_message`, `docs/app-store.md`). Code: keystore `setup.rs`,
usb-bao1x `manager.rs` (touch: `fido.rs` `presence_wait_self`), CLI `tools/tiffin_cli/cli.py`
(`setup`, `reset`), `tools/tiffinlib.py` (`SetupSession`), `tools/tiffin_cli/bip39.py`.

## Apps

Before setup, key operations answer `NotReady` and app data `NOT_READY`: apps can't make keys or
keep records until the owner runs `tiffin setup`. The device no longer makes a master on first
use.

Apps learn how the keys were made from `whoami` (byte 204, SDK `Identity::device_origin`,
`device_has_recovery_words()`). The FIDO app reports its credentials as **backup eligible and
backed up** (authenticator data flags BE and BS) when the device has recovery words: a device set
up with the same words signs for them too. It reads this before each request, so a setup while
it runs is picked up, and it can't change while credentials exist (only a reset changes it, and
a reset ends them all). Some sites only accept device-bound keys and refuse such credentials;
`--no-words` keeps them device-bound.

## What the words bring back, and what not

A new device set up with the same words (same developer mode) has the same master, so:

- age decrypts the same files (the identity is derived, not stored);
- security-key logins with non-discoverable credentials work again (the credential ID is the key
  input);
- every app's records could be opened, but they live on the old device's chip: passkeys, the
  FIDO PIN and TOTP accounts are not in the words. A sealed copy of app data (`tiffin backup`,
  `tiffin restore`) is the next step.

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
  "setup" or "reset". The owner signature says that.
- **Reset doesn't clear apps' memory.** Running apps may hold old state until they restart:
  replug the device after a reset.
