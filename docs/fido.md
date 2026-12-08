# FIDO2 security key

Status: works on the Dabao (2026-11-29): security key and passkeys (with a PIN, credential
management) pass python-fido2's client and server on the board; webauthn.io with touch on PB1
(security key).

`tiffin install fido` turns the Dabao into a FIDO2 security key (CTAP 2.1). Browsers use it
directly, with nothing to install on the computer:

- **As a second factor** ("security key") on sites like GitHub and Google.
- **For passkeys**: sign in with no password. The first passkey asks you to set a PIN (in the
  browser); after that, each passkey sign-in asks for the PIN and a touch.

Touch the **PB1** pin to confirm each registration and sign-in (PROG works too, less smoothly:
see below). Try it on webauthn.io.

## Parts

| Part | Where | Role |
| --- | --- | --- |
| `tiffin-fido` | tiffin-apps `apps/fido` (`io.github.0xakuti.tiffin.fido`, permissions `keys,fido,user-presence,storage`) | The app. Reads and writes CTAPHID reports, waits for touches, keeps its records. |
| `tiffin-ctap` | tiffin-apps `libs/tiffin-ctap` | CTAPHID, CTAP 2.1, PIN protocols 1 and 2, and CBOR, with no syscalls (host tests: `cargo test -p tiffin-ctap`; `examples/sim.rs` runs it on a computer). |
| Key service | keystore, `TiffinP256Public` / `TiffinP256Sign` / `TiffinRandom` (8202-8204) | Derives one P-256 key per credential and signs with it. The private key never leaves the key service. |
| FIDO port | usb-bao1x `fido.rs` | Gives the FIDO HID interface (interface 1) to the one running app with `fido`. |
| Presence | usb-bao1x `presence.rs`, `touch.rs` | Turns a touch of PB1 (or a PROG press) into an approval for apps with `user-presence`. |
| App data | keystore `appdata.rs` (8205) | The app's sealed records on the device: passkeys and the PIN (`docs/app-data.md`). |

## Credentials

When the app registers a credential:

- It takes a random 32-byte nonce from the TRNG.
- The credential's key is the app's key-service key for purpose `fido` and input
  `SHA-256(rpIdHash || nonce || generation)`. The key service derives it as
  `HKDF(derive(identity, "p256", "fido"), "tiffin.p256.v1\0" || input || counter)`.
- The credential id is 49 bytes: `2 || nonce || SHA-256("tiffin.fido.id.v1\0" || public key)[..16]`.

When signing in, the app recomputes the public key from the site and the nonce and checks the
tag. So a credential id works only:

- on this device (its master secret);
- in this app (its identity: developer key and app id);
- at the site it was made for;
- until the next reset (the generation).

Changing the id, or sending it to another site, gives `NO_CREDENTIALS` without asking for a touch.
Ids from before storage (`1 || nonce || tag`, input `SHA-256(rpIdHash || nonce)`) keep working
until the first reset.

A plain security-key credential stores nothing on the device. A **passkey** (discoverable
credential) also gets a record: the nonce, the site, the user's id, name and display name
(names cut to 64 bytes). Registering the same user at the same site again replaces it. A sign-in
without a credential list (the passkey case) finds the site's passkeys, newest first; with
several, the browser shows them all (`getNextAssertion`). Names go only to a verified user
(the PIN): without it, a site gets the user's id only.

Attestation is `packed` self attestation, signed by the credential's own key. No device-wide
attestation key links a user's accounts. The signature counter is always 0, which WebAuthn
treats as "no counter", so a second device set up with the same recovery words isn't flagged as
a clone.

**Device-bound.** Credentials never carry the flags BE and BS (backup eligible, backed up),
even when the device's keys come from recovery words (`docs/recovery.md`): sites show them as
device-bound passkeys or security keys, not synced passkeys, and sites that accept only
device-bound credentials take them. The words still bring the keys back on another Dabao; the
flags only say how the credential is presented. (WebAuthn doesn't let BE change for a
credential, so this is fixed, not a setting.)

**No quiet lookups.** A sign-in without a credential list finds a site's passkeys only with a
touch or the PIN. Without either (`up=false` and no PIN), it answers `NO_CREDENTIALS`, so a
program on the computer can't check which sites the device has passkeys for. With a credential
list, the silent check browsers use still works.

## PIN

The PIN is set, changed and typed in the browser (or the OS's security key dialog); the device
checks it. CTAP 2.1 client PIN, protocols 2 and 1:

- **When it's needed:** once a PIN is set, every passkey registration and every sign-in that
  asks for user verification. Plain security-key registrations don't need it
  (`makeCredUvNotRqd`); browsers still ask for it when a site wants "user verification".
  Without a PIN set, passkeys can be made without one (and browsers usually ask you to set one
  first).
- **Rules:** at least 4 characters, at most 63 bytes. The device keeps `LEFT(SHA-256(PIN), 16)`.
- **Wrong PINs:** 8 tries in all; the count goes down on the device *before* the PIN is
  compared, so cutting the power can't buy extra tries, and a right PIN restores all 8. After 3
  wrong in a row the app refuses until it restarts (replug the board). After 8 the PIN is
  blocked: only a reset helps.
- **The token** a PIN gets lasts 10 minutes, is bound to its permissions (register, sign in,
  manage) and to the site, and dies when the app restarts or the PIN changes.

## Managing passkeys

Credential management (CTAP 2.1, and the 2.1 preview command): list sites and passkeys, rename a
passkey's user, delete one. It needs the PIN. `tiffin passkeys` (and the Security key app's
screen in `tiffin tui`) lists them, removes one, and sets or changes the PIN, as a browser
does (`docs/tiffin-cli.md`). Chrome: Settings, Privacy and security, Security, Manage security
keys, Sign-in data.

## Reset

Reset deletes every passkey and the PIN, and makes every older credential id fail, passkey or
not (it bumps the generation). Browsers offer it under the security key settings. It works only
in the first 30 s after the app starts (CTAP: 10 s after power-up; the app starts a few seconds
after boot) and needs a touch: replug the board, boot it, then reset.

## Confirming: touch PB1

PB1 is a capacitive touch pad (the BIO captouch driver, on BIO pin 1). Touch the pin with a
finger, or better, a short wire or a bit of foil on it: the waiting request is approved and the
reply goes straight back, USB stays up, and the browser shows success on the first try.

**Tap PB1 to approve; touch PC1 to refuse.** A tap approves as soon as it registers (two touched
samples in a row). A touch of the refuse pad, PC1 on the other side of the board, refuses at once: the browser gets
`OPERATION_DENIED` ("the user declined") at once instead of waiting out the timeout. The same
gestures answer every app that asks for a touch (TOTP codes, age decryptions, SSH signatures)
and the device's own questions (setup, erase, restore); a hold (pairing, erase) can be refused
the same way. A hold of an age decryption or an SSH signature also unlocks that app for 5
minutes (a tap there approves when let go), and a touch of PC1 with nothing waiting locks again (`touch.md`); the security key
never uses those windows. A BIO core reads the pads; `presence.rs` decodes the gestures from its
samples (unit tests for tap, hold, a touch counting once, and the refuse pad: never approving,
beating a touch of PB1 in the same tick, locking).
The core reads both pads in turn (xous-core `touch.rs`). Each has a program of its own, with its pin, its FIFO (PC1:
FIFO2, PB1: FIFO3) and a tag fixed in it, so a reading of one can't count for the other.

- usb-bao1x starts the sensor the first time an app waits, and calibrates it again when it was
  idle for a minute. It samples every 60 ms while someone waits; two touched samples in a row
  count.
- A touch counts only after the pad has been seen untouched, and once until it is released. A
  sensor stuck at "touched" approves nothing. A pad isn't calibrated with a finger on it.
- A touch while nothing waits approves nothing. One still held counts only if the request comes within a
  second (apps wait in short slices); a finger there for longer must be let go first. A touch leaves no extra approval: there is no reconnect to cover.
- With touch in use, the dev console's `touch` command says the pin is busy.
- The dev console simulates: `press` (approve), `press hold`, `press no` (a touch of PC1). With
  nothing waiting, `press` approves and `press no` refuses the next request within 30 s (the
  bridge can't send a command while a request waits); presses add up, four at most, one per
  request.

## PROG and the USB disconnect

PROG works as well, but less smoothly. On the Dabao, PROG shares its pin with the USB switch's
SE0 control: pressing it disconnects USB until it is released (in hardware, for any press: a tap
or a hold makes no difference), and the host then re-enumerates the device. So:

1. The browser sends a request; the app waits for a press, sending keepalives every 100 ms.
2. PROG is pressed. The waiting request is approved, but its reply is lost with the connection.
3. The board comes back; the browser sends the request again.
4. If USB was reset after the press, usb-bao1x approves one more request within 10 s.

Browsers usually report the first attempt as failed when the device disappears; clicking again
goes through without another press.

A press while nothing waits approves nothing. A press without a bus reset leaves no extra
approval.

## What websites show

Sites name an authenticator by looking its AAGUID (`abab1c57-c060-444c-9356-e6d16be6966c`) up
in FIDO's metadata service, so they show no provider name for Tiffin (it isn't listed: PROGRESS.md
revisit 64). Their description comes from the credential type: a passkey is a device-bound
passkey; a security-key credential is "device-bound non-discoverable".

## Secrets for disk and database unlock: hmac-secret (app 2.4.0)

The `hmac-secret` extension (CTAP 2.1 section 12.5) lets a program get a fixed 32-byte secret
for a credential and a salt it picks, after a touch. That secret can unlock things:

```sh
# a LUKS disk, unlocked at boot with the Dabao: its PIN and a touch
sudo systemd-cryptenroll --fido2-device=auto /dev/nvme0n1p3
```

Checked with python-fido2's client (below); `systemd-cryptenroll`, browsers' `prf` and the
KeePassXC forks are not tried yet.

Browsers offer it to sites as WebAuthn's `prf` extension: a site can encrypt your data with a
key that only appears when you sign in with the Dabao (Bitwarden's passkey login can unlock the
vault that way). `systemd-homed` and KeePassXC forks such as keepass-fido2-unlock use it too;
stock KeePassXC doesn't (it only knows YubiKey's HMAC-SHA1 challenge-response).

- **Per credential, never stored.** CredRandom is HMAC-SHA256 of the app's hmac seed over a tag,
  whether the PIN was used, and the credential's key input. The seed comes from the key service
  (purpose `fido-hmac`, an agreement with a fixed point, then HKDF) once per run. So a
  credential's secrets are the same for its life, also after an app update, and the recovery
  words bring them back; a reset ends them with the credentials.
- **With and without the PIN differ**, as CTAP asks: a secret got with only a touch says
  nothing about the one with the PIN.
- **Only after a touch.** With `up: false` the extension is left out of the answer, so a
  program on the computer can't get the secret quietly. The salts come encrypted and
  authenticated with the PIN protocol's key agreement (protocol 1 or 2); a wrong MAC is refused
  before the touch.
- **Every credential answers it**, including ones made without asking for hmac-secret (nothing
  is stored per credential to say otherwise); makeCredential says `hmac-secret: true` when asked.
- Tests: 4 in `tiffin-ctap` (outputs, with and without the PIN, two salts, refusals, several
  passkeys) and `test_prf_hmac_secret` through python-fido2's client (`prf`).

## RAM

The app uses about 290 KiB of RAM. With three other apps running, the device has no room for
it and `tiffin install fido` says `not enough memory`: stop one with `tiffin unload` first
(a kept app starts again at the next boot).

## Not supported (yet)

- **U2F (CTAP1).** INIT reports `NMSG`; browsers use CTAP2.
- **Extensions** other than hmac-secret (credProtect, largeBlob, minPinLength, hmac-secret-mc)
  and authenticatorConfig. Sites that need one of them fail. Tools that ask for credProtect
  (some FIDO2 unlockers) may refuse the device.
- **Room:** about 90 passkeys (the device's 128 app records, at most 96 for one app).
- Uninstalling the app doesn't delete anything: reinstalling brings its credentials and PIN
  back, because the keys and records are the app's. Reset deletes them.

## Testing

`tests/fido` uses python-fido2 as an independent client and server, against the CTAP stack on
this computer (the simulator: a fresh device each run, including restart and reset) or against
the board:

```sh
# build the simulator (tiffin-apps): cargo build --example sim -p tiffin-ctap
TIFFIN_FIDO_SIM=../tiffin-apps/target/debug/examples/sim uv run --no-project --with pytest \
    --with fido2 python -m pytest -v tests/fido
TIFFIN_FIDO_BOARD=tools/board uv run --no-project --with pytest --with fido2 \
    python -m pytest -v tests/fido
```

On the board the bridge's `fido` verb sends one CTAPHID message to `/dev/dabao-fido` and
returns the reply, and the dev console's `press` stands in for a touch (it approves the next
request within 30 s). The board tests never reset: they delete the passkeys they make (site
`tiffin-test.example`), and set the PIN to `TIFFIN_FIDO_PIN` (default 4321) if there is none.

**Warning.** With dev firmware (`dabao-console`), anyone on the serial console can approve
requests with `press`. On the bridge, that means the bridge's remote side can use this board's
credentials without a hand on it. Don't register real accounts with a board that runs dev
firmware on the bridge.
