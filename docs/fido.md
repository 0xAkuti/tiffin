# FIDO2 security key

Status: works on the Dabao (2026-11-29): live tests pass over the bridge; registered and signed in on webauthn.io (PROG); touch on PB1 tested over the bridge.

`tiffin install fido` turns the Dabao into a FIDO2 security key. Browsers use it directly, with
nothing to install on the computer. Use it as a second factor ("security key") on sites like
GitHub and Google, or try it on webauthn.io. Touch the **PB1** pin to confirm each
registration and sign-in (PROG works too, less smoothly: see below).

## Parts

| Part | Where | Role |
| --- | --- | --- |
| `tiffin-fido` | tiffin-apps `apps/fido` (`io.github.0xakuti.tiffin.fido`, permissions `keys,fido,user-presence`) | The app. Reads and writes CTAPHID reports, waits for presses. |
| `tiffin-ctap` | tiffin-apps `libs/tiffin-ctap` | CTAPHID, CTAP2 (FIDO_2_0) and CBOR, with no syscalls (host tests: `cargo test -p tiffin-ctap`). |
| Key service | keystore, `TiffinP256Public` / `TiffinP256Sign` / `TiffinRandom` (8202-8204) | Derives one P-256 key per credential and signs with it. The private key never leaves the key service. |
| FIDO port | usb-bao1x `fido.rs` | Gives the FIDO HID interface (interface 1) to the one running app with `fido`. |
| Presence | usb-bao1x `presence.rs`, `touch.rs` | Turns a touch of PB1 (or a PROG press) into an approval for apps with `user-presence`. |

## Credentials without storage

Nothing is stored on the device. When the app registers a credential:

- It takes a random 32-byte nonce from the TRNG.
- The credential's key is the app's key-service key for purpose `fido` and input
  `SHA-256(rpIdHash || nonce)`. The key service derives it as
  `HKDF(derive(identity, "p256", "fido"), "tiffin.p256.v1\0" || input || counter)`.
- The credential id is 49 bytes: `1 || nonce || SHA-256("tiffin.fido.id.v1\0" || public key)[..16]`.

When signing in, the app recomputes the public key from the site and the nonce and checks the
tag. So a credential id works only:

- on this device (its master secret);
- in this app (its identity: developer key and app id);
- at the site it was made for.

Changing the id, or sending it to another site, gives `NO_CREDENTIALS` without asking for a press.

Attestation is `packed` self attestation, signed by the credential's own key. No device-wide
attestation key links a user's accounts. The signature counter is always 0, which WebAuthn
treats as "no counter".

## Confirming: touch PB1

PB1 is a capacitive touch pad (the BIO captouch driver, on BIO pin 1). Touch the pin with a
finger, or better, a short wire or a bit of foil on it: the waiting request is approved and the
reply goes straight back, USB stays up, and the browser shows success on the first try.

- usb-bao1x starts the sensor the first time an app waits, and calibrates it again when it was
  idle for a minute. It samples every 60 ms while someone waits; two touched samples in a row
  count.
- A touch counts only after the pad has been seen untouched, and once until it is released. A
  sensor stuck at "touched", or calibrated with a finger on it, approves nothing.
- A touch while nothing waits approves nothing (one still held when the next wait begins
  counts, once). A touch leaves no extra approval: there is no reconnect to cover.
- With touch in use, the dev console's `touch` command says the pin is busy.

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
revisit 64). Their description comes from the credential type: "device-bound non-discoverable
credential" until passkeys are supported.

## RAM

The app uses about 200 KiB of RAM. With three other apps running, the device has no room for
it and `tiffin install fido` says `not enough memory`: stop one with `tiffin unload` first
(a kept app starts again at the next boot).

## Not supported (yet)

- **Discoverable credentials (passkeys) and a PIN.** Both need storage on the device, which apps
  don't have yet. The PIN itself is typed into the browser or OS dialog, not on the device.
  getInfo says `rk: false` and has no `clientPin`.
- **U2F (CTAP1).** INIT reports `NMSG`; browsers use CTAP2.
- **Reset.** Nothing is stored, so there is nothing to reset; it answers `NOT_ALLOWED`.
  Uninstalling the app doesn't invalidate credentials: reinstalling brings them back,
  because the keys are the app's.

## Testing over the bridge

The bridge's `fido` verb sends one CTAPHID message to `/dev/dabao-fido` and returns the reply.
Its udev rule and gate need reinstalling on the board host.

The dev console's `press` command stands in for PROG: it approves the next request within 30 s.
The live test uses python-fido2 as an independent client and server:

```sh
TIFFIN_FIDO_BOARD=tools/board uv run --no-project --with pytest --with fido2 \
    python -m pytest -v tests/fido
```

**Warning.** With dev firmware (`dabao-console`), anyone on the serial console can approve
requests with `press`. On the bridge, that means the bridge's remote side can use this board's
credentials without a hand on it. Don't register real accounts with a board that runs dev
firmware on the bridge.
