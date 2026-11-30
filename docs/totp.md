# TOTP on the Dabao

Status: 1.1 working on the board (2026-11-30). Security-critical: review line by line.

`tiffin totp` makes RFC 6238 one-time codes (the six digits a login asks for). The secret a
service gives you at setup lives on the device, in the TOTP app's own storage, sealed so that
only that app on this Dabao can open it. Codes come only after a touch of the PB1 pin, and the
device refuses a time far from the one it was given first, so a program on the computer can't
quietly collect tomorrow's codes.

```sh
tiffin install totp                                   # the app on the device, its commands here
tiffin totp add github JBSWY3DPEHPK3PXP              # base32 secret from the service's setup page
tiffin totp add github                                # the same; asks for the secret, not shown
tiffin totp code                                      # touch PB1: every account, with seconds left
tiffin totp code github                               # the same request, one account shown
tiffin totp list                                      # no touch
tiffin totp remove github                             # touch PB1
tiffin-totp add work --uri 'otpauth://totp/ACME:alice?secret=...&algorithm=SHA256&digits=8'
tiffin-totp import                                    # once, after updating from 1.0 (below)
```

The commands come with the app (`docs/app-commands.md`): `tiffin install` sets them up, and on
another computer `tiffin sync` does. Any computer with the tiffin CLI gets the codes, and
nothing secret is kept there. `tiffin-totp` forwards to `tiffin totp`, and adds `--uri` and
`import`.

## Parts

| Part | Where | Role |
| --- | --- | --- |
| App data | key service, `TiffinData` (8205, `docs/app-data.md`) | Records of up to 432 bytes under AES-256-GCM-SIV with the app's own key; no other app can read or change them. Needs `storage` |
| User presence | USB service, `wait_for_press` | Waits for a touch of PB1 (or PROG). Needs `user-presence` |
| `tiffin-totp` | tiffin-apps `apps/totp` (`io.github.0xakuti.tiffin.totp` 1.1, `keys,usb-frames,user-presence,storage`) | The device side of `tiffin-otp` `vault` |
| `tiffin-otp` | tiffin-apps `libs/tiffin-otp` | HOTP/TOTP (SHA-1, SHA-256, SHA-512; 6-8 digits), the account record, and `vault`: the protocol, the touch and the clock check. RFC 4226 and RFC 6238 test vectors and the vault's rules: `cargo test -p tiffin-otp` |
| `tiffin totp` (host) | declared in the app's package (`[package.metadata.tiffin.cli]` in `apps/totp/Cargo.toml`), run by `tools/tiffin_cli/appcli.py` | Adds accounts, asks for codes with this computer's time (`@now`) |
| `tiffin-totp` (host) | `tools/tiffin_cli/totp.py` | Forwards to `tiffin totp`; `--uri` and the 1.0 import |

## Protocol

Frames to `io.github.0xakuti.tiffin.totp` (USB router), request `op` + data, reply `status` + data.
A name is a length byte and 1-32 bytes of UTF-8.

| Op | Request | Reply on Ok |
| --- | --- | --- |
| 1 info | — | app identity (32) |
| 4 add | name, algo u8 (1 SHA-1, 2 SHA-256, 3 SHA-512), digits u8 (6-8), period u16le, secret (1-64) | — |
| 5 import | name, a 1.0 sealed blob | — |
| 6 list | — | per account: name, algo, digits, period u16le |
| 7 remove | name | — (after a touch) |
| 8 codes | unix time u64le | per account: name, code u32le, digits u8, seconds left u16le (after a touch) |

Status: 0 ok, 3 key service refused, 4 bad input (also the 1.0 ops 2 and 3), 5 bad blob (another
app's, another device's, or changed), 6 the name exists, 7 no such account, 8 full (40
accounts, or the device's storage), 9 no touch within 20 s, 10 time refused (+ i64le: request
time minus the device's count, s), 11 storage failed.

Each account is one record: version 1, name, account (algo, digits, period, secret).

**The clock check.** The first `codes` request a touch approves after the app starts sets the
device's clock; from then on it counts with its own timer and refuses a time more than 60 s
away, before asking for a touch. A program that tries to get codes for later than now is
refused; one that sets a wrong time first makes your next `code` fail loudly (replug to start
over). Codes 60 s ahead are as far as anyone gets, and those are valid for a minute or two
anyway.

**Touching.** One touch answers one `codes` request, which carries every account (the host
shows the ones you asked for). The device waits 20 s for it, the tool 30 s. A
PROG press disconnects USB until it is released; the tool sends the request again when the
device is back, and the device answers that repeat without another press.

The host tool pins the app on first use (`info`, then `io.github.0xakuti.tiffin.totp@<identity>`
for every request), so a secret is never sent to another app claiming
`io.github.0xakuti.tiffin.totp`.

## From 1.0

tiffin-totp 1.0 sealed each account (`TiffinSeal`, purpose `totp`), gave the blob to the host
and made a code from any blob it was sent, without a touch. After `tiffin install totp` brings
1.1, `tiffin-totp import` sends each blob in `totp.json` back to the device, which opens it and
stores the account (the secret never reaches the host). The blobs stay in `totp.json` under
`"imported"`; they still open only in this app on this device.

## Board results (2026-11-30, 1.1)

| Test | Result |
| --- | --- |
| `import` of a 1.0 account; `import` again | imported; then nothing left to import |
| `add` a base32 secret and an `otpauth://` URI (SHA-256, 8 digits, 60 s); the same name again | added; the second refused (exists) |
| `list` | names and parameters, no touch |
| `code` with a touch of PB1 (SHA-1/6 digits and SHA-256/8 digits/60 s) | codes equal an independent host computation |
| A time a day ahead after that | refused at once (3.4 s through the bridge), no touch asked; the reply says 86397 s ahead |
| `remove` with a touch | gone from `list` |
| A tap after the bridge's 10 s frame limit | used up with nobody listening; the next tap worked (the bridge only: locally the tool waits 30 s) |

1.0 (2026-11-28): RFC 6238 appendix B codes from the device matched 18/18; another app couldn't
unseal tiffin-totp's blob; blobs gave the right codes after a reboot. The vectors are host tests
now (a device that anchors its clock no longer gives codes for 1970).

## Limits

- **Whoever touches gets the codes** of every account, for the time the computer sends (within
  the clock check). A program on your computer that sends its own request when you expect
  yours gets the codes instead of the tool; you'd see the tool fail. That's the same as any
  USB token with a button.
- **The device's clock starts with the first touched request.** If the computer is wrong then,
  the device stays wrong until it's replugged.
- **The host sees the secret once,** at enrollment, as it does with any authenticator app.
- **No backup:** accounts are bound to this device's master secret. Losing the device means
  setting the accounts up again (keep the services' recovery codes).
- **40 accounts**, sharing the device's 128 storage slots with passkeys.
- **`list` needs no touch:** any program on the computer can see the account names.
