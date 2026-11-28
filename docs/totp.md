# TOTP on the Dabao

Status: working on the board (2026-11-28). Security-critical: review line by line.

`bao-totp` makes RFC 6238 one-time codes (the six digits a login asks for). The secret a service
gives you at setup is sealed on the device; the computer keeps only a blob that is useless
without this app on this Dabao.

```sh
bao install totp                                   # the app, from bao-apps (docs/apps.md)
bao-totp add github JBSWY3DPEHPK3PXP              # base32 secret from the service's setup page
bao-totp add work --uri 'otpauth://totp/ACME:alice?secret=...&algorithm=SHA256&digits=8'
bao-totp code                                      # all accounts, with seconds left
bao-totp list
bao-totp remove github
```

## Parts

| Part | Where | Role |
| --- | --- | --- |
| Sealed storage | key service, `BaoSeal` / `BaoUnseal` (8197/8198) | Encrypts up to 256 bytes of an app's data under `derive(identity, "seal", purpose)` with AES-256-GCM-SIV and a random nonce from the TRNG. Blob: `1 ‖ nonce[12] ‖ ciphertext ‖ tag[16]`. Only the same identity and purpose unseal it. Needs `keys` |
| `bao-totp` | bao-apps `apps/totp` (`org.bao.totp`, `keys,usb-frames`), built with the Bao SDK | Seals an account at enrollment; for a code, unseals it, computes the code and forgets the secret |
| `bao-otp` | bao-apps `libs/bao-otp` | HOTP/TOTP (SHA-1, SHA-256, SHA-512; 6-8 digits) and the account record. RFC 4226 and RFC 6238 test vectors: `cargo test -p bao-otp` |
| `bao-totp` (host) | `tools/bao_cli/totp.py`, installed with the bao CLI | Enrolls, keeps blobs in `$BAO_HOME/totp.json` (mode 600), asks for codes with the current time |

Sealing is a key-service feature any app can use for its own secrets; TOTP is its first user.
GCM-SIV was chosen because it stays safe if a random nonce ever repeats.

## Protocol

Frames to `org.bao.totp` (USB router), request `op` + data, reply `status` + data:

| Op | Request | Reply on Ok |
| --- | --- | --- |
| 1 info | — | app identity (32) |
| 2 enroll | algo u8 (1 SHA-1, 2 SHA-256, 3 SHA-512), digits u8, period u16le, secret (1-64) | sealed blob |
| 3 code | unix time u64le, blob | code u32le, digits u8, seconds left u16le |

Status: 0 ok, 3 key service refused, 4 bad input, 5 bad blob (another app's, another device's,
or changed).

The host tool pins the app on first use (`info`, then `org.bao.totp@<identity>` for every
request), so an enrollment secret is never sent to another app claiming `org.bao.totp`.

## Board results (2026-11-28)

| Test | Result |
| --- | --- |
| RFC 6238 appendix B, SHA-1/256/512 at 6 timestamps, codes from the device | 18/18 match |
| `add` a base32 secret and an `otpauth://` URI (SHA-256, 8 digits, 60 s) | codes equal an independent host computation |
| Store file | blobs only; the secrets appear nowhere; mode 600 |
| Blob with one byte changed | refused ("not for this device's TOTP app") |
| `probe unseal <bao-totp blob>` (another app, same purpose `totp`) | refused (`BadInput`) |
| Probe's own blob unsealed under purpose `other` | refused |
| After a chip reboot | the same blobs give the right codes |

## Limits

- **The host supplies the time.** The Dabao has no battery-backed clock, so a host program can
  ask for codes at future times. Anyone who can talk to the frames interface can get codes
  while the board is plugged in, as with any USB token without a button; a touch per code
  (`user-presence`) is the fix.
- **The host sees the secret once,** at enrollment, as it does with any authenticator app.
- **No backup:** blobs are bound to this device's master secret. Losing the device means
  re-enrolling (keep the services' recovery codes).
