# age on the Dabao

Status: working on the board (2026-11-28). Security-critical: review line by line.

The Dabao holds an [age](https://age-encryption.org) X25519 identity. Anyone can encrypt to it
with plain age, because its recipient is an ordinary `age1…` X25519 recipient. Decrypting
needs the device: the host plugin `age-plugin-bao` hands each X25519 stanza to the device,
which opens it and returns only the 16-byte file key.

```sh
export BAO_TRANSPORT=serial:/dev/ttyACM0        # the dabao-console serial port
age-plugin-bao --identity > bao.txt             # prints the recipient on stderr
age -r age1... -o notes.age notes.txt           # anyone, no plugin needed
age -d -i bao.txt notes.age > notes.txt         # age runs age-plugin-bao
```

## Parts

| Part | Where | Role |
| --- | --- | --- |
| Key service | keystore, PID 3 (`docs/app-identity.md`) | Holds the X25519 key of app `org.bao.age` for purpose `age`, derived from the device master secret. Answers `BaoX25519Public` and `BaoX25519Agree` (shared secret only). |
| `bao-age` | `apps-dabao/bao-age` (`org.bao.age`, permission `keys`) | Detached app. Gets the shared secret from the key service and does age's unwrap. Server `bao-age`, protocol in `libs/bao-age-api`. |
| Host relay | dabao-console `age` command | Until the USB router exists, carries requests from the serial port to `bao-age`. |
| `age-plugin-bao` | `tools/age-plugin-bao` (Python, standard library) | age identity plugin (`identity-v1`). |

## Unwrap on the device

For an X25519 stanza `-> X25519 <share>` with a 32-byte body, as the age spec defines it:

```
shared   = X25519(app key, share)                 # key service; all-zero result refused
wrap_key = HKDF-SHA256(ikm = shared, salt = share || recipient,
                       info = "age-encryption.org/v1/X25519")
file_key = ChaCha20-Poly1305-open(wrap_key, nonce = 0, body)
```

The private key never leaves the key service; the shared secret and wrap key stay in
`bao-age` and are zeroed after use. A stanza for another recipient fails authentication and
is answered `NotMine`. The host learns only the file key, which it needs anyway to decrypt
the payload.

## Who may call bao-age

Without a check, any app could connect to `bao-age` and decrypt the owner's files: a
decryption oracle. `bao-age` serves only services of the kernel image and apps whose
verified manifest grants `host-console` (today, dabao-console). It asks the key service
(`BaoPermissionsOf`, which apps may now use: permissions are public, the signed bundle
lists them) through `bao1x_hal::board::AppPermissions`. Everyone else gets `Refused`.

## Protocols

**bao-age** (Xous, lent 4 KiB page, `libs/bao-age-api`): opcode 1 `recipient`, 2 `unwrap`.
Page: status `u32` | share[32] | body[32] | out[32]. Status: `Ok`, `NotMine`, `Refused`,
`NoKey`, `BadInput`, `NoAnswer`.

**Console** (one line each way, parsed by the plugin):

```
age recipient                  ->  age: recipient age1...
age unwrap <share hex> <body hex>  ->  age: file-key <32 hex> | age: error <Status>
```

**Plugin identity:** `AGE-PLUGIN-BAO-1…`, Bech32 of the device's X25519 public key under
`age-plugin-bao-`. Before unwrapping, the plugin checks that the connected device holds that
key, so a wrong board fails with a clear error instead of "no identity matched". The plugin
tries every X25519 stanza of a file until the device opens one; other stanza types and
unknown phase-1 commands are ignored, as the plugin spec asks.

**Transport** (`BAO_TRANSPORT`): `serial:/dev/ttyACM0` (default), or `board:/path/to/board`,
which sends each line through the bridge (`tools/board console`). The gate logs only the
verb, result and byte count, not console text.

## Tests

`tests/age/test_age_plugin.py` (stdlib `unittest`, needs `python3-cryptography`) is an age
client emulator: it encrypts file keys to X25519 recipients per the age spec, independently
of the device code, and drives the plugin over `identity-v1`.

```sh
python3 -m unittest discover -s tests/age -v              # fake device
BAO_LIVE=1 python3 -m unittest discover -s tests/age -v   # the board, via tools/board
```

Board results (2026-11-28), all 8 pass: own stanza found among others; two files; stanza for
another recipient ignored; tampered body ignored; wrong identity reported; all-zero share
refused; Bech32 and stanza encoding.

Interop with age v1.3.2 (release tarball, sha256 checked against GitHub's digest), through
the bridge on 2026-11-28:

| Test | Result |
| --- | --- |
| Encrypt to an `age-keygen` key and the Dabao, decrypt with `-i bao.txt` | identical output |
| Armored (`-a`) file | identical output |
| File for another recipient only | `no identity matched any of the recipients`, exit 1 |
| The other key decrypts the two-recipient file | works; the Dabao stanza does not interfere |

age prints `waiting on bao plugin...` while the device works (about 2 s per request over
the bridge).

Other checks on the board:

- Recipient `age12vhxusp9ch5whnxc5v7h92fx6qwvtmaul6klpt6gjsrhnfkgwakssacgys`, unchanged
  after an apps reflash and after a chip reboot.
- `probe age` (app with `keys` but not `host-console`): `recipient` and `unwrap` refused.
  The probe's own key for purpose `age` is `age1yl0f…`, not the age app's: same purpose,
  different identity, different key.

## Limits

- **The serial transport is untested.** Development here goes through the bridge
  (`board:`); `serial:` needs a run on a host with the board attached.
- **dabao-console sees file keys.** It relays them as text. The USB router will give
  `bao-age` its own channel, and the console relay goes away.
- **No confirmation on the device.** Any host program that can open the serial port can ask
  for unwraps. A touch per decryption needs `user-presence` (not built yet).
- **One identity per device.** Purpose `age` only; more identities would use more purposes.
- **Slow over the bridge:** each request is one gate call (about 2 s of console idle time).
