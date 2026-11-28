# age on the Dabao

Status: working on the board (2026-11-28). Security-critical: review line by line.

The Dabao holds an [age](https://age-encryption.org) X25519 identity. Anyone can encrypt to it
with plain age, because its recipient is an ordinary `age1…` X25519 recipient. Decrypting
needs the device: the host plugin `age-plugin-bao` hands each X25519 stanza to the device,
which opens it and returns only the 16-byte file key.

```sh
bao install age                                 # the app, from bao-apps (docs/apps.md)
age-plugin-bao --identity > bao.txt             # prints the recipient on stderr
age -r age1... -o notes.age notes.txt           # anyone, no plugin needed
age -d -i bao.txt notes.age > notes.txt         # age runs age-plugin-bao
```

## Parts

| Part | Where | Role |
| --- | --- | --- |
| Key service | keystore, PID 3 (`docs/app-identity.md`) | Holds the X25519 key of app `org.bao.age` for purpose `age`, derived from the device master secret. Answers `BaoX25519Public` and `BaoX25519Agree` (shared secret only). |
| `bao-age` | bao-apps `apps/age` (`org.bao.age`, permissions `keys,usb-frames`), built with the Bao SDK | Installed app. Gets the shared secret from the key service and does age's unwrap. Frame protocol in `libs/bao-age-api` (in bao-apps and xous-core). |
| USB router | usb-bao1x (`docs/usb-router.md`) | Carries frames between the host and `bao-age` on the Bao frames HID interface, addressed by verified identity. |
| `age-plugin-bao` | `tools/bao_cli/age_plugin.py`, installed with the bao CLI (Python, standard library) | age identity plugin (`identity-v1`). |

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

## Who can reach bao-age

`bao-age` is not a Xous server: no other app can send it anything, so it can't be used as
a decryption oracle from inside the device. Its only input is frames from the host through
the USB router, which needs `usb-frames` in its manifest. (The first version served Xous
messages relayed by the console and had to check its callers; the router made that go
away, and the console no longer sees file keys.)

## Protocols

**Frames** (`libs/bao-age-api`, carried by the USB router as app `org.bao.age`): request
`op u8` (+ data), reply `status u8` (+ data).

| Op | Request | Reply on `Ok` |
| --- | --- | --- |
| 1 recipient | — | X25519 public key (32), app identity (32) |
| 2 unwrap | share (32), body (32) | file key (16) |

Status: 0 `Ok`, 1 `NotMine`, 3 `NoKey`, 4 `BadInput` (e.g. an all-zero share).

**Plugin identity:** `AGE-PLUGIN-BAO-1…`, Bech32 under `age-plugin-bao-` of the device's
X25519 public key and the age app's identity (64 bytes). The plugin addresses every request
to `org.bao.age@<identity>`, so the router delivers it only to that app, even if another app
in the bundle claims `org.bao.age` under a different developer key. Before unwrapping, it
checks that the app returns both the same key and the same identity; a wrong board or app
fails with a clear error instead of "no identity matched". The plugin tries every X25519
stanza of a file until the device opens one; other stanza types and unknown phase-1
commands are ignored, as the plugin spec asks.

`age-plugin-bao --identity` uses the bare app id. If two apps claim it, the router answers
`ambiguous`, and the user picks one by identity (the router's `apps` list shows identities
and developer key fingerprints):

```sh
BAO_AGE_TARGET=org.bao.age@dfe39693 age-plugin-bao --identity > bao.txt
```

**Transport**: the Bao device plugged into the computer, found by itself (`docs/bao-cli.md`;
the hidraw node is opened exclusively); `BAO_TRANSPORT=board:/path/to/board` sends each frame
through the bridge (`tools/board frame`). The gate logs only the verb, result and byte count.

## Tests

`tests/age/test_age_plugin.py` (stdlib `unittest`, needs `python3-cryptography`) is an age
client emulator: it encrypts file keys to X25519 recipients per the age spec, independently
of the device code, and drives the plugin over `identity-v1`.

```sh
python3 -m unittest discover -s tests/age -v              # fake device
BAO_LIVE=1 python3 -m unittest discover -s tests/age -v   # the board, via tools/board
```

Board results (2026-11-28, through the USB router's HID interface), all pass: own stanza
found among others; two files; stanza for another recipient ignored; tampered body ignored;
wrong key reported; wrong app identity reported (router: `noapp`); all-zero share refused;
Bech32 and stanza encoding. A tenth test runs the `hid:` transport against a pty acting as a
hidraw node.

Interop with age v1.3.2 (release tarball, sha256 checked against GitHub's digest), through
the bridge on 2026-11-28: with the console relay, through the router's text lines, and
through the router's HID interface:

| Test | Result |
| --- | --- |
| Encrypt to an `age-keygen` key and the Dabao, decrypt with `-i bao.txt` | identical output |
| Armored (`-a`) file | identical output |
| File for another recipient only | `no identity matched any of the recipients`, exit 1 |
| The other key decrypts the two-recipient file | works; the Dabao stanza does not interfere |

age prints `waiting on bao plugin...` while the device works (1-3 s per request over the
bridge, mostly SSH; milliseconds when attached directly).

Other checks on the board:

- Recipient `age12vhxusp9ch5whnxc5v7h92fx6qwvtmaul6klpt6gjsrhnfkgwakssacgys`, unchanged
  after an apps reflash, after a chip reboot, and after `bao-age` moved to frames (new code
  and permissions, same developer key and app id: same identity, same key).
- `probe age` (app with `keys` but not `usb-frames`): `frame_listen` refused, its forged
  `frame_reply` refused. The probe's own key for purpose `age` is `age1yl0f…`, not the age
  app's: same purpose, different identity, different key.
- With an impostor in the bundle (`tools/apps-variant impostor`: the probe's code signed by
  another key as `org.bao.age` with `usb-frames`), `--identity` without a pin fails with
  `ambiguous`; pinned to the real identity, decryption works.

## Limits

- **The `hid:` transport is tested only against a pty.** Development here goes through the
  bridge (`board:`); a run on a Linux host with the board attached is still to do. Linux
  only (hidraw); macOS and Windows need hidapi.
- **No confirmation on the device.** Any host program that can open the frames interface can ask
  for unwraps. A touch per decryption needs `user-presence` (not built yet).
- **One identity per device.** Purpose `age` only; more identities would use more purposes.
- **Slow over the bridge:** each request is one gate call (one SSH connection).
