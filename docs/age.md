# age on the Dabao

Status: working on the board (2026-11-28). Security-critical: review line by line.

The Dabao holds an [age](https://age-encryption.org) X25519 identity and, since app 2.2.0, a
post-quantum one (age's `mlkem768x25519`: ML-KEM-768 + X25519, age v1.3). Anyone can encrypt
to them with plain age, because their recipients are ordinary `age1…` and `age1pq1…`
recipients. Decrypting needs the device: the host plugin `age-plugin-tiffin` hands each
X25519 or mlkem768x25519 stanza to the device, which opens it and returns only the 16-byte
file key. One identity file serves both.

```sh
tiffin install age                                 # the app, from tiffin-apps (docs/apps.md)
age-plugin-tiffin --identity > tiffin.txt             # prints the recipients on stderr
age -r age1... -o notes.age notes.txt           # anyone, no plugin needed
age -r age1pq1... -o notes.age notes.txt        # post-quantum: age v1.3 or later
age -d -i tiffin.txt notes.age > notes.txt         # age runs age-plugin-tiffin
```

Use the post-quantum recipient for files that must stay secret against a future quantum
computer (an attacker can record a file now and decrypt it later). The age spec asks not to
encrypt the same file to post-quantum and X25519-only recipients.

## Parts

| Part | Where | Role |
| --- | --- | --- |
| Key service | keystore, PID 3 (`docs/app-identity.md`) | Holds the X25519 key of app `io.github.0xakuti.tiffin.age` for purpose `age`, derived from the device master secret. Answers `TiffinX25519Public` and `TiffinX25519Agree` (shared secret only). |
| `tiffin-age` | tiffin-apps `apps/age` (`io.github.0xakuti.tiffin.age`, permissions `keys,usb-frames`), built with the Tiffin SDK | Installed app. Gets the shared secret from the key service and does age's unwrap. Frame protocol in `libs/tiffin-age-api` (in tiffin-apps and xous-core). |
| USB router | usb-bao1x (`docs/usb-router.md`) | Carries frames between the host and `tiffin-age` on the Tiffin frames HID interface, addressed by verified identity. |
| `age-plugin-tiffin` | `tools/tiffin_cli/age_plugin.py`, installed with the tiffin CLI (Python, standard library) | age identity plugin (`identity-v1`). |

## Unwrap on the device

For an X25519 stanza `-> X25519 <share>` with a 32-byte body, as the age spec defines it:

```
shared   = X25519(app key, share)                 # key service; all-zero result refused
wrap_key = HKDF-SHA256(ikm = shared, salt = share || recipient,
                       info = "age-encryption.org/v1/X25519")
file_key = ChaCha20-Poly1305-open(wrap_key, nonce = 0, body)
```

The private key never leaves the key service; the shared secret and wrap key stay in
`tiffin-age` and are zeroed after use. A stanza for another recipient fails authentication and
is answered `NotMine`. The host learns only the file key, which it needs anyway to decrypt
the payload.

## Post-quantum unwrap on the device

age's `mlkem768x25519` recipient type (C2SP age spec) seals the file key with HPKE base mode
(RFC 9180): KEM MLKEM768-X25519 (0x647a, draft-ietf-hpke-pq; the X-Wing combiner), HKDF-SHA256,
ChaCha20-Poly1305, info `age-encryption.org/mlkem768x25519`. The stanza is
`-> mlkem768x25519 <enc>` (1120 bytes: ML-KEM ciphertext, then X25519 share) with a 32-byte
body. `tiffin-age-pq` (tiffin-apps `libs/tiffin-age-pq`) does the identity side:

```
seed      = HKDF-SHA256(ikm = X25519(key service key for purpose "age-pq", fixed point),
                        info = "tiffin.age.pq.seed.v1")             # 32 bytes, once per start
d, z, skX = SHAKE256(seed)[0:32], [32:64], [64:96]                   # age's identity is this seed
dk, ek    = ML-KEM-768.KeyGen(d, z);  pkX = X25519(skX, 9)
recipient = ek || pkX                                                # 1216 bytes, age1pq1…
ssM = ML-KEM-768.Decaps(dk, enc[0:1088]);  ssX = X25519(skX, enc[1088:])   # all-zero refused
ss  = SHA3-256(ssM || ssX || enc[1088:] || pkX || "\.//^\")
key, nonce = HPKE key schedule (base mode, info);  file key = ChaCha20-Poly1305-open(body)
```

The fixed point is SHA-256("tiffin.age.pq.seed-point.v1") with the top bit cleared: only the
holder of the key service's `age-pq` key can compute that agreement, so the seed is this app's
on this device, the same at every start, and the device's recovery words bring it back
(`docs/recovery.md`). Unlike the X25519 identity, the seed and the ML-KEM key live in the app's
memory (the key service has no ML-KEM); the MMU keeps them from every other process.

Checked against age v1.3.2 itself: `tiffin-age-pq`'s tests derive the recipient `age-keygen -pq`
printed for a seed, and open a file `age -r` encrypted (header MAC checked with the file key);
tampered stanzas and a low-order share are refused.

## Who can reach tiffin-age

`tiffin-age` is not a Xous server: no other app can send it anything, so it can't be used as
a decryption oracle from inside the device. Its only input is frames from the host through
the USB router, which needs `usb-frames` in its manifest. (The first version served Xous
messages relayed by the console and had to check its callers; the router made that go
away, and the console no longer sees file keys.)

## Protocols

**Frames** (`libs/tiffin-age-api`, carried by the USB router as app `io.github.0xakuti.tiffin.age`): request
`op u8` (+ data), reply `status u8` (+ data).

| Op | Request | Reply on `Ok` |
| --- | --- | --- |
| 1 recipient | — | X25519 public key (32), app identity (32) |
| 2 unwrap | share (32), body (32) | file key (16) |
| 3 post-quantum recipient | — | ML-KEM-768 + X25519 public key (1216), app identity (32) |
| 4 post-quantum unwrap | enc (1120), body (32) | file key (16) |

Status: 0 `Ok`, 1 `NotMine`, 3 `NoKey`, 4 `BadInput` (e.g. an all-zero share).

**Plugin identity:** `AGE-PLUGIN-TIFFIN-1…`, Bech32 under `age-plugin-tiffin-` of the device's
X25519 public key and the age app's identity (64 bytes). The plugin addresses every request
to `io.github.0xakuti.tiffin.age@<identity>`, so the router delivers it only to that app, even if another app
in the bundle claims `io.github.0xakuti.tiffin.age` under a different developer key. Before unwrapping, it
checks that the app returns both the same key and the same identity; a wrong board or app
fails with a clear error instead of "no identity matched". The plugin tries every X25519
stanza of a file until the device opens one; other stanza types and unknown phase-1
commands are ignored, as the plugin spec asks.

`age-plugin-tiffin --identity` uses the bare app id. If two apps claim it, the router answers
`ambiguous`, and the user picks one by identity (the router's `apps` list shows identities
and developer key fingerprints):

```sh
TIFFIN_AGE_TARGET=io.github.0xakuti.tiffin.age@dfe39693 age-plugin-tiffin --identity > tiffin.txt
```

**Transport**: the Dabao running Tiffin plugged into the computer, found by itself (`docs/tiffin-cli.md`;
the hidraw node is opened exclusively); `TIFFIN_TRANSPORT=board:/path/to/board` sends each frame
through the bridge (`tools/board frame`). The gate logs only the verb, result and byte count.

## Tests

`tests/age/test_age_plugin.py` (stdlib `unittest`, needs `python3-cryptography`) is an age
client emulator: it encrypts file keys to X25519 recipients per the age spec, independently
of the device code, and drives the plugin over `identity-v1`.

```sh
python3 -m unittest discover -s tests/age -v              # fake device
TIFFIN_LIVE=1 python3 -m unittest discover -s tests/age -v   # the board, via tools/board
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
| Encrypt to an `age-keygen` key and the Dabao, decrypt with `-i tiffin.txt` | identical output |
| Armored (`-a`) file | identical output |
| File for another recipient only | `no identity matched any of the recipients`, exit 1 |
| The other key decrypts the two-recipient file | works; the Dabao stanza does not interfere |

Post-quantum, on the board (2026-12-01, app 2.2.0 running from the store, age v1.3.2): age
encrypts 3000 random bytes to the Dabao's `age1pq1…` recipient (`-> mlkem768x25519` stanza),
`age -d -i tiffin.txt` gives them back; a file for another `age-keygen -pq` key: `no identity
matched`. Live suite 13/13.

age prints `waiting on tiffin plugin...` while the device works (1-3 s per request over the
bridge, mostly SSH; milliseconds when attached directly).

Other checks on the board:

- Recipient `age12vhxusp9ch5whnxc5v7h92fx6qwvtmaul6klpt6gjsrhnfkgwakssacgys`, unchanged
  after an apps reflash, after a chip reboot, and after `tiffin-age` moved to frames (new code
  and permissions, same developer key and app id: same identity, same key).
- `probe age` (app with `keys` but not `usb-frames`): `frame_listen` refused, its forged
  `frame_reply` refused. The probe's own key for purpose `age` is `age1yl0f…`, not the age
  app's: same purpose, different identity, different key.
- With an impostor in the bundle (`tools/apps-variant impostor`: the probe's code signed by
  another key as `io.github.0xakuti.tiffin.age` with `usb-frames`), `--identity` without a pin fails with
  `ambiguous`; pinned to the real identity, decryption works.

## Limits

- **The `hid:` transport is tested only against a pty.** Development here goes through the
  bridge (`board:`); a run on a Linux host with the board attached is still to do. Linux
  only (hidraw); macOS and Windows need hidapi.
- **A touch per file, or a window.** Since app 2.3.0 every file key needs a touch (the stanza
  is opened first, so a file for another key asks for nothing); a touch of PC1 refuses (`refused
  on the Dabao`). Since 2.4.0 a 2-second hold instead of a tap unlocks the app for 5 minutes, so
  a script can decrypt a folder; during that time any program on the computer can get file keys
  from it (`touch.md`). `tiffin lock` ends it.
- **One identity per device** of each kind. Purposes `age` and `age-pq` only; more identities
  would use more purposes.
- **The post-quantum private key is in the app's memory**, not the key service's, while the app
  runs (the X25519 one never leaves the key service). Making it takes the app from ~84 to ~120
  KiB of RAM; app 2.2.0 declares 320 KiB (168 KiB when it runs from the store).
- **Slow over the bridge:** each request is one gate call (one SSH connection).
