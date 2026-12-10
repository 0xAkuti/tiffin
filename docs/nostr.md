# Nostr: the Dabao as your Nostr key

Status: works on the Dabao (2026-12-03, firmware 2026.12.03.2, Nostr app 1.0.0).
- **Board:** the key, event signing and NIP-44 both ways work through the bridge.
- **Remote signer:** works through a public relay (nos.lol), driven by a scripted NIP-46 client.
- **Not yet tried:** real Nostr apps.

The Nostr app (`io.github.0xakuti.tiffin.nostr`, tiffin-apps `apps/nostr`) holds the Nostr key
of your recovery phrase. Nostr apps send it what to sign through the computer: the web app or
`tiffin nostr` runs a **remote signer** (NIP-46, a "bunker") that apps log in with. Every
signature and decryption needs a touch of PB1. A 2-second hold approves the next 5 minutes at
once, which helps because likes, follows and relay logins add up (`touch.md`).

```sh
tiffin install nostr
tiffin nostr                                  # npub1… and the hex key
tiffin nostr signer                           # prints a bunker:// address; paste it into a Nostr app
tiffin nostr signer --connect 'nostrconnect://…'   # or answer the address an app shows
echo '{"kind":1,"content":"hello","tags":[]}' | tiffin nostr sign   # a signed event, after a touch
tiffin nostr encrypt NPUB "text"              # NIP-44, after a touch
tiffin nostr decrypt NPUB PAYLOAD
```

In the web app: **Apps → Nostr**. It shows your npub, and **Start** runs the signer in the tab.
The signer keeps going on the site's other pages, and starts again the next time the site opens.

## The key

`m/44'/1237'/0'/0/0` of the recovery phrase's BIP39 seed (NIP-06, no passphrase). Nostr apps
that take a recovery phrase make the same key, and restoring the phrase on another Dabao brings
it back.

The key service gives the app the branch `m/44'/1237'` (permission `wallet-nostr`, like
`wallet-eth` for `m/44'/60'`; `app-identity.md`, "Wallet paths"), and the app derives the rest. The key stays in
the app's memory.

## The app's requests

Frames to `io.github.0xakuti.tiffin.nostr`. Each request is an op byte and data; each reply is a
status byte and data. The source is `tiffin-nostr-core::handle`.

| Op | Request | Reply |
| --- | --- | --- |
| 1 key | - | public key (32, x-only) |
| 2 sign | event id (32) | how, seconds, BIP340 signature (64) |
| 3 encrypt | peer key (32), plaintext (1-1792 bytes) | how, seconds, NIP-44 v2 payload (bytes, not base64) |
| 4 decrypt | peer key (32), payload (bytes, up to 2015) | how, seconds, plaintext |

`how` is 0 for a tap, 1 for a hold that unlocked the app, 2 if the app was already unlocked;
`seconds` (u16le) is how long it stays unlocked. Only the key needs no touch.

Status codes:
- 1: bad request, refused before any touch
- 2: nobody touched the Dabao
- 3: no key yet
- 4: another app is waiting for a touch
- 5: refused on the Dabao (PC1)
- 6: the payload isn't for this conversation, refused before any touch

The app signs the event id, not the event. The computer works out the id (NIP-01) and checks the
signature that comes back. Without a screen, the Dabao couldn't show you the event anyway. What
a touch approves is shown on the computer: the web app's prompt says "Sign a reaction", and
`tiffin nostr signer` prints the kind.

## The remote signer (NIP-46)

Its own key, the **channel key**, is for talking to apps only. It is kept on the computer:
- **Web app:** `localStorage`.
- **CLI and TUI:** `nostr-signer.json`, mode 0600, in tiffin's home directory.

It is not your Nostr private key, which never leaves the Dabao.

- **Connecting:** the `bunker://` address carries a secret. The first app to connect with it is
  remembered, and the next connection needs a new address (shown right away). An app's
  `nostrconnect://` address works too: the signer answers it with the app's secret.
- **Unknown apps:** get `unauthorized`. Remembered apps can be forgotten one by one, and **New
  signer address** forgets them all.
- **Methods:** `connect`, `ping`, `get_public_key`, `sign_event`, `nip44_encrypt`,
  `nip44_decrypt`, `get_relays`. NIP-04 (the old DM encryption) is refused: it needs AES-CBC,
  and NIP-44 replaces it.
- **Transport:** requests and replies are kind 24133 events encrypted with NIP-44 between the
  channel key and the app's key.
- **Default relays:** relay.nsec.app and nos.lol. Change them on the page, or with `--relay`.
- **One at a time:** the web signer answers requests in order, one touch prompt at a time, and
  asks the Dabao nothing while the app is unlocked.

**What someone with the channel key could do:** pretend to be your signer to apps you connected,
and read their requests. They still couldn't sign or decrypt anything without the Dabao and a
touch. Forgetting the apps, or a new address, ends it.

## Tests

- `tiffin-nostr-core` (cargo test): BIP340 vectors 0 and 1, both NIP-06 examples, and every
  NIP-44 v2 vector, from `nip44.vectors.json`, checked against the SHA-256 the NIP gives. Also
  the requests against a fake device: no touch for a bad request, refusals, and a reply that
  fits a frame at the longest plaintext.
- `tests/cli/test_nostr.py`: the CLI's own secp256k1, NIP-44 and bech32 against the same vectors,
  and the signer against a stand-in Dabao (connect with the secret once, unknown apps refused,
  forged requests ignored, nostrconnect).
- tiffin-web `tests/nostr.test.ts`: the same for the web app, plus one-at-a-time answering.
  `tests/live.test.ts` signs and encrypts on the board.

## Limits

- **One identity:** account 0 of NIP-06 only.
- **Size:** messages over 1792 bytes can't be encrypted or decrypted, because they don't fit a
  router frame. Long NIP-17 gift wraps could hit this.
- **The signer needs a computer:** it runs only while the tab (or `tiffin nostr signer`) runs.
  Phones can't reach the Dabao, but a phone app can use it through the computer's signer.
- **No NIP-07:** that needs a browser extension.
