# App identity and key namespaces

Status: design, being implemented (2026-11-27). Security-critical: review line by line.

## Problem

The key service must give each app its own keys. Two separate questions:

1. **Who sent this message?** Answered by the sender PID, which the kernel writes into every
   message envelope. An app can't forge it, and since the lockdown a PID started at boot is
   never given to another process (`docs/day1.md` section 7). This stays as is.
2. **Which app is that PID, for its keys?** The PID can't answer this. PIDs are positions in
   `apps.uf2`: reorder or add an app and the keys move to different code. They say nothing
   about which code runs, and keys must outlive a boot.

So keys are bound to an **app identity**, and the loader, which already verifies the apps
bundle, tells the key service which PID carries which identity.

## Identity: developer key + app id (option C), code hash recorded (option D)

```
identity = SHA-512("tiffin.id.v1\0" || dev_pubkey || u32le(len(app_id)) || app_id)[0..32]
```

- `dev_pubkey`: the app developer's ed25519 public key. Only the holder of the private key can
  produce a manifest under that identity, so a malicious app can't claim `io.github.0xakuti.tiffin.age` unless it
  holds the age developer's key.
- `app_id`: reverse-DNS name, 1-64 bytes of `[a-z0-9.-]`.
- Updates signed by the same developer keep the same identity, so they keep their keys.
- The code hash is recorded but not part of the identity. The key service can later require
  a touch when an identity shows up with new code (option D), and refuse older versions
  (anti-rollback, below).

Considered and rejected: the PID (positional, per boot); an unsigned manifest id (whoever
builds the bundle could give any app any id); the code hash alone (every update loses its keys).

## Manifest

At most one `TfnA` tag per app in the apps image. The tag is `u32le(index)` followed by the
manifest (240 bytes, or 288 in format 3), where `index` is the position of the app's `IniF` tag in the apps image
(0 = first app). The index is covered by the bundle signature; the manifest's code hash ties
it to the code, so a manifest attached to the wrong app fails the hash check. Apps without a
manifest (dabao-console) simply have no tag. All integers little-endian:

| Offset | Size | Field |
| --- | --- | --- |
| 0 | 4 | `format` = 2 (format 1, whose RAM covered the whole app, is no longer accepted) |
| 4 | 4 | `app_version` (monotonic, for anti-rollback) |
| 8 | 4 | `permissions` (bit field requested by the developer, see below) in the low 16 bits, and the app's RAM in 4 KiB pages in the high 16: what it may hold beyond its code and data (`docs/ram.md`) |
| 12 | 4 | `app_id_len` |
| 16 | 64 | `app_id`, zero padded |
| 80 | 32 | `dev_pubkey` |
| 112 | 64 | `code_hash` (SHA-512) |
| 176 | 64 | `signature`: ed25519 (`verify_strict`) by `dev_pubkey` over the message below |

```
message = "tiffin.app.v1\0" || format || app_version || permissions || app_id_len
          || app_id (app_id_len bytes) || dev_pubkey || code_hash [|| wallet paths (format 3)]
```

**Format 3** (288 bytes, 2026-12-10) is format 2 followed by the app's wallet paths (see
"Wallet paths" below): three 16-byte slots at 240, each `scheme u8` (1: BIP32 on secp256k1),
`depth u8` (2 or 3), two zero bytes, `purpose u32`, `coin u32`, `account u32` (zero at depth 2);
unused slots are zero and come last. The 48 bytes are signed after the code hash. Only an app
that declares wallet paths is format 3; the firmware reads both formats, so apps built before
keep working and an app without paths still runs on older firmware. A format 3 manifest has
neither of format 2's wallet bits.

### Code hash

Covers exactly what the loader maps for the app: the `IniF` header and the section data.

```
code_hash = SHA-512("tiffin.code.v1\0" || u32le(entry_point) || u32le(n_sections)
                    || for each section: u32le(virt) || u32le(size_and_flags)
                    || data)
data = the image bytes starting at the IniF load offset, sum(len of sections without the
       NOCOPY flag) bytes long
```

The host tool computes it from the app ELF with the same `read_minielf` that builds the
image. A host test checks that it matches what the loader computes from the built `apps.uf2`.

## Two signatures, two roles

| Signature | Signed by | Means |
| --- | --- | --- |
| Bundle (`apps.uf2` sigblock, existing) | Whoever builds the device image: the owner (on dabao, the developer key) | This set of apps may run on this device, with these permissions |
| Manifest (`TfnA`, new) | The app's developer | This code is app `app_id` of developer `dev_pubkey`, so it gets that app's keys |

The owner decides what runs; only the developer can make code inherit an app's keys.

## Loader → key service

The work is split between the loader (before any process runs) and the keystore (PID 3).

**Loader** (`loader/src/identity.rs`, machine mode):

1. Has already checked the apps bundle signature (unchanged).
2. For each detached app *i* (its `IniF` tag), computes its PID (first app PID + *i*) and
   the code hash of exactly the bytes it maps for that app.
3. In phase 2, asserts that each of those PIDs really gets that app. Any mismatch stops the
   boot.
4. Puts `pid || code_hash` per app into the environment of PID 3 as `TIFFIN_APPS` (hex),
   alongside the existing per-process `SEED`. The environment sits in the process's own
   first stack page, which no other process can map, and is written before anything runs.
5. Reserves the apps image's header page (`APP_RRAM_START + SIGBLOCK_LEN`, which holds the
   `TfnA` tags) for PID 3 (`loader/src/reserve.rs`), so no app can map it first.

**Keystore** (`services/keystore/src/platform/baosec/tiffin.rs`, userspace):

1. Reads `TIFFIN_APPS` and maps the header page.
2. Requires the page to list as many apps as the loader did.
3. For each `TfnA` tag with index *i*: parses it, requires its `code_hash` to equal the
   loader's hash for app *i*, and verifies the developer's ed25519 signature
   (`verify_strict`, software `curve25519-dalek-bao1x`). Only then does that PID get the
   identity.
4. Answers `TiffinWhoAmI` (opcode 8192) for each caller by sender PID, and `TiffinListApps`
   (8196, public) with every app's identity and developer key, for the USB router and the
   `tiffin` CLI.

Signature checking was first done in the loader. ed25519 verification there stopped the boot
(machine mode, 20 KiB stack, 4 KiB heap, a hash engine with one global state), so it moved
to the keystore. The binding is unchanged: the hash that ties a manifest to code is still
computed by the loader over what it maps.

Table entry: `pid u8 | code_hash[64]`. Identity status: 1 = verified, 2 = no manifest,
3 = bad manifest (wrong hash, bad signature, bad id, duplicate), 0 = the caller is not a
detached app.

**Failure policy:** an app with a missing or bad manifest still starts, but has no identity:
the key service refuses it every key operation. This keeps dev tools like dabao-console
working and never bricks a board. If the inputs disagree (a malformed table, an unreadable
page, a different app count), no app gets an identity.

## Key derivation (key service, PID 3)

Implemented in `services/keystore/src/platform/baosec/{store,tiffin}.rs`.

- **Device master secret:** made once by `tiffin setup` (`docs/recovery.md`): from recovery
  words the device shows once, from words the owner brings, or random with no words. Kept in
  app-key slot 1500, how it was made in slot 1502. (Boards set up before 2026-11-30 have a
  master generated on first use, with no words.) App-key indices 1472-1535 are reserved for the key service:
  `AppKeyOp` refuses them to every caller, dabao-console included. Not derived from
  `ROOT_SEED`, which is a known constant on developer boards. Survives reboots and app
  reflashes (checked on the board).
- **Hardware ACL: not possible from firmware on this board.** The plan was a Fw0-only ACL
  (COREUSER maps PID 3 to Fw0, everything else to Fw1). On the board, ACL writes from the
  keystore fail (`WriteError`): after boot1 seals the RRAM controller, ACLs can't be changed.
  The factory boot1 has no command for it either. So the secret's protection is the MMU (the
  keystore claims the whole data-slot region; apps get "in use") plus the DMA lockdown (BIO
  windows refused; SCE and PL230 reserved). A Fw0-only ACL needs a boot1 provisioning step in
  production firmware.
- **Per-app key:** `HKDF-SHA256(ikm = master, salt = "tiffin.keys.v1\0" || dev_mode_byte,
  info = identity || len(kind) || len(purpose) || kind || purpose)`. `kind` is the key type
  (`x25519`), so a key never doubles as another type; `purpose` is a label the app picks
  (1-32 bytes of `[a-z0-9._-]`), so one app can hold separate keys (e.g. `age`, `backup`).
  `dev_mode_byte` makes developer-mode keys differ from production keys on the same silicon.
- **Operations** (lent page, `keystore_api::tiffin::KeyOp`; caller must be verified and have the
  `keys` permission):
  - `TiffinX25519Public` (8193): the public key for a purpose.
  - `TiffinX25519Agree` (8194): X25519 with a peer public key; returns the shared secret, never
    the private key. An all-zero result (low-order peer point) is refused.
  Results: `Ok`, `NoIdentity`, `NoPermission`, `BadInput`, `NotReady` (no master secret).
- **Sealed storage** (`TiffinSeal` 8197 / `TiffinUnseal` 8198, `keystore_api::tiffin::SealOp`): up to 256
  bytes of an app's data encrypted under `derive(identity, "seal", purpose)` with
  AES-256-GCM-SIV; only the same identity and purpose can unseal. The app keeps the blob
  wherever it likes (TOTP 1.0 left it with the host, `docs/totp.md`). For data the device
  keeps, see `docs/app-data.md`.

Board results (`probe keys`): public key for `probe` is stable across a SoC reset and an
apps reflash; purpose `other` gives a different key; agreement with a test peer matches the
probe's local X25519; a low-order point is refused; the `foreign-key` image (same app id,
attacker key) gets a different identity and a different public key.

## Permissions (bit field)

Requested by the developer in the signed manifest, approved by the owner by including the app
in the signed bundle (the `tiffin` CLI will show them at install). Names as `tiffin-sign-app` and
`tiffin.app` files spell them (`tiffin_manifest::perm::NAMES`):

| Bit | Name | Grants |
| --- | --- | --- |
| 0 | `keys` | a key namespace in the key service |
| 1 | `usb-frames` | the USB router channel (`docs/usb-router.md`) |
| 2 | `user-presence` | wait for a PROG press (usb-bao1x `presence.rs`, `docs/fido.md`) |
| 3 | `fido` | the FIDO HID interface, one app at a time (usb-bao1x `fido.rs`, `docs/fido.md`) |
| 4 | `storage` | records on the device, sealed for the app (`docs/app-data.md`) |
| 5 | `ledger-hid` | the Ledger-compatible HID interface, one app at a time (`docs/eth.md`) |
| 6 | `wallet-eth` | format 2 only: the wallet path `m/44'/60'` (see "Wallet paths") |
| 7 | `wallet-nostr` | format 2 only: the wallet path `m/44'/1237'` |
| 8 | `host-console` | full use of usb-bao1x: serial console hooks, CDC writes, keystrokes |
| 9 | `reset` | reset the chip (susres reboot ops) |
| 10 | `keystore-admin` | raw keystore operations: app-key slots outside the Tiffin range, wrap/unwrap oracle, ephemeral key, flags, bootwait, counters |
| 11 | `io` | the BIO cores (BIO service, all but read-only ops) and the hardware service (pins, IRQs, UDMA, resets, preemption): the touch pads run on BIO cores, PROG shares its pin with the USB switch |

**Trust model** (replaces "PIDs 2-8 are trusted", `docs/day1.md` section 7):

- Services of the signed kernel image (PIDs 2-7) are trusted as part of that image:
  `bao1x_hal::board::is_service_pid`. bao1x-hal-service asserts at startup that it is PID 7.
- Detached apps, dabao-console included, get privileges only from their verified manifest.
  dabao-console's `tiffin.app` asks for `host-console,reset,keystore-admin,io`.
- usb-bao1x, the susres server and `tiffin-age` (`docs/age.md`) ask the keystore once per PID
  (`TiffinPermissionsOf`, 8195) through `bao1x_hal::board::AppPermissions`, and cache real
  answers. Boot PIDs are never reassigned, so the cache is valid for the boot. Apps may ask
  too: permissions are public, the signed bundle lists them.
- The keystore applies the same rule locally. `CreateProcess` is for services only.

Board results: the console keeps its USB console and `reboot` (from its manifest); the probe
(`keys` only) gets its key but is refused USB writes, reboot and raw keystore operations;
`CreateProcess` from the console is refused.

## Wallet paths

An app may use branches of the recovery phrase's BIP39 seed, so its accounts are the ones other
wallets make from the same words (`docs/eth.md`, `docs/nostr.md`). The manifest names them, the
developer signs them with the rest, and the owner sees them before installing; the key service
hands out a node (`TiffinWalletNode` 8206, `keystore_api::tiffin::WalletOp`) only at a path the
caller's verified manifest names, or below one. Format 2 has two fixed grants, the bits
`wallet-eth` (`m/44'/60'`) and `wallet-nostr` (`m/44'/1237'`); format 3 names up to three paths
of its own. `cargo tiffin` turns `wallets = ["m/84'/0'"]` in the package metadata into format 3
(with `wallet-eth`/`wallet-nostr` as paths beside it), and keeps format 2 without it.

Rules (libs/tiffin-manifest `wallet`, checked when a manifest is parsed, so in the key service,
the app manager, the store and the host tools alike):

- `m/purpose'/coin'` or `m/purpose'/coin'/account'`, purpose 44, 48, 49, 84 or 86. Never
  shorter: `m` or `m/44'` would give every coin's keys.
- Every step hardened. With a non-hardened child's private key and its parent's extended public
  key (wallets share these for watch-only accounts), anyone gets the parent's private key, and
  every account below it. The app derives non-hardened steps itself, inside its own branch.
- At most three paths, none equal to or below another (one grant, one encoding).
- BIP32 on secp256k1 only (scheme 1). Solana, Cardano, Polkadot and others use other schemes
  and need firmware support.
- Tiffin's own keys don't come from a BIP32 path: the master is `HKDF(seed, MASTER_SALT)`, so no
  path reaches another app's keys.

Install screens (tiffin-package `wallet_help`, tiffinlib `wallet_help`, the web app's
`walletInfo`) name each path from a SLIP-44 list of coins whose wallets use BIP32 on secp256k1,
never from text the app supplies: `Bitcoin accounts (SegWit)`, `Ethereum account 1` (on every EVM
chain), `Nostr identity`, `Test network accounts` (every coin's test networks). A coin type
not on the list shows as `Coin N keys`, "a coin type Tiffin doesn't know". All are marked
sensitive and show the path.

The device's app list (`apps`) has no wallet paths: an installed format 3 app's details show its
other permissions only (format 2's wallet bits are shown).

## Anti-rollback (later)

The key service stores the highest `app_version` seen per identity and refuses lower ones,
so an old, vulnerable version can't be loaded to reach the keys. One-way counters are scarce,
so this lives in the key service's own storage under the master secret.

## What this does not protect against

- **Reflashing the system.** On a developer-mode board the loader, kernel and keystore are
  signed with the public developer key, so whoever can flash can replace them and read every
  key. This scheme defends against malicious or buggy *apps* inside an image the owner built.
  Production needs an owner-controlled signing key.
- **A leaked developer key.** Code signed with it can claim that developer's identities,
  but still needs the owner to put it into a signed bundle.
- **No display.** The owner approves bundles on the host; the board can't show what it is
  being asked to approve.

## Board tests (2026-11-27)

Normal image: `probe keys` → `whoami: io.github.0xakuti.tiffin.probe v1 (verified), identity bb22afce5c9944a4..,
perms 0x1`, equal to the identity computed on the host from the dev public key.

`tools/apps-variant <variant> <out.uf2>` builds apps images with a broken probe manifest
(re-signed as a bundle, app code untouched; checked by decoding the UF2s). Results on the board:

| Variant | What it does | Result |
| --- | --- | --- |
| `tamper` | flips `app_version` after signing | no identity (status 3: bad signature) |
| `foreign-key` | attacker key signs a manifest claiming `io.github.0xakuti.tiffin.probe` | verified, identity `dfb1a39aefb9b466..`: a different namespace, no access to the real app's keys |
| `wrong-code` | correctly signed manifest for dabao-console's code, attached to the probe | no identity (status 3: code hash) |
| `duplicate` | two valid manifests for the probe | no identity (status 3) |

Because the same `app_id` under another developer key is a different app, the `tiffin` CLI must
show the developer key fingerprint next to the app id.
