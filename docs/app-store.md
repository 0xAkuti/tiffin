# App store: apps that stay across reboots

Status: working on the board (2026-11-28). Security-critical: review line by line.

Commands now (`docs/bao-cli.md`): `bao install` keeps an app, `bao install --ram` loads it until
the next reboot, `bao remove` forgets it; `bao keep` / `bao load` / `bao forget` below are the
earlier names and still work.

`bao load` starts an app until the next reboot (`docs/hot-install.md`). `bao keep` also stores
it on the device, and the device starts it at every boot, without reflashing. Every change to
the store is signed by the owner's key.

```sh
bao owner init                 # once: an owner key on this computer ($BAO_HOME/owner.key)
bao owner enroll               # once: the device's store now belongs to that key
bao keep bao-evil.baopkg       # store it and start it now
bao list                       # FROM "store"; the stored apps are listed below the table
bao forget org.bao.evil        # don't start it at boot any more
bao owner show
```

## Trust

| Who | Can |
| --- | --- |
| Owner (holds `owner.key`) | Store apps, replace them with newer versions, remove them |
| Any program that can open the frames interface | Load apps until the next reboot (`bao load`); read the list of stored apps |
| Nobody, at runtime | Store apps with system permissions (only the signed bundle grants those), store an older version over a newer one, store code whose developer manifest doesn't verify |

The owner key is separate from the bundle signing key on purpose: on a developer board the
bundle key is the public developer key, whose private half is in the repo. The owner key is
made on the owner's computer and enrolled once (trust on first use: enroll it when you set the
board up). The enrolled key can't be replaced through the store; re-provisioning means
erasing the key slot (reflash + keystore reset on a developer board).

## How it works

**Storage.** Three slots of 252 KiB at `BAO_STORE_START` (`0x6024_2000`), the end of the kernel
region, below the apps image (`bao1x-api` `offsets/dabao.rs`). The loader reserves these pages
for the keystore before any process runs; the build refuses a kernel image that would reach
them (`Kernel image … bytes; … left below the Bao app store`). A slot is a 4 KiB header
(`"BAOS"`, format, image length, SHA-512(manifest ‖ image), manifest) and the runtime image.
The header is written last, so a slot is valid only when complete; removing clears it.

**Owner key.** ed25519 public key in app-key slot 1501 (the key service's reserved range, which
`AppKeyOp` refuses to every caller).

**Persist** (`bao keep`), keystore `appstore.rs`:

1. The host uploads the image to the app manager (as for `bao load`), asks for a challenge (32
   random bytes, single use) and signs `"bao.owner.v1\0" ‖ 1 ‖ challenge ‖ SHA-512(manifest ‖
   image)` with the owner key.
2. The keystore checks that signature *before* writing anything, refuses system permissions,
   and refuses an older `app_version` than a stored entry of the same identity.
3. The image is written chunk by chunk while the keystore computes SHA-512(manifest ‖ image) and
   the code hash itself (`SHA-512("bao.code.v1\0" ‖ image[4..])`, exactly the code hash the boot
   loader computes).
4. Commit: the hash must equal the signed one, and the developer manifest must verify against
   the code hash. Then the header is written, and an older entry of the same app is cleared.

**Forget** signs `… ‖ 2 ‖ challenge ‖ SHA-512(identity)`.

**Boot.** Three seconds after usb-bao1x starts, the app manager reads every valid slot from the
keystore and starts each app through the same path as `bao load`: code hash, key service
registration (signature, no system permissions, not already running), trampoline, "go". An
entry that fails is skipped; the boot continues.

## Board results (2026-11-28)

| Test | Result |
| --- | --- |
| `bao keep` before an owner key / before enrolling | refused ("no owner key" / "no owner enrolled") |
| `bao owner enroll`, then enroll again (CLI, and straight to the device with another key) | first accepted; again refused ("already enrolled") |
| Persist signed by another key | refused before anything is written ("not signed by the enrolled owner key") |
| Persist with a manifest changed after the developer signed it | refused at commit (manifest doesn't verify) |
| `bao keep bao-evil` (100 KB) | stored in slot 0 and running (27 s through the bridge) |
| Chip reboot | bao-evil starts by itself (PID 12, FROM store); malicious-app demo against it: 19/19 stopped |
| `bao keep` v2 (same developer) | stored in slot 1, v1's slot cleared; same identity, same keys |
| Store v1 again (straight to the device) | refused ("an older version than the one stored") |
| `bao forget` signed by another key | refused |
| `bao forget`, chip reboot | bao-evil no longer starts; store empty |

## Limits

- **Three slots of 252 KiB;** the kernel has about 365 KB of headroom below the store.
- **The owner key can't be rotated** through the store yet (a rotate op signed by the old key
  would do it), and losing it means re-provisioning.
- **Runtime-loaded apps are mapped read-write-execute** (`docs/hot-install.md`), stored ones too.
- **Boot start is three seconds after usb-bao1x**, by timer; frames time out while the stored
  apps are being started (a few seconds).
- **No confirmation on the device:** the owner signature is the approval. A touch would add
  "the person holding the board agrees".
