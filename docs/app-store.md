# App store: apps that stay across reboots

Status: working on the board (pairing and host parts: 2026-11-30). Security-critical: review
line by line.

`tiffin install` keeps an app on the Dabao, which starts it at every boot without reflashing;
`tiffin install --ram` loads it until the next restart (`docs/hot-install.md`); `tiffin remove`
removes it. Every change to the store is signed by a paired computer's key.

```sh
tiffin pair                       # hold PB1 for 2 s: this computer may change what the Dabao keeps
tiffin install totp               # stored and started (pairs first if needed)
tiffin list                       # Installed / Until restart
tiffin computers                  # the paired computers; tiffin computers unpair KEY
tiffin remove io.github.0xakuti.tiffin.totp
```

## Trust

| Who | Can |
| --- | --- |
| A paired computer (holds its `owner.key`; up to four) | store apps, replace them with newer versions, remove them; unpair computers; set up, erase, back up and restore (`docs/recovery.md`) |
| Someone holding the Dabao, with any computer | pair that computer (a 2-second hold of PB1) |
| Any program that can open the frames interface | load apps until the next restart; read the list of stored apps and their host parts |
| Nobody, at runtime | store apps with system permissions (only the signed firmware grants those), store an older version over a newer one, store code whose developer manifest doesn't verify |

**Pairing** needs the person with the Dabao: the app manager answers a pair request only after
PB1 is held for two seconds without letting go (`presence.rs` `HOLD_MS`). A quick tap, a
waiting FIDO or TOTP touch, or the PROG button doesn't count, so a tap meant for a passkey
can't pair a computer. Malware on a computer can ask, but can't hold the button. Someone who
has the Dabao in hand can pair their computer, and then install and remove apps; they still
can't read other apps' keys or data (each app's keys are its own, `docs/app-identity.md`), and
erasing or restoring needs a hold as well. Four computers at most; `tiffin computers unpair`
(signed by any paired computer) frees a place.

The pairing key is separate from the developer key on purpose: on a developer board the
firmware is signed with the public developer key, whose private half is in the repo. Each
computer makes its own key (`$TIFFIN_HOME/owner.key`).

## How it works

**Storage.** Three places of 252 KiB at `TIFFIN_STORE_START` (`0x6024_2000`), the end of the
kernel region, below the apps image (`bao1x-api` `offsets/dabao.rs`). The loader reserves these
pages for the keystore before any process runs; the build refuses a kernel image that would
reach them. A place is a 4 KiB header page and then the runtime image and its host part. The
header (format 2, 320 bytes): `"TFNS"`, format, image length, host part length,
SHA-512(manifest ‖ image ‖ host part), the manifest. It is written last, so a place is valid
only when complete; removing clears it.

**Host part.** Up to 8 KiB stored with each app: the developer's signature and the app's
`host.json` (its name, commands, screen and adapter; `tiffin-sdk/docs/package-format.md`). The
Dabao doesn't read it; it keeps it so that any computer can set itself up for the installed
apps (`tiffin-cli.md`, other computers learn the apps). A computer checks the developer's
signature over it, with the developer key from the store entry, before using it. The largest
app so far takes 208 KiB, so it fits.

**Paired computers.** ed25519 public keys in app-key slots 1501, 1503, 1504 and 1505 (the key
service's reserved range, which `AppKeyOp` refuses to every caller).

**Persist** (keystore `appstore.rs`):

1. The host uploads the image and host part to the app manager, asks for a challenge (32
   random bytes, single use) and signs `"tiffin.owner.v1\0" ‖ 1 ‖ challenge ‖ SHA-512(manifest
   ‖ image ‖ host part)` with its key.
2. The keystore checks that signature against every paired key *before* writing anything,
   refuses system permissions, and refuses an older `app_version` than a stored entry of the
   same identity.
3. The image is written chunk by chunk while the keystore computes the outer hash and the code
   hash itself (`SHA-512("tiffin.code.v1\0" ‖ image[4..])`, exactly what the boot loader
   computes).
4. Commit: the hash must equal the signed one, and the developer manifest must verify against
   the code hash. Then the header is written, and an older entry of the same app is cleared.

**Remove** signs `… ‖ 2 ‖ challenge ‖ SHA-512(identity)`; **unpair** `… ‖ 7 ‖ challenge ‖
SHA-512(key)`.

**App manager ops** (`usb-bao1x` `manager.rs`): `0x18` pair (key; touch, hold), `0x25` unpair
(key, signature), `0x26` read a stored host part (place, offset; up to 3 KiB a call), and the
store list (per place: app id, version, identity, developer key, image and host part sizes).

**Boot.** Three seconds after usb-bao1x starts, the app manager reads every valid place from
the keystore and starts each app through the same path as a RAM load: code hash, key service
registration (signature, no system permissions, not already running), trampoline, "go". An
entry that fails is skipped; the boot continues.

## Board results (2026-11-28, single owner)

| Test | Result |
| --- | --- |
| `tiffin keep` before an owner key / before enrolling | refused ("no owner key" / "no owner enrolled") |
| `tiffin owner enroll`, then enroll again (CLI, and straight to the device with another key) | first accepted; again refused ("already enrolled") |
| Persist signed by another key | refused before anything is written ("not signed by the enrolled owner key") |
| Persist with a manifest changed after the developer signed it | refused at commit (manifest doesn't verify) |
| `tiffin keep tiffin-evil` (100 KB) | stored in slot 0 and running (27 s through the bridge) |
| Chip reboot | tiffin-evil starts by itself (PID 12, FROM store); malicious-app demo against it: 19/19 stopped |
| `tiffin keep` v2 (same developer) | stored in slot 1, v1's slot cleared; same identity, same keys |
| Store v1 again (straight to the device) | refused ("an older version than the one stored") |
| `tiffin forget` signed by another key | refused |
| `tiffin forget`, chip reboot | tiffin-evil no longer starts; store empty |

## Limits

- **Three places of 252 KiB;** the kernel has about 365 KB of headroom below the store.
- **Runtime-loaded apps are mapped read-write-execute** (`docs/hot-install.md`), stored ones too.
- **Boot start is three seconds after usb-bao1x**, by timer; frames time out while the stored
  apps are being started (a few seconds).
- **Installs need no touch:** a paired computer's signature is the approval. Pairing, erasing
  and restoring need a hold.
- The board results above are from the single-owner store (format 1); the paired store
  (format 2) is tested against the fake device and on the board in `docs/tiffin-cli.md`.
