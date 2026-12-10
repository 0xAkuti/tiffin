# App store: apps that stay across reboots

Status: working on the board (pairing and host parts: 2026-11-30). Security-critical: review
line by line.

`tiffin install` keeps an app on the Dabao, which starts it at every boot without reflashing;
`tiffin install --ram` loads it until the next restart (`docs/hot-install.md`); `tiffin remove`
removes it. Every change to the store is signed by a paired computer's key.

```sh
tiffin pair [--name NAME]         # hold PB1 for 2 s: this computer may change what the Dabao keeps
tiffin install totp               # stored and started (pairs first if needed)
tiffin list                       # Installed / Until restart
tiffin computers                  # the paired computers by name; rename NAME|KEY NEW, unpair NAME|KEY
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

**Names.** A computer pairs under a name (the CLI: its host name; the web app: "Chrome on
Linux", either changeable), kept on the Dabao beside its key (app-key slots 1507-1510, 32 bytes
of UTF-8), so every paired computer sees the same names. Renaming is signed by a paired
computer (`… ‖ 8 ‖ challenge ‖ SHA-512(key ‖ name)`); unpairing clears the name.

The pairing key is separate from the developer key on purpose: on a developer board the
firmware is signed with the public developer key, whose private half is in the repo. Each
computer makes its own key (`$TIFFIN_HOME/owner.key`).

## How it works

**Storage** (format 3). Two ranges of RRAM (`bao1x-api` `offsets/dabao.rs`,
`TIFFIN_STORE_RANGES`), 1244 KiB in all: 756 KiB at `TIFFIN_STORE_START` (`0x6024_2000`), the
end of the kernel region, below the apps image; and 488 KiB at `TIFFIN_STORE2_START`
(`0x6036_0000`), the top of the apps region, above the firmware apps image, which may take at
most 384 KiB (`APP_IMAGE_MAX`; the console alone is 305 KiB). The loader reserves both ranges
for the keystore before any process runs; the build refuses a kernel image or a firmware apps
image that would reach them. Flashing firmware doesn't touch them. The first page is a directory of up to 16 entries ("TFSE",
then up to seven runs of pages: first page, pages); each entry is whole pages: a header page,
then the runtime image, then its host part, in those runs in order. A new entry takes the
smallest free run that holds it (best fit), else the largest free runs, so free space never
needs entries moved (a power cut while moving one could lose it). The header (548 bytes): `"TFNS"`, format, image length, host part length,
SHA-512(manifest ‖ image ‖ host part), the manifest, and `pad`, where the image starts in its
first page. An app takes only the pages it needs (fido about 220 KiB, age about 115), so the
store holds as many apps as fit, not a fixed three. The header and then the directory entry are
written last, so an entry is valid only when complete; removing clears its directory entry. A
store without a directory (new, or format 2) gets an empty one at boot: apps kept before have
to be installed again (their keys and data stay).

**Running in place.** A stored image is placed `pad` bytes into its page
(`tiffin_manifest::store_pad`), so that each of its read-only sections (code, constants) sits a
whole number of pages from its address: the ELF puts them that way, and the image keeps their
bytes back to back. When the app manager starts a stored app, it creates the process with only
the pages that need RAM (from the first page holding data or bss on), and the key service maps
the pages below that straight from the store into the app, read-only, executable where they
hold code (kernel `MapCode`, `tiffin_code.rs`). The pages stay the key service's: the app can't
write them, lend them or send them on, and when it ends nothing but its page tables is freed.
So an app's code takes no RAM, and is write-protected, which RAM loads aren't. Which pages are
mapped is computed the same way on both sides (`tiffin_manifest::stored_pages`,
`page_source`); the key service refuses a start if the manager's split differs, and never maps
a page outside the entry or its header page.

**An entry in use isn't written.** While an app runs from an entry, the key service keeps the
entry's pages pinned to its PID, until the manager unregisters it (unload, or the app ended).
Removing or replacing the app clears its directory entry at once, but nothing is written into
pinned pages, so the code an identity was registered for never changes under the running app.

**Host part.** Up to 8 KiB stored with each app: the developer's signature and the app's
`host.json` (its name, commands, screen and adapter; `tiffin-sdk/docs/package-format.md`). The
Dabao doesn't read it; it keeps it so that any computer can set itself up for the installed
apps (`tiffin-cli.md`, other computers learn the apps). A computer checks the developer's
signature over it, with the developer key from the store entry, before using it. The largest
app so far takes 208 KiB, so it fits.

**Paired computers.** ed25519 public keys in app-key slots 1501, 1503, 1504 and 1505 (the key
service's reserved range, which `AppKeyOp` refuses to every caller).

**Persist** (keystore `appstore.rs`):

1. The host asks for a challenge (32 random bytes, single use), signs `"tiffin.owner.v1\0" ‖ 1 ‖
   challenge ‖ SHA-512(manifest ‖ image ‖ host part)` with its key, and sends the signature, that
   hash, the manifest and the lengths to the app manager (op `0x28`), then the image and host
   part in chunks (op `0x11`). The app manager hands each chunk to the key service as it
   arrives: nothing of the app is held in RAM (the first chunk, which carries the section table,
   starts the store entry; the last one commits it). The older op `0x14`, which stored an upload
   held whole in RAM, is gone.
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

**App manager ops** (`usb-bao1x` `manager.rs`): `0x18` pair (key, then an optional 32-byte name;
touch, hold), `0x19` the paired keys then their names, `0x29` rename (key, name, signature),
`0x2a` delete an app's data and `0x2b` usage (`docs/app-data.md`), `0x25` unpair
(key, signature), `0x26` read a stored host part (slot, offset; up to 1 KiB a call), and the
store list (from a slot on, per entry: app id, version, identity, developer key, image and host
part sizes; a last line `+` when more didn't fit in the frame).

**Boot.** Three seconds after usb-bao1x starts, the app manager lists the store and starts each
app: it reads the image's section table and the data it copies into RAM (op `READ`), creates
the process waiting in its trampoline with its RAM limit set, and asks the key service to start
it (op `START`: slot, PID, first RAM page). The key service hashes the stored image itself,
registers the identity exactly as for a RAM load (signature, no system permissions, not already
running), maps the read-only pages, pins the entry and answers the identity; then "go". An entry
that fails is skipped; the boot continues. `tiffin install` (which keeps the app) starts the
new entry the same way; `tiffin install --ram` loads it into RAM.

**RAM.** The manifest's `ram` is what the app may hold beyond its image; an app running
from the store is held to that plus the pages of its image that aren't mapped from there (data,
bss, the start page; `docs/ram.md`). Store format 6 (directory version 4, 2026-12-10) holds
manifests of format 3 only (wallet paths on a curve): firmware with it starts with an empty
store, and apps are installed again, rebuilt with the SDK of that date. Their keys and data
stay.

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

- **1244 KiB, 16 entries; an entry doesn't span the two ranges.** Fido, totp, age, hello and
  ramtest take about 700 KiB. The kernel has about 170 KB of headroom below the first range.
- **The firmware apps image is limited to 384 KiB**: a developer image with the probe and the
  malicious test app beside the console doesn't fit any more; load those with `tiffin install`.
- **Apps loaded into RAM are mapped read-write-execute** (`docs/hot-install.md`). Stored apps
  map their read-only pages from the store, but the page where code ends and data begins (and
  everything after it) is in RAM, read-write-execute.
- **Running in place needs ELF-like layout:** an image whose sections aren't a whole number of
  pages from their stored place (a hand-made image, another linker) just runs from RAM, from
  the first such page on.
- The bytes around the image in its mapped pages (padding, the start of the host part) are
  visible to the app; they are public parts of the store entry. The padding is zeroed.
- **Boot start is three seconds after usb-bao1x**, by timer; frames time out while the stored
  apps are being started (a few seconds).
- **Installs need no touch:** a paired computer's signature is the approval. Pairing, erasing
  and restoring need a hold.
- The board results above are from the single-owner store (format 1); the paired store
  (format 2) is tested against the fake device and on the board in `docs/tiffin-cli.md`.
