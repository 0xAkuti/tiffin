# App data

Status: works on the Dabao (2026-11-29): the FIDO app keeps its passkeys and PIN here, the
TOTP app its accounts (2026-11-30); they survive reboots.

Apps with the `storage` permission keep small records on the device: up to 432 bytes each,
under a 16-bit id of the app's choosing. No other app can read or change them, and neither can
anything that reads the chip's memory without the device's master secret. Before this, an app
could only seal secrets and leave the blobs with the host.

```rust
app.data_write(1, b"settings")?;           // all or nothing
let r = app.data_read(1)?;                  // Some(record), zeroed on drop
app.data_delete(1)?;
let ids = app.data_list()?;                 // ascending
let left = app.data_room()?;                // records this app can still add
```

## Where and how

| | |
| --- | --- |
| Region | 64 KiB of RRAM just below the app store (`TIFFIN_DATA_START`); the loader reserves it for the key service, so no other process can map it. The kernel image must end below it (xtask checks: about 237 KB left) |
| Slots | 128 of 512 bytes; one slot holds one version of one record |
| Share | an app keeps at most 96 records (three quarters), so one app can't take them all; one slot always stays free for updates |
| Sealing | AES-256-GCM-SIV under `derive(identity, "data", "")` (the key derivation of `docs/app-identity.md`), a fresh 12-byte nonce from the TRNG per write |
| Associated data | `"tiffin.data.v1\0"` and the slot header: magic, version, owner identity, record id, length, sequence number. A slot copied to another owner, id or place in the sequence doesn't open |
| Logic | keystore-api `tiffin_data.rs` (host tests: power cuts at every write boundary, owners apart, quota, tampering); keystore `appdata.rs` maps the region and seals |

Slot layout: magic `TFND` (0), version 1 (4), owner (8, 32 bytes), id (40), length (42),
sequence (44), nonce (48), tag (60), data (80, up to 432).

**Updates.** A write puts the new version, sequence number one higher, into a free slot: the
data first, the first 32-byte line (magic and owner) last, then reads it back. Only then does it
clear the older version's first line. A power cut leaves the old version, or a torn slot that
doesn't open (it counts as free), or both versions (the newer wins and the next write clears
the older). A record is never a mix of two versions.

**Free slots** are those whose header isn't valid, or that don't open for their owner (the key
service can derive every owner's key to check).

## Deleting an app's data

Manager op `0x2a` (identity, owner signature over `… ‖ 9 ‖ challenge ‖ SHA-512(identity)`), then
a touch of PB1: the key service clears every slot that names that identity (keystore op
`WIPE_DATA`). It refuses while an app with that identity runs, so the CLI and web app stop and
remove the app first. Op `0x2b` (no signature) answers what uses RAM and storage, as text:
`ram total free`, `rram total firmware`, `store total used`, `data slots used slot-bytes`, then
`app IDENTITY16 bytes` per stored app and `appdata IDENTITY slots` per owner of records.

## What it is not

- **Small.** 432 bytes a record and 128 records in all. Bulk data: seal it (`app.seal`) and let
  the host keep the blob.
- **Kept after removal, unless asked.** `tiffin remove` (and Remove in the web app) deletes an
  app's records too, after a touch of PB1; `--keep-data` leaves them, and installing the same app
  again (same developer key and app id) gets them back. `tiffin usage` lists records left by apps
  that are gone; `tiffin remove ID` deletes them. Keys can't be deleted: they are derived from
  the recovery phrase, so a reinstall gets the same ones.
- **Hidden in its size and timing.** Which slots are used, by which identity, and when they
  change is visible to someone reading the chip; only the contents are sealed.
- **Proof against a rollback.** Someone who can write RRAM directly could put back an older
  sealed version of a slot (it still opens). The FIDO app's PIN retry counter is the record that
  matters here (revisit 65).
