# USB router

Status: working on the board (2026-11-28). Security-critical: review line by line.

The router gives detached apps a channel to the host without giving them the USB console.
It lives in usb-bao1x (`services/usb-bao1x/src/router.rs`), a service of the kernel image,
and has its own USB interface.
Before it existed, the only host channel was the console's (`host-console`), so the age app
had to be reached through the console, and the console saw its file keys.

## Transport: a vendor HID interface

The Dabao's USB controller has 8 endpoint slots (EP1-EP4, each IN and OUT), and the image
already used 6-7: keyboard HID, FIDO HID, console serial port. A second serial port needs 3
and does not fit (tried: usb-bao1x failed at startup and the board had to be replugged).
So on dabao the router has its own vendor HID interface, "Tiffin frames", in place of the boot
keyboard, which nothing in Tiffin uses. It takes the keyboard's two slots.

| Interface | What |
| --- | --- |
| 0 | Tiffin frames (vendor usage page `0xFF42`), 64-byte reports both ways |
| 1 | FIDO (unchanged, unused so far) |
| 2-3 | console serial port (unchanged) |

Why this over the alternatives:

- Text lines on the console port (the first version) mixed frames into the console's byte
  stream (in-band `~` prefix, shared with log output, about 1 KiB at most, 256 bytes through
  the bridge).
- Vendor commands on the FIDO interface would mix the router into traffic that browsers
  and a later FIDO2 app own.
- A bigger endpoint table in the controller driver is an unknown hardware limit and the
  riskiest change.

HID needs no driver on any OS. On Linux the frames interface is a hidraw node; the bridge's
udev rule names it `/dev/dabao-frames` and limits it to group `dabao`.

**Reports.** The frame byte stream is cut into 64-byte reports: byte 0 is the number of
valid bytes (1-63), then the data, zero padded. Linux hidraw writes start with report number
0 (the interface has no report IDs). Report sending happens only in usb-bao1x's interrupt
handler, at most 4 reports in flight, released by each IN completion
(`services/usb-bao1x/src/tiffin_hid.rs`, `hw.rs`). The interface is its own small HID class on
`usb-device` because the xous-usb-hid classes don't report IN completions, and the
controller driver's IN buffer is an 8-slot ring without an overflow check: the first version
wrote reports as fast as the driver took them, and replies longer than about 7 reports came
back corrupted (seen with a 712-byte reply; caught by the frame CRC).

**Frames** (`libs/tiffin-frames`, host unit tests: `cargo test -p tiffin-frames`):

```
offset size
 0     2    magic "BF"
 2     1    version (1)
 3     1    kind: 1 request (host -> device), 2 ok, 3 err (device -> host)
 4     4    seq, u32le, chosen by the host and echoed in the reply
 8     1    target length (requests; 0 in replies)
 9     1    0
10     2    payload length, u16le (at most 2048: an ML-KEM-768 ciphertext is 1088)
12     -    target (ASCII), then payload
 -     4    CRC-32 (IEEE) of everything before it, u32le
```

- `target`: an app id (`io.github.0xakuti.tiffin.age`); an app id pinned to an identity prefix of 4-64 hex
  digits (`io.github.0xakuti.tiffin.age@dfe39693`); or `-` for the router itself.
- An `err` reply's payload is the reason: `badframe` (including a bad CRC), `toolarge`,
  `noapp`, `ambiguous`, `busy` (seq in use, or queue full), `app` (the app answered with an
  error), `notready` (no app table from the key service yet).
- The decoder skips noise and resynchronises at the next magic, so a lost or damaged report
  costs only its frame.

The console's input and output paths are exactly as before the router.

## Routing

On first use the router reads the key service's app table (`TiffinListApps`, 8196: every
detached app's PID, status, app id, version, permissions, identity and developer key; public,
the signed bundle has the same facts). The table is fixed for the boot, because boot PIDs
are never reassigned.

A host frame for `app_id[@prefix]` goes to the one app that is verified, has `usb-frames`,
has that app id, and (if given) has an identity starting with the prefix.

- No such app: `noapp`.
- More than one: `ambiguous`. This happens when the bundle holds two apps with the same id
  under different developer keys (an impostor). The host must then pin the identity.
  Routing by first-to-register would let an impostor that starts first take the frames.
- An app's frames queue while it is busy (4 at most, then `busy`).

Apps: `UsbHid::frame_listen()` (opcode `FrameListen`, 1280) blocks until a frame arrives;
`UsbHid::frame_reply(seq, ok, payload)` (`FrameReply`, 1281) answers it. Both need
`usb-frames`; usb-bao1x refuses everyone else before the router runs, and the router checks
the table again. A reply is accepted only for a seq delivered to that PID, so an app can't
answer frames meant for another. Listening again abandons an app's unanswered frames.

The target `-` answers `apps` with the table as text, one line per detached app:

```
<pid> <status> <app id> <version> <permissions> <identity prefix> <dev key prefix>
10 verified io.github.0xakuti.tiffin.age 1 0x3 dfe39693f0b6cbdb f8d612f1838b9601
```

This is what the `tiffin` CLI will list.

## Host side

- **Bridge:** `tools/board frame < request.bin` → the gate's `frame` verb (`bridge/gate`). It
  checks the frame header and length, only runs in Xous mode, and writes only to
  `/dev/dabao-frames` if that node is on the same USB device as the console and its HID
  report descriptor declares the Tiffin usage page (never the keyboard or FIDO interface). It
  prints the reply with the same seq as `FRAME <hex>`. The gate log has no frame contents.
- **Direct:** `age-plugin-tiffin` opens the hidraw node itself (`hid:/dev/dabao-frames`), with
  an exclusive `flock` so two host programs don't take each other's replies.

## Board results (2026-11-28, HID transport)

| Test | Result |
| --- | --- |
| `-` `apps` | the table (204 bytes, 4 reports, CRC good): console `0x700`, probe `0x1`, age `0x3`, all with dev key `f8d612f1838b9601` |
| Console after frames | unaffected |
| Unknown app; verified app without `usb-frames` (probe); wrong identity pin | `noapp` |
| Uppercase app id; corrupted CRC | `badframe` |
| 2000-byte request (32 reports) | delivered whole; `tiffin-age` answers `BadInput` (it expects 65 bytes) |
| `probe age`: app without `usb-frames` calls `frame_listen`, forges `frame_reply` | both refused (logged) |
| `apps-variant impostor` (second `io.github.0xakuti.tiffin.age` with `usb-frames`, another developer key) | bare id → `ambiguous`; pinned → the real app; plugin decrypts |
| age (`docs/age.md`) | 10/10 plugin tests (53 s over the bridge, was 77 s with console lines); age v1.3.2 round trips |

The text-line version (before) passed the same routing tests.

## Limits

- **Any host program that can open the frames interface can talk to every frame app.** Apps must
  treat frames as untrusted input; the router authenticates the app to the host (by
  identity), not the host to the app.
- **No USB keyboard on dabao.** The frames interface took its endpoints; an app that wants
  to type into the host would need another trade.
- **Host transport is Linux hidraw only** in `age-plugin-tiffin` (standard library). macOS and
  Windows need hidapi.
- **Console echo glitch (pre-existing).** The console's echo of typed input sometimes
  doubles characters (`echo  abbcdef`); commands are parsed correctly. Seen before the
  router; frames use their own interface.
