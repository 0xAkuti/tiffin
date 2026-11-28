# USB router

Status: working on the board (2026-11-28). Security-critical: review line by line.

The router gives detached apps a channel to the host without giving them the USB console.
It lives in usb-bao1x (`services/usb-bao1x/src/router.rs`), a service of the kernel image.
Before it existed, the only host channel was the console's (`host-console`), so the age app
had to be reached through the console, and the console saw its file keys.

## Why text lines on the serial port

The Dabao is a composite USB device (keyboard and FIDO HID, plus CDC serial), and usb-bao1x
notes that there are no endpoints left for another interface. The bridge's `console` verb
also passes only printable ASCII lines of up to 256 bytes. So frames are text lines on the
existing CDC serial port, next to the console. They work the same on a plain serial port and
through the bridge.

```
host -> device   ~bao <seq> <target> <base64 payload>
device -> host   ~bao <seq> ok <len> <base64 payload>
                 ~bao <seq> err <reason>
```

- `seq`: 1-16 ASCII letters or digits chosen by the host, echoed in the reply. A seq still
  in use is answered `busy`.
- `target`: an app id (`org.bao.age`); an app id pinned to an identity prefix of 4-64 hex
  digits (`org.bao.age@dfe39693`); or `-` for the router itself.
- payload: standard base64, 1-1024 bytes. `len` in the reply lets the host spot a truncated
  line.
- reasons: `badframe`, `toolarge`, `noapp`, `ambiguous`, `busy`, `app` (the app answered
  with an error), `notready` (no app table from the key service yet).

Wire format and parser: `libs/bao-frames` (host unit tests: `cargo test -p bao-frames`).

## Input path

usb-bao1x used to pass all serial input to the console (keyboard injection) or to a hooked
listener. Now, in console and no-listener mode, a `LineFilter` takes every line whose first
byte is `~` out of the stream first. Such a line, and a `\n` right after it, never reach
the console, so the console can't read frames or be driven by them. Raw listener modes
(binary, ASCII hooks) are left alone. Frame lines are never logged.

## Routing

On first use the router reads the key service's app table (`BaoListApps`, 8196: every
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
10 verified org.bao.age 1 0x3 dfe39693f0b6cbdb f8d612f1838b9601
```

This is what the `bao` CLI will list.

## Output path

usb-bao1x writes each reply as one burst `\r\n<line>\r\n` straight to the CDC port, retrying
short writes for up to about 400 ms. It is single-threaded, so console output (which arrives
through the log server's USB mirror as separate messages) can't land inside a frame line.
The host picks out lines starting with `~bao <seq> `.

## Board results (2026-11-28)

| Test | Result |
| --- | --- |
| `~bao 1 - YXBwcw==` (`apps`) | the table: console `0x700`, probe `0x1`, age `0x3`, all with dev key `f8d612f1838b9601` |
| Console commands after frames | work; frame lines are not echoed by the console |
| Unknown app; verified app without `usb-frames` (probe) | `noapp` |
| Uppercase app id; bad base64 | `badframe` |
| Pinned to a wrong identity / the right one | `noapp` / delivered |
| `probe age`: app without `usb-frames` calls `frame_listen`, forges `frame_reply` | both refused (logged) |
| `apps-variant impostor`: a second app signed by another key as `org.bao.age` with `usb-frames` | bare `org.bao.age` → `ambiguous`; pinned → the real app |
| age through the router (`docs/age.md`) | 9/9 plugin tests, age v1.3.2 round trips |

## Limits

- **Any host program that can open the serial port can talk to every frame app.** Apps must
  treat frames as untrusted input; the router authenticates the app to the host (by
  identity), not the host to the app.
- **One channel for console and frames.** A human typing a line that starts with `~` loses
  it to the router.
- **Console echo glitch (pre-existing).** The console's echo of typed input sometimes
  doubles characters (`echo  abbcdef`); commands are parsed correctly. Seen before the
  router too. Frame lines go out through a different path and were not affected in testing.
