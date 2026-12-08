# Touches and touch windows

The Dabao has no screen. Two touch pads on opposite sides of the board answer everything that
needs the owner: **PB1 approves** (pin 29, right header) and **PC1 refuses** (pin 12, left
header). One BIO core reads both, in turn. How long a finger stays on PB1
says how much it approves; PC1 only ever says no.

| Gesture | What it does |
| --- | --- |
| **Tap** | approves the one request that waits |
| **Hold, 2 s** | approves the most important things: pairing a computer, erasing, restoring a backup. For an age decryption or an SSH signature it also **unlocks** that app for 5 minutes |
| **Touch PC1** | refuses the request that waits, at once (a wait for a hold too). With nothing waiting, it **locks**: every unlocked app needs a touch again. It never approves anything |

A tap of PB1 approves as soon as the touch registers (two samples, about 120 ms), except for a
request a hold can unlock (age, SSH), where it approves when let go. There is no double tap.
A finger already on PB1 when a request comes approves nothing, however hard it presses: let go
and touch again (`fido.md`).

The PROG button approves one request, like a tap. It can't hold or unlock anything, because a
press disconnects USB (`fido.md`).

## Unlocked for 5 minutes

Decrypting a folder of age files or signing the 30 commits of a rebase would otherwise need 30
taps. Instead, hold the pad for the first one:

```sh
age -d -i dabao.txt -o a.txt a.txt.age   # "Touch the Dabao to decrypt (hold 2 s: no more touches for 5 minutes)"
                                         # hold: "Unlocked for 5 minutes: more files decrypt without a touch"
for f in *.age; do age -d -i dabao.txt -o "${f%.age}" "$f"; done   # no more touches
tiffin list                              # Age  2.4.0  Running (unlocked, 4 min)
tiffin lock                              # Locked: 1 app need a touch again
```

While an app is unlocked, the Dabao answers its touch waits at once. It works like a YubiKey's
"cached" touch policy or `sudo`'s grace period. An unlocked window:

- **belongs to one app on the device**: the running app (its PID and verified identity) that
  asked. Other apps still need a touch. When that app ends, is unloaded or restarts, the window
  ends with it.
- **covers only what the app marks.** An app opts in per wait (`wait_for_touch_or_window` in the
  SDK). age (2.4.0) does for file keys, ssh (1.2.0) for signatures. The security key (FIDO)
  never does: websites expect a touch per sign-in. TOTP doesn't need it, because one touch
  already gives every code.
- **ends** after 5 minutes, on `tiffin lock` (or `l` in `tiffin tui`), on a touch of PC1 while
  nothing waits, and at a restart of the Dabao.
- **is decided on the Dabao.** The computer can't open a window, make one longer or start one
  for another app. A computer can only close windows: anyone may send the lock, because it only
  takes the convenience away.

## What a window gives malware

The threat a touch stops is a program on your computer using your keys behind your back.
While an app is unlocked, **any program on the computer that can reach that app uses the
window too**: the grant is tied to the app on the device, not to the program that asked. So for
those 5 minutes a malicious program could decrypt more files for this device's age key, or get
SSH signatures. It still can't get the keys themselves, use another app, unlock anything by
itself, or make the window last longer.

A tap never unlocks anything. To be safe from that window, tap instead of holding, or lock
when the batch is done.

Tying a grant to the program that asked (a secret the touched reply hands to that program alone)
would close this gap, at the cost of a helper process that keeps the grant between `age` runs.
That stays a possible later step (PROGRESS revisit list).

## How it works

- **usb-bao1x `presence.rs`** (pure logic, unit tests): one wait at a time. A wait an app marked
  as one a window may cover is answered at once if that app's window is open. Otherwise a touch
  is a tap only once let go, so it can't be the start of a hold, and a touch held for 2 s opens
  the window. While a window is open, the pads keep being sampled so a touch of PC1 can lock.
- **The reply to the app** says how the wait was approved (a touch, a hold that opened the
  window, the open window) and the time left. age and ssh pass that on to the computer, so the
  age plugin and `tiffin ssh-agent` can say "unlocked for 5 minutes".
- **The app list** (`apps` to the USB router) gives `touch:SECONDS` for an app with an open
  window; `tiffin list`, `tiffin list --json` (`touch_left`) and the TUI show it.
- **Lock**: manager op `0x27` (no signature, no touch) answers how many windows it closed.
- **Dev console** (the bridge can't send a console line while a request waits): `press hold`
  with nothing waiting opens a window at the next wait that allows one, within 30 s; `press no`
  refuses the next request and closes the windows.

## Not yet

- **A per-app setting** (always a touch for this app, a shorter window, none at all for low-value
  keys), stored on the Dabao and changed only with a hold. Today the app decides which waits a
  window may cover, and the owner decides with tap or hold each time.
- **A touch for new code** (revisit 6): an update signed by the same developer key gets the
  app's keys without a touch.
