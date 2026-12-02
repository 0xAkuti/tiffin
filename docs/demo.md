# Demo: three minutes for the video

What to show, in order, with the commands. Everything runs on a Dabao plugged into the laptop
(the bridge works too, but each request then costs a second or two). Before recording: firmware
flashed, the computer paired (`tiffin pair`), the device set up (`tiffin setup`), age 1.3+ and
OpenSSH installed, a TOTP account added, and tiffin-evil packaged (`docs/malicious-app.md`).
Have a finger near the touch pads: "touch" below means a tap of PB1, "refuse" a touch of PC1 (or a double tap of PB1).

## 0:00 The chip and the idea (20 s)

The Baochip-1x die photo (an open chip you can inspect), then one sentence: several security
apps on one small open chip, each in its own MMU-isolated process with keys no other app can
reach, installed like phone apps, approved with a touch.

## 0:20 Apps (35 s)

```sh
tiffin list                     # what runs, how much RAM each holds, room left
tiffin install ssh              # signed package, checked, kept on the device
tiffin list                     # six apps; code runs from RRAM, only data takes RAM
```

Point at the memory column: each app holds about 80 KiB because its code runs in place from the
app store (before: 190-300 KiB each, three apps at most).

## 0:55 Using them, every secret behind a touch (60 s)

```sh
tiffin totp code                                  # touch: the codes
age -r "$(age-plugin-tiffin --pq-recipient)" -o note.age note.txt   # post-quantum, stock age
age -d -i tiffin.txt note.age                     # "Touch the Dabao to decrypt": touch
age -d -i tiffin.txt note.age                     # this time refuse: "refused on the Dabao"
ssh-keygen -Y sign -n git -f ~/.ssh/id_dabao.pub commit.txt   # security key as a git signer: touch
```

Optional: sign in to webauthn.io with a passkey (touch), then double-tap on a second try: the
browser says the request was declined.

## 1:55 A malicious app (55 s)

```sh
tiffin install tiffin-evil.tfn
tools/tiffin-evil-demo
```

Let the lines scroll and stop on the highlights: its own key instead of age's; the key store,
crypto engines and app store refused; its own code can't be made writable or handed to a
service; another app's records invisible; faked touches don't count (TOTP answers "no touch");
the MMU fault ends it, and age still decrypts. "34 of 34 attacks stopped."

## 2:50 Close (10 s)

Open source end to end: firmware patches to xous-core, SDK, apps, CLI; reproducible build in a
pinned container. "Write your own app with `cargo tiffin new`."

## Shots that help

- A close-up of the finger on PB1 when a terminal says "touch".
- `tiffin tui` for a few seconds (the same as the commands, full screen).
- The `mem` console command, if the console is shown: where the RAM goes.
