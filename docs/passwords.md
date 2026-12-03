# Passwords: logins kept on the Dabao

Status: works on the Dabao (2026-12-03, Passwords app 1.0.0, loaded with `--ram`).
- **Board:** passwords made by the TRNG (`tiffin pass gen`), a login saved to app data and
  listed, a duplicate name refused, the web app's live test.
- **Fake Dabao:** the whole web page (new login, my own password, show after a touch, remove).
- **Not yet tried on the board:** show and remove, which need a person to touch PB1.

The Passwords app (`io.github.0xakuti.tiffin.passwords`, tiffin-apps `apps/passwords`) keeps
logins (a name, a username and a password) in its own storage on the device (`app-data.md`).
The list of names and usernames needs no touch. A password comes out only after a touch of PB1,
and removing a login needs a touch of its own. New passwords are made on the device from its
true random number generator, so the computer never makes or picks them.

```sh
tiffin install passwords
tiffin pass add github akuti            # a new 20-character password, shown once
tiffin pass add bank me@example.com --length 32 --chars letters-digits
tiffin pass save mail me@example.com    # keep a password you already have (asked for)
tiffin pass list
tiffin pass show github                 # after a touch
tiffin pass show github | wl-copy       # straight to the clipboard
tiffin pass remove github               # after a touch
tiffin pass gen 24                      # a password, not kept
```

In the web app: **Apps → Passwords**. Each login has **show** and **copy** (both after a touch)
and **Remove** in its menu. **New login** makes the password on the Dabao, or keeps your own.

A 2-second hold of PB1 when asked unlocks the app for 5 minutes: the passwords shown in that
time need no touch (`touch.md`). Removing always needs a touch.

## The app's requests

Frames to `io.github.0xakuti.tiffin.passwords`. Each request is an op byte and data; each reply
is a status byte and data. Text is a length byte and UTF-8. The source is
`tiffin-passwords-core::handle`.

| Op | Request | Reply |
| --- | --- | --- |
| 1 list | - | per login: name, user |
| 2 add | name (1-24), user (0-40), length u8, classes u8, password (the rest, 1-64) | the password |
| 3 show | name (touch, or an unlocked window) | user, password |
| 4 remove | name (touch) | - |
| 5 generate | length u8, classes u8 | a password, not kept |

`add` keeps the given password when `length` is 0. Otherwise the device makes `length`
characters (8-64) from `classes` (1 lower case, 2 upper case, 4 digits, 8 symbols
`!#$%&*+-=?@^_`), with at least one of each class asked for. Each character is drawn by
rejection sampling (no modulo bias), and a password missing a class is drawn again whole, so
every password with the right classes is equally likely.

Statuses: 0 ok, 1 bad request, 2 the name exists, 3 no such login, 4 full, 5 no touch, 6
storage failed (or the device isn't set up), 7 refused on the device (PC1), 8 another request
waits for a touch.

## Limits

- **30 logins**, so the list fits one reply (2048 bytes), and the other apps keep room in the
  device's 128 records. Names up to 24 bytes, usernames 40, passwords 64.
- **One record per login**, sealed under the app's identity (`app-data.md`). No other app can
  read them, and they go with the device's backup (`recovery.md`).
- **No typing.** The password goes to the computer, which puts it on the clipboard or prints it.
  A program on the computer that watches the clipboard sees it. Typing it as a USB keyboard
  would avoid the clipboard, but needs a keyboard interface the firmware doesn't have yet
  (PROGRESS revisit 128).
- **What a touch proves.** The Dabao has no screen, so a touch approves "a password", not which
  one. A program on the computer that asks for another login's password at the moment you
  touch gets that one instead. The unlock window widens this to 5 minutes (`touch.md`).
