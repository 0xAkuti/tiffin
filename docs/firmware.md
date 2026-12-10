# Firmware: installing Tiffin, updates, how the Dabao starts

Status: works on the Dabao (2026-12-03) for reading the version and the bootloader setting; the
web app's and CLI's install paths are tested against stand-ins for the bootloader, and the
bridge flashes the same release files.

## Installing and updating

The Dabao's bootloader (boot1) shows up as a USB serial port (1d50:6196) and takes firmware as
UF2 blocks, one per line: `uf2 <base64>`, answered `Wrote <bytes> to 0x<address>`
(xous-core `bao1x-boot/uf2send.py`). The web app speaks this over Chrome's Web Serial
(`tiffin-web` `boot1.ts`), the CLI over the serial port (`tools/tiffin_cli/boot1.py`; no
dependency on Linux and macOS, pyserial elsewhere); with the `board:` transport the CLI hands
the file to the bridge's `flash` verb.

```sh
tiffin firmware                      # version, build, whether a newer one is out, how it starts
tiffin firmware update               # the newest of the build it runs; --from LIST|FILE.uf2, --build, --wait
tiffin firmware start straight|wait  # whether the bootloader waits at every start (a hold of PB1)
tiffin firmware boot                 # a Dabao waiting in its bootloader: start the firmware (as PROG does)
```

In the web app: **Install Tiffin on a Dabao** on the start page (a Dabao without Tiffin), and
**Firmware** on the Dabao page (update, and the *Start Tiffin straight away* switch). When the
Dabao is waiting in its bootloader (a port this site was allowed before), the disconnected screen
offers **Start Tiffin** (`boot`) and **Install firmware**.

1. A running Tiffin restarts into its bootloader after a 2-second hold of PB1 (manager op
   `0x2c` mode 2, owner-signed; it turns the bootloader's wait on and restarts a moment later).
   Otherwise: unplug, hold PROG, plug in.
2. The release is downloaded and checked against the list's size and SHA-256, then every UF2
   block as the bridge checks it (Baochip-1x family, the RRAM range boot1 accepts: never the boot
   code), before anything is written.
3. Each block is written and its answer checked (three tries). A failure leaves the Dabao in its
   bootloader; running the install again finishes it.
4. The bootloader's wait is set (off unless asked), then `boot`.

Apps, their data, keys and paired computers live outside the firmware area and stay.

**A Dabao without Tiffin.** Tiffin's firmware is signed with the chip's public developer key.
The first time the chip starts such firmware it erases its factory secrets and stays in
developer mode for good (xous-core `bao1x-boot/BOOTCHAIN.md`). The web app asks for this
consent before anything else.

## How the Dabao starts

boot1 either waits at every start for a command or firmware, or starts the firmware straight
away (the `BootWaitCoding` one-way counter: odd waits). Tiffin's default is **straight away**:
the web app and the CLI turn the wait off when they install firmware, unless asked not to. With
the wait off, malware on the computer can't reach the bootloader: that needs PROG held while
plugging in, or a paired computer and a hold of PB1.

Changing it while Tiffin runs: manager op `0x2c` with mode 0 (no wait) or 1 (wait), signed by a
paired computer (`… ‖ 10 ‖ challenge ‖ SHA-512("tiffin.boot.v1" ‖ mode)`) after a 2-second hold;
the key service turns only this counter (keystore op `BOOT`), never the others. Op `0x2c` alone
answers whether the bootloader waits; the app list says it too (`- bootwait 0|1`), with the
firmware's version and build (`- firmware 2026.12.10.1 ledger`).

The bridge's board keeps waiting: the bridge reflashes it by restarting it into the bootloader.

## Releases

`tools/firmware-release default|ledger` bundles a `tools/xous-build` run (loader, kernel and
services, built-in apps) into `dist/firmware/tiffin-dabao-VERSION[-ledger].uf2` and lists it in
`dist/firmware/index.json` (format 1: version, build, file, size, SHA-256). `tiffin-web`'s
`npm run firmware` puts the list and files next to the site. The version is the firmware's own
(usb-bao1x `FIRMWARE_VERSION`): `YYYY.MM.DD.N`, the date and that day's build number from 1,
compared part by part (`2026.12.10.10` is after `2026.12.10.9`, and every `.N` after the bare dates
of older releases). Bump N for every build that behaves differently, even on the same day: the CLI
and the web app decide what a Dabao can do from it. The firmware won't compile with a version of
another form, and `firmware-release` refuses a version already listed with other bytes.

To publish, make a GitHub release on `0xAkuti/tiffin` tagged `firmware-VERSION` with the UF2
files and an `index.json` listing only them. The site's `pages` workflow mirrors the newest
`firmware-*` release to `https://tiffin.akuti.xyz/firmware/` (within 6 hours, or run it by hand);
the web app and `tiffin firmware` read the list there.

## Not yet

- **Anything signed with the developer key boots** (PROGRESS revisit 2 and 125): the hash in the
  list only catches a damaged or swapped download from this site. A Tiffin bootloader that takes
  only Tiffin-signed firmware, after a hold of PB1, is the production fix.
- **The touched paths weren't run on the board** (restart into the bootloader, the switch, a
  web install): they need a hand on PB1 and, for the bridge board, would turn its wait off.
