# dabao-bridge

A least-privilege bridge that lets a coding agent on a **remote dev machine** flash and
test a Dabao plugged into a **local board host**, and do nothing else on that host.

```
dev machine (agent, builds)                      board host (Dabao on USB)
  tools/board flash apps.uf2                       sshd, user dabao-bridge
        |                                            -> ForceCommand /opt/dabao-bridge/gate
        +--- ssh (Tailscale or reverse tunnel) --->     -> /dev/dabao (CDC serial) -> Dabao
```

The agent's key can run exactly one program on the board host: `gate`. The gate accepts
six verbs, touches only `/dev/dabao`, its own state/spool/log directories and (optionally)
one hub port's power-control file. It never hands input to a shell.

| File | Installed as | Purpose |
| --- | --- | --- |
| `gate` | `/opt/dabao-bridge/gate` | The forced command (Python 3 stdlib + pyserial). **Review line by line.** |
| `vendor/uf2send.py`, `vendor/bio_loader.py` | `/opt/dabao-bridge/vendor/` | Unmodified official upload tools, pinned (see `vendor/README.md`). |
| `gate.conf` | `/etc/dabao-bridge/gate.conf` | Limits and paths. Root-owned; only the human edits it. |
| `99-dabao.rules` | `/etc/udev/rules.d/` | `/dev/dabao`, group `dabao`, mode 0660, for `1d50:6196` (boot1) and Xous in either USB mode. |
| `99-dabao-hub.rules` | `/etc/udev/rules.d/` | Optional, off by default: write access to one hub port's `disable` file. |
| `99-dabao-pcsc.rules` | `/etc/polkit-1/rules.d/` | Only where polkit is installed: pcscd lets the bridge user reach smart card readers (the `apdu` verb). |
| `sshd_dabao.conf` | `/etc/ssh/sshd_config.d/dabao-bridge.conf` | `Match User dabao-bridge` lockdown. |
| `dabao-tunnel.service` | `/etc/systemd/system/` | Optional reverse tunnel to the dev machine (see Network). |
| `install.sh` | — | **HUMAN** runs it with sudo after review. `--uninstall` reverses it. |
| `../tools/board` | dev machine | The client. The only way the agent talks to the board. |

On firmware 2026.12.13.2, install the current `99-dabao.rules` before testing. The bench console
starts on interface 1 without a security key and 2 with one. The router stays on interface 0.
A kept Ethereum app enables wallet mode after a power cycle. A release build has no console:
the gate then knows the board by `/dev/dabao-frames` alone (Xous's USB ids and the frames report
descriptor). The HID verbs and `apdu` work. `console`, `flash`, `bio-load` and `watch` give
`NO_DEVICE`, and so do simulated presses, so each touch is a real one. Going back to a bench build
needs PROG held while plugging in. Keep bootwait enabled on bridge boards.

## Verbs

| Verb | Input | Behavior |
| --- | --- | --- |
| `status` | — | Device present? Mode (`bootloader` = boot1, `xous`, from the USB ids; `2c97:5011` is Xous in wallet mode). Flash counters, last error. |
| `flash <name>.uf2` | UF2 on stdin | Validates **every** block (magics, Baochip-1x family `0xa7d76373`, payload size, address inside the RRAM range boot1 accepts) and the size cap before touching the board. Gets the board into boot1, uploads with `uf2send.py`, sends `boot`, waits for Xous to enumerate. Several UF2 files may be concatenated into one upload. |
| `console <line>` | — | Sends one line (printable ASCII, max 256 bytes), returns output until 1.5 s idle or 10 s. In boot1, only an allowlist of read-only commands plus `boot`/`reset` is accepted (see below). |
| `bio-load [--clear] [--quantum F] [--pads PX0,PX1]` | BIO `.bin` on stdin | Runs `bio_loader.py` (needs Xous with dabao-console running). Max 3840 bytes. |
| `frame` | one Tiffin USB router request frame on stdin | Xous only. Writes it to `/dev/dabao-frames` (the Tiffin vendor HID interface, as 64-byte reports; it must be on the same USB device as `/dev/dabao`, when there is one), prints the reply with the same seq as `FRAME <hex>`. Max 4096 bytes; checks the frame header and length, the device checks the rest (`docs/usb-router.md`). |
| `frames` | request frames back to back on stdin (max 1 MiB, 1024 frames) | Like `frame`, for uploads: sends each after the previous reply, prints one `FRAME <hex>` per reply, stops at the first timeout. One SSH call instead of one per frame. |
| `fido` | one CTAPHID request message on stdin (64-byte reports, max 32) | Xous only. Writes it to `/dev/dabao-fido` (the HID interface named Security key; same USB device, and its descriptor must be the FIDO usage page), prints the reply message on the same channel as `FIDO <hex>` (keepalives counted, not printed). Waits up to `fido_timeout` (40 s) for a press. For testing the Tiffin FIDO app (`docs/fido.md`). |
| `ledger` | one APDU on stdin in Ledger's HID framing (64-byte reports on channel 0x0101, tag 5, max 8) | Xous in wallet mode only. Writes it to `/dev/dabao-ledger` (descriptor must be usage page 0xFFA0; same USB device: the frames interface, which carries both framings), prints the reply as `LEDGER <hex>`. Waits up to `fido_timeout` for a touch. For testing the Tiffin `eth` app (`docs/eth.md`). |
| `usb` | - | Lists the Dabao's USB interfaces from sysfs, nothing sent: `DEV vid:pid manufacturer product`, then `IF number class report-descriptor-hex name` each. |
| `hid vendor\|keyboard HEX` | - | Xous only. One output report to `/dev/dabao-vendor` or `/dev/dabao-keyboard` (the interfaces named Vendor HID and Keyboard an app declares; same USB device, vendor usage page or boot keyboard descriptor), prints the next input report as `HID <hex>`. To the keyboard only a 1-byte LED report: what comes back is up to the app (the test app sends no key). For testing `tiffin-usbtest` (`docs/usb-router.md`). |
| `apdu HEX [HEX ...]` | - | Xous only. Up to 8 command APDUs to the Dabao's smart card reader through pcscd (needs pcsclite, ccid and pyscard; see `99-dabao-pcsc.rules`), in one card session. Prints `ATR <hex>`, then `APDU <hex>` each (data and status word). |
| `watch [seconds]` | — | Xous only. Prints what the console outputs for up to 300 s (default 30), read-only. Doesn't take the board lock, so `frame`, `frames` and `console` run meanwhile; takes the serial lock, which `flash` and `bio-load` also take, so it never shares the port with them (`BUSY`). Ends early when the board disconnects. |
| `log [n]` | — | Last n (max 500) lines of the gate's JSON log. |
| `reset` | — | Power-cycles the configured hub port; `ERR NOT_CONFIGURED` otherwise. |

Every reply ends with one line, `OK <verb> k=v ...` or `ERR <CODE> <message>` (exit 1).
Codes: `NO_COMMAND UNKNOWN_VERB USAGE BAD_INPUT TOO_LARGE EMPTY BAD_UF2 BAD_FRAME BAD_FIDO BAD_LEDGER RATE_LIMIT BUSY
NO_DEVICE WRONG_MODE SERIAL UPLOAD_FAILED BOOT_FAILED DENIED NOT_CONFIGURED RESET_FAILED
TOOL_TIMEOUT TOOL_MISSING BIO_FAILED TIMEOUT CONFIG INTERNAL`.

### How flashing works without a button

Verified in the xous-core source (`bao1x-boot/boot1/src/repl.rs`), not guessed:

- boot1's serial console accepts `uf2 <base64 of one 512-byte block>` and answers
  `Wrote <n> to 0x<addr>`. That is the protocol `bao1x-boot/uf2send.py` speaks, and it is
  what the gate runs. **No USB mass storage is used**, so the host needs no mount rights.
- `boot` on the boot1 console validates and starts the image. The gate sends it after upload.
- boot1 only waits at its console if **bootwait is enabled**, which is the factory default.
  With bootwait disabled it boots straight into Xous and can only be stopped with the PROG
  button. **So do not run `bootwait disable`** (the original plan said to; that would make
  remote reflashing impossible). With bootwait enabled, every reset lands in boot1, and the
  gate boots the board itself after each flash.
- Getting from a running Xous back to boot1 needs a reset. The gate tries, in order:
  1. `xous_reboot_cmd` from `gate.conf` (empty by default; stock dabao-console has no reboot
     command; Tiffin's build has `reboot`, so set `xous_reboot_cmd = reboot`). With it, a flash
     from a running Xous takes about 40 s for the apps image, with no one at the board. Only
     Tiffin's **bench** builds have the console (`tools/xous-build dabao dabao-console ...`);
     a release build has no serial port, so after flashing one, getting back to boot1 needs a
     human (PROG held while plugging in);
  2. power-cycling the configured hub port;
  3. otherwise it answers `ERR WRONG_MODE`, and a human presses RESET or replugs.

### boot1 console allowlist

boot1 has irreversible commands: `lockdown`, `paranoid enable`, `require-pq confirm`,
`self_destruct`, `rand_collateral`, and setters (`bootwait`, `boardtype`, `usb_speed`, `idmode`,
`altboot`) that bump one-way counters. When the board is not in Xous, `console` allows only:
`help audit ifr atecheck has-crc boot reset echo peek`, the no-argument queries `boardtype idmode
altboot usb_speed`, and `bootwait|paranoid|skipping check`. `uf2` is reserved for `flash`.
In Xous mode console lines pass through (the Xous console has no one-way-counter commands
today; revisit when Tiffin adds its own).

## Setup

### 1. Board host (HUMAN)

Any small always-on Linux box (Debian, Raspberry Pi OS or Arch) with systemd. OpenSSH 8.4 or
newer.

```sh
sudo apt install python3-serial python3-progressbar2 openssh-server     # Debian
sudo pacman -S --needed python-pyserial python-progressbar openssh      # Arch
sudo systemctl enable --now sshd                                         # Arch: off by default
grep -n '^Include' /etc/ssh/sshd_config  # must include sshd_config.d/*.conf, else add that line at the top
git clone <this repo> && cd tiffin/bridge
less install.sh gate                 # review
sudo ./install.sh
```

### 2. Network (HUMAN, pick one)

**Tailscale (recommended).** Tag the dev machine `tag:ai-server` and the board host
`tag:board-host`, and allow only this:

```json
{
  "tagOwners": { "tag:ai-server": ["autogroup:admin"], "tag:board-host": ["autogroup:admin"] },
  "acls": [ { "action": "accept", "src": ["tag:ai-server"], "dst": ["tag:board-host:22"] } ]
}
```

Keep **Tailscale SSH off** on the board host (`tailscale set --ssh=false`). Tailscale SSH
does not go through sshd, so it would bypass `ForceCommand` and the Match block.

**Reverse tunnel.** Use this when the dev machine has a public sshd and Tailscale isn't set
up. The board host dials out; nothing on its network is opened. `dabao-tunnel.service` keeps
`ssh -N -R 127.0.0.1:2222:127.0.0.1:22` up, with its own key, a pinned host key, a
`DynamicUser` account and a read-only filesystem.

On the board host:

```sh
sudo ssh-keygen -t ed25519 -N '' -C dabao-tunnel -f /etc/dabao-bridge/tunnel_ed25519
echo '<dev-host> ssh-ed25519 AAAA...' | sudo tee /etc/dabao-bridge/tunnel_known_hosts
printf 'TUNNEL_TARGET=<dev-user>@<dev-host>\nTUNNEL_PORT=22\n' | sudo tee /etc/dabao-bridge/tunnel.env
sudo install -m 0644 dabao-tunnel.service /etc/systemd/system/
sudo cat /etc/dabao-bridge/tunnel_ed25519.pub     # goes to the dev machine, below
```

The `tunnel_known_hosts` line is the dev machine's `/etc/ssh/ssh_host_ed25519_key.pub`, with
`<dev-host>` exactly as written in `TUNNEL_TARGET`.

On the dev machine, append the tunnel key to `<dev-user>`'s `~/.ssh/authorized_keys`,
restricted to that one remote forward:

```
restrict,port-forwarding,permitlisten="127.0.0.1:2222",command="/bin/false" ssh-ed25519 AAAA... dabao-tunnel
```

Then, on the board host, `sudo systemctl enable --now dabao-tunnel` and
`journalctl -u dabao-tunnel` to check it. The dev machine's sshd needs `AllowTcpForwarding`
on (the default) and `GatewayPorts no` (the default), so 2222 listens on loopback only.
Anyone with a shell on the dev machine can reach port 2222; that is acceptable only because
the gate is the sole thing behind it. The dev side pins the board host's key under
`HostKeyAlias dabao-host`, so a process that grabs 2222 while the tunnel is down can't pose
as the board host.

### 3. Dev machine

```sh
ssh-keygen -t ed25519 -N '' -C dabao-agent -f ~/.ssh/dabao_bridge_ed25519
cat ~/.ssh/dabao_bridge_ed25519.pub   # HUMAN puts it in the board host's authorized_keys
```

On the board host, `/etc/dabao-bridge/authorized_keys` gets exactly one line:

```
restrict,command="/opt/dabao-bridge/gate" ssh-ed25519 AAAA... dabao-agent
```

`~/.ssh/config` on the dev machine:

```
Host dabao-host
    HostName board-host            # Tailscale name; or 127.0.0.1 with Port 2222 for the tunnel
    # Port 2222
    HostKeyAlias dabao-host
    User dabao-bridge
    IdentityFile ~/.ssh/dabao_bridge_ed25519
    IdentitiesOnly yes
    ForwardAgent no
    ClearAllForwardings yes
    RequestTTY no
```

### 4. Board preparation (HUMAN, once)

1. Plug the Dabao in. It should appear as `/dev/dabao` in mode `bootloader`.
2. Do **not** disable bootwait (see above). `tools/board console bootwait check` should
   report `Enable`.
3. Flash loader, kernel and apps at the same revision once:
   `tools/board flash-build` (concatenates `loader.uf2 xous.uf2 apps.uf2`). Flash bench builds
   only: the console, `console`, `watch` and hands-free reflashing need it.
4. Use a dev board with test keys only. Loading your own firmware puts the chip in developer
   mode and erases its factory secrets; anything the agent can reach, it can read.

## Verification (acceptance list)

`tests/bridge/` runs all of these against a fake board on a pty, with the real gate and the
real `uf2send.py` (`.venv/bin/pytest tests/bridge`). Repeat them once on the real host.
On the first host (Arch, 2026-11-27) every row except concurrency has passed (flash and
boot: 6063 blocks in 80 s). Note that the dev side's `ClearAllForwardings yes` and a
missing TTY stop the forwarding and PTY rows before they reach the host; force them with
`-o ClearAllForwardings=no` and `-tt`.

| Check | Command | Expect |
| --- | --- | --- |
| Status, and again after a flash re-enumerates | `tools/board status` | `OK status device=present mode=...` |
| Flash and boot, no button | `tools/board flash hello.uf2` | `OK flash ... mode=xous` |
| Console | `tools/board console help` | output, then `OK console` |
| No verb | `ssh dabao-host` | `ERR NO_COMMAND` |
| Arbitrary command | `ssh dabao-host 'ls /'` | `ERR UNKNOWN_VERB` |
| Path traversal | `ssh dabao-host 'flash ../x.uf2' </dev/null` | `ERR USAGE` |
| Port forward | `ssh -N -L 8080:localhost:22 dabao-host` then `nc localhost 8080` | refused by sshd (`administratively prohibited`) |
| Agent forward / PTY | `ssh -A -t dabao-host status` | no agent, `PTY allocation request failed`, still only the gate |
| Bad payload | `head -c 1000 /dev/urandom \| ssh dabao-host flash x.uf2` | `ERR BAD_UF2`, board untouched |
| Oversize | 9 MiB of UF2 | `ERR TOO_LARGE` |
| Unplugged | unplug, `tools/board console audit` | `ERR NO_DEVICE` within seconds |
| Concurrency | two `flash` at once | second waits, then `ERR BUSY` |

## Threat model

Protects the board host from the dev machine (and anything that compromises the agent):

- **Code execution on the host:** the key works only with `ForceCommand`; `restrict` plus the
  Match block remove PTY, agent, X11, TCP/stream forwarding, tunnels and `~/.ssh/rc`. The
  gate never builds a shell command; helpers run as argument lists with a minimal environment
  and `python3 -I`. Argv is fixed by sshd; the client controls only `SSH_ORIGINAL_COMMAND`
  and stdin, both strictly parsed and size-capped.
- **Other devices on the host:** the bridge user is only in group `dabao`; `/dev/dabao` is the
  only device node it can open. Not `dialout`, no hub device node (only one port's sysfs file).
- **Filesystem:** writes are limited to `/var/lib/dabao-bridge` and `/var/log/dabao-bridge`.
  Spool names match `^[a-z0-9_-]{1,32}\.uf2$`, are opened with `O_NOFOLLOW`, and are
  deleted after each flash.
- **Denial of service / wear:** an exclusive lock serializes board use; every wait has a
  timeout plus a global alarm per verb; flashes are capped per day and in total (RRAM wear;
  community sources say about 10k cycles, no official figure found). Limits sit in a
  root-owned file.
- **Bricking:** irreversible boot1 commands are not reachable (allowlist above); the gate
  can't write boot0/boot1 because boot1 itself refuses UF2 blocks below `0x60060000`, and the
  gate rejects them earlier.

Not protected:

- **The board itself.** The agent can flash any developer-signed firmware and read anything
  that firmware exposes. Use a dev board with test keys.
- **Physical serial or USB access by people at the host.**
- **A compromised board host.** It can see everything sent to the board.

## Revoking access

- Immediately: delete the key's line from `/etc/dabao-bridge/authorized_keys` (sshd reads it
  on every login). Running sessions end within one verb's time limit.
- Fully: `sudo ./install.sh --uninstall`, and remove the Tailscale tag or the tunnel key.

## Logs

Every call is one JSON line in `/var/log/dabao-bridge/gate.log`: time, client IP, command,
payload size and SHA-256, result, duration. It rotates once at 8 MiB (`gate.log.1`).
