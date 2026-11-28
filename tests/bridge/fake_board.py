# SPDX-License-Identifier: Apache-2.0
"""A fake Dabao on a pseudo-terminal, for testing the gate without hardware.

It mimics the parts of boot1 and Xous the gate relies on:
- boot1 (USB PID 6196): line REPL on '\\r', `localecho on|off`, `uf2 <base64>`
  acked with "Wrote N to 0xADDR", `boot` (re-enumerates as Xous), `reset`, `echo`.
- Xous (USB PID 6197): echoes console lines; `reboot` (if enabled) re-enumerates
  as boot1.
Re-enumeration removes the /dev/dabao symlink, flips idProduct in a fake sysfs
tree, then restores the symlink, like udev does on the board host.
"""

import base64
import os
import struct
import threading
import time
import tty

UF2_FAMILY = 0xA7D76373


class FakeBoard:
    def __init__(self, root, mode="bootloader", block_delay=0.0, reenum_delay=0.5, reboot_cmd=True):
        self.root = root
        self.dev_link = os.path.join(root, "dabao")
        self.sysfs = os.path.join(root, "sys")
        self.mode = mode
        self.block_delay = block_delay
        self.reenum_delay = reenum_delay
        self.reboot_cmd = reboot_cmd
        self.drop_acks = False
        self.written = {}  # address -> bytes
        self.lines = []  # every command line received
        self.local_echo = True
        self.master, self.slave = os.openpty()
        tty.setraw(self.slave)
        self.slave_name = os.ttyname(self.slave)
        self._stop = threading.Event()
        self._setup_sysfs()
        self.plug()
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    # -- fake udev/sysfs -------------------------------------------------
    def _setup_sysfs(self):
        name = os.path.basename(self.slave_name)
        usbdev = os.path.join(self.sysfs, "devices", "usb1", "1-1")
        iface = os.path.join(usbdev, "1-1:1.0")
        os.makedirs(iface, exist_ok=True)
        self.usbdev = usbdev
        ttydir = os.path.join(self.sysfs, "class", "tty", name)
        os.makedirs(ttydir, exist_ok=True)
        link = os.path.join(ttydir, "device")
        if not os.path.islink(link):
            os.symlink(iface, link)
        with open(os.path.join(usbdev, "idVendor"), "w") as fh:
            fh.write("1d50\n")
        self._write_pid()

    def _write_pid(self):
        pid = {"bootloader": "6196", "xous": "6197"}.get(self.mode, "0000")
        with open(os.path.join(self.usbdev, "idProduct"), "w") as fh:
            fh.write(pid + "\n")

    def plug(self):
        if not os.path.islink(self.dev_link):
            os.symlink(self.slave_name, self.dev_link)

    def unplug(self):
        if os.path.islink(self.dev_link):
            os.unlink(self.dev_link)

    def reenumerate(self, mode):
        def go():
            self.unplug()
            time.sleep(self.reenum_delay)
            self.mode = mode
            self.local_echo = True
            self._write_pid()
            self.plug()

        threading.Thread(target=go, daemon=True).start()

    # -- serial side -----------------------------------------------------
    def emit(self, text):
        """Output the board prints by itself (log lines)."""
        self._send(text)

    def _send(self, text):
        os.write(self.master, text.encode())

    def _run(self):
        buf = b""
        while not self._stop.is_set():
            try:
                data = os.read(self.master, 4096)
            except OSError:
                return
            buf += data
            while b"\r" in buf:
                line, _, buf = buf.partition(b"\r")
                line = line.replace(b"\n", b"").decode("ascii", "replace")
                self._handle(line)

    def _handle(self, line):
        self.lines.append(line)
        if self.local_echo and not line.startswith("uf2 "):
            self._send(line + "\r\n")
        words = line.split()
        if not words:
            return
        cmd, args = words[0], words[1:]
        if self.mode == "xous":
            if cmd == "reboot" and self.reboot_cmd:
                self._send("rebooting\r\n")
                self.reenumerate("bootloader")
            else:
                self._send(f"xous: {line}\r\n")
            return
        if cmd == "localecho":
            self.local_echo = args == ["on"]
        elif cmd == "uf2":
            self._uf2(args)
        elif cmd == "boot":
            self.reenumerate("xous")
        elif cmd == "reset":
            self.reenumerate("bootloader")
        elif cmd == "echo":
            self._send(" ".join(args) + " \r\n")
        elif cmd == "audit":
            self._send("audit: fake board\r\n")
        else:
            self._send(f"unknown command {cmd}\r\n")

    def _uf2(self, args):
        if self.block_delay:
            time.sleep(self.block_delay)
        if len(args) != 1:
            self._send("uf2 [base64 data]\r\n")
            return
        blk = base64.b64decode(args[0])
        addr, size = struct.unpack_from("<II", blk, 12)
        (family,) = struct.unpack_from("<I", blk, 28)
        if family != UF2_FAMILY:
            self._send(f"Invalid write address {addr:x}, block ignored!\r\n")
            return
        self.written[addr] = blk[32:32 + size]
        if not self.drop_acks:
            self._send(f"Wrote {size} to 0x{addr:x}\r\n")

    def close(self):
        self._stop.set()
        self.unplug()
        for fd in (self.slave, self.master):
            try:
                os.close(fd)
            except OSError:
                pass


def make_uf2(nblocks=4, base=0x6030_0000, payload=256, family=UF2_FAMILY, magic=0x0A324655):
    out = bytearray()
    for i in range(nblocks):
        data = bytes((i + j) & 0xFF for j in range(payload))
        hdr = struct.pack(
            "<8I", magic, 0x9E5D5157, 0x2000, base + i * payload, payload, i, nblocks, family
        )
        blk = hdr + data + bytes(512 - 32 - payload - 4) + struct.pack("<I", 0x0AB16F30)
        assert len(blk) == 512
        out += blk
    return bytes(out)
