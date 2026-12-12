# SPDX-License-Identifier: Apache-2.0
"""The Dabao's bootloader (boot1) over its USB serial port: install firmware and choose whether it
waits at every start (docs/firmware.md). boot1 takes one 512-byte UF2 block per line,
`uf2 <base64>`, and answers `Wrote <bytes> to 0x<address>` (xous-core bao1x-boot/uf2send.py);
a file is checked as the bridge checks it (bridge/gate `validate_uf2`). The web app's boot1.ts
is the same.
"""
import base64
import glob
import os
import re
import struct
import sys
import time

VID, PID = 0x1D50, 0x6196
FAMILY, LOW, HIGH = 0xA7D76373, 0x6006_0000, 0x6000_0000 + 0x3D_A000
ANSWER = 1.0
AUDIT = 5.0  # the audit hashes the boot partitions first
TRIES = 3


class Boot1Error(Exception):
    pass


def uf2_blocks(data):
    """[(block bytes, address, size)] of a firmware file for the Dabao, every block checked."""
    if not data or len(data) % 512:
        raise Boot1Error("not a firmware file (its size isn't whole UF2 blocks)")
    out = []
    for i in range(0, len(data), 512):
        b = data[i:i + 512]
        m0, m1, _f, addr, size, _n, _t, fam = struct.unpack_from("<8I", b)
        if (m0, m1, struct.unpack_from("<I", b, 508)[0]) != (0x0A324655, 0x9E5D5157, 0x0AB16F30):
            raise Boot1Error(f"not a firmware file (block {i // 512})")
        if fam != FAMILY:
            raise Boot1Error(f"firmware for another chip (block {i // 512})")
        if not 0 < size <= 476:
            raise Boot1Error(f"a damaged firmware file (block {i // 512})")
        if addr < LOW or addr + size > HIGH:
            raise Boot1Error(f"firmware that would overwrite the boot code (block {i // 512})")
        out.append((b, addr, size))
    return out


def parse_audit(text):
    """boot1's `audit` output, as the web app's `parseAudit`."""
    if "In-system keys have" not in text:
        return None
    key = re.search(r"Next stage:.*?key (\d)/", text)
    version = re.search(r"Semver is: (\S+)", text)
    return {"developer_mode": "== IN DEVELOPER MODE ==" in text,
            "firmware": ("developer" if key.group(1) == "3" else "factory") if key else "none",
            "version": version.group(1) if version else None}


class Boot1:
    """boot1 over `port`: an object with write(bytes) and read_until(pattern, seconds) -> str."""

    def __init__(self, port):
        self.port = port

    def start(self):
        # echo off, twice: the first line after connecting can be mangled (as uf2send.py)
        for _ in range(2):
            for c in "localecho off\r":
                self.port.write(c.encode())
        self.port.read_until(None, 0.15)

    def flash(self, blocks, progress=None):
        for i, (b, addr, size) in enumerate(blocks):
            want = re.compile(rf"Wrote\s+{size}\s+to\s+0x0*{addr:x}\b", re.I)
            for _ in range(TRIES):
                self.port.write(b"uf2 " + base64.b64encode(b) + b"\r")
                if want.search(self.port.read_until(want, ANSWER)):
                    break
            else:
                raise Boot1Error(f"the Dabao didn't take block {i + 1} of {len(blocks)}; nothing has started, try again")
            if progress and (i % 16 == 15 or i == len(blocks) - 1):
                progress(i + 1, len(blocks))

    def boot_wait(self, set_to=None):
        """Whether boot1 waits at every start; with `set_to`, makes it so first."""
        if set_to is not None:
            self.port.write(f"bootwait {'enable' if set_to else 'disable'}\r".encode())
            self.port.read_until(None, 0.3)
        self.port.write(b"bootwait check\r")
        m = re.search(r"bootwait is (Enable|Disable)", self.port.read_until(re.compile(r"bootwait is (Enable|Disable)"), ANSWER))
        if not m:
            raise Boot1Error("the Dabao's bootloader didn't say how it starts")
        return m.group(1) == "Enable"

    def audit(self):
        """What boot1's `audit` says about the chip (bao1x-boot/boot1/src/audit.rs):
        {developer_mode, firmware: none/developer/factory, version}, or None when its answer can't
        be read (treat as not in developer mode)."""
        self.port.write(b"audit\r")
        return parse_audit(self.port.read_until(re.compile(r"In-system keys have"), AUDIT))

    def boot(self):
        self.port.write(b"localecho on\r")
        self.port.write(b"boot\r")
        self.port.read_until(None, 0.2)
        self.port.close()


class SerialPort:
    """A serial port: raw termios on Linux and macOS (no dependency), else pyserial."""

    def __init__(self, path):
        self.buf = ""
        if sys.platform.startswith(("linux", "darwin")):
            import termios
            import tty
            self.fd = os.open(path, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
            tty.setraw(self.fd)
            attrs = termios.tcgetattr(self.fd)
            attrs[2] |= termios.CLOCAL | termios.CREAD
            termios.tcsetattr(self.fd, termios.TCSANOW, attrs)
            self.ser = None
        else:
            try:
                import serial
            except ImportError:
                raise Boot1Error("installing firmware here needs pyserial (pip install pyserial)")
            self.ser = serial.Serial(path, 1_000_000, timeout=0)
            self.fd = None

    def write(self, data):
        if self.ser is not None:
            self.ser.write(data)
            return
        view = memoryview(data)
        while view:
            try:
                n = os.write(self.fd, view)
                view = view[n:]
            except BlockingIOError:
                time.sleep(0.001)

    def _take(self):
        try:
            got = self.ser.read(4096) if self.ser is not None else os.read(self.fd, 4096)
        except (BlockingIOError, InterruptedError):
            got = b""
        self.buf += got.decode("utf-8", "replace")
        return bool(got)

    def read_until(self, pattern, seconds):
        end = time.monotonic() + seconds
        while time.monotonic() < end and not (pattern and pattern.search(self.buf)):
            if not self._take():
                time.sleep(0.002)
        got, self.buf = self.buf, ""
        return got

    def close(self):
        try:
            self.ser.close() if self.ser is not None else os.close(self.fd)
        except OSError:
            pass


def find_port():
    """The serial port of a Dabao in its bootloader, or None."""
    if sys.platform.startswith("linux"):
        for tty_dir in glob.glob("/sys/class/tty/ttyACM*"):
            dev = os.path.realpath(os.path.join(tty_dir, "device", ".."))
            try:
                vid = int(open(os.path.join(dev, "idVendor")).read(), 16)
                pid = int(open(os.path.join(dev, "idProduct")).read(), 16)
            except OSError:
                continue
            if (vid, pid) == (VID, PID):
                return "/dev/" + os.path.basename(tty_dir)
        return None
    try:
        from serial.tools import list_ports
    except ImportError:
        raise Boot1Error("finding the Dabao's bootloader here needs pyserial (pip install pyserial)")
    return next((p.device for p in list_ports.comports() if (p.vid, p.pid) == (VID, PID)), None)


def wait_for_port(seconds):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        p = find_port()
        if p:
            time.sleep(0.5)  # let it settle
            return p
        time.sleep(0.25)
    return None
