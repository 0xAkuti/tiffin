# SPDX-License-Identifier: Apache-2.0
"""End-to-end tests for bridge/gate against a fake board on a pty.

The gate runs as a subprocess exactly as sshd would run it (verb in
SSH_ORIGINAL_COMMAND), and uploads go through the vendored, unmodified
uf2send.py. Covers the acceptance list in docs/bridge-acceptance.md.
"""

import json
import os
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))
from fake_board import FakeBoard, make_uf2  # noqa: E402

REPO = Path(__file__).resolve().parents[2]
GATE = REPO / "bridge" / "gate"
VENDOR = REPO / "bridge" / "vendor"
PY = sys.executable


class PortWatcher(threading.Thread):
    """Simulates the hub port's sysfs 'disable' file power-cycling the board."""

    def __init__(self, path, board):
        super().__init__(daemon=True)
        self.path, self.board = path, board
        self.stop = threading.Event()
        self.cycles = 0

    def run(self):
        last = "0"
        while not self.stop.is_set():
            try:
                v = Path(self.path).read_text().strip()
            except OSError:
                v = last
            if v != last:
                if v == "1":
                    self.board.unplug()
                else:
                    self.cycles += 1
                    self.board.reenumerate("bootloader")
                last = v
            time.sleep(0.02)


@pytest.fixture
def env(tmp_path):
    def make(mode="bootloader", reset=False, reboot_cmd="", **conf):
        board = FakeBoard(str(tmp_path), mode=mode, reenum_delay=conf.pop("reenum_delay", 0.3))
        state = tmp_path / "state"
        spool = state / "spool"
        spool.mkdir(parents=True)
        port_file = tmp_path / "port-disable"
        port_file.write_text("0")
        watcher = None
        if reset:
            watcher = PortWatcher(str(port_file), board)
            watcher.start()
        settings = {
            "device": board.dev_link,
            "state_dir": str(state),
            "spool_dir": str(spool),
            "log_file": str(tmp_path / "gate.log"),
            "sysfs_root": board.sysfs,
            "python": PY,
            "uf2send": str(VENDOR / "uf2send.py"),
            "bio_loader": str(VENDOR / "bio_loader.py"),
            "lock_timeout": "1",
            "boot_timeout": "5",
            "console_timeout": "3",
            "console_idle": "0.5",
            "upload_timeout": "60",
            "max_uf2_bytes": str(64 * 1024),
            "xous_reboot_cmd": reboot_cmd,
        }
        settings.update({k: str(v) for k, v in conf.items()})
        text = "[gate]\n" + "".join(f"{k} = {v}\n" for k, v in settings.items())
        if reset:
            text += f"[reset]\nport_disable_path = {port_file}\noff_seconds = 0.2\n"
        cfg = tmp_path / "gate.conf"
        cfg.write_text(text)
        e = type("Env", (), {})()
        e.board, e.cfg, e.state, e.spool, e.watcher, e.tmp = board, cfg, state, spool, watcher, tmp_path
        e.made = True
        made.append(e)
        return e

    made = []
    yield make
    for e in made:
        if e.watcher:
            e.watcher.stop.set()
        e.board.close()


def gate(e, command, stdin=b"", timeout=90):
    envv = {"PATH": "/usr/bin:/bin", "SSH_CLIENT": "100.64.0.1 5555 22"}
    if command is not None:
        envv["SSH_ORIGINAL_COMMAND"] = command
    p = subprocess.run(
        [PY, "-I", str(GATE), "--config", str(e.cfg)],
        input=stdin, capture_output=True, env=envv, timeout=timeout,
    )
    text = p.stdout.decode()
    last = text.strip().split("\n")[-1] if text.strip() else ""
    return p.returncode, last, text


# -- A8: status ------------------------------------------------------------


def test_status_reports_board(env):
    e = env()
    rc, last, text = gate(e, "status")
    assert rc == 0, text
    assert "device=present" in text and "mode=bootloader" in text and "usb_pid=6196" in text


def test_status_absent(env):
    e = env()
    e.board.unplug()
    rc, last, text = gate(e, "status")
    assert rc == 0 and "device=absent" in text


# -- A8: flash -------------------------------------------------------------


def test_flash_writes_and_boots_without_button(env):
    e = env()
    img = make_uf2(8)
    rc, last, text = gate(e, "flash hello.uf2", img)
    assert rc == 0, text
    assert last.startswith("OK flash name=hello.uf2 blocks=8")
    assert len(e.board.written) == 8
    assert e.board.mode == "xous"
    assert "boot" in e.board.lines
    # status works again after re-enumeration
    rc, last, text = gate(e, "status")
    assert "mode=xous" in text and "flashes_today=1/" in text
    assert list(e.spool.iterdir()) == []  # spool cleaned up


def test_concatenated_uf2_is_accepted(env):
    e = env()
    img = make_uf2(2, base=0x6006_0000) + make_uf2(2, base=0x6010_0000) + make_uf2(2)
    rc, last, text = gate(e, "flash all.uf2", img)
    assert rc == 0, text
    assert len(e.board.written) == 6


@pytest.mark.parametrize(
    "payload,code",
    [
        (b"", "EMPTY"),
        (b"\x00" * 100, "BAD_UF2"),
        (b"\x00" * 512, "BAD_UF2"),
        (make_uf2(1, magic=0x12345678), "BAD_UF2"),
        (make_uf2(1, family=0xE48BFF56), "BAD_UF2"),  # RP2040 family
        (make_uf2(1, base=0x6000_0000), "BAD_UF2"),  # boot0/boot1 region
        (make_uf2(1, base=0x603D_9F80), "BAD_UF2"),  # runs past storage end
        (make_uf2(200), "TOO_LARGE"),  # > 64 KiB test cap
    ],
)
def test_bad_payload_rejected_before_board(env, payload, code):
    e = env()
    rc, last, text = gate(e, "flash x.uf2", payload)
    assert rc == 1 and last.startswith(f"ERR {code}"), text
    assert e.board.lines == []
    assert json.loads((e.state / "state.json").read_text())["flashes_total"] == 0


def test_upload_failure_reported(env):
    e = env()
    e.board.drop_acks = True
    rc, last, text = gate(e, "flash x.uf2", make_uf2(2))
    assert rc == 1 and last.startswith("ERR UPLOAD_FAILED"), text
    assert e.board.mode == "bootloader"  # not booted after a failed upload


def test_rate_limit(env):
    e = env(max_flash_per_day=1)
    assert gate(e, "flash a.uf2", make_uf2(1))[0] == 0
    # board is now in Xous; limit check comes before any reset attempt
    rc, last, _ = gate(e, "flash a.uf2", make_uf2(1))
    assert last.startswith("ERR RATE_LIMIT")


def test_flash_from_xous_without_reset_path(env):
    e = env(mode="xous")
    rc, last, _ = gate(e, "flash a.uf2", make_uf2(1))
    assert rc == 1 and last.startswith("ERR WRONG_MODE")
    assert e.board.written == {}


def test_flash_from_xous_with_reboot_cmd(env):
    e = env(mode="xous", reboot_cmd="reboot")
    rc, last, text = gate(e, "flash a.uf2", make_uf2(2))
    assert rc == 0, text
    assert "reboot" in e.board.lines and e.board.mode == "xous"


def test_flash_from_xous_with_power_cycle(env):
    e = env(mode="xous", reset=True)
    rc, last, text = gate(e, "flash a.uf2", make_uf2(2))
    assert rc == 0, text
    assert e.watcher.cycles == 1


# -- A8: console -----------------------------------------------------------


def test_console_returns_output(env):
    e = env()
    rc, last, text = gate(e, "console echo hello world")
    assert rc == 0, text
    assert "hello world" in text and last.startswith("OK console mode=bootloader")


def test_console_xous_passthrough(env):
    e = env(mode="xous")
    rc, last, text = gate(e, "console help")
    assert rc == 0 and "xous: help" in text


@pytest.mark.parametrize(
    "line",
    [
        "lockdown",
        "YES",
        "bootwait disable",
        "bootwait toggle",
        "paranoid enable",
        "require-pq confirm",
        "self_destruct void_my_warrantee",
        "boardtype dabao",
        "uf2 AAAA",
        "rand_collateral",
    ],
)
def test_console_boot1_denylist(env, line):
    e = env()
    rc, last, _ = gate(e, f"console {line}")
    assert rc == 1 and last.startswith("ERR DENIED")
    assert e.board.lines == []


def test_console_boot1_allowed_queries(env):
    e = env()
    for line in ("bootwait check", "audit", "paranoid check"):
        rc, last, text = gate(e, f"console {line}")
        assert rc == 0, text


def test_console_limits(env):
    e = env(mode="xous")
    assert gate(e, "console " + "a" * 300)[1].startswith("ERR TOO_LARGE")
    assert gate(e, "console a\tb")[1].startswith("ERR BAD_INPUT")
    assert gate(e, "console")[1].startswith("ERR USAGE")


def test_console_boot_disconnect_is_ok(env):
    e = env()
    rc, last, text = gate(e, "console boot")
    assert rc == 0, text


# -- A8: rejection of anything else -----------------------------------------


@pytest.mark.parametrize(
    "command,code",
    [
        (None, "NO_COMMAND"),
        ("", "NO_COMMAND"),
        ("ls /", "UNKNOWN_VERB"),
        ("/bin/sh -c id", "UNKNOWN_VERB"),
        ("status; id", "UNKNOWN_VERB"),
        ("flash ../x.uf2", "USAGE"),
        ("flash /etc/passwd", "USAGE"),
        ("flash X.UF2", "USAGE"),
        ("flash a.uf2 b.uf2", "USAGE"),
        ("status extra", "USAGE"),
        ("log -1", "USAGE"),
        ("log $(id)", "USAGE"),
        ("internal-sftp", "UNKNOWN_VERB"),
        ("scp -t /tmp", "UNKNOWN_VERB"),
        ("status\nid", "BAD_INPUT"),
        ("bio-load --port /dev/sda", "USAGE"),
        ("bio-load --pads ;rm", "USAGE"),
    ],
)
def test_rejected_commands(env, command, code):
    e = env()
    rc, last, _ = gate(e, command)
    assert rc == 1 and last.startswith(f"ERR {code}"), last
    assert e.board.lines == []


def test_gate_rejects_argv(env):
    e = env()
    p = subprocess.run([PY, "-I", str(GATE), "status"], capture_output=True)
    assert p.returncode == 1 and b"ERR USAGE" in p.stdout


# -- A8: unplug, concurrency -------------------------------------------------


def test_unplugged_gives_no_device_quickly(env):
    e = env()
    e.board.unplug()
    t = time.monotonic()
    rc, last, _ = gate(e, "flash a.uf2", make_uf2(1))
    assert last.startswith("ERR NO_DEVICE")
    rc, last, _ = gate(e, "console audit")
    assert last.startswith("ERR NO_DEVICE")
    assert time.monotonic() - t < 5


def test_concurrent_flash_second_fails_cleanly(env):
    e = env()
    e.board.block_delay = 0.05
    img = make_uf2(60)  # ~3 s of upload
    results = {}

    def first():
        results["a"] = gate(e, "flash a.uf2", img)

    t = threading.Thread(target=first)
    t.start()
    time.sleep(1.0)
    results["b"] = gate(e, "flash b.uf2", img)
    t.join()
    assert results["a"][0] == 0, results["a"][2]
    assert results["b"][1].startswith("ERR BUSY")


# -- reset, log, bio ---------------------------------------------------------


def test_reset_not_configured(env):
    e = env()
    rc, last, _ = gate(e, "reset")
    assert last.startswith("ERR NOT_CONFIGURED")


def test_reset_power_cycles(env):
    e = env(mode="xous", reset=True)
    rc, last, text = gate(e, "reset")
    assert rc == 0, text
    assert last == "OK reset mode=bootloader"


def test_log_records_calls(env):
    e = env()
    gate(e, "status")
    gate(e, "flash ../x.uf2")
    gate(e, "flash a.uf2", make_uf2(1))
    rc, last, text = gate(e, "log 3")
    assert rc == 0 and last == "OK log lines=3"
    recs = [json.loads(l) for l in text.strip().split("\n")[:-1]]
    assert [r["result"] for r in recs] == ["OK", "ERR USAGE", "OK"]
    assert recs[2]["sha256"] and recs[2]["bytes"] == 512 and recs[0]["client"] == "100.64.0.1"


def test_bio_load_needs_xous(env):
    e = env()
    rc, last, _ = gate(e, "bio-load", b"\x00" * 16)
    assert last.startswith("ERR WRONG_MODE")


def test_bio_load_size_cap(env):
    e = env(mode="xous")
    rc, last, _ = gate(e, "bio-load", b"\x00" * 0xF01)
    assert last.startswith("ERR TOO_LARGE")


# -- frames (Tiffin USB router, docs/usb-router.md) ---------------------------

import struct  # noqa: E402
import zlib  # noqa: E402


def make_frame(kind, seq, target, payload):
    t = target.encode()
    body = b"BF" + bytes([1, kind]) + struct.pack("<IBBH", seq, len(t), 0, len(payload)) + t + payload
    return body + struct.pack("<I", zlib.crc32(body))


def to_reports(stream):
    out = b""
    for i in range(0, len(stream), 63):
        c = stream[i:i + 63]
        out += bytes([len(c)]) + c + bytes(63 - len(c))
    return out


class FakeFramesPort(threading.Thread):
    """A pty standing in for the hidraw node /dev/dabao-frames on the same USB device: takes
    writes of report number 0 + 64-byte report, answers each request frame with a stale reply
    (other seq), an empty report, then the real reply, all as 64-byte reports."""

    def __init__(self, board, iface="1-1:1.0"):
        super().__init__(daemon=True)
        self.master, slave = os.openpty()
        import tty
        tty.setraw(slave)
        self.slave = slave
        name = os.path.basename(os.ttyname(slave))
        ttydir = os.path.join(board.sysfs, "class", "tty", name)
        os.makedirs(ttydir, exist_ok=True)
        # hidraw sits below the HID device, which sits below the USB interface
        hiddir = os.path.join(board.usbdev, iface, "0003:1D50:6197.0001")
        os.makedirs(hiddir, exist_ok=True)
        with open(os.path.join(hiddir, "report_descriptor"), "wb") as fh:
            fh.write(bytes([0x06, 0x42, 0xFF, 0x09, 0x01, 0xA1, 0x01]))
        os.symlink(hiddir, os.path.join(ttydir, "device"))
        self.link = os.path.join(board.root, "dabao-frames")
        os.symlink(os.ttyname(slave), self.link)
        self.received = []
        self.start()

    def run(self):
        raw, stream = b"", b""
        while True:
            try:
                raw += os.read(self.master, 4096)
            except OSError:
                return
            while len(raw) >= 65:
                rep, raw = raw[:65], raw[65:]
                assert rep[0] == 0 and 1 <= rep[1] <= 63
                stream += rep[2:2 + rep[1]]
            if len(stream) >= 12:
                n = 12 + stream[8] + struct.unpack_from("<H", stream, 10)[0] + 4
                if len(stream) >= n:
                    req, stream = stream[:n], stream[n:]
                    self.received.append(req)
                    seq = struct.unpack_from("<I", req, 4)[0]
                    os.write(self.master, to_reports(make_frame(2, seq + 1, "", b"stale")) + bytes(64))
                    os.write(self.master, to_reports(make_frame(2, seq, "", b"pong:" + req[12 + req[8]:-4] + bytes(100))))


def frames_env(env, mode, iface="1-1:1.0", elsewhere=False):
    e = env(mode=mode)
    fp = FakeFramesPort(e.board, iface=iface)
    if elsewhere:
        # move the frames port's interface under another USB device
        name = os.path.basename(os.ttyname(fp.slave))
        link = os.path.join(e.board.sysfs, "class", "tty", name, "device")
        usb2 = os.path.join(e.board.sysfs, "devices", "usb2", "2-1")
        other = os.path.join(usb2, iface, "0003:1D50:6197.0002")
        os.makedirs(other)
        with open(os.path.join(other, "report_descriptor"), "wb") as fh:
            fh.write(bytes([0x06, 0x42, 0xFF, 0x09, 0x01]))
        with open(os.path.join(usb2, "idVendor"), "w") as fh:
            fh.write("1d50\n")
        os.unlink(link)
        os.symlink(other, link)
    text = e.cfg.read_text().replace("[gate]\n", f"[gate]\nframes_device = {fp.link}\nframe_timeout = 3\n")
    e.cfg.write_text(text)
    return e, fp


def test_frame_round_trip(env):
    e, fp = frames_env(env, "xous")
    # a request longer than one report
    req = make_frame(1, 42, "io.github.0xakuti.tiffin.age", b"\x01" * 150)
    rc, last, text = gate(e, "frame", req)
    assert rc == 0, text
    hexline = [l for l in text.split("\n") if l.startswith("FRAME ")][0]
    reply = bytes.fromhex(hexline[6:])
    assert struct.unpack_from("<I", reply, 4)[0] == 42 and reply[12:-4] == b"pong:" + b"\x01" * 150 + bytes(100)
    assert fp.received == [req]


def test_frame_over_the_ledger_compat_interface(env):
    # Xous in wallet mode: the frames interface has a Ledger's descriptor (0xFFA0)
    e, fp = frames_env(env, "xous")
    name = os.path.basename(os.ttyname(fp.slave))
    desc = os.path.join(os.path.realpath(os.path.join(e.board.sysfs, "class", "tty", name, "device")), "report_descriptor")
    with open(desc, "wb") as fh:
        fh.write(bytes([0x06, 0xA0, 0xFF, 0x09, 0x01, 0xA1, 0x01]))
    req = make_frame(1, 7, "-", b"ping")
    rc, last, text = gate(e, "frame", req)
    assert rc == 0, text
    assert fp.received == [req]


def test_frame_rejects_bad_input(env):
    e, fp = frames_env(env, "xous")
    ok = make_frame(1, 1, "a", b"x")
    for bad in (b"XX" + ok[2:], ok[:-1], make_frame(2, 1, "", b"x"), b""):
        rc, last, text = gate(e, "frame", bad)
        assert rc == 1 and ("BAD_FRAME" in last or "EMPTY" in last), (bad, last)
    rc, last, _ = gate(e, "frame", b"BF" + b"\0" * 5000)
    assert rc == 1 and "TOO_LARGE" in last
    assert fp.received == []


def test_frame_needs_xous(env):
    e, fp = frames_env(env, "bootloader")
    rc, last, _ = gate(e, "frame", make_frame(1, 1, "a", b"x"))
    assert rc == 1 and "DENIED" in last and fp.received == []


def test_frame_refuses_port_on_other_device(env):
    e, fp = frames_env(env, "xous", elsewhere=True)
    rc, last, _ = gate(e, "frame", make_frame(1, 1, "a", b"x"))
    assert rc == 1 and "NO_DEVICE" in last and fp.received == []


def test_frame_refuses_other_hid_interface(env):
    # e.g. the keyboard's hidraw on firmware without the router: FIDO/keyboard usage pages
    e, fp = frames_env(env, "xous")
    name = os.path.basename(os.ttyname(fp.slave))
    desc = os.path.join(os.path.realpath(os.path.join(e.board.sysfs, "class", "tty", name, "device")), "report_descriptor")
    with open(desc, "wb") as fh:
        fh.write(bytes([0x05, 0x01, 0x09, 0x06, 0xA1, 0x01]))  # Generic Desktop, Keyboard
    rc, last, _ = gate(e, "frame", make_frame(1, 1, "a", b"x"))
    assert rc == 1 and "NO_DEVICE" in last and fp.received == []


def test_release_build_without_a_serial_port(env):
    # release builds have no console: the board is known by its frames interface alone
    e, fp = frames_env(env, "xous")
    e.board.unplug()
    rc, last, text = gate(e, "status")
    assert rc == 0 and "device=present" in text and "mode=xous" in text and "usb_pid=6197" in text, text
    req = make_frame(1, 9, "-", b"ping")
    rc, last, text = gate(e, "frame", req)
    assert rc == 0, text
    assert fp.received == [req]
    rc, last, text = gate(e, "usb")
    assert rc == 0 and "DEV 1d50:6197" in text, text
    for command in ("console ver", "watch 1", "bio-load --clear"):
        rc, last, _ = gate(e, command)
        assert rc == 1 and "NO_DEVICE" in last and "serial console" in last, (command, last)
    rc, last, _ = gate(e, "flash x.uf2", make_uf2())
    assert rc == 1 and "NO_DEVICE" in last


def test_release_build_needs_the_frames_interface(env):
    # without the serial port, a hidraw node that isn't Tiffin's frames interface is no board
    e, fp = frames_env(env, "xous")
    e.board.unplug()
    name = os.path.basename(os.ttyname(fp.slave))
    desc = os.path.join(os.path.realpath(os.path.join(e.board.sysfs, "class", "tty", name, "device")), "report_descriptor")
    with open(desc, "wb") as fh:
        fh.write(bytes([0x06, 0xD0, 0xF1, 0x09, 0x01]))
    rc, last, text = gate(e, "status")
    assert rc == 0 and "device=absent" in text
    rc, last, _ = gate(e, "frame", make_frame(1, 1, "a", b"x"))
    assert rc == 1 and "NO_DEVICE" in last and fp.received == []


def test_frames_batch(env):
    e, fp = frames_env(env, "xous")
    reqs = [make_frame(1, 100 + i, "io.github.0xakuti.tiffin.age", bytes([i]) * (50 + 40 * i)) for i in range(5)]
    rc, last, text = gate(e, "frames", b"".join(reqs))
    assert rc == 0 and "frames=5" in last, text
    replies = [bytes.fromhex(l[6:]) for l in text.split("\n") if l.startswith("FRAME ")]
    assert [struct.unpack_from("<I", r, 4)[0] for r in replies] == [100, 101, 102, 103, 104]
    assert fp.received == reqs
    # a bad frame anywhere refuses the whole batch before anything is sent
    rc, last, _ = gate(e, "frames", reqs[0] + b"XX" + reqs[1][2:])
    assert rc == 1 and "BAD_FRAME" in last and len(fp.received) == 5


# -- watch: the Xous console's output, read-only, without the board lock ------


def start_gate(e, command):
    envv = {"PATH": "/usr/bin:/bin", "SSH_CLIENT": "100.64.0.1 5555 22", "SSH_ORIGINAL_COMMAND": command}
    return subprocess.Popen([PY, "-I", str(GATE), "--config", str(e.cfg)], stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=envv)


def test_watch_streams_console_output(env):
    e = env(mode="xous")
    p = start_gate(e, "watch 2")
    time.sleep(0.7)
    e.board.emit("INFO:app: hello from the device\r\npartial")
    out, _ = p.communicate(timeout=30)
    text = out.decode()
    assert p.returncode == 0, text
    assert "INFO:app: hello from the device" in text and "partial" in text
    assert text.strip().split("\n")[-1].startswith("OK watch seconds=2 bytes=")
    assert "end=timeout" in text


def test_watch_ends_when_the_board_disconnects(env):
    e = env(mode="xous")
    p = start_gate(e, "watch 30")
    time.sleep(0.7)
    e.board.reenumerate("bootloader")
    out, _ = p.communicate(timeout=30)
    assert p.returncode == 0 and "end=disconnected" in out.decode()


def test_console_works_while_watching(env):
    e = env(mode="xous")
    p = start_gate(e, "watch 4")
    time.sleep(0.7)
    rc, last, text = gate(e, "console help")
    out, _ = p.communicate(timeout=30)
    assert rc == 0, text
    # the reply is read by whichever reader gets it first; the watch keeps going
    assert "xous: help" in text + out.decode()
    assert p.returncode == 0 and "end=timeout" in out.decode(), out.decode()


def test_flash_waits_for_watch(env):
    e = env(mode="xous", reboot_cmd="reboot")
    p = start_gate(e, "watch 5")
    time.sleep(0.7)
    rc, last, text = gate(e, "flash a.uf2", stdin=make_uf2())
    p.communicate(timeout=30)
    assert rc == 1 and last.startswith("ERR BUSY") and "serial port" in last


def test_watch_refuses_while_the_serial_port_is_in_use(env):
    e = env(mode="xous")
    lock = e.state / "serial.lock"
    import fcntl
    fd = os.open(lock, os.O_RDWR | os.O_CREAT, 0o600)
    fcntl.flock(fd, fcntl.LOCK_EX)
    try:
        rc, last, _ = gate(e, "watch 2")
    finally:
        os.close(fd)
    assert rc == 1 and last.startswith("ERR BUSY")


def test_watch_needs_xous(env):
    e = env(mode="bootloader")
    rc, last, _ = gate(e, "watch 2")
    assert rc == 1 and last.startswith("ERR WRONG_MODE")


@pytest.mark.parametrize("args", ["0", "301", "abc", "1 2", "-5"])
def test_watch_rejects_bad_seconds(env, args):
    e = env(mode="xous")
    rc, last, _ = gate(e, f"watch {args}")
    assert rc == 1 and last.startswith("ERR USAGE")


# -- fido (CTAPHID to the FIDO HID interface, docs/fido.md) ---------------------


def ctaphid(cid, cmd, data):
    """CTAPHID reports of one message."""
    out = cid + bytes([cmd]) + struct.pack(">H", len(data)) + data[:57]
    out += bytes(64 - len(out))
    rest, seq = data[57:], 0
    while rest:
        r = cid + bytes([seq]) + rest[:59]
        out += r + bytes(64 - len(r))
        rest, seq = rest[59:], seq + 1
    return out


class FakeFidoPort(FakeFramesPort):
    """A pty standing in for /dev/dabao-fido: assembles each CTAPHID request and answers with
    a report on another channel, two keepalives, then the data reversed (several reports)."""

    DESCRIPTOR = bytes([0x06, 0xD0, 0xF1, 0x09, 0x01, 0xA1, 0x01])

    def __init__(self, board, iface="1-1:1.1"):
        super().__init__(board, iface=iface)
        name = os.path.basename(os.ttyname(self.slave))
        desc = os.path.join(os.path.realpath(os.path.join(board.sysfs, "class", "tty", name, "device")), "report_descriptor")
        with open(desc, "wb") as fh:
            fh.write(self.DESCRIPTOR)

    def run(self):
        raw, msg = b"", None
        while True:
            try:
                raw += os.read(self.master, 4096)
            except OSError:
                return
            while len(raw) >= 65:
                rep, raw = raw[1:65], raw[65:]
                if rep[4] & 0x80:
                    msg = [rep[:4], rep[4], struct.unpack(">H", rep[5:7])[0], rep[7:]]
                else:
                    msg[3] += rep[5:]
                if msg and len(msg[3]) >= msg[2]:
                    cid, cmd, n, data = msg
                    data = data[:n]
                    self.received.append((cid, cmd, data))
                    os.write(self.master, ctaphid(b"\x99\x99\x99\x99", 0x90, b"other channel"))
                    os.write(self.master, ctaphid(cid, 0xBB, b"\x02") * 2)
                    os.write(self.master, ctaphid(cid, cmd, data[::-1]))
                    msg = None


def fido_env(env, mode):
    e = env(mode=mode)
    fp = FakeFidoPort(e.board)
    text = e.cfg.read_text().replace("[gate]\n", f"[gate]\nfido_device = {fp.link}\nfido_timeout = 3\n")
    e.cfg.write_text(text)
    return e, fp


def test_fido_round_trip(env):
    e, fp = fido_env(env, "xous")
    data = bytes(range(200))
    rc, last, text = gate(e, "fido", ctaphid(b"\x00\x00\x00\x07", 0x90, data))
    assert rc == 0 and "keepalives=2" in last, text
    reply = bytes.fromhex([l for l in text.split("\n") if l.startswith("FIDO ")][0][5:])
    assert reply == ctaphid(b"\x00\x00\x00\x07", 0x90, data[::-1])
    assert fp.received == [(b"\x00\x00\x00\x07", 0x90, data)]


def test_fido_rejects_bad_input(env):
    e, fp = fido_env(env, "xous")
    good = ctaphid(b"\x00\x00\x00\x07", 0x90, bytes(100))
    swapped = good[:64] + good[64:68][:4] + bytes([1]) + good[69:]
    other_channel = good[:64] + b"\x00\x00\x00\x08" + good[68:]
    for bad in (good[:-1], good[:64], good + bytes(64), good[64:], swapped, other_channel, b"",
                ctaphid(b"\x00\x00\x00\x07", 0xBB, b"\x01")):
        rc, last, _ = gate(e, "fido", bad)
        assert rc == 1 and ("BAD_FIDO" in last or "EMPTY" in last), (bad[:8], last)
    rc, last, _ = gate(e, "fido", ctaphid(b"\x00\x00\x00\x07", 0x90, bytes(2000)))
    assert rc == 1 and "TOO_LARGE" in last
    assert fp.received == []


def test_fido_needs_xous(env):
    e, fp = fido_env(env, "bootloader")
    rc, last, _ = gate(e, "fido", ctaphid(b"\x00\x00\x00\x07", 0x90, b"\x04"))
    assert rc == 1 and "DENIED" in last and fp.received == []


def test_fido_refuses_another_interface(env):
    # pointed at the frames interface: refused
    e, fp = fido_env(env, "xous")
    name = os.path.basename(os.ttyname(fp.slave))
    desc = os.path.join(os.path.realpath(os.path.join(e.board.sysfs, "class", "tty", name, "device")), "report_descriptor")
    with open(desc, "wb") as fh:
        fh.write(bytes([0x06, 0x42, 0xFF, 0x09, 0x01]))
    rc, last, _ = gate(e, "fido", ctaphid(b"\x00\x00\x00\x07", 0x90, b"\x04"))
    assert rc == 1 and "NO_DEVICE" in last and fp.received == []


# -- ledger (APDUs to the Ledger-compatible interface, docs/eth.md) --------------


def ledger_reports(data):
    """An APDU (or a reply) in Ledger's HID framing."""
    body, out, seq = struct.pack(">H", len(data)) + data, b"", 0
    while body or not out:
        r = b"\x01\x01\x05" + struct.pack(">H", seq) + body[:59]
        out += r + bytes(64 - len(r))
        body, seq = body[59:], seq + 1
    return out


class FakeLedgerPort(FakeFidoPort):
    """A pty standing in for /dev/dabao-ledger: answers each APDU with a report on another
    channel, then the APDU reversed followed by 0x9000."""

    DESCRIPTOR = bytes([0x06, 0xA0, 0xFF, 0x09, 0x01, 0xA1, 0x01])

    def __init__(self, board):
        super().__init__(board, iface="1-1:1.0")

    def run(self):
        raw, apdu, need = b"", b"", None
        while True:
            try:
                raw += os.read(self.master, 4096)
            except OSError:
                return
            while len(raw) >= 65:
                rep, raw = raw[1:65], raw[65:]
                if struct.unpack(">H", rep[3:5])[0] == 0:
                    need, apdu = struct.unpack(">H", rep[5:7])[0], rep[7:]
                else:
                    apdu += rep[5:]
                if need is not None and len(apdu) >= need:
                    apdu = apdu[:need]
                    self.received.append(apdu)
                    os.write(self.master, b"\x02\x02\x05" + bytes(61))
                    os.write(self.master, ledger_reports(apdu[::-1] + b"\x90\x00"))
                    need = None


def ledger_env(env, mode):
    e = env(mode=mode)
    lp = FakeLedgerPort(e.board)
    text = e.cfg.read_text().replace("[gate]\n", f"[gate]\nledger_device = {lp.link}\nfido_timeout = 3\n")
    e.cfg.write_text(text)
    return e, lp


def test_ledger_round_trip(env):
    e, lp = ledger_env(env, "xous")
    apdu = bytes([0xE0, 0x04, 0x00, 0x00, 150]) + bytes(range(150))
    rc, last, text = gate(e, "ledger", ledger_reports(apdu))
    assert rc == 0 and "reports=3" in last, text
    reply = bytes.fromhex([l for l in text.split("\n") if l.startswith("LEDGER ")][0][7:])
    assert reply == ledger_reports(apdu[::-1] + b"\x90\x00")
    assert lp.received == [apdu]


def test_ledger_rejects_bad_input(env):
    e, lp = ledger_env(env, "xous")
    good = ledger_reports(bytes(100))
    wrong_seq = good[:64] + good[64:67] + b"\x00\x05" + good[69:]
    wrong_tag = b"\x01\x01\x06" + good[3:]
    for bad in (good[:-1], good[:64], good + good[64:], wrong_seq, wrong_tag, b"", ledger_reports(b"")):
        rc, last, _ = gate(e, "ledger", bad)
        assert rc == 1 and ("BAD_LEDGER" in last or "EMPTY" in last), (bad[:8], last)
    rc, last, _ = gate(e, "ledger", ledger_reports(bytes(600)))
    assert rc == 1 and "TOO_LARGE" in last
    assert lp.received == []


def test_ledger_needs_xous(env):
    e, lp = ledger_env(env, "bootloader")
    rc, last, _ = gate(e, "ledger", ledger_reports(b"\xe0\x06\x00\x00\x00"))
    assert rc == 1 and "DENIED" in last and lp.received == []


def test_ledger_refuses_another_interface(env):
    # pointed at the FIDO interface: refused
    e, lp = ledger_env(env, "xous")
    name = os.path.basename(os.ttyname(lp.slave))
    desc = os.path.join(os.path.realpath(os.path.join(e.board.sysfs, "class", "tty", name, "device")), "report_descriptor")
    with open(desc, "wb") as fh:
        fh.write(bytes([0x06, 0xD0, 0xF1, 0x09, 0x01]))
    rc, last, _ = gate(e, "ledger", ledger_reports(b"\xe0\x06\x00\x00\x00"))
    assert rc == 1 and "NO_DEVICE" in last and lp.received == []


# -- the USB interfaces apps declare: usb, hid, apdu --------------------------


class FakeAppHidPort(FakeFramesPort):
    """A pty standing in for an app's HID interface (hidraw), with its interface name in sysfs:
    the vendor HID echoes each 64-byte output report, the keyboard answers an LED report with an
    empty 8-byte report."""

    def __init__(self, board, kind, iface="1-1:1.1", name=None, descriptor=None):
        self.kind = kind
        super().__init__(board, iface=iface)
        tty = os.path.basename(os.ttyname(self.slave))
        hiddir = os.path.realpath(os.path.join(board.sysfs, "class", "tty", tty, "device"))
        default = (bytes([0x05, 0x01, 0x09, 0x06, 0xA1, 0x01]) if kind == "keyboard"
                   else bytes([0x06, 0x00, 0xFF, 0x09, 0x01, 0xA1, 0x01]))
        with open(os.path.join(hiddir, "report_descriptor"), "wb") as fh:
            fh.write(descriptor or default)
        ifdir = os.path.dirname(hiddir)
        for f, v in (("bInterfaceNumber", iface[-1].zfill(2)), ("bInterfaceClass", "03"),
                     ("interface", name or {"keyboard": "Keyboard", "vendor": "Vendor HID"}[kind])):
            with open(os.path.join(ifdir, f), "w") as fh:
                fh.write(v + "\n")
        os.unlink(self.link)
        self.link = os.path.join(board.root, f"dabao-{kind}")
        os.symlink(os.ttyname(self.slave), self.link)

    def run(self):
        raw = b""
        size = 2 if self.kind == "keyboard" else 65
        while True:
            try:
                raw += os.read(self.master, 4096)
            except OSError:
                return
            while len(raw) >= size:
                rep, raw = raw[:size], raw[size:]
                self.received.append(rep[1:])
                os.write(self.master, bytes(8) if self.kind == "keyboard" else rep[1:])


def app_hid_env(env, kind, mode="xous", **kw):
    e = env(mode=mode)
    p = FakeAppHidPort(e.board, kind, **kw)
    text = e.cfg.read_text().replace("[gate]\n", f"[gate]\n{kind}_device = {p.link}\nframe_timeout = 2\n")
    e.cfg.write_text(text)
    return e, p


def test_usb_lists_interfaces(env):
    e, p = app_hid_env(env, "vendor")
    usbdev = e.board.usbdev
    with open(os.path.join(usbdev, "1-1:1.0", "bInterfaceNumber"), "w") as fh:
        fh.write("00\n")
    for f, v in (("manufacturer", "Baochip"), ("product", "Dabao")):
        with open(os.path.join(usbdev, f), "w") as fh:
            fh.write(v + "\n")
    rc, last, text = gate(e, "usb")
    assert rc == 0 and last == "OK usb interfaces=2", text
    lines = text.strip().split("\n")
    assert lines[0] == "DEV 1d50:6197 Baochip Dabao"
    assert lines[1].startswith("IF 00 ")
    assert lines[2] == "IF 01 03 0600ff0901a101 Vendor HID"
    assert gate(e, "usb now")[1].startswith("ERR USAGE")


def test_hid_vendor_echo(env):
    e, p = app_hid_env(env, "vendor")
    rc, last, text = gate(e, "hid vendor 0102ff")
    assert rc == 0 and last == "OK hid bytes=64", text
    assert "HID " + (b"\x01\x02\xff" + bytes(61)).hex() in text
    assert p.received == [b"\x01\x02\xff" + bytes(61)]


def test_hid_keyboard_takes_only_an_led_report(env):
    e, p = app_hid_env(env, "keyboard")
    rc, last, text = gate(e, "hid keyboard 02")
    assert rc == 0 and "HID " + bytes(8).hex() in text, text
    assert p.received == [b"\x02"]
    for cmd in ("hid keyboard 0000", "hid keyboard zz", "hid mouse 00", "hid keyboard"):
        rc, last, _ = gate(e, cmd)
        assert rc == 1 and ("BAD_INPUT" in last or "USAGE" in last), cmd
    assert p.received == [b"\x02"]


def test_hid_refuses_an_interface_named_otherwise(env):
    e, p = app_hid_env(env, "keyboard", name="Mouse")
    assert "NO_DEVICE" in gate(e, "hid keyboard 00")[1] and p.received == []


def test_hid_vendor_refuses_the_router(env):
    # a vendor usage page, but the router's interface
    e, p = app_hid_env(env, "vendor", name="Tiffin frames", descriptor=bytes([0x06, 0x42, 0xFF, 0x09, 0x01]))
    assert "NO_DEVICE" in gate(e, "hid vendor 00")[1] and p.received == []


def test_hid_needs_xous(env):
    e, p = app_hid_env(env, "vendor", mode="bootloader")
    rc, last, _ = gate(e, "hid vendor 00")
    assert rc == 1 and "DENIED" in last and p.received == []


def test_apdu_checks_input(env):
    e = env(mode="xous")
    for cmd in ("apdu", "apdu 00a4", "apdu zz00a40400", "apdu " + " ".join(["00a40400"] * 9)):
        rc, last, _ = gate(e, cmd)
        assert rc == 1 and ("USAGE" in last or "BAD_INPUT" in last), cmd
    # without pyscard (python -I: system packages only) it says what to install
    rc, last, _ = gate(e, "apdu 00a4040005a000000308")
    try:
        import smartcard  # noqa: F401
    except ImportError:
        assert rc == 1 and "NOT_CONFIGURED" in last and "pyscard" in last
