# SPDX-License-Identifier: Apache-2.0
"""The tiffin core: every operation on the Dabao and on this computer, for the CLI and the TUI.

Nothing here prints or reads input: questions, progress and touch prompts go through a `UI`
(`ui.py`), results come back as values, and failures are `TiffinError`s with a hint.

Words: what people see says what happens ("Hold the touch pad"), not how ("owner signature").
"""
import dataclasses
import hashlib
import json
import os
import re
import shutil
import socket
import sys
import time
import urllib.parse
from pathlib import Path

import tiffinlib

from . import __version__, appcli, boot1, passkeys, sources
from .errors import Cancelled, TiffinError
from .package import ADAPTERS, Package, PackageError, host_tool_line, open_host_part
from .state import Home, public_key
from .ui import UI

STORE_PLACES = 3
MAX_COMPUTERS = 4
UDEV_RULE = ('# Dabao boards running Tiffin: the logged-in user may use them (tiffin CLI and app host tools)\n'
             'SUBSYSTEM=="hidraw", ATTRS{idVendor}=="1d50", ATTRS{idProduct}=="6197", TAG+="uaccess"\n'
             '# with a smart card reader: ids the CCID driver lists, told apart by the product name\n'
             'SUBSYSTEM=="hidraw", ATTRS{idVendor}=="1209", ATTRS{idProduct}=="2702", ATTRS{product}=="Dabao", TAG+="uaccess"\n'
             '# wallet mode (docs/eth.md): Ledger\'s ids; wallets reach it as a Ledger\n'
             'SUBSYSTEM=="hidraw", ATTRS{idVendor}=="2c97", ATTRS{idProduct}=="5011", ATTRS{product}=="Tiffin Dabao*", TAG+="uaccess"\n'
             '# its bootloader (boot1), for installing firmware: the serial port, kept away from ModemManager\n'
             'SUBSYSTEM=="tty", ATTRS{idVendor}=="1d50", ATTRS{idProduct}=="6196", TAG+="uaccess", '
             'ENV{ID_MM_DEVICE_IGNORE}="1"\n')
# where the firmware list is (the web app serves it; TIFFIN_FIRMWARE_INDEX or a path overrides)
FIRMWARE_INDEX = "https://tiffin.akuti.xyz/firmware/index.json"
# names an app's commands can't take: tiffin's own commands (cli.py keeps this in step)
RESERVED = {"list", "lock", "search", "info", "install", "update", "remove", "stop", "start", "sync", "setup", "reset", "backup",
            "restore", "doctor", "pair", "computers", "index", "run", "tui", "dev", "help", "version", "passkeys",
            "ssh-agent", "usage", "firmware", "nostr", "ethpq", "leanpq"}
# how the device's keys were made (`tiffinlib.ORIGINS`), for people
KEYS_TEXT = {0: "Not set up", 2: "Recovery phrase", 3: "Recovery phrase"}
PLACE_TEXT = {"kept": "Installed", "ram": "Until restart", "firmware": "Built in"}
WHY_TEXT = {"exited": "Stopped", "crashed": "Crashed", "out-of-ram": "Out of memory", "ended": "Stopped"}
# why a kept app didn't start at boot (firmware 2026.12.03.3 on): the manager's status
NOT_STARTED_TEXT = {3: "Damaged, didn't start", 4: "Refused at start", 5: "Not enough memory to start"}


def semver(app_version):
    """2001000 as 2.1.0 (the app_version `cargo tiffin` derives from a version)."""
    if not isinstance(app_version, int) or app_version < 1000:
        return str(app_version)  # a firmware app's plain number
    return f"{app_version // 1_000_000}.{app_version // 1000 % 1000}.{app_version % 1000}"


def ram_text(a):
    """`held (most) / limit` in KiB, for an app's `ram`, `ram_peak`, `ram_limit`."""
    if a.get("ram") is None:
        return "-"
    used = f"{a['ram'] // 1024}" + (f" ({a['ram_peak'] // 1024})" if a.get("ram_peak") else "")
    return f"{used} / {a['ram_limit'] // 1024}" if a.get("ram_limit") else f"{used} / -"


def fallback_title(app_id):
    """A name for an app that doesn't give one: `io.github.x.tiffin.dabao-console` -> Dabao console."""
    last = (app_id or "?").rsplit(".", 1)[-1].replace("-", " ")
    return last[:1].upper() + last[1:]


def _cap(e):
    s = str(e)
    return s[:1].upper() + s[1:]


# the first firmware that checks a recovery phrase (`tiffin setup verify`)
VERIFY_FIRMWARE = "2026.12.10.1"
# the first firmware with a diagnostics log (`tiffin doctor --log`)
LOG_FIRMWARE = "2026.12.12.3"


USB_FIRMWARE = "2026.12.13.2"
RECONNECT = "Unplug your Dabao and plug it back in to apply USB changes."
BENCH_TEXT = "This Dabao runs bench firmware. Don't use it for real keys."
# why an app's USB device is off (the firmware's `usboff`)
USB_OFF_TEXT = {"no-room": "no room left", "conflict": "another app has the same one"}


def firmware_order(version):
    """A firmware version (`2026.12.03`, a later build that day `2026.12.03.2`) as numbers to compare."""
    return tuple(int(x) for x in re.findall(r"\d+", str(version)))


@dataclasses.dataclass
class Snapshot:
    """What the Dabao runs and keeps, as this computer sees it."""
    apps: list            # running: tiffinlib.device_apps entries + title, about, place, status, host
    stopped: list         # apps that ended by themselves
    stored_idle: list     # installed but not running
    stored_count: int
    ram_room: object      # RAM a new app could be given now (bytes), None if the device doesn't say
    computers: list       # paired computers' keys (hex)
    computer_names: dict  # their names, by key ('' if unnamed)
    this_computer: str    # this computer's key (hex), '' if it has none
    paired: bool          # this computer is one of them
    origin: int
    keys_text: str
    transport: str
    firmware: object = None   # (version, build) of Tiffin's firmware, None if it doesn't say
    boot_wait: object = None  # whether boot1 waits at every start, None if the firmware doesn't say
    usb: object = None        # the apps' USB devices now, and whether to reconnect (tiffinlib.device_apps)
    bench: bool = False       # a bench build: its serial console can fake touches (docs: Build the firmware)

    def usb_devices(self):
        """What the Dabao shows the computer: ([dict what: a USB_TITLE key or "tiffin", title, apps: the
        titles of the apps behind it], [dict app, why: an app's device the Dabao left off]). Empty when
        the firmware doesn't say. Smart card applets share one reader, so one row."""
        if not self.usb:
            return [], []
        names = {x["identity"]: x["title"] for x in self.stored_idle + self.stopped + self.apps}
        rows = [{"what": "tiffin", "title": "Tiffin", "apps": []}]
        for i in sorted(self.usb["interfaces"], key=lambda i: i["interface"]):
            app = names.get(i["identity"], "Unknown app")
            row = next((r for r in rows if r["what"] == i["what"] == "smart-card"), None)
            if row is None:
                rows.append({"what": i["what"], "title": tiffinlib.USB_TITLE.get(i["what"], i["what"]), "apps": [app]})
            elif app not in row["apps"]:
                row["apps"].append(app)
        off = [{"app": names.get(o["identity"], "Unknown app"), "why": USB_OFF_TEXT.get(o["why"], o["why"])}
               for o in self.usb["off"]]
        return rows, off

    def to_json(self):
        return dataclasses.asdict(self)


@dataclasses.dataclass
class Check:
    """One line of `tiffin doctor`."""
    name: str
    ok: bool
    detail: str
    fix: str = ""


class Tiffin:
    def __init__(self, home=None, ui=None, transport=None):
        self.home = home if isinstance(home, Home) else Home(home)
        self.ui = ui or UI()
        self._spec = transport
        self._t = None
        self._sk = None  # the security key session (passkeys)
        self.fido_device = None  # tests: a function returning a fido2 CtapDevice

    # --- the device ---

    @property
    def t(self):
        if self._t is None:
            try:
                t = tiffinlib.Transport(self._spec)
                t.resolve()
            except tiffinlib.NoDevice:
                raise TiffinError("No Dabao found", "plug it in and let it start (tiffin doctor helps)")
            except RuntimeError as e:
                raise TiffinError(str(e))
            self._t = t
        return self._t

    def call(self, fn, *a, **kw):
        """A device call; protocol errors become TiffinErrors."""
        try:
            return fn(self.t, *a, **kw)
        except TiffinError:
            raise
        except tiffinlib.NoDevice:
            self._t = None
            raise TiffinError("No Dabao found", "plug it in and let it start")
        except OSError as e:
            self._t = None
            raise TiffinError(_cap(e))
        except RuntimeError as e:
            raise TiffinError(_cap(e))

    # --- firmware (docs/firmware.md) ---

    def firmware_releases(self, source=None, timeout=30):
        """(releases, base) from a firmware list (index.json: a path or an https URL); `base`
        resolves each release's file. `timeout`: seconds for each network step."""
        source = source or os.environ.get("TIFFIN_FIRMWARE_INDEX") or FIRMWARE_INDEX
        try:
            raw = Path(source).read_bytes() if os.path.exists(source) else sources.fetch(source, timeout=timeout)
            idx = json.loads(raw)
        except (OSError, ValueError, sources.SourceError) as e:
            raise TiffinError(f"No firmware list: {e}")
        if not isinstance(idx, dict) or idx.get("format") != 1 or not isinstance(idx.get("releases"), list):
            raise TiffinError("Not a Tiffin firmware list")
        ok = [r for r in idx["releases"] if isinstance(r, dict) and re.fullmatch(r"\d{4}\.\d{2}\.\d{2}(\.\d+)?", str(r.get("version")))
              and r.get("build") == "default" and isinstance(r.get("file"), str) and ".." not in r["file"]
              and isinstance(r.get("size"), int) and re.fullmatch(r"[0-9a-f]{64}", str(r.get("sha256")))]
        return sorted(ok, key=lambda r: firmware_order(r["version"]), reverse=True), source

    def firmware_file(self, release, base):
        """The release's UF2 file, checked against its size and SHA-256."""
        if os.path.exists(base):
            data = (Path(base).parent / release["file"]).read_bytes()
        else:
            data = sources.fetch(urllib.parse.urljoin(base, release["file"]), limit=release["size"])
        if len(data) != release["size"] or hashlib.sha256(data).hexdigest() != release["sha256"]:
            raise TiffinError("The firmware download doesn't match its release: not installing it")
        return data

    def update_firmware(self, source=None, wait=False, force=False):
        """Installs the newest compatible firmware from a list, or a .uf2
        file (`source`); asks first. Returns what it installed, or None if it was up to date."""
        notice = ""
        if source and source.endswith(".uf2"):
            data, what = Path(source).expanduser().read_bytes(), os.path.basename(source)
        else:
            releases, base = self.firmware_releases(source)
            try:
                s = self.snapshot()
            except TiffinError:
                s = None  # in its bootloader, or no Tiffin yet
            running = s.firmware if s else None
            if not releases:
                raise TiffinError("No firmware in the list")
            rel = releases[0]
            if running and firmware_order(rel["version"]) <= firmware_order(running[0]) and not force:
                self.ui.info(f"Tiffin {running[0]} is the newest")
                return None
            data, what = self.firmware_file(rel, base), f"Tiffin {rel['version']}"
            if firmware_order(rel["version"]) >= firmware_order(USB_FIRMWARE):
                notice = " With Ethereum installed, your computer will see the Dabao as a Ledger."
        if not self.ui.confirm(f"Install {what}? Apps, their data, keys and paired computers stay.{notice}"):
            raise Cancelled()
        self.install_firmware(data, wait=wait, progress=lambda d, t: self.ui.progress(d, t, "firmware"))
        return what

    def boot_from_bootloader(self):
        """Tells a Dabao waiting in its bootloader to start its firmware (as PROG does)."""
        port = boot1.find_port()
        if port is None:
            raise TiffinError("No Dabao is waiting in its bootloader")
        try:
            boot1.Boot1(boot1.SerialPort(port)).boot()
        except (boot1.Boot1Error, OSError) as e:
            raise TiffinError(_cap(e), "tiffin doctor --udev-rule shows the rule this user needs for its port")

    def set_boot_wait(self, on):
        """Whether the Dabao waits in its bootloader at every start (a 2-second hold). Off: it
        starts Tiffin straight away."""
        key = self.paired_key()
        self.ui.touch("wait in the bootloader at every start" if on else "start Tiffin straight away", hold=True)
        return self.call(tiffinlib.boot, tiffinlib.BOOT_WAIT if on else tiffinlib.BOOT_NO_WAIT, key.sign)

    def install_firmware(self, data, wait=False, progress=None):
        """Installs firmware (UF2 bytes) through the bootloader: a running Tiffin restarts into it
        first (a 2-second hold); else the Dabao must be in its bootloader (PROG held while plugging
        in). `wait`: boot1 keeps waiting at every start; else Tiffin starts straight away."""
        blocks = boot1.uf2_blocks(data)
        spec = self._spec or os.environ.get("TIFFIN_TRANSPORT") or ""
        if spec.startswith("board:"):
            return self._flash_through_bridge(spec[6:], data)
        port = boot1.find_port()
        if port is None:
            try:
                running = self.t.resolve()
            except TiffinError:
                running = None
            if running is None:
                raise TiffinError("No Dabao in its bootloader", "unplug it, hold PROG, plug it in, then try again")
            key = self.paired_key()
            self.ui.touch("restart into the bootloader to install firmware", hold=True)
            self.call(tiffinlib.boot, tiffinlib.BOOT_RESTART, key.sign)
            self._t = None
            port = boot1.wait_for_port(20)
            if port is None:
                raise TiffinError("The Dabao didn't come back in its bootloader", "unplug it, hold PROG, plug it in, then try again")
        try:
            b = boot1.Boot1(boot1.SerialPort(port))
            b.start()
            if not self.developer_mode_ok(b):
                b.port.close()
                raise Cancelled()
            if progress:
                progress(0, len(blocks))
            b.flash(blocks, progress)
            b.boot_wait(wait)
            b.boot()
        except (boot1.Boot1Error, OSError) as e:
            raise TiffinError(_cap(e), "the Dabao stays in its bootloader: try again")

    def developer_mode_ok(self, b):
        """Whether firmware may go on the Dabao waiting in boot1 `b`: it is in developer mode
        already, or the user types `developer` to switch it (--yes never answers that). An answer
        boot1 doesn't give counts as not in developer mode."""
        audit = b.audit()
        if audit and audit["developer_mode"]:
            return True
        if audit is None:
            self.ui.warn("The Dabao's bootloader didn't say whether it is in developer mode.")
        self.ui.warn("This can't be undone. Installing Tiffin switches the Dabao to developer mode: it erases its "
                     "factory secrets for good, and then runs any firmware signed with the public developer key.")
        return self.ui.type_to_confirm("Type developer to switch to developer mode", "developer", always_ask=True)

    def _flash_through_bridge(self, tool, data):
        """The development bridge flashes itself (its `flash` verb; the board keeps waiting in boot1)."""
        import subprocess
        import tempfile
        with tempfile.NamedTemporaryFile(suffix=".uf2") as fh:
            fh.write(data)
            fh.flush()
            r = subprocess.run([tool, "flash", fh.name], capture_output=True)
        if r.returncode:
            raise TiffinError("The bridge couldn't flash the board", (r.stderr or r.stdout).decode(errors="replace").strip()[-300:])

    def lock(self):
        """Closes every touch window (docs/touch.md); how many were open."""
        return self.call(tiffinlib.lock)

    def snapshot(self):
        stopped, info = [], {}
        apps = self.call(tiffinlib.device_apps, stopped, info)
        stored = self.call(tiffinlib.stored_apps)
        named = [(k.hex(), n) for k, n in self.call(tiffinlib.named_owners)]
        owners = [k for k, _ in named]
        origin = self.call(tiffinlib.setup_status)
        self.learn_from_device(stored)
        kept = {s["identity"][:8].hex() for s in stored}
        inst = self.home.installed()
        for a in apps:
            rec = inst.get(a["app_id"] or "", {})
            host = self._host_for(rec, a["identity"], a["version"])
            a["title"] = host.get("title") or fallback_title(a["app_id"])
            a["about"] = host.get("about", "")
            a["place"] = "firmware" if not a["runtime"] else ("kept" if a["identity"] in kept else "ram")
            a["status"] = PLACE_TEXT[a["place"]]
            a["shown_version"] = rec.get("version") if rec.get("app_version") == a["version"] else semver(a["version"])
            a["host"] = self._host_state(a, host)
            a["has_screen"] = bool(host.get("screen"))
            a["has_commands"] = bool(host.get("cli"))
            a["use"] = ADAPTERS[host["adapter"]]["use"] if host.get("adapter") in ADAPTERS else ""
        running = {a["identity"] for a in apps}
        for s in stopped:
            rec = inst.get(s["app_id"], {})
            s["title"] = (rec.get("host") or {}).get("title") or fallback_title(s["app_id"])
            s["shown_version"] = rec.get("version") if rec.get("app_version") == s["version"] else semver(s["version"])
            s["kept"] = s["identity"] in kept
            why = (NOT_STARTED_TEXT.get(s["code"], "Didn't start") if s["why"] == "not-started"
                   else WHY_TEXT.get(s["why"], "Stopped"))
            s["status"] = (f"{why}, restarting in {s['restart_in']} s" if s["restart_in"] is not None
                           else why + (" (failed too often)" if s["why"] in ("crashed", "out-of-ram") and s["kept"] else ""))
        shown = running | {s["identity"] for s in stopped}
        idle = []
        for s in stored:
            ident = s["identity"][:8].hex()
            if ident in shown:
                continue
            rec = inst.get(s["app_id"], {})
            idle.append({"app_id": s["app_id"], "version": s["version"], "shown_version": semver(s["version"]),
                         "dev_key": s["dev_key"], "identity": ident, "status": "Not running",
                         "title": (rec.get("host") or {}).get("title") or fallback_title(s["app_id"])})
        mine = self.my_key()
        return Snapshot(apps=apps, stopped=[s for s in stopped if s["identity"] not in running], stored_idle=idle,
                        stored_count=len(stored), ram_room=info.get("room"), computers=owners,
                        computer_names=dict(named), this_computer=mine, paired=mine in owners,
                        origin=origin, keys_text=KEYS_TEXT.get(origin, str(origin)), transport=self.t.resolve(),
                        firmware=info.get("firmware"), usb=info.get("usb"), boot_wait=info.get("bootwait"),
                        bench=info.get("bench", False))

    @staticmethod
    def _host_for(rec, identity_prefix, version):
        host = rec.get("host") or {}
        ok = host.get("identity", "")[:16] == identity_prefix and host.get("app_version") == version
        return host if ok else {}

    def _host_state(self, a, host):
        """How this computer uses a running app: 'tiffin NAME', an adapter, 'not set up', or ''."""
        if not a["runtime"]:
            return ""
        if not host:
            return "not set up"
        if host.get("cli"):
            name = host["cli"]["name"]
            return f"tiffin {name}" if self.app_by_command(name)[0] == a["app_id"] else f"tiffin run {a['app_id']}"
        if host.get("adapter") in ADAPTERS:
            need = [n for n in ADAPTERS[host["adapter"]]["needs"] if not shutil.which(n)]
            return host["adapter"] + (f" (missing {', '.join(need)})" if need else "")
        return "-"

    def learn_from_device(self, stored=None):
        """Sets this computer up for the apps installed on the Dabao from the details it keeps with
        each (checked against the app's developer). Returns the app ids set up now."""
        stored = self.call(tiffinlib.stored_apps) if stored is None else stored
        inst = self.home.installed()
        learned = []
        for s in stored:
            rec = inst.get(s["app_id"]) or {}
            if not s["host_bytes"] or self._host_for(rec, s["identity"][:8].hex(), s["version"]):
                continue
            known = self.home.trusted(s["app_id"])
            if known and known != s["dev_pubkey"].hex():
                continue  # another developer than this computer knows: leave it to `tiffin install`
            try:
                blob = self.call(tiffinlib.stored_host_part, s)
                host = open_host_part(blob, s["dev_pubkey"], s["identity"], s["version"])
            except (TiffinError, PackageError):
                continue
            self.home.trust(s["app_id"], s["dev_pubkey"].hex())
            self.home.record(s["app_id"], {
                "source": rec.get("source"),
                "version": rec.get("version") if rec.get("app_version") == s["version"] else semver(s["version"]),
                "app_version": s["version"], "developer": s["dev_pubkey"].hex(), "place": "kept",
                "host": dict(host, identity=s["identity"].hex(), app_version=s["version"])})
            learned.append(s["app_id"])
        return learned

    # --- packages ---

    def load_package(self, path):
        try:
            return Package(path)
        except PackageError as e:
            raise TiffinError(f"{os.path.basename(path)}: {e}")

    def checked(self, path):
        p = self.load_package(path)
        try:
            return p, p.check()
        except PackageError as e:
            raise TiffinError(f"{os.path.basename(path)}: {e}", "don't install it")

    def info(self, spec):
        """(resolved source, package, warnings) of a source, checked."""
        r = self.home.resolve(os.path.expanduser(spec))
        p, warnings = self.checked(r.path)
        return r, p, warnings

    def search(self, words):
        """(matches [(index url, entry)], index problems [(url, error, have a copy)])."""
        idx = self.home.indexes()
        problems = [(url, err, bool(i)) for url, i, err in idx if err]
        return sources.search(idx, words), problems

    # --- trust and the computer side ---

    def trust_check(self, p, pin, force):
        """Developer pinning: the index's word, then the developer seen at this app's first install."""
        dev = p.developer.hex()
        if pin and pin != dev:
            self.ui.warn(f"The index says {p.title} is by developer {pin[:16]}, but this package is signed by "
                         f"{dev[:16]}. Someone may be impersonating it.")
            if not force:
                raise TiffinError("Not installed: the developer doesn't match the index",
                                  "--force only if you know why the developer changed")
        known = self.home.trusted(p.app_id)
        if known and known != dev:
            self.ui.warn(f"{p.title} came from developer {known[:16]} before; this package is from {dev[:16]}. "
                         "It would be a different app, without the old one's data, and could pretend to be it.")
            if not force:
                raise TiffinError("Not installed: another developer than before", "--force to trust the new one")

    def remember(self, p, source, place, website=None):
        self.home.trust(p.app_id, p.developer.hex())
        cli = p.cli
        if cli is not None and (cli["name"] in RESERVED or any(
                (rec.get("host") or {}).get("cli") and rec["host"]["cli"]["name"] == cli["name"] and a != p.app_id
                for a, rec in self.home.installed().items())):
            self.ui.warn(f"Its commands are called {cli['name']!r}, like another command; use `tiffin run {p.app_id}`")
        self.home.record(p.app_id, {"source": source, "version": p.version, "app_version": p.app_version,
                                    "developer": p.developer.hex(), "place": place,
                                    "website": website or p.website,
                                    "host": dict(p.host, identity=p.identity.hex(), app_version=p.app_version)})

    def host_notes(self, p):
        """Lines saying how to use an app from this computer."""
        if p.adapter in ADAPTERS:
            a = ADAPTERS[p.adapter]
            missing = [n for n in a["needs"] if not shutil.which(n)]
            return [a["use"] + (f" (not found here: {', '.join(missing)})" if missing else "")]
        if p.cli:
            return [f"Open it in `tiffin tui`, or: tiffin {p.cli['name']} help"]
        if p.host_tool:
            return ["Needs " + host_tool_line(p.host_tool)]
        return []

    # --- computers (pairing) ---

    def my_key(self):
        k = self.home.owner_key(required=False) if os.path.exists(self.home.owner_key_path) else None
        return public_key(k).hex() if k else ""

    def computers(self):
        """[(key hex, is this computer, name)] of the paired computers ('' if unnamed)."""
        mine = self.my_key()
        return [(k.hex(), k.hex() == mine, n) for k, n in self.call(tiffinlib.named_owners)]

    @staticmethod
    def default_name():
        """What this computer is called when it pairs: its host name."""
        return socket.gethostname().split(".")[0] or "Computer"

    def bench_warning(self):
        """Warns if the Dabao runs a bench build: its serial console can approve anything."""
        info = {}
        self.call(tiffinlib.device_apps, None, info)
        if info.get("bench"):
            self.ui.warn(BENCH_TEXT)

    def pair(self, name=None):
        """Pairs this computer under `name` (default: its host name) with a hold on the Dabao.
        Returns its key (hex)."""
        self.bench_warning()
        k = self.home.owner_key(required=False) or self.home.create_owner_key()
        pub = public_key(k)
        owners = self.call(tiffinlib.owners)
        if pub in owners:
            return pub.hex()
        if len(owners) >= MAX_COMPUTERS:
            raise TiffinError(f"The Dabao is paired with {MAX_COMPUTERS} computers already", "unpair one first")
        self.ui.touch("pair this computer", hold=True)
        self.call(tiffinlib.pair, pub, name if name is not None else self.default_name())
        return pub.hex()

    def _computer(self, which, owners):
        """The paired computer `which` names: 'this', the start of its key, or its name."""
        if which == "this":
            mine = self.my_key()
            hit = [k for k, _ in owners if k.hex() == mine]
        else:
            hit = [k for k, n in owners if n and n.casefold() == which.casefold()] or \
                  [k for k, _ in owners if k.hex().startswith(which.lower())]
        if not hit:
            raise TiffinError("No such paired computer", "tiffin computers")
        if len(hit) > 1:
            raise TiffinError(f"{which} could be more than one computer", "give more of its key")
        return hit[0]

    def unpair(self, which):
        """Unpairs the computer `which` names ('this', the start of its key, or its name)."""
        key = self.paired_key()
        owners = self.call(tiffinlib.named_owners)
        target = self._computer(which, owners)
        name = "this computer" if target == public_key(key) else (dict(owners)[target] or target.hex()[:16])
        if not self.ui.confirm(f"Unpair {name}?", danger=True):
            raise Cancelled()
        self.call(tiffinlib.unpair, target, key.sign)

    def rename(self, which, name):
        """Names the paired computer `which` names."""
        key = self.paired_key()
        target = self._computer(which, self.call(tiffinlib.named_owners))
        if not tiffinlib.name_bytes(name).strip(b"\0"):
            raise TiffinError("Give it a name")
        self.call(tiffinlib.rename, target, name, key.sign)

    def paired_key(self, pair_if_needed=False):
        """This computer's key, paired with the Dabao. Pairs it first if asked (a hold)."""
        k = self.home.owner_key(required=False)
        owners = self.call(tiffinlib.owners)
        if k is not None and public_key(k) in owners:
            return k
        if not pair_if_needed:
            raise TiffinError("This computer isn't paired with the Dabao", "tiffin pair")
        self.ui.info("This computer isn't paired with the Dabao yet. Pairing lets it install and remove apps.")
        if not self.ui.confirm("Pair this computer?"):
            raise Cancelled()
        self.pair()
        return self.home.owner_key()

    # --- apps ---

    def install(self, spec, keep=True, force=False, expect_newer_than=None, ask=True):
        """Installs an app on the Dabao and sets this computer up for it. Returns a dict (app_id,
        title, version, pid, seconds, place, notes), or None if it was not newer. `ask`: False when
        the user already said yes (the TUI's preview)."""
        r = self.home.resolve(os.path.expanduser(spec))
        p, _ = self.checked(r.path)
        if expect_newer_than is not None and p.app_version <= expect_newer_than:
            self.ui.info(f"{p.title} {p.version} is up to date")
            return None
        self.trust_check(p, r.pin, force)
        info = {}
        apps = self.call(tiffinlib.device_apps, None, info)
        if not keep and p.usb:
            self.ui.warn("Temporary apps get no USB devices of their own. Install the app to use them.")
        same = [a for a in apps if a["app_id"] == p.app_id and a["identity"] == p.identity[:8].hex()]
        other = [a for a in apps if a["app_id"] == p.app_id and a["identity"] != p.identity[:8].hex()]
        if any(not a["runtime"] for a in same):
            raise TiffinError(f"{p.title} is built into the Dabao's firmware")
        if other:
            self.ui.warn(f"Another developer's {p.title} is on the Dabao; remove one of them")
        stored = [s for s in self.call(tiffinlib.stored_apps) if s["identity"] == p.identity]
        newest = max([a["version"] for a in same] + [s["version"] for s in stored], default=0)
        # every version of an app has the same keys: an old version with a known bug could leak them
        if p.app_version < newest:
            raise TiffinError(f"A newer {p.title} ({semver(newest)}) is installed; not going back to {p.version}")
        what = "Update" if same or stored else "Install"
        self.ui.info(f"{what} {p.title} {p.version}" + ("" if keep else " until the Dabao restarts"))
        vouched = r.pin == p.developer.hex()
        p.describe(out=self.ui.info, index_name=r.pin_name if vouched else None, index_url=r.pin_url if vouched else None,
                   website=r.homepage if vouched else None)
        website = (r.homepage if vouched else None) or p.website
        if r.source:
            self.ui.info(f"  {'From':10} {r.label}")
        if ask and not self.ui.confirm(f"{what} {p.title}?"):
            raise Cancelled()
        key = self.paired_key(pair_if_needed=True) if keep else None
        # a new app, or new rights: the Dabao waits for a hold (it says which, `touch_needed`)
        hold_to = lambda hold: self.ui.touch(f"{what.lower()} {p.title}", hold=hold)  # noqa: E731
        t0 = time.monotonic()
        for a in same:  # the old version stops; the new one starts with the same identity and keys
            self.call(tiffinlib.unload_app, a["pid"])
        self.ui.progress(0, len(p.image), p.title)
        if keep:  # straight into the store, signed by this computer
            self.call(tiffinlib.upload_kept, p.image, p.manifest_bytes, key.sign, p.host_part(), touch=hold_to)
        else:
            self.call(tiffinlib.upload, p.image)
        self.ui.progress(len(p.image), len(p.image), p.title)
        # what `tiffin update` asks again: the spec as given (an index name keeps its developer pin)
        source = None if os.path.exists(os.path.expanduser(spec)) else spec
        if keep:
            self.remember(p, source, "kept", website)  # stored now, even if starting it fails: it starts at boot
        pid, ident = self.call(tiffinlib.start_uploaded, p.manifest_bytes, touch=None if keep else hold_to)
        if ident != p.identity:
            raise TiffinError(f"The Dabao started another app than {p.title}")
        self.remember(p, source, "kept" if keep else "ram", website)
        notes = self.host_notes(p)
        if keep and "usb" in info and self.usb_pending():
            notes.append(RECONNECT)
        return {"app_id": p.app_id, "title": p.title, "version": p.version, "pid": pid,
                "seconds": round(time.monotonic() - t0), "place": "kept" if keep else "ram",
                "notes": notes}

    def usb_pending(self):
        info = {}
        try:
            self.call(tiffinlib.device_apps, None, info)
        except TiffinError:
            return False  # a status refresh must not turn a successful install into a failure
        return info.get("usb", {}).get("reconnect", False)

    def updatable(self):
        """Installed apps with a source to check for updates: {app_id: record}."""
        return {a: rec for a, rec in self.home.installed().items() if rec.get("source")}

    def update(self, app_id, force=False):
        rec = self.home.installed().get(app_id)
        if not rec or not rec.get("source"):
            raise TiffinError("Installed from a file, so there is nowhere to look for updates",
                              "install the new package file")
        return self.install(rec["source"], keep=rec.get("place") != "ram", force=force,
                            expect_newer_than=rec.get("app_version", 0))

    def title_of(self, app_id):
        return self.host_of(app_id).get("title") or fallback_title(app_id)

    def app_data(self):
        """{identity hex: slots} of every app's data on the Dabao; None if its firmware doesn't say."""
        try:
            return self.call(tiffinlib.usage)["app_data"]
        except TiffinError:
            return None

    def remove(self, app_id, keep_data=False):
        """Removes an app, and its data on the Dabao unless `keep_data` (a touch). Returns
        whether data was deleted."""
        stored = [s for s in self.call(tiffinlib.stored_apps) if s["app_id"] == app_id]
        running = [a for a in self.call(tiffinlib.device_apps) if a["app_id"] == app_id]
        title = self.title_of(app_id)
        if not stored and not any(a["runtime"] for a in running):
            if running:
                raise TiffinError(f"{title} is built into the Dabao's firmware")
            raise TiffinError(f"{title} isn't on the Dabao")
        # the whole identity: from the store, or what this computer recorded at install
        rec_ident = ((self.home.installed().get(app_id) or {}).get("host") or {}).get("identity", "")
        idents = {s["identity"].hex() for s in stored} | {rec_ident for a in running
                                                          if a["runtime"] and rec_ident.startswith(a["identity"])}
        data = self.app_data() or {}
        to_wipe = [] if keep_data else [i for i in idents if data.get(i)]
        if to_wipe:
            self.ui.info("Its data on the Dabao is deleted too, after a touch of PB1 (--keep-data leaves it).")
        elif keep_data and any(data.get(i) for i in idents):
            self.ui.info(f"Its data stays on the Dabao: installing {title} again brings it back.")
        if not self.ui.confirm(f"Remove {title} and delete its data?" if to_wipe else f"Remove {title}?", danger=True):
            raise Cancelled()
        key = self.paired_key(pair_if_needed=True) if stored or to_wipe else None
        for s in stored:
            self.call(tiffinlib.forget_app, s["identity"], key.sign,
                      touch=lambda hold: self.ui.touch(f"remove {title}", hold=hold))
        for a in running:
            if a["runtime"]:
                self.call(tiffinlib.unload_app, a["pid"])
        self.home.forget(app_id)
        for i in to_wipe:
            self.wipe_data(i, key)
        if stored and self.usb_pending():
            self.ui.warn(RECONNECT)
        return bool(to_wipe)

    def wipe_data(self, identity_hex, key=None):
        """Deletes the data an app (by identity) keeps on the Dabao: a touch of PB1."""
        key = key or self.paired_key(pair_if_needed=True)
        self.ui.touch("delete the app's data")
        self.call(tiffinlib.wipe_data, bytes.fromhex(identity_hex), key.sign)

    def usage(self):
        """What uses the Dabao's RAM and storage: tiffinlib.usage, with `apps`: [{title, key,
        ram, ram_limit, stored, data}] for every app (running, installed or with data left), `system`:
        RAM the firmware and services hold, `orphans`: [{identity, data}] of data no installed app
        owns, `room`: RAM a new app could be given (as the Dabao counts it), `kept`: RAM kept for
        running apps up to their limits, `reserve`: free RAM the system keeps for itself."""
        u = self.call(tiffinlib.usage)
        s = self.snapshot()
        slot = u["data"][2] if "data" in u else 512
        rows, seen = [], set()
        everything = [dict(a, kind="running") for a in s.apps] + [dict(a, kind="stopped") for a in s.stopped] \
            + [dict(a, kind="idle") for a in s.stored_idle]
        inst = self.home.installed()
        for a in everything:
            ident = a["identity"]
            if ident in seen:
                continue
            seen.add(ident)
            full = next((i for i in u["app_data"] if i.startswith(ident)), None)
            rec_ident = ((inst.get(a.get("app_id") or "") or {}).get("host") or {}).get("identity", "")
            rows.append({"title": a["title"], "app_id": a.get("app_id"), "key": ident,
                         "place": a.get("place", "kept"), "ram": a.get("ram") if a["kind"] == "running" else None,
                         "ram_limit": a.get("ram_limit") if a["kind"] == "running" else None,
                         "stored": u["apps"].get(ident, 0), "data": u["app_data"].get(full, 0) * slot if full else 0,
                         "identity": full or (rec_ident if rec_ident.startswith(ident) else "")})
        known = {r["identity"] for r in rows if r["identity"]}
        orphans = [{"identity": i, "data": n * slot} for i, n in u["app_data"].items()
                   if i not in known and not any(i.startswith(k) for k in seen)]
        total, free = u.get("ram", (0, 0))
        held = sum(r["ram"] or 0 for r in rows)
        kept = sum(max((r["ram_limit"] or 0) - r["ram"], 0) for r in rows if r["ram"])
        room = min(free, s.ram_room if s.ram_room is not None else max(free - kept, 0))
        return dict(u, apps=rows, orphans=orphans, system=max(total - free - held, 0), room=room, kept=kept,
                    reserve=max(free - kept - room, 0))

    def stop(self, which):
        """Stops installed apps matching an app id or PID until the Dabao restarts; returns them."""
        hit = [a for a in self.call(tiffinlib.device_apps)
               if a["runtime"] and (a["app_id"] == which or str(a["pid"]) == str(which))]
        if not hit:
            raise TiffinError(f"No app {which} is running", "tiffin list")
        for a in hit:
            self.call(tiffinlib.unload_app, a["pid"])
        return hit

    def start(self, which):
        """Starts the installed (kept) app with this app id if it isn't running; returns its PID."""
        kept = [s for s in self.call(tiffinlib.stored_apps) if s["app_id"] == which]
        if not kept:
            raise TiffinError(f"{which} isn't installed on the Dabao", "tiffin list")
        if any(a["app_id"] == which for a in self.call(tiffinlib.device_apps)):
            raise TiffinError(f"{self.title_of(which)} is already running")
        return self.call(tiffinlib.start_app, kept[0]["identity"])

    # --- passkeys: the Security key app's PIN and passkeys (passkeys.py, docs/fido.md) ---

    def security_key(self):
        """The session with the security key (the running app with the `fido` permission)."""
        if self._sk is None or self._sk.lost:
            info = {}
            apps = self.call(tiffinlib.device_apps, None, info)
            usb = info.get("usb") or {"interfaces": [], "reconnect": False}
            if not any(i["what"] == "security-key" for i in usb["interfaces"]):
                raise TiffinError(RECONNECT if usb["reconnect"] else "Install a security key app first")
            if not any("security-key" in a["usb"] for a in apps):
                raise TiffinError("The Security key app isn't running on the Dabao", "tiffin list")
            dev = self.fido_device() if self.fido_device else passkeys.open_device(self.t.resolve())
            self._sk = passkeys.SecurityKey(dev)
        return self._sk

    def passkey_status(self):
        """{'pin': bool, 'tries': int or None, 'min_pin': int}."""
        return self.security_key().status()

    def _unlock(self):
        sk = self.security_key()
        if sk.unlocked():
            return sk
        st = sk.status()
        if not st["pin"]:
            raise TiffinError("Set a PIN first: passkeys are shown only to someone who knows it",
                              "tiffin passkeys pin")
        pin = self.ui.ask("PIN of the security key", secret=True)
        if not pin:
            raise Cancelled()
        sk.unlock(pin)
        return sk

    def passkeys(self):
        """([{'site', 'user', 'name', 'id'}], (stored, room left)); asks for the PIN once per session."""
        return self._unlock().passkeys()

    def find_passkey(self, site, user=None):
        found = [p for p in self.passkeys()[0] if p["site"] == site and (user is None or p["user"] == user)]
        if not found:
            raise TiffinError(f"No passkey for {site}" + (f" and {user}" if user else ""), "tiffin passkeys")
        if len(found) > 1:
            raise TiffinError(f"{len(found)} passkeys for {site}: say which user",
                              ", ".join(p["user"] for p in found))
        return found[0]

    def remove_passkey(self, p):
        """Removes the passkey `p` (from `passkeys()`) after asking."""
        if not self.ui.confirm(f"Remove the passkey for {p['user']} at {p['site']}? "
                               "You can't sign in there with it any more.", danger=True):
            raise Cancelled()
        self._unlock().remove(p["id"])

    def set_pin(self):
        """Sets the security key's first PIN, or changes it. Returns 'set' or 'changed'."""
        sk = self.security_key()
        st = sk.status()
        old = None
        if st["pin"]:
            old = self.ui.ask("Current PIN", secret=True)
            if not old:
                raise Cancelled()
            sk.unlock(old)  # checked now, not after the new PIN was typed twice
        new = self.ui.ask(f"New PIN (at least {st['min_pin']} characters)", secret=True)
        if not new:
            raise Cancelled()
        problem = passkeys.pin_problem(new)
        if problem:
            raise TiffinError(problem)
        if self.ui.ask("New PIN again", secret=True) != new:
            raise TiffinError("The two PINs differ; nothing was changed")
        if old is None:
            sk.set_pin(new)
            return "set"
        sk.change_pin(old, new)
        return "changed"

    # --- an app's commands (docs/app-commands.md) ---

    def app_by_command(self, name):
        for app_id, rec in self.home.installed().items():
            cli = (rec.get("host") or {}).get("cli")
            if cli and (app_id == name or (cli["name"] == name and name not in RESERVED)):
                return app_id, rec
        return None, None

    def host_of(self, app_id):
        """The computer side recorded for an app ({} if none)."""
        return (self.home.installed().get(app_id) or {}).get("host") or {}

    def _check_running(self, app_id, host):
        running = [a for a in self.call(tiffinlib.device_apps) if a["identity"] == host["identity"][:16]]
        title = host.get("title", app_id)
        if not running:
            raise TiffinError(f"{title} isn't running on the Dabao", "tiffin list")
        if running[0]["version"] != host["app_version"]:
            raise TiffinError(f"The Dabao runs another version of {title} than this computer knows", "tiffin sync")

    def run_app(self, name, argv, out=None):
        """Runs an app's declared command from a command line (`tiffin NAME argv`)."""
        app_id, rec = self.app_by_command(name)
        if rec is None:
            raise TiffinError(f"No app called {name!r} on this computer", "tiffin sync")
        host = rec["host"]
        if argv and argv[0] not in ("help", "-h", "--help"):
            self._check_running(app_id, host)
        try:
            appcli.run(host["cli"], f"{app_id}@{host['identity'][:16]}", argv, transport=self.t if argv else None,
                       out=out or self.ui.info, on_touch=lambda: self.ui.touch("go ahead"),
                       ask=lambda prompt: self.ui.ask(prompt, secret=True))
        except appcli.CommandError as e:
            raise TiffinError(_cap(e))
        except (RuntimeError, OSError) as e:
            raise TiffinError(_cap(e))

    def run_command(self, app_id, name, values):
        """Runs an app's command with form values; returns its records, or its done text."""
        host = self.host_of(app_id)
        if not host.get("cli"):
            raise TiffinError("This app has no commands on this computer")
        c = next((c for c in host["cli"]["commands"] if c["name"] == name), {})
        try:
            return appcli.execute(host["cli"], f"{app_id}@{host['identity'][:16]}", name, values, self.t,
                                  on_touch=lambda: self.ui.touch((c.get("label") or name).lower()))
        except appcli.CommandError as e:
            raise TiffinError(_cap(e))
        except (RuntimeError, OSError) as e:
            raise TiffinError(_cap(e))

    def sync(self, files=()):
        """Sets this computer up for the apps on the Dabao: from the details the Dabao keeps with
        installed apps, and for apps loaded until restart, from package files given. Returns
        [(title, state, detail)], state 'ok', 'set up' or 'missing'."""
        for f in files:
            if not os.path.isfile(os.path.expanduser(f)):
                raise TiffinError(f"{f}: no such file")
        self.learn_from_device()
        inst = self.home.installed()
        out = []
        for a in [a for a in self.call(tiffinlib.device_apps) if a["status"] == "verified" and a["runtime"]]:
            host = self._host_for(inst.get(a["app_id"]) or {}, a["identity"], a["version"])
            if host:
                out.append((host.get("title", a["app_id"]), "ok", "ready"))
                continue
            found = None
            for path, spec in self._candidates(a["app_id"], inst.get(a["app_id"]), files):
                try:
                    p, _ = self.checked(path)
                except TiffinError:
                    continue
                if p.identity[:8].hex() == a["identity"] and p.app_version == a["version"]:
                    found = (p, spec)
                    break
            if found is None:
                out.append((fallback_title(a["app_id"]), "missing",
                            "loaded until restart from another computer: give its package file"))
                continue
            if self.home.trusted(found[0].app_id) not in (None, found[0].developer.hex()):
                out.append((found[0].title, "missing", "the package found is from another developer"))
                continue
            self.remember(found[0], found[1], "ram")
            out.append((found[0].title, "set up", "ready"))
        return out

    def _candidates(self, app_id, rec, given):
        """Packages that may hold an app: files given, the download cache, its source, the indexes."""
        for f in given:
            yield os.path.expanduser(f), None
        for root, _, names in os.walk(self.home.cache_dir):
            for n in sorted(names):
                if n.endswith(".tfn"):
                    yield os.path.join(root, n), None
        specs = [rec["source"]] if rec and rec.get("source") else []
        try:
            if sources.lookup(self.home.indexes(), app_id) is not None and app_id not in specs:
                specs.append(app_id)  # through the index, with its developer pin
        except (sources.SourceError, RuntimeError, OSError):
            pass
        for spec in specs:
            try:
                yield self.home.resolve(spec).path, spec
            except TiffinError:
                continue

    # --- device setup (docs/recovery.md) ---

    def setup_status(self):
        origin = self.call(tiffinlib.setup_status)
        return origin, KEYS_TEXT.get(origin, str(origin))

    def _need_unset(self):
        origin, _ = self.setup_status()
        if origin != 0:
            raise TiffinError("The Dabao is already set up", "erasing it (tiffin reset) starts over")

    def setup_new(self, length=32):
        """A new recovery phrase, made by the Dabao and shown once (`ui.recovery_words`)."""
        from .bip39 import normalize, to_words
        import secrets
        self._need_unset()
        self.bench_warning()
        key = self.paired_key(pair_if_needed=True)
        s = self.call(tiffinlib.SetupSession)
        self.ui.touch("make your recovery phrase")
        entropy = self._session(s.setup, tiffinlib.SETUP_GENERATE, key.sign, None, length)
        words = to_words(entropy)
        self.ui.recovery_words(words)
        picks = sorted(secrets.SystemRandom().sample(range(len(words)), 3))
        for attempt in range(3):
            typed = self.ui.check_words(picks)
            wrong = [i for i, w in zip(picks, typed) if normalize(w or "-")[:1] != [words[i]]]
            if not wrong:
                break
            self.ui.warn(f"Word{'s' if len(wrong) > 1 else ''} {', '.join(str(i + 1) for i in wrong)} "
                         f"{'don' if len(wrong) > 1 else 'doesn'}'t match; check your paper")
        else:
            raise TiffinError("Not confirmed, so nothing was saved", "set up again (with new words)")
        self._session(s.confirm, entropy)
        del entropy, words

    def setup_import(self, phrase):
        from .bip39 import Bip39Error, normalize, to_entropy
        self._need_unset()
        self.bench_warning()
        try:
            entropy = to_entropy(normalize(phrase))
        except Bip39Error as e:
            raise TiffinError(_cap(e), "nothing was changed")
        key = self.paired_key(pair_if_needed=True)
        s = self.call(tiffinlib.SetupSession)
        self.ui.touch("use your recovery phrase")
        self._session(s.setup, tiffinlib.SETUP_IMPORT, key.sign, entropy)
        n = len(entropy) * 3 // 4
        del entropy
        return n

    def verify_phrase(self, phrase):
        """Whether `phrase` is the Dabao's recovery phrase. Changes nothing."""
        from .bip39 import Bip39Error, normalize, to_entropy
        if self.setup_status()[0] == 0:
            raise TiffinError("The Dabao isn't set up yet", "tiffin setup")
        info = {}
        self.call(tiffinlib.device_apps, None, info)
        running = info.get("firmware")
        if not running or firmware_order(running[0]) < firmware_order(VERIFY_FIRMWARE):
            raise TiffinError("Update the firmware to check your recovery phrase", "tiffin firmware update")
        try:
            entropy = to_entropy(normalize(phrase))
        except Bip39Error as e:
            raise TiffinError(_cap(e), "check the words on your paper")
        key = self.paired_key(pair_if_needed=True)
        s = self.call(tiffinlib.SetupSession)
        self.ui.touch("check your recovery phrase")
        ok = self._session(s.verify, key.sign, entropy)
        del entropy
        return ok

    def _session(self, fn, *a):
        try:
            return fn(*a)
        except (RuntimeError, OSError) as e:
            raise TiffinError(_cap(e))

    def reset(self):
        origin, _ = self.setup_status()
        key = self.paired_key()
        self.ui.warn("Erasing removes the Dabao's keys and all app data: passkeys, the security key PIN, "
                     "authenticator accounts. Installed apps and paired computers stay."
                     + (" Your recovery phrase brings the keys back, not the data." if origin in (2, 3)
                        else " Without a recovery phrase, it's gone for good."))
        if not self.ui.type_to_confirm("Type ERASE to erase the Dabao", "ERASE"):
            raise Cancelled()
        s = self.call(tiffinlib.SetupSession)
        self.ui.touch("erase the Dabao", hold=True)
        self._session(s.reset, key.sign)

    def backup(self, path, force=False):
        """Saves all app data, sealed, to `path`. Returns (bytes, origin)."""
        path = os.path.expanduser(path)
        if os.path.exists(path) and not force:
            raise TiffinError(f"{path} exists", "--force replaces it")
        key = self.paired_key()
        origin, _ = self.setup_status()
        data = self.call(tiffinlib.backup_device, key.sign)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        return len(data), origin

    def restore(self, path):
        path = os.path.expanduser(path)
        try:
            with open(path, "rb") as fh:
                data = fh.read(4 << 20)
            tiffinlib.backup_parse(data)
        except (OSError, RuntimeError) as e:
            raise TiffinError(f"{os.path.basename(path)}: {e}")
        key = self.paired_key()
        self.ui.warn("Restoring replaces all app data on the Dabao with the backup's. Anything added since is lost.")
        if not self.ui.confirm("Restore this backup?", danger=True):
            raise Cancelled()
        self.ui.touch("restore the backup", hold=True)
        self.call(tiffinlib.restore_device, data, key.sign)

    # --- indexes ---

    def index_list(self):
        return [(url, (i or {}).get("name", ""), len(i["apps"]) if i else 0, err)
                for url, i, err in sources.load_indexes(self.home.index_urls(), self.home.cache_dir)]

    def index_add(self, url):
        if not url.startswith("https://"):
            raise TiffinError("An index address starts with https://")
        urls = self.home.index_urls()
        if url not in urls:
            urls.append(url)
        self.home.set_index_urls(urls)

    def index_remove(self, url):
        urls = self.home.index_urls()
        if url not in urls:
            raise TiffinError(f"{url} isn't one of your indexes")
        urls.remove(url)
        self.home.set_index_urls(urls)

    # --- doctor ---

    def device_log(self):
        """The Dabao's recent log lines (its last 8 KiB), for a paired computer."""
        info = {}
        self.call(tiffinlib.device_apps, None, info)
        running = info.get("firmware")
        if not running or firmware_order(running[0]) < firmware_order(LOG_FIRMWARE):
            raise TiffinError("Update the firmware to read the Dabao's log", "tiffin firmware update")
        key = self.paired_key()
        data, _ = self.call(tiffinlib.read_log, key.sign)
        return data.decode("utf-8", "replace").replace("\r\n", "\n")

    def doctor(self):
        """[Check]: what this computer and the Dabao need."""
        checks = [Check("Tiffin", True, f"tiffin {__version__}, Python {sys.version.split()[0]}")]
        try:
            import cryptography  # noqa: F401
            checks.append(Check("Signatures", True, "can be checked"))
        except ImportError:
            checks.append(Check("Signatures", False, "can't be checked", "pip install cryptography"))
        spec = self._spec or os.environ.get("TIFFIN_TRANSPORT")
        if spec:
            found = [spec]
        else:
            try:
                found = tiffinlib.find_devices()
            except tiffinlib.NoDevice:
                found = []
        if not found:
            boot = os.path.isdir("/sys/bus/usb/devices") and any(
                _sysfs(d, "idVendor") == "1d50" and _sysfs(d, "idProduct") == "6196"
                for d in os.listdir("/sys/bus/usb/devices"))
            checks.append(Check("Dabao", False, "not found",
                                "it is waiting in its bootloader: tiffin firmware boot (or press PROG)" if boot
                                else "plug it in and let it start"))
        for spec in found:
            if spec.startswith("hid:") and not os.access(spec[4:], os.R_OK | os.W_OK):
                checks.append(Check("Dabao", False, "found, but this user may not use it",
                                    "tiffin doctor --udev-rule | sudo tee /etc/udev/rules.d/70-tiffin.rules; "
                                    "sudo udevadm control --reload && sudo udevadm trigger"))
                continue
            dev = Tiffin(self.home, self.ui, spec)
            try:
                snap = dev.snapshot()
            except TiffinError as e:
                checks.append(Check("Dabao", False, f"doesn't answer ({e.msg})", "unplug it and plug it back in"))
                continue
            checks.append(Check("Dabao", True, f"connected, {len([a for a in snap.apps if a['runtime']])} apps"))
            checks.append(Check("Keys", snap.origin != 0, snap.keys_text, "" if snap.origin else "tiffin setup"))
            checks.append(Check("This computer", snap.paired, "paired" if snap.paired else "not paired",
                                "" if snap.paired else "tiffin pair (to install and remove apps)"))
            for a in snap.apps:
                if a["host"] == "not set up":
                    checks.append(Check(a["title"], False, "loaded from another computer", "tiffin sync PACKAGE.tfn"))
                elif "missing" in a["host"]:
                    checks.append(Check(a["title"], False, a["host"], a["use"]))
        checks.append(Check("Indexes", True, ", ".join(self.home.index_urls()) or "none"))
        return checks

    # --- developers ---

    def send(self, target, payload):
        return self.call(lambda t: t.request(target, payload))


def _sysfs(dev, attr):
    try:
        with open(os.path.join("/sys/bus/usb/devices", dev, attr)) as fh:
            return fh.read().strip()
    except OSError:
        return None
