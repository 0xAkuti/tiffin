# SPDX-License-Identifier: Apache-2.0
"""The tiffin core: every operation on the device and on this computer, for the CLI and the TUI.

Nothing here prints or reads input: questions, progress and touch prompts go through a `UI`
(`ui.py`), results come back as values, and failures are `TiffinError`s with a hint.
"""
import dataclasses
import os
import shutil
import sys
import time

import tiffinlib

from . import __version__, appcli, sources
from .errors import Cancelled, TiffinError
from .package import ADAPTERS, Package, PackageError
from .state import Home, public_key
from .ui import UI

STORE_PLACES = 3
UDEV_RULE = ('# Dabao boards running Tiffin: the logged-in user may use them (tiffin CLI and app host tools)\n'
             'SUBSYSTEM=="hidraw", ATTRS{idVendor}=="1d50", ATTRS{idProduct}=="6197", TAG+="uaccess"\n')
# names an app's commands can't take: tiffin's own commands (cli.py keeps this in step)
RESERVED = {"list", "search", "info", "install", "update", "remove", "stop", "sync", "setup", "reset", "backup",
            "restore", "doctor", "owner", "index", "run", "tui", "dev", "help", "version"}


def semver(app_version):
    """1002001 as 1.2.1 (the app_version `cargo tiffin` derives from a version)."""
    if not isinstance(app_version, int) or app_version < 1000:
        return str(app_version)  # a firmware app's plain number
    return f"{app_version // 1_000_000}.{app_version // 1000 % 1000}.{app_version % 1000}"


def ram_text(a):
    """`held (most) / limit` in KiB, for an app's `ram`, `ram_peak`, `ram_limit`."""
    if a.get("ram") is None:
        return "-"
    used = f"{a['ram'] // 1024}" + (f" ({a['ram_peak'] // 1024})" if a.get("ram_peak") else "")
    return f"{used} / {a['ram_limit'] // 1024}" if a.get("ram_limit") else f"{used} / -"


@dataclasses.dataclass
class Snapshot:
    """What the device runs and keeps, as this computer sees it."""
    apps: list            # running: tiffinlib.device_apps entries + place, shown_version, host
    stopped: list         # apps that ended by themselves (tiffinlib.device_apps `stopped`)
    stored_idle: list     # kept but not running
    stored_count: int
    owner_enrolled: bool
    owner: str            # hex, '' if none
    my_owner_key: str     # hex of this computer's owner key, '' if none
    origin: int
    origin_text: str
    transport: str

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

    # --- the device ---

    @property
    def t(self):
        if self._t is None:
            try:
                t = tiffinlib.Transport(self._spec)
                t.resolve()
            except tiffinlib.NoDevice as e:
                raise TiffinError(str(e))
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
        except tiffinlib.NoDevice as e:
            raise TiffinError(str(e))
        except (RuntimeError, OSError) as e:
            raise TiffinError(str(e))

    def snapshot(self):
        stopped = []
        apps = self.call(tiffinlib.device_apps, stopped)
        stored = self.call(tiffinlib.stored_apps)
        enrolled, owner = self.call(tiffinlib.owner_info)
        origin = self.call(tiffinlib.setup_status)
        kept = {s["identity"][:8].hex() for s in stored}
        inst = self.home.installed()
        for a in apps:
            rec = inst.get(a["app_id"] or "", {})
            a["place"] = "firmware" if not a["runtime"] else ("kept" if a["identity"] in kept else "ram")
            a["shown_version"] = rec.get("version") if rec.get("app_version") == a["version"] else semver(a["version"])
            a["host"] = self._host_state(a, rec)
        running = {a["identity"] for a in apps}
        for s in stopped:
            rec = inst.get(s["app_id"], {})
            s["shown_version"] = rec.get("version") if rec.get("app_version") == s["version"] else semver(s["version"])
            s["kept"] = s["identity"] in kept
        shown = running | {s["identity"] for s in stopped}
        idle = [{"app_id": s["app_id"], "version": s["version"], "shown_version": semver(s["version"]),
                 "dev_key": s["dev_key"], "identity": s["identity"][:8].hex()}
                for s in stored if s["identity"][:8].hex() not in shown]
        k = self.home.owner_key(required=False) if os.path.exists(self.home.owner_key_path) else None
        return Snapshot(apps=apps, stopped=[s for s in stopped if s["identity"] not in running], stored_idle=idle,
                        stored_count=len(stored), owner_enrolled=enrolled, owner=owner.hex() if enrolled else "",
                        my_owner_key=public_key(k).hex() if k else "", origin=origin,
                        origin_text=tiffinlib.ORIGINS.get(origin, str(origin)), transport=self.t.resolve())

    def _host_state(self, a, rec):
        """How this computer is set up for a running app: 'commands NAME', 'adapter ...', 'none',
        'not set up', or '' (firmware apps)."""
        if not a["runtime"] or a["status"] != "verified":
            return ""
        host = rec.get("host") or {}
        if host.get("identity", "")[:16] != a["identity"] or host.get("app_version") != a["version"]:
            return "not set up"
        if host.get("cli"):
            name = host["cli"]["name"]
            return f"tiffin {name}" if self.app_by_command(name)[0] == a["app_id"] else f"tiffin run {a['app_id']}"
        if host.get("adapter") in ADAPTERS:
            need = [n for n in ADAPTERS[host["adapter"]]["needs"] if not shutil.which(n)]
            return host["adapter"] + (f" (missing {', '.join(need)})" if need else "")
        return "none"

    # --- packages ---

    def load_package(self, path):
        try:
            return Package(path)
        except PackageError as e:
            raise TiffinError(f"{path}: {e}")

    def checked(self, path):
        p = self.load_package(path)
        try:
            return p, p.check()
        except PackageError as e:
            raise TiffinError(f"{os.path.basename(path)}: {e}", "do not install it")

    def info(self, spec):
        """(resolved source, package, warnings) of a source, checked."""
        r = self.home.resolve(spec)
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
            self.ui.warn(f"the index says {p.app_id} is by developer {pin[:16]}, but this package is signed by "
                         f"{dev[:16]}. Someone may be impersonating the app.")
            if not force:
                raise TiffinError("refused: the developer doesn't match the index",
                                  "--force only if you know why the developer changed")
        known = self.home.trusted(p.app_id)
        if known and known != dev:
            self.ui.warn(f"you installed {p.app_id} from developer {known[:16]} before; this package is from "
                         f"{dev[:16]}. It would be a different app (no access to the old one's keys or data), and "
                         "it could pretend to be the old one to programs on this computer.")
            if not force:
                raise TiffinError("refused: another developer than before", "--force to trust the new developer")
        if not known:
            self.ui.info(f"first install of {p.app_id} on this computer: developer {dev[:16]} will be remembered"
                         + (" (as the index says)" if pin == dev else ""))

    def host_part(self, p):
        """What this computer keeps for an app: its declared commands, adapter and host tool."""
        cli = p.cli
        if cli is not None:
            clash = cli["name"] in RESERVED or any(
                (rec.get("host") or {}).get("cli") and rec["host"]["cli"]["name"] == cli["name"] and a != p.app_id
                for a, rec in self.home.installed().items())
            if clash:
                self.ui.warn(f"its commands are called {cli['name']!r}, which another command or app uses; "
                             f"run them with `tiffin run {p.app_id} ...`")
        return {"identity": p.identity.hex(), "app_version": p.app_version, "cli": cli,
                "adapter": p.adapter, "host_tool": p.host_tool}

    def remember(self, p, source, place):
        self.home.trust(p.app_id, p.developer.hex())
        self.home.record(p.app_id, {"source": source, "version": p.version, "app_version": p.app_version,
                                    "developer": p.developer.hex(), "place": place, "host": self.host_part(p)})

    def host_notes(self, p):
        """Lines saying how to use an app from this computer."""
        notes = []
        if p.cli:
            notes.append(f"its commands: tiffin {p.cli['name']} help")
        if p.adapter in ADAPTERS:
            a = ADAPTERS[p.adapter]
            missing = [n for n in a["needs"] if not shutil.which(n)]
            notes.append(a["use"] + (f" (not found here: {', '.join(missing)})" if missing else ""))
        elif p.host_tool:
            from .package import host_tool_line
            notes.append("needs " + host_tool_line(p.host_tool))
        return notes

    # --- the owner key ---

    def owner(self):
        """(device owner hex or '', this computer's key hex or '')."""
        enrolled, cur = self.call(tiffinlib.owner_info)
        k = self.home.owner_key(required=False)
        return (cur.hex() if enrolled else ""), (public_key(k).hex() if k else "")

    def owner_init(self):
        k = self.home.create_owner_key()
        return public_key(k).hex()

    def owner_enroll(self):
        k = self.home.owner_key()
        enrolled, cur = self.call(tiffinlib.owner_info)
        if enrolled:
            raise TiffinError(f"the device already has owner {cur[:8].hex()}"
                              + (" (this key)" if cur == public_key(k) else ""))
        self.call(tiffinlib.enroll_owner, public_key(k))
        return public_key(k).hex()

    def ensure_owner(self):
        """The owner key that may change this device's store; sets one up on first use."""
        enrolled, cur = self.call(tiffinlib.owner_info)
        k = self.home.owner_key(required=False)
        if enrolled:
            if k is None:
                raise TiffinError(f"this device belongs to owner {cur[:8].hex()}, and this computer has no owner key",
                                  f"install from the owner's computer (or copy its {self.home.owner_key_path}), "
                                  "or use --ram")
            if public_key(k) != cur:
                raise TiffinError(f"this device belongs to owner {cur[:8].hex()}; this computer's owner key is "
                                  f"{public_key(k)[:8].hex()}")
            return k
        self.ui.info("This device has no owner yet. Apps that stay on the device are installed with an owner key, "
                     "kept on this computer; once it is set, only that key can add or remove the device's apps.")
        if not self.ui.confirm("Make this computer the device's owner?"):
            raise Cancelled("cancelled", "or install with --ram: until the next reboot, no owner needed")
        if k is None:
            k = self.home.create_owner_key()
            self.ui.ok(f"owner key {public_key(k)[:8].hex()} created in {self.home.owner_key_path}; back it up: "
                       "without it, the apps kept on your device can't be changed")
        self.call(tiffinlib.enroll_owner, public_key(k))
        self.ui.ok(f"the device's app store now belongs to owner {public_key(k)[:8].hex()}")
        return k

    def owner_of_device(self):
        key = self.home.owner_key()
        enrolled, cur = self.call(tiffinlib.owner_info)
        if not enrolled or cur != public_key(key):
            raise TiffinError("only the device's owner can do this", "tiffin owner")
        return key

    # --- apps ---

    def install(self, spec, keep=True, force=False, expect_newer_than=None):
        """Installs an app on the device and its computer side here. Returns a dict (app_id,
        version, pid, seconds, place, notes), or None if it was not newer (`expect_newer_than`)."""
        r = self.home.resolve(spec)
        p, warnings = self.checked(r.path)
        self.ui.info(f"Install {r.label}" + ("" if keep else " until the next reboot") + ":")
        p.describe(out=self.ui.info)
        for w in warnings:
            self.ui.info(f"  note         {w}")
        if expect_newer_than is not None and p.app_version <= expect_newer_than:
            self.ui.info(f"{p.app_id} {p.version} is not newer than the installed one")
            return None
        self.trust_check(p, r.pin, force)
        apps = self.call(tiffinlib.device_apps)
        same = [a for a in apps if a["app_id"] == p.app_id and a["identity"] == p.identity[:8].hex()]
        other = [a for a in apps if a["app_id"] == p.app_id and a["identity"] != p.identity[:8].hex()]
        if any(not a["runtime"] for a in same):
            raise TiffinError(f"{p.app_id} is part of the firmware")
        if other:
            self.ui.warn(f"another developer's {p.app_id} is on the device ({other[0]['dev_key']}); programs that "
                         "use the bare app id will refuse until one is removed")
        stored = [s for s in self.call(tiffinlib.stored_apps) if s["identity"] == p.identity]
        newest = max([a["version"] for a in same] + [s["version"] for s in stored], default=0)
        # every version of an app has the same keys: an old version with a known bug could leak them
        if p.app_version < newest:
            raise TiffinError(f"the device has a newer version ({semver(newest)}) of {p.app_id}; not going back to "
                              f"{p.version} (an old version may have known bugs, and it would get the same keys)")
        action = "update" if same or stored else "install"
        if not self.ui.confirm(f"{action.capitalize()} {p.app_id} {p.version}?"):
            raise Cancelled()
        key = self.ensure_owner() if keep else None
        t0 = time.monotonic()
        for a in same:  # the old version stops; the new one starts with the same identity and keys
            self.call(tiffinlib.unload_app, a["pid"])
        self.ui.progress(0, len(p.image), p.app_id)
        self.call(tiffinlib.upload, p.image)
        self.ui.progress(len(p.image), len(p.image), p.app_id)
        # what `tiffin update` asks again: the spec as given (an index name keeps its developer pin)
        source = None if os.path.exists(spec) else spec
        if keep:
            self.call(tiffinlib.persist_uploaded, p.image, p.manifest_bytes, key.sign)
            self.remember(p, source, "kept")  # stored now, even if starting it fails: it starts at boot
        pid, ident = self.call(tiffinlib.start_uploaded, p.manifest_bytes)
        if ident != p.identity:
            raise TiffinError(f"the device reports identity {ident[:8].hex()}, expected {p.identity[:8].hex()}")
        self.remember(p, source, "kept" if keep else "ram")
        return {"app_id": p.app_id, "version": p.version, "pid": pid, "seconds": round(time.monotonic() - t0),
                "place": "kept" if keep else "ram", "notes": self.host_notes(p)}

    def updatable(self):
        """Installed apps with a source to check for updates: {app_id: record}."""
        return {a: rec for a, rec in self.home.installed().items() if rec.get("source")}

    def update(self, app_id, force=False):
        rec = self.home.installed().get(app_id)
        if not rec or not rec.get("source"):
            raise TiffinError(f"{app_id}: not installed from a source", "install the new package directly")
        self.ui.info(f"checking {app_id} ({rec['source']})")
        return self.install(rec["source"], keep=rec.get("place") != "ram", force=force,
                            expect_newer_than=rec.get("app_version", 0))

    def remove(self, app_id):
        stored = [s for s in self.call(tiffinlib.stored_apps) if s["app_id"] == app_id]
        running = [a for a in self.call(tiffinlib.device_apps) if a["app_id"] == app_id]
        if not stored and not any(a["runtime"] for a in running):
            if running:
                raise TiffinError(f"{app_id} is part of the firmware")
            raise TiffinError(f"{app_id} is not on the device", "tiffin list")
        self.ui.info(f"Remove {app_id}. Its keys stay on the device: installing the same app again brings back its data.")
        if not self.ui.confirm(f"Remove {app_id}?", danger=True):
            raise Cancelled()
        if stored:
            key = self.ensure_owner()
            for s in stored:
                self.call(tiffinlib.forget_app, s["identity"], key.sign)
        for a in running:
            if a["runtime"]:
                self.call(tiffinlib.unload_app, a["pid"])
        self.home.forget(app_id)

    def stop(self, which):
        """Stops installed apps matching an app id or PID until the next boot; returns them."""
        hit = [a for a in self.call(tiffinlib.device_apps)
               if a["runtime"] and (a["app_id"] == which or str(a["pid"]) == str(which))]
        if not hit:
            raise TiffinError(f"no installed app matches {which}", "tiffin list")
        for a in hit:
            self.call(tiffinlib.unload_app, a["pid"])
        return hit

    # --- the computer side (docs/app-commands.md) ---

    def app_by_command(self, name):
        for app_id, rec in self.home.installed().items():
            cli = (rec.get("host") or {}).get("cli")
            if cli and (app_id == name or (cli["name"] == name and name not in RESERVED)):
                return app_id, rec
        return None, None

    def commands(self):
        """{app_id: declared commands} of the apps set up on this computer."""
        return {a: rec["host"]["cli"] for a, rec in self.home.installed().items() if (rec.get("host") or {}).get("cli")}

    def run_app(self, name, argv, out=None):
        """Runs an app's declared command (`tiffin NAME argv`); output lines go to `out`."""
        app_id, rec = self.app_by_command(name)
        if rec is None:
            raise TiffinError(f"no app called {name!r} on this computer", "tiffin sync sets up the apps on the device")
        host = rec["host"]
        out = out or self.ui.info
        if argv and argv[0] not in ("help", "-h", "--help"):
            running = [a for a in self.call(tiffinlib.device_apps) if a["identity"] == host["identity"][:16]]
            if not running:
                raise TiffinError(f"{app_id} isn't running on the device", "tiffin list")
            if running[0]["version"] != host["app_version"]:
                raise TiffinError(f"the device runs another version of {app_id} ({semver(running[0]['version'])}) "
                                  f"than this computer knows ({semver(host['app_version'])})", "tiffin sync")
        try:
            appcli.run(host["cli"], f"{app_id}@{host['identity'][:16]}", argv, transport=self.t if argv else None,
                       out=out, on_touch=lambda: self.ui.touch(f"{host['cli']['name']} {argv[0]}"),
                       ask=lambda prompt: self.ui.ask(prompt, secret=True))
        except appcli.CommandError as e:
            raise TiffinError(f"{host['cli']['name']}: {e}")
        except (RuntimeError, OSError) as e:
            raise TiffinError(str(e))

    def _candidates(self, app_id, rec, given):
        for path in given:
            yield path, None
        for root, _, files in os.walk(self.home.cache_dir):
            for f in sorted(files):
                if f.endswith(".tfn"):
                    yield os.path.join(root, f), None
        specs = [rec["source"]] if rec and rec.get("source") else []
        try:
            if sources.lookup(self.home.indexes(), app_id) is not None and app_id not in specs:
                specs.append(app_id)  # resolves through the index, with its developer pin
        except (sources.SourceError, RuntimeError, OSError):
            pass
        for spec in specs:
            try:
                yield self.home.resolve(spec).path, spec
            except TiffinError:
                continue

    def sync(self, files=()):
        """Sets up this computer for the apps on the device. Returns [(app_id, state, detail)],
        state one of 'ok', 'set up', 'missing', 'skipped'."""
        for f in files:
            if not os.path.isfile(f):
                raise TiffinError(f"{f}: no such file")
        apps = [a for a in self.call(tiffinlib.device_apps) if a["status"] == "verified" and a["runtime"]]
        kept = {s["identity"][:8].hex() for s in self.call(tiffinlib.stored_apps)}
        inst = self.home.installed()
        out = []
        for a in apps:
            rec = inst.get(a["app_id"]) or {}
            host = rec.get("host") or {}
            if host.get("identity", "")[:16] == a["identity"] and host.get("app_version") == a["version"]:
                out.append((a["app_id"], "ok", "set up"))
                continue
            found = None
            for path, spec in self._candidates(a["app_id"], rec, files):
                try:
                    p, _ = self.checked(path)
                except TiffinError:
                    continue
                if p.identity[:8].hex() == a["identity"] and p.app_version == a["version"]:
                    found = (p, spec)
                    break
            if not found:
                out.append((a["app_id"], "missing", f"no package of version {semver(a['version'])} found "
                            "(download cache, its source, the indexes); give it: tiffin sync PACKAGE.tfn"))
                continue
            p, spec = found
            if self.home.trusted(p.app_id) not in (None, p.developer.hex()):
                out.append((a["app_id"], "skipped", "the package found is from another developer than the one "
                            "this computer knows"))
                continue
            self.remember(p, spec or rec.get("source"), "kept" if a["identity"] in kept else "ram")
            out.append((a["app_id"], "set up", "; ".join([f"set up ({p.version})"] + self.host_notes(p))))
        return out

    # --- device setup (docs/recovery.md) ---

    def setup_status(self):
        origin = self.call(tiffinlib.setup_status)
        return origin, tiffinlib.ORIGINS.get(origin, str(origin))

    def _need_unset(self):
        origin, text = self.setup_status()
        if origin != 0:
            raise TiffinError(f"the device is already set up ({text}); its recovery words, if it has any, can't be "
                              "shown again", "tiffin reset erases its keys and data for a new setup")

    def setup_new(self, length=32):
        """New recovery words, made by the device and shown once (`ui.recovery_words`)."""
        from .bip39 import normalize, to_words
        import secrets
        self._need_unset()
        key = self.ensure_owner()
        n = length * 3 // 4
        self.ui.info(f"The device makes {n} recovery words and shows them here once. Write them on paper, in "
                     "order, and keep it safe and offline: anyone with the words has every key this device makes. "
                     "After this, neither the device nor this computer can show them again. Do this on a computer "
                     "you trust, with nobody watching the screen.")
        s = self.call(tiffinlib.SetupSession)
        self.ui.touch("make the recovery words")
        entropy = self._session(s.setup, tiffinlib.SETUP_GENERATE, key.sign, None, length)
        words = to_words(entropy)
        self.ui.recovery_words(words)
        picks = sorted(secrets.SystemRandom().sample(range(len(words)), 3))
        for attempt in range(3):
            typed = self.ui.check_words(picks)
            wrong = [i for i, w in zip(picks, typed) if normalize(w or "-")[:1] != [words[i]]]
            if not wrong:
                break
            self.ui.warn(f"word{'s' if len(wrong) > 1 else ''} {', '.join(str(i + 1) for i in wrong)} "
                         f"{'do' if len(wrong) > 1 else 'does'} not match; check your paper")
        else:
            raise TiffinError("not confirmed: nothing was stored on the device", "run the setup again (new words)")
        self._session(s.confirm, entropy)
        del entropy, words

    def setup_import(self, phrase):
        from .bip39 import Bip39Error, normalize, to_entropy
        self._need_unset()
        try:
            entropy = to_entropy(normalize(phrase))
        except Bip39Error as e:
            raise TiffinError(str(e), "nothing was changed")
        key = self.ensure_owner()
        s = self.call(tiffinlib.SetupSession)
        self.ui.touch("set up the device's keys")
        self._session(s.setup, tiffinlib.SETUP_IMPORT, key.sign, entropy)
        n = len(entropy) * 3 // 4
        del entropy
        return n

    def setup_no_words(self):
        self._need_unset()
        key = self.ensure_owner()
        self.ui.info("The device makes random keys and never shows them. If you lose the device, every key and "
                     "every app's data is gone for good: passkeys, age identities, TOTP accounts.")
        if not self.ui.confirm("Set up without recovery words?", danger=True):
            raise Cancelled()
        s = self.call(tiffinlib.SetupSession)
        self.ui.touch("set up the device's keys")
        self._session(s.setup, tiffinlib.SETUP_NO_WORDS, key.sign)

    def _session(self, fn, *a):
        try:
            return fn(*a)
        except (RuntimeError, OSError) as e:
            raise TiffinError(str(e))

    def reset(self):
        origin, text = self.setup_status()
        key = self.owner_of_device()
        self.ui.info(f"The device's keys: {text}. A reset erases them and all app data: passkeys and the FIDO "
                     "PIN, TOTP accounts, and every app's keys (age identities, security-key logins). Installed "
                     "apps and the owner stay.")
        self.ui.warn("Your recovery words bring the keys back with `tiffin setup --import`, but not the app data."
                     if origin in (2, 3) else "This device has no recovery words: what it erases is gone for good.")
        if not self.ui.type_to_confirm("Type ERASE to erase the device's keys and app data", "ERASE"):
            raise Cancelled()
        s = self.call(tiffinlib.SetupSession)
        self.ui.touch("erase the device's keys")
        self._session(s.reset, key.sign)

    def backup(self, path, force=False):
        """Saves all app data, sealed, to `path`. Returns (bytes, origin)."""
        if os.path.exists(path) and not force:
            raise TiffinError(f"{path} exists", "--force replaces it")
        key = self.owner_of_device()
        origin, _ = self.setup_status()
        data = self.call(tiffinlib.backup_device, key.sign)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        return len(data), origin

    def restore(self, path):
        try:
            with open(path, "rb") as fh:
                data = fh.read(4 << 20)
            tiffinlib.backup_parse(data)
        except (OSError, RuntimeError) as e:
            raise TiffinError(f"{path}: {e}")
        key = self.owner_of_device()
        self.ui.info("Restoring replaces all app data on the device with the backup's: passkeys, the FIDO PIN "
                     "and its retry count, TOTP accounts. Anything added since the backup is lost.")
        if not self.ui.confirm("Restore it?", danger=True):
            raise Cancelled()
        self.ui.touch("replace the app data")
        self.call(tiffinlib.restore_device, data, key.sign)

    # --- indexes ---

    def index_list(self):
        return [(url, (i or {}).get("name", ""), len(i["apps"]) if i else 0, err)
                for url, i, err in sources.load_indexes(self.home.index_urls(), self.home.cache_dir)]

    def index_add(self, url):
        if not url.startswith("https://"):
            raise TiffinError("an index URL starts with https://")
        urls = self.home.index_urls()
        if url not in urls:
            urls.append(url)
        self.home.set_index_urls(urls)

    def index_remove(self, url):
        urls = self.home.index_urls()
        if url not in urls:
            raise TiffinError(f"{url} is not in your indexes")
        urls.remove(url)
        self.home.set_index_urls(urls)

    # --- doctor ---

    def doctor(self):
        """[Check]: what this computer and the device need."""
        checks = [Check("tiffin", True, f"tiffin {__version__}, Python {sys.version.split()[0]}")]
        try:
            import cryptography
            checks.append(Check("cryptography", True, f"{cryptography.__version__}: signatures can be checked"))
        except ImportError:
            checks.append(Check("cryptography", False, "missing: packages can't be checked", "pip install cryptography"))
        spec = self._spec or os.environ.get("TIFFIN_TRANSPORT")
        if spec:
            found = [spec]
        else:
            try:
                found = tiffinlib.find_devices()
            except tiffinlib.NoDevice as e:
                found = []
                checks.append(Check("device", False, str(e)))
        if not found:
            boot = os.path.isdir("/sys/bus/usb/devices") and any(
                _sysfs(d, "idVendor") == "1d50" and _sysfs(d, "idProduct") == "6196"
                for d in os.listdir("/sys/bus/usb/devices"))
            checks.append(Check("device", False, "no Dabao running Tiffin found",
                                "a Dabao is in its bootloader: press PROG to boot it" if boot
                                else "plug it in and let it boot"))
        for spec in found:
            if spec.startswith("hid:") and not os.access(spec[4:], os.R_OK | os.W_OK):
                checks.append(Check("device", False, f"no permission to use {spec[4:]}",
                                    "tiffin doctor --udev-rule | sudo tee /etc/udev/rules.d/70-tiffin.rules; "
                                    "sudo udevadm control --reload && sudo udevadm trigger"))
                continue
            dev = Tiffin(self.home, self.ui, spec)
            try:
                snap = dev.snapshot()
            except TiffinError as e:
                checks.append(Check("device", False, f"{spec} does not answer: {e}"))
                continue
            checks.append(Check("device", True, f"{spec}: {len(snap.apps)} apps running, {snap.stored_count} of "
                                f"{STORE_PLACES} install places used, owner {snap.owner[:16] or 'none yet'}"))
            checks.append(Check("keys", snap.origin != 0, snap.origin_text,
                                "" if snap.origin else "apps can't use keys or keep data until you run `tiffin setup`"))
            for a in snap.apps:
                if a["host"] == "not set up":
                    checks.append(Check(a["app_id"], False, "not set up on this computer", "tiffin sync"))
                elif a["host"] and a["host"] != "none":
                    checks.append(Check(a["app_id"], "missing" not in a["host"], a["host"]))
        k = self.home.owner_key(required=False) if os.path.exists(self.home.owner_key_path) else None
        checks.append(Check("owner key", True, f"{public_key(k)[:8].hex()} in {self.home.owner_key_path}" if k
                            else "none on this computer (install sets one up)"))
        checks.append(Check("indexes", True, ", ".join(self.home.index_urls()) or "none"))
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
