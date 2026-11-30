# SPDX-License-Identifier: Apache-2.0
"""tiffin: install and manage the apps on a Dabao running Tiffin (docs/tiffin-cli.md).

Apps
    tiffin list                          what the device runs and keeps
    tiffin search [WORDS]                apps in your app indexes
    tiffin info SOURCE                   show and check a package without installing it
    tiffin install SOURCE [--yes]        install an app on the device and its commands on this
                                      computer; it starts at every boot. --ram: until the next reboot
    tiffin update [APP_ID...] [--yes]    newer releases of the apps you installed from a source
    tiffin remove APP_ID [--yes]         uninstall (its keys stay; reinstalling brings them back)
    tiffin sync [PKG...]                 set up this computer for the apps already on the device
    tiffin APP COMMAND ...               an app's own commands, e.g. `tiffin totp code`
                                      (`tiffin APP help` lists them)

SOURCE is a .tfn file, an https URL, github:OWNER/REPO[@TAG][#APP], or an app name from
an index (`tiffin search`).

Device and setup
    tiffin setup                         make the device's keys, once: it shows recovery words
                                      once (--new), takes yours (--import), or keeps none
                                      (--no-words). `tiffin setup status` says which
    tiffin reset                         erase the device's keys and all app data (for a new setup)
    tiffin backup FILE                   save all app data (passkeys, PIN, TOTP accounts), sealed:
                                      only this device, or one set up with its words, opens it
    tiffin restore FILE                  put a backup's app data back (replaces what is there)
    tiffin doctor                        find the device and check everything this CLI needs
    tiffin owner [show|init|enroll]      the owner key that signs app store changes (install
                                      sets it up the first time)
    tiffin index [list|add URL|remove URL]

Developers (also see `cargo tiffin` in tiffin-sdk)
    tiffin send TARGET HEX               one raw frame to an app
    tiffin unload APP_ID|PID             stop an app until the next reboot (or until it's loaded again)
    tiffin install PKG --bundle [--no-flash] [--allow-downgrade] [--force]
    tiffin remove APP_ID --bundle ...    the firmware's signed apps bundle (reflash; needs a
                                      xous-core checkout and Docker)
    tiffin package NAME [-o OUT]         package an app from the xous-core build output
    tiffin init NAME...                  record the bundle's apps from the build output

Environment
    TIFFIN_TRANSPORT  unset: the Dabao plugged into this computer; hid:/dev/hidrawN,
                   usb:PATH (hidapi) or board:/path/to/board (remote development bridge)
    TIFFIN_HOME       local state (default ~/.local/share/tiffin): owner.key (keep it safe), the
                   developers you trust per app, indexes, downloads
    XOUS_CORE      xous-core checkout for --bundle and package/init
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import zipfile

import tiffinlib

from . import __version__
from . import sources
from . import appcli
from .package import ADAPTERS, Package, PackageError, host_tool_line

HOME = os.environ.get("TIFFIN_HOME", os.path.join(os.path.expanduser("~"), ".local", "share", "tiffin"))
REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.realpath(__file__))))
XOUS = os.path.abspath(os.environ.get("XOUS_CORE", os.path.join(REPO, "..", "xous-core")))
IMAGE = "tiffin-xous-build:1.98.1-2"
REL = "target/riscv32imac-unknown-xous-elf/release"
DETACHED_OFFSET = str(0x260000)  # APP_RRAM_START - KERNEL_START (xtask create_detached_image)
MAX_APPS = 8  # loader/src/identity.rs
CONSOLE = "io.github.0xakuti.tiffin.dabao-console"  # the bridge needs it to reboot the board for flashing
UDEV_RULE = ('# Dabao boards running Tiffin: the logged-in user may use them (tiffin CLI and app host tools)\n'
             'SUBSYSTEM=="hidraw", ATTRS{idVendor}=="1d50", ATTRS{idProduct}=="6197", TAG+="uaccess"\n')


def die(msg):
    sys.exit(f"tiffin: {msg}")


def load_package(path):
    try:
        return Package(path)
    except PackageError as e:
        die(f"{path}: {e}")


def checked_package(path):
    p = load_package(path)
    try:
        return p, p.check()
    except PackageError as e:
        die(f"{path}: {e}; refusing")


def confirm(question, yes):
    if yes:
        return True
    if not sys.stdin.isatty():
        die("not a terminal: pass --yes to confirm")
    return input(f"{question} [y/N] ").strip().lower() in ("y", "yes")


def split_opts(args, allowed):
    opts = [a for a in args if a.startswith("--")]
    rest = [a for a in args if not a.startswith("--")]
    for o in opts:
        if o not in allowed:
            die(f"unknown option {o}")
    return rest, opts


def transport():
    t = tiffinlib.Transport()
    try:
        t.resolve()
    except tiffinlib.NoDevice as e:
        die(str(e))
    return t


def device_call(fn, *a):
    try:
        return fn(*a)
    except (RuntimeError, OSError) as e:
        die(str(e))


# --- local state (TIFFIN_HOME) ---

def _json_path(name):
    return os.path.join(HOME, name)


def read_json(name, default):
    try:
        with open(_json_path(name)) as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return default


def write_json(name, value):
    os.makedirs(HOME, exist_ok=True)
    tmp = _json_path(name) + ".tmp"
    with open(tmp, "w") as fh:
        json.dump(value, fh, indent=1, sort_keys=True)
    os.replace(tmp, _json_path(name))


def cache_dir():
    return os.path.join(HOME, "cache")


def index_urls():
    return read_json("config.json", {}).get("indexes", sources.DEFAULT_INDEXES)


def indexes(offline=False):
    return sources.load_indexes(index_urls(), cache_dir(), offline)


def resolve(spec):
    try:
        return sources.resolve(spec, cache_dir(), indexes)
    except sources.SourceError as e:
        die(str(e))


def trust_check(p, pin, force):
    """Developer pinning: the index's word, then the developer seen at this app's first install."""
    dev = p.developer.hex()
    if pin and pin != dev:
        print(f"  REFUSED: the index says {p.app_id} is by developer {pin[:16]}, but this package is signed "
              f"by {dev[:16]}. Someone may be impersonating the app.")
        if not force:
            die("refusing (pass --force only if you know why the developer changed)")
    known = read_json("trust.json", {}).get(p.app_id)
    if known and known != dev:
        print(f"  REFUSED: you installed {p.app_id} from developer {known[:16]} before; this package is from "
              f"{dev[:16]}. It would be a different app (no access to the old one's keys or data), and it "
              "could pretend to be the old one to programs on this computer.")
        if not force:
            die("refusing (pass --force to trust the new developer for this app)")
    if not known:
        print(f"  first install of {p.app_id} on this computer: developer {dev[:16]} will be remembered"
              + (" (as the index says)" if pin == dev else ""))
    return dev


def remember(p, source, place):
    t = read_json("trust.json", {})
    t[p.app_id] = p.developer.hex()
    write_json("trust.json", t)
    inst = read_json("installed.json", {})
    inst[p.app_id] = {"source": source, "version": p.version, "app_version": p.app_version,
                      "developer": p.developer.hex(), "place": place, "host": host_part(p)}
    write_json("installed.json", inst)


# --- the computer side of apps (docs/app-commands.md) ---

def host_part(p):
    """What this computer keeps for an app: its declared commands, adapter and host tool."""
    cli = p.cli
    if cli is not None:
        clash = cli["name"] in COMMANDS or cli["name"] in ("help", "sync") or any(
            rec.get("host", {}).get("cli", {}) and rec["host"]["cli"]["name"] == cli["name"] and a != p.app_id
            for a, rec in read_json("installed.json", {}).items())
        if clash:
            print(f"  note: its commands are called {cli['name']!r}, which another command or app uses; "
                  f"not set up (run them with `tiffin run {p.app_id} ...`)")
    return {"identity": p.identity.hex(), "app_version": p.app_version, "cli": cli,
            "adapter": p.adapter, "host_tool": p.host_tool}


def host_summary(p, out=print):
    """Says what an install set up on this computer."""
    if p.cli:
        out(f"     on this computer: `tiffin {p.cli['name']} help` lists its commands")
    if p.adapter in ADAPTERS:
        a = ADAPTERS[p.adapter]
        missing = [n for n in a["needs"] if not shutil.which(n)]
        out(f"     on this computer: {a['use']}"
            + (f" (not found here: {', '.join(missing)})" if missing else ""))
    elif p.host_tool:
        out("     to use it from this computer: " + host_tool_line(p.host_tool))


def app_by_command(name):
    for app_id, rec in read_json("installed.json", {}).items():
        cli = (rec.get("host") or {}).get("cli")
        if cli and (cli["name"] == name or app_id == name):
            return app_id, rec
    return None, None


def cmd_run(args):
    """`tiffin run APP_ID ...`, also how `tiffin NAME ...` reaches an app's commands."""
    if not args:
        die("usage: tiffin run APP_ID|NAME COMMAND ...")
    app_id, rec = app_by_command(args[0])
    if rec is None:
        die(f"no app called {args[0]!r} on this computer (tiffin --help; `tiffin sync` sets up the apps on the device)")
    host = rec["host"]
    t = transport()
    if args[1:2] and args[1] not in ("help", "-h", "--help"):
        running = [a for a in device_call(tiffinlib.device_apps, t) if a["identity"] == host["identity"][:16]]
        if not running:
            die(f"{app_id} isn't running on the device (tiffin list)")
        if running[0]["version"] != host["app_version"]:
            die(f"the device runs another version of {app_id} ({semver(running[0]['version'])}) than this computer "
                f"knows ({semver(host['app_version'])}): run `tiffin sync`")
    try:
        appcli.run(host["cli"], f"{app_id}@{host['identity'][:16]}", args[1:], transport=t)
    except appcli.CommandError as e:
        die(f"{host['cli']['name']}: {e}")
    except (RuntimeError, OSError) as e:
        die(str(e))


def semver(app_version):
    """1002001 as 1.2.1 (the app_version `cargo tiffin` derives from a version)."""
    return f"{app_version // 1_000_000}.{app_version // 1000 % 1000}.{app_version % 1000}"


def package_candidates(app_id, rec, given=()):
    """Packages that may hold an app: files given, cached downloads, its source, index entries."""
    for path in given:
        yield path, None
    cache = cache_dir()
    for root, _, files in os.walk(cache):
        for f in sorted(files):
            if f.endswith(".tfn"):
                yield os.path.join(root, f), None
    specs = [rec["source"]] if rec and rec.get("source") else []
    try:
        if sources.lookup(indexes(), app_id) is not None and app_id not in specs:
            specs.append(app_id)  # resolves through the index, with its developer pin
    except (sources.SourceError, RuntimeError, OSError):
        pass
    for spec in specs:
        try:
            r = resolve(spec)
            yield r.path, spec
        except SystemExit:
            continue


def cmd_sync(args):
    """Sets up this computer for the apps on the device: their commands and adapters, from the
    package files given, the download cache, an app's source, or the indexes."""
    for a in args:
        if not os.path.isfile(a):
            die(f"usage: tiffin sync [PACKAGE.tfn ...]  ({a}: no such file)")
    t = transport()
    apps = [a for a in device_call(tiffinlib.device_apps, t) if a["status"] == "verified" and a["runtime"]]
    kept = {s["identity"][:8].hex() for s in device_call(tiffinlib.stored_apps, t)}
    inst = read_json("installed.json", {})
    trust = read_json("trust.json", {})
    for a in apps:
        rec = inst.get(a["app_id"]) or {}
        host = rec.get("host") or {}
        if host.get("identity", "")[:16] == a["identity"] and host.get("app_version") == a["version"]:
            print(f"{a['app_id']}: set up")
            continue
        found = None
        for path, spec in package_candidates(a["app_id"], rec, args):
            try:
                p, _ = checked_package(path)
            except SystemExit:
                continue
            if p.identity[:8].hex() == a["identity"] and p.app_version == a["version"]:
                found = (p, spec)
                break
        if not found:
            print(f"{a['app_id']}: no package of version {semver(a['version'])} found (download cache, its source, "
                  "the indexes); give it: `tiffin sync PACKAGE.tfn`")
            continue
        p, spec = found
        if trust.get(p.app_id) not in (None, p.developer.hex()):
            print(f"{a['app_id']}: the package found is from another developer than the one this computer knows; skipped")
            continue
        remember(p, spec or rec.get("source"), "kept" if a["identity"] in kept else "ram")
        print(f"{a['app_id']}: set up ({p.version})")
        host_summary(p)


def forget_installed(app_id):
    inst = read_json("installed.json", {})
    if inst.pop(app_id, None) is not None:
        write_json("installed.json", inst)


# --- owner key (docs/app-store.md) ---

def owner_key_path():
    return os.path.join(HOME, "owner.key")


def owner_key(required=True):
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    except ImportError:
        die("the owner key needs the Python package `cryptography`")
    try:
        with open(owner_key_path(), "rb") as fh:
            seed = fh.read()
    except FileNotFoundError:
        if required:
            die(f"no owner key ({owner_key_path()}); run `tiffin owner init`")
        return None
    if len(seed) != 32:
        die(f"{owner_key_path()} is not an owner key")
    return Ed25519PrivateKey.from_private_bytes(seed)


def owner_pub(k):
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    return k.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def create_owner_key():
    os.makedirs(HOME, exist_ok=True)
    fd = os.open(owner_key_path(), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(os.urandom(32))
    k = owner_key()
    print(f"tiffin: owner key {owner_pub(k)[:8].hex()} created in {owner_key_path()}")
    print("     Back it up: without it, the apps kept on your device can't be changed.")
    return k


def ensure_owner(t, yes):
    """The owner key that may change this device's store; sets one up on first use."""
    enrolled, cur = device_call(tiffinlib.owner_info, t)
    k = owner_key(required=False)
    if enrolled:
        if k is None:
            die(f"this device belongs to owner {cur[:8].hex()}, and this computer has no owner key. Install from "
                f"the owner's computer (or copy its {owner_key_path()}), or use --ram")
        if owner_pub(k) != cur:
            die(f"this device belongs to owner {cur[:8].hex()}; this computer's owner key is {owner_pub(k)[:8].hex()}")
        return k
    print("This device has no owner yet. Apps that stay on the device are installed with an owner key,")
    print("kept on this computer; once it is set, only that key can add or remove the device's apps.")
    if not confirm("Make this computer the device's owner?", yes):
        die("cancelled (or install with --ram: until the next reboot, no owner needed)")
    if k is None:
        k = create_owner_key()
    device_call(tiffinlib.enroll_owner, t, owner_pub(k))
    print(f"tiffin: the device's app store now belongs to owner {owner_pub(k)[:8].hex()}")
    return k


def cmd_owner(args):
    sub = args[0] if args else "show"
    if sub == "init":
        if os.path.exists(owner_key_path()):
            die(f"{owner_key_path()} exists; not replacing it")
        create_owner_key()
        return
    t = transport()
    if sub == "enroll":
        k = owner_key()
        enrolled, cur = device_call(tiffinlib.owner_info, t)
        if enrolled:
            die(f"the device already has owner {cur[:8].hex()}" + (" (this key)" if cur == owner_pub(k) else ""))
        device_call(tiffinlib.enroll_owner, t, owner_pub(k))
        print(f"the device's app store now belongs to owner {owner_pub(k)[:8].hex()}")
    elif sub == "show":
        enrolled, cur = device_call(tiffinlib.owner_info, t)
        print(f"device owner: {cur[:8].hex() if enrolled else 'none yet (tiffin install sets one up)'}")
        k = owner_key(required=False)
        if k is not None:
            mine = owner_pub(k)
            print(f"this computer's owner key: {mine[:8].hex()}" + (" (the device's owner)" if enrolled and mine == cur else ""))
    else:
        die("usage: tiffin owner init|enroll|show")


# --- commands: device setup (docs/recovery.md) ---

def show_words(words):
    rows = (len(words) + 2) // 3
    for r in range(rows):
        print("   " + "".join(f"{i + 1:>3}. {words[i]:<12}" for i in (r, r + rows, r + 2 * rows) if i < len(words)))


def clear_screen():
    # screen and, where the terminal supports it, scrollback
    print("\033[2J\033[3J\033[H", end="", flush=True)


def check_written(words):
    """Asks for three of the words back; True if they match."""
    import secrets
    picks = sorted(secrets.SystemRandom().sample(range(len(words)), 3))
    from .bip39 import normalize
    for attempt in range(3):
        wrong = [i for i in picks if normalize(input(f"  word {i + 1}: ") or "-")[:1] != [words[i]]]
        if not wrong:
            return True
        print(f"  word{'s' if len(wrong) > 1 else ''} {', '.join(str(i + 1) for i in wrong)} "
              f"{'do' if len(wrong) > 1 else 'does'} not match; check your paper"
              + (" and try again" if attempt < 2 else ""))
    return False


def touch_prompt():
    print("Touch PB1 on the Dabao (or press PROG) to approve ...", flush=True)


def cmd_setup(args):
    rest, opts = split_opts(args, ("--new", "--import", "--no-words", "--12", "--yes"))
    t = transport()
    origin = device_call(tiffinlib.setup_status, t)
    if rest == ["status"]:
        print(f"device keys: {tiffinlib.ORIGINS.get(origin, origin)}")
        return
    if rest:
        die("usage: tiffin setup [--new [--12] | --import | --no-words] [--yes]   or   tiffin setup status")
    modes = [o for o in opts if o in ("--new", "--import", "--no-words")]
    if len(modes) > 1:
        die("choose one of --new, --import, --no-words")
    if origin != 0:
        die(f"the device is already set up ({tiffinlib.ORIGINS.get(origin, origin)}). Its recovery words, if it has "
            "any, can't be shown again. `tiffin reset` erases its keys and data for a new setup")
    if not modes:
        if not sys.stdin.isatty():
            die("not a terminal: pass --new, --import or --no-words")
        print("The device has no keys yet. Choose how it gets them:")
        print("  1  new recovery words, made by the device and shown here once (recommended)")
        print("  2  recovery words you already have (a BIP39 phrase)")
        print("  3  no recovery words: keys that never leave the device, and no backup")
        choice = input("1, 2 or 3? ").strip()
        modes = [{"1": "--new", "2": "--import", "3": "--no-words"}.get(choice) or die("cancelled")]
    mode, yes = modes[0], "--yes" in opts
    key = ensure_owner(t, yes)
    if mode == "--new":
        setup_new(t, key, 16 if "--12" in opts else 32)
    elif mode == "--import":
        setup_import(t, key)
    else:
        print("The device makes random keys and never shows them. If you lose the device, every key and")
        print("every app's data is gone for good: passkeys, age identities, TOTP accounts.")
        if not confirm("Set up without recovery words?", yes):
            die("cancelled")
        s = device_call(tiffinlib.SetupSession, t)
        touch_prompt()
        device_call(s.setup, tiffinlib.SETUP_NO_WORDS, key.sign)
        print("tiffin: the device has its keys (no recovery words)")


def setup_new(t, key, length):
    from .bip39 import to_words
    n = length * 3 // 4
    print(f"The device makes {n} recovery words and shows them here once. Write them on paper, in order,")
    print("and keep it safe and offline: anyone with the words has every key this device makes. After")
    print("this, neither the device nor this computer can show them again.")
    print("Do this on a computer you trust, with nobody watching the screen.")
    if not sys.stdin.isatty():
        die("not a terminal: the words can only be shown on one")
    s = device_call(tiffinlib.SetupSession, t)
    touch_prompt()
    entropy = device_call(s.setup, tiffinlib.SETUP_GENERATE, key.sign, None, length)
    words = to_words(entropy)
    print()
    show_words(words)
    print()
    input("Write them down, then press Enter (the words are cleared from the screen) ")
    clear_screen()
    print("Check your paper: type these words from it.")
    if not check_written(words):
        die("not confirmed: nothing was stored on the device. Run `tiffin setup` again (new words)")
    device_call(s.confirm, entropy)
    del entropy, words
    print("tiffin: the device has its keys. Your paper is now the only copy of the recovery words.")


def setup_import(t, key):
    import getpass
    from .bip39 import Bip39Error, normalize, to_entropy
    print("Type your recovery words (12 to 24 BIP39 words, or their first four letters), separated by")
    print("spaces. They are not shown while you type. The device keeps only a key derived from them.")
    for attempt in range(3):
        phrase = getpass.getpass("words: ") if sys.stdin.isatty() else sys.stdin.readline()
        try:
            entropy = to_entropy(normalize(phrase))
            break
        except Bip39Error as e:
            print(f"  {e}")
            if not sys.stdin.isatty() or attempt == 2:
                die("no valid phrase; nothing was changed")
    del phrase
    s = device_call(tiffinlib.SetupSession, t)
    touch_prompt()
    device_call(s.setup, tiffinlib.SETUP_IMPORT, key.sign, entropy)
    n = len(entropy) * 3 // 4
    del entropy
    print(f"tiffin: the device has its keys from your {n} words")


def cmd_reset(args):
    rest, opts = split_opts(args, ("--yes",))
    if rest:
        die("usage: tiffin reset [--yes]")
    t = transport()
    origin = device_call(tiffinlib.setup_status, t)
    key = owner_of_device(t)
    print(f"The device's keys: {tiffinlib.ORIGINS.get(origin, origin)}.")
    print("A reset erases them and all app data: passkeys and the FIDO PIN, TOTP accounts, and every")
    print("app's keys (age identities, security-key logins). Installed apps and the owner stay.")
    if origin in (2, 3):
        print("Your recovery words bring the keys back with `tiffin setup --import`, but not the app data.")
    else:
        print("This device has no recovery words: what it erases is gone for good.")
    if "--yes" not in opts:
        if not sys.stdin.isatty():
            die("not a terminal: pass --yes to confirm")
        if input("Type ERASE to go on: ").strip() != "ERASE":
            die("cancelled")
    s = device_call(tiffinlib.SetupSession, t)
    touch_prompt()
    device_call(s.reset, key.sign)
    print("tiffin: keys and app data erased. Unplug the device and plug it back in so the apps start")
    print("fresh, then run `tiffin setup`.")


def owner_of_device(t):
    key = owner_key()
    enrolled, cur = device_call(tiffinlib.owner_info, t)
    if not enrolled or cur != owner_pub(key):
        die("only the device's owner can do this (tiffin owner show)")
    return key


def cmd_backup(args):
    rest, opts = split_opts(args, ("--force",))
    if len(rest) != 1:
        die("usage: tiffin backup FILE [--force]")
    path = rest[0]
    if os.path.exists(path) and "--force" not in opts:
        die(f"{path} exists (--force replaces it)")
    t = transport()
    key = owner_of_device(t)
    origin = device_call(tiffinlib.setup_status, t)
    data = device_call(tiffinlib.backup_device, t, key.sign)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
    print(f"tiffin: app data saved to {path} ({len(data) // 1024} KiB, sealed).")
    if origin in (2, 3):
        print("     It opens only on this device, or on one set up with the same recovery words.")
    else:
        print("     It opens only on this device: it has no recovery words, so a lost device takes it along.")
    print("     Passkeys made after now are not in it; restoring it brings back today's PIN retry count.")


def cmd_restore(args):
    rest, opts = split_opts(args, ("--yes",))
    if len(rest) != 1:
        die("usage: tiffin restore FILE [--yes]")
    try:
        with open(rest[0], "rb") as fh:
            data = fh.read(4 << 20)
        tiffinlib.backup_parse(data)
    except (OSError, RuntimeError) as e:
        die(f"{rest[0]}: {e}")
    t = transport()
    key = owner_of_device(t)
    print("Restoring replaces all app data on the device with the backup's: passkeys, the FIDO PIN and")
    print("its retry count, TOTP accounts. Anything added since the backup is lost.")
    if not confirm("Restore it?", "--yes" in opts):
        die("cancelled")
    touch_prompt()
    device_call(tiffinlib.restore_device, t, data, key.sign)
    print("tiffin: app data restored. Unplug the device and plug it back in so the apps read it again.")


# --- commands: apps ---

def place_of(a, kept):
    if not a["runtime"]:
        return "firmware"
    return "kept" if a["identity"] in kept else "ram"


def cmd_list(args):
    t = transport()
    stopped = []
    apps = device_call(tiffinlib.device_apps, t, stopped)
    stored = device_call(tiffinlib.stored_apps, t)
    kept = {s["identity"][:8].hex() for s in stored}
    inst = read_json("installed.json", {})
    w = max([28] + [len(a["app_id"] or "?") for a in apps] + [len(s["app_id"]) for s in stored])
    print(f"{'PID':>3}  {'APP':{w}} {'VERSION':>9}  {'DEVELOPER':16}  {'WHERE':8}  {'RAM':>15}  PERMISSIONS")
    for a in apps:
        perms = ",".join(tiffinlib.perm_names(a["permissions"])) or "-"
        rec = inst.get(a["app_id"] or "", {})
        ver = rec.get("version") if rec.get("app_version") == a["version"] else None
        status = "" if a["status"] == "verified" else f"  ({a['status']})"
        print(f"{a['pid']:>3}  {(a['app_id'] or '?'):{w}} {ver or a['version']:>9}  {a['dev_key']:16}  "
              f"{place_of(a, kept):8}  {ram_text(a):>15}  {perms}{status}")
    running = {a["identity"] for a in apps}
    for s in stopped:
        if s["identity"] in running:
            continue
        then = (f"starts again in {s['restart_in']} s" if s["restart_in"] is not None
                else "stopped" + ("; failed too often (replug, or tiffin install it again)"
                                  if s["why"] in ("crashed", "out-of-ram") and s["identity"] in kept else ""))
        rec = inst.get(s["app_id"], {})
        ver = rec.get("version") if rec.get("app_version") == s["version"] else s["version"]
        print(f"  -  {s['app_id']:{w}} {ver:>9}  {tiffinlib.WHY.get(s['why'], s['why'])} holding "
              f"{s['ram'] // 1024} KiB" + (f" (exit code {s['code']})" if s["why"] == "exited" else "") + f"; {then}")
    shown = running | {s["identity"] for s in stopped}
    for s in stored:
        if s["identity"][:8].hex() not in shown:
            print(f"  -  {s['app_id']:{w}} {s['version']:>9}  {s['dev_key']:16}  kept      (not running; starts at boot)")
    print(f"WHERE: firmware = part of the firmware; kept = installed, starts at every boot ({len(stored)} of 3 "
          "places used); ram = until the next reboot")
    print("RAM in KiB: held now (the most it held) / the most it may hold (its manifest; - = not declared)")


def ram_text(a):
    if a.get("ram") is None:
        return "-"
    used = f"{a['ram'] // 1024}" + (f" ({a['ram_peak'] // 1024})" if a.get("ram_peak") else "")
    return f"{used} / {a['ram_limit'] // 1024}" if a.get("ram_limit") else f"{used} / -"



def cmd_search(args):
    idx = indexes()
    for url, i, err in idx:
        if err:
            print(f"(index {url}: {err}{'; using the last copy' if i else ''})")
    hits = sources.search(idx, args)
    w = max([28] + [len(a["app_id"]) for _, a in hits])
    if not hits:
        print("no apps found" + (" (tiffin index add URL to add an index)" if not index_urls() else ""))
    for _, a in hits:
        print(f"{a['name']:16} {a['app_id']:{w}} developer {a['developer'][:16]}  {a.get('description', '')}")


def cmd_info(args):
    if len(args) != 1:
        die("usage: tiffin info SOURCE")
    r = resolve(args[0])
    p = load_package(r.path)
    print(f"{r.label}:")
    p.describe()
    try:
        for w in p.check():
            print(f"  note         {w}")
        print("  checks       ok: signed by the developer above, and the code is what they signed")
    except PackageError as e:
        die(f"{e}; do not install it")
    if r.pin:
        print(f"  index        says the developer is {r.pin[:16]}" + (" (matches)" if r.pin == p.developer.hex() else " (DOES NOT MATCH)"))


def cmd_install(args):
    rest, opts = split_opts(args, ("--yes", "--ram", "--bundle", "--force", "--allow-downgrade", "--no-flash"))
    if len(rest) != 1:
        die("usage: tiffin install SOURCE [--ram | --bundle] [--yes] [--force]")
    if "--bundle" in opts:
        return install_bundle(rest[0], opts)
    install_runtime(rest[0], keep="--ram" not in opts, yes="--yes" in opts, force="--force" in opts,
                    allow_downgrade="--allow-downgrade" in opts)


def install_runtime(spec, keep, yes, force, allow_downgrade=False, expect_newer_than=None):
    r = resolve(spec)
    p, warnings = checked_package(r.path)
    if p.image is None:
        die(f"{r.label}: no app.img in this (old) package; rebuild it with `cargo tiffin build`")
    print(f"Install {r.label}" + ("" if keep else " until the next reboot") + ":")
    p.describe()
    for w in warnings:
        print(f"  note         {w}")
    if p.permissions & tiffinlib.SYSTEM_PERMS:
        die("apps with system permissions can only be part of the firmware (--bundle)")
    if expect_newer_than is not None and p.app_version <= expect_newer_than:
        print(f"tiffin: {p.app_id} {p.version} is not newer than the installed one")
        return
    trust_check(p, r.pin, force)
    t = transport()
    apps = device_call(tiffinlib.device_apps, t)
    same = [a for a in apps if a["app_id"] == p.app_id and a["identity"] == p.identity[:8].hex()]
    other = [a for a in apps if a["app_id"] == p.app_id and a["identity"] != p.identity[:8].hex()]
    if any(not a["runtime"] for a in same):
        die(f"{p.app_id} is part of the firmware; update it there (--bundle) or remove it from the firmware first")
    if other:
        print(f"  WARNING: another developer's {p.app_id} is on the device ({other[0]['dev_key']}); programs that "
              "use the bare app id will refuse until one is removed")
    stored = [s for s in device_call(tiffinlib.stored_apps, t) if s["identity"] == p.identity]
    newest = max([a["version"] for a in same] + [s["version"] for s in stored], default=0)
    # every version of an app has the same keys: an old version with a known bug could leak them
    if p.app_version < newest and (keep or not allow_downgrade):
        die(f"the device has a newer version ({newest}) of {p.app_id}; not going back to {p.app_version} "
            "(an old version may have known bugs, and it would get the same keys)"
            + ("" if keep else "; --allow-downgrade to run it until the next reboot anyway"))
    action = "update" if same or stored else "install"
    if not confirm(f"{action} {p.app_id}?", yes):
        die("cancelled")
    key = ensure_owner(t, yes) if keep else None
    t0 = time.monotonic()
    for a in same:  # the old version stops; the new one starts with the same identity and keys
        device_call(tiffinlib.unload_app, t, a["pid"])
    device_call(tiffinlib.upload, t, p.image)
    # what `tiffin update` asks again: the spec as given (an index name keeps its developer pin)
    source = None if os.path.exists(spec) else spec
    if keep:
        device_call(tiffinlib.persist_uploaded, t, p.image, p.manifest_bytes, key.sign)
        remember(p, source, "kept")  # stored now, even if starting it fails: it starts at boot
    pid, ident = device_call(tiffinlib.start_uploaded, t, p.manifest_bytes)
    if ident != p.identity:
        die(f"the device reports identity {ident[:8].hex()}, expected {p.identity[:8].hex()}")
    remember(p, source, "kept" if keep else "ram")
    print(f"tiffin: {p.app_id} {p.version} is running (PID {pid}, {time.monotonic() - t0:.0f} s)"
          + ("; it starts at every boot" if keep else "; until the next reboot"))
    host_summary(p)


def cmd_update(args):
    rest, opts = split_opts(args, ("--yes", "--force"))
    inst = read_json("installed.json", {})
    todo = rest or [a for a, rec in inst.items() if rec.get("source")]
    if not todo:
        print("nothing to update (only apps installed from a URL, github: or an index can be updated)")
    for app_id in todo:
        rec = inst.get(app_id)
        if not rec or not rec.get("source"):
            print(f"tiffin: {app_id}: not installed from a source; install the new package directly")
            continue
        print(f"tiffin: checking {app_id} ({rec['source']})")
        install_runtime(rec["source"], keep=rec.get("place") != "ram", yes="--yes" in opts,
                        force="--force" in opts, expect_newer_than=rec.get("app_version", 0))


def cmd_remove(args):
    rest, opts = split_opts(args, ("--yes", "--bundle", "--no-flash", "--force"))
    if len(rest) != 1:
        die("usage: tiffin remove APP_ID [--yes]")
    if "--bundle" in opts:
        return remove_bundle(rest[0], opts)
    app_id = rest[0]
    t = transport()
    stored = [s for s in device_call(tiffinlib.stored_apps, t) if s["app_id"] == app_id]
    running = [a for a in device_call(tiffinlib.device_apps, t) if a["app_id"] == app_id]
    if not stored and not any(a["runtime"] for a in running):
        if running:
            die(f"{app_id} is part of the firmware (tiffin remove --bundle, developers)")
        die(f"{app_id} is not on the device (tiffin list)")
    print(f"Remove {app_id}. Its keys stay on the device: installing the same app again brings back its data.")
    if not confirm(f"remove {app_id}?", "--yes" in opts):
        die("cancelled")
    if stored:
        key = ensure_owner(t, True)
        for s in stored:
            device_call(tiffinlib.forget_app, t, s["identity"], key.sign)
    for a in running:
        if a["runtime"]:
            device_call(tiffinlib.unload_app, t, a["pid"])
    forget_installed(app_id)
    print(f"tiffin: {app_id} removed")


def cmd_index(args):
    cfg = read_json("config.json", {})
    urls = cfg.get("indexes", list(sources.DEFAULT_INDEXES))
    sub = args[0] if args else "list"
    if sub == "add" and len(args) == 2:
        if not args[1].startswith("https://"):
            die("an index URL starts with https://")
        if args[1] not in urls:
            urls.append(args[1])
    elif sub == "remove" and len(args) == 2:
        if args[1] not in urls:
            die(f"{args[1]} is not in your indexes")
        urls.remove(args[1])
    elif sub == "list":
        for url, i, err in sources.load_indexes(urls, cache_dir()):
            n = len(i["apps"]) if i else 0
            print(f"{url}  {i.get('name', '') if i else ''}  {n} apps" + (f"  ({err})" if err else ""))
        return
    else:
        die("usage: tiffin index [list | add URL | remove URL]")
    cfg["indexes"] = urls
    write_json("config.json", cfg)
    print("indexes: " + (", ".join(urls) or "none"))


def cmd_doctor(args):
    if args == ["--udev-rule"]:
        sys.stdout.write(UDEV_RULE)
        return
    ok = True
    print(f"tiffin CLI {__version__}, Python {sys.version.split()[0]}")
    try:
        import cryptography
        print(f"  cryptography {cryptography.__version__}: signatures can be checked")
    except ImportError:
        ok = False
        print("  MISSING the Python package `cryptography`: packages can't be checked (pip install cryptography)")
    spec = os.environ.get("TIFFIN_TRANSPORT")
    if spec:
        print(f"  TIFFIN_TRANSPORT={spec}")
        found = [spec]
    else:
        try:
            found = tiffinlib.find_devices()
        except tiffinlib.NoDevice as e:
            found = []
            print(f"  {e}")
    if not found:
        ok = False
        print("  no Dabao running Tiffin found")
        if os.path.isdir("/sys/bus/usb/devices"):
            boot = [d for d in os.listdir("/sys/bus/usb/devices") if _sysfs(d, "idVendor") == "1d50" and _sysfs(d, "idProduct") == "6196"]
            if boot:
                print("  a Dabao is in its bootloader (it waits there when bootwait is on): press its PROG button to boot it, then try again")
    for spec in found:
        print(f"  device: {spec}")
        if spec.startswith("hid:") and not os.access(spec[4:], os.R_OK | os.W_OK):
            ok = False
            print(f"  NO PERMISSION to use {spec[4:]}. Allow the logged-in user to, once:")
            print("    tiffin doctor --udev-rule | sudo tee /etc/udev/rules.d/70-tiffin.rules")
            print("    sudo udevadm control --reload && sudo udevadm trigger")
            continue
        t = tiffinlib.Transport(spec)
        try:
            apps = tiffinlib.device_apps(t)
            stored = tiffinlib.stored_apps(t)
            enrolled, cur = tiffinlib.owner_info(t)
            origin = tiffinlib.setup_status(t)
            print(f"  answers: {len(apps)} apps running, {len(stored)} of 3 install places used, "
                  f"owner {cur[:8].hex() if enrolled else 'none yet'}")
            print(f"  keys: {tiffinlib.ORIGINS.get(origin, origin)}")
            inst = read_json("installed.json", {})
            for a in apps:
                if a["status"] != "verified" or not a["runtime"]:
                    continue
                host = (inst.get(a["app_id"]) or {}).get("host") or {}
                if host.get("identity", "")[:16] != a["identity"] or host.get("app_version") != a["version"]:
                    print(f"  {a['app_id']}: not set up on this computer (tiffin sync)")
                elif host.get("cli"):
                    print(f"  {a['app_id']}: tiffin {host['cli']['name']} ...")
                elif host.get("adapter") in ADAPTERS:
                    need = [n for n in ADAPTERS[host['adapter']]['needs'] if not shutil.which(n)]
                    print(f"  {a['app_id']}: {ADAPTERS[host['adapter']]['use']}"
                          + (f" (MISSING: {', '.join(need)})" if need else ""))
            if origin == 0:
                ok = False
                print("  apps can't use keys or keep data until you run `tiffin setup`")
        except (RuntimeError, OSError) as e:
            ok = False
            print(f"  does not answer: {e}")
    k = owner_key(required=False) if os.path.exists(owner_key_path()) else None
    print(f"  owner key: {owner_pub(k)[:8].hex() + ' in ' + owner_key_path() if k else 'none on this computer'}")
    print(f"  indexes: {', '.join(index_urls()) or 'none'}")
    print("everything looks fine" if ok else "see above")
    if not ok:
        sys.exit(1)


def _sysfs(dev, attr):
    try:
        with open(os.path.join("/sys/bus/usb/devices", dev, attr)) as fh:
            return fh.read().strip()
    except OSError:
        return None


# --- developer commands ---

def cmd_send(args):
    if len(args) != 2:
        die("usage: tiffin send TARGET HEX")
    try:
        payload = bytes.fromhex(args[1])
    except ValueError:
        die("payload must be hex")
    print(device_call(transport().request, args[0], payload).hex())


def cmd_unload(args):
    if len(args) != 1:
        die("usage: tiffin unload APP_ID|PID")
    t = transport()
    loaded = [a for a in device_call(tiffinlib.device_apps, t)
              if a["runtime"] and (a["app_id"] == args[0] or str(a["pid"]) == args[0])]
    if not loaded:
        die(f"no installed app matches {args[0]} (tiffin list)")
    for a in loaded:
        device_call(tiffinlib.unload_app, t, a["pid"])
        print(f"tiffin: stopped {a['app_id']} (PID {a['pid']}); a kept app starts again at the next boot")


# --- the firmware bundle (developers; reflash) ---

def state_dir():
    d = os.path.join(HOME, "installed")
    os.makedirs(d, exist_ok=True)
    return d


def load_state():
    order_file = os.path.join(state_dir(), "order.json")
    order = json.load(open(order_file)) if os.path.exists(order_file) else []
    return [load_package(os.path.join(state_dir(), f"{a}.tfn")) for a in order]


def save_state(pkgs):
    d = state_dir()
    keep = {f"{p.app_id}.tfn" for p in pkgs}
    for p in pkgs:
        dst = os.path.join(d, f"{p.app_id}.tfn")
        if os.path.abspath(p.path) != os.path.abspath(dst):
            shutil.copyfile(p.path, dst)
            p.path = dst
    for f in os.listdir(d):
        if f.endswith(".tfn") and f not in keep:
            os.remove(os.path.join(d, f))
    with open(os.path.join(d, "order.json"), "w") as fh:
        json.dump([p.app_id for p in pkgs], fh, indent=1)


def need_xous():
    if not os.path.isdir(os.path.join(XOUS, "tools")):
        die(f"no xous-core checkout at {XOUS} (set XOUS_CORE); the firmware bundle is built with its tools")


def docker(args, workdir):
    cmd = ["docker", "run", "--rm", "--init", "-v", f"{XOUS}:/work", "-v", "tiffin-xous-cargo-home:/home/builder/.cargo",
           "-v", f"{workdir}:/out", IMAGE] + args
    p = subprocess.run(cmd, capture_output=True, text=True)
    if p.returncode != 0:
        die("bundle tool failed:\n" + "\n".join((p.stdout + p.stderr).strip().splitlines()[-15:]))


def tool(name, args, workdir):
    docker(["cargo", "run", "-q", "-p", "xous-tools", "--features", "bao1x", "--bin", name, "--"] + args, workdir)


def runtime_image(elf_path):
    """The runtime image of an ELF (tiffin-sign-app image, in the builder image)."""
    work = tempfile.mkdtemp(prefix="tiffin-img-", dir=os.path.join(XOUS, "target"))
    try:
        shutil.copy(elf_path, os.path.join(work, "app.elf"))
        tool("tiffin-sign-app", ["image", "/out/app.elf", "/out/app.img"], work)
        with open(os.path.join(work, "app.img"), "rb") as fh:
            return fh.read()
    finally:
        shutil.rmtree(work, ignore_errors=True)


def build_bundle(pkgs):
    """Signed apps.uf2 for these packages, in order. Returns its path (in a temp dir)."""
    work = tempfile.mkdtemp(prefix="tiffin-cli-", dir=os.path.join(XOUS, "target"))
    args = ["/out/app-presign.img"]
    for p in pkgs:
        with open(os.path.join(work, p.name), "wb") as fh:
            fh.write(p.elf)
        with open(os.path.join(work, p.name + ".tfnapp"), "wb") as fh:
            fh.write(p.manifest_bytes)
        args += ["--inif", f"/out/{p.name}"]
    for p in pkgs:
        args += ["--manifest", f"{p.name}=/out/{p.name}.tfnapp"]
    args += ["--detached-offset", DETACHED_OFFSET]
    print("tiffin: building the apps bundle")
    tool("xous-create-detached-app", args, work)
    tool("xous-sign-image",
         ["--kernel-image", "/out/app-presign.img", "--kernel-key", "devkey/dev.key",
          "--kernel-output", "/out/apps.img", "--min-xous-ver", "v0.9.8-791", "--sig-length", "768",
          "--with-jump", "--bao1x", "--function-code", "app"], work)
    return os.path.join(work, "apps.uf2")


def flash(uf2):
    t = tiffinlib.Transport()
    if t.kind != "board":
        print(f"tiffin: copy {uf2} to the Dabao's UF2 drive (bootloader mode), then run `tiffin list`")
        return False
    print("tiffin: flashing through the bridge")
    p = subprocess.run([t.arg, "flash", uf2], capture_output=True, text=True)
    print("  " + (p.stdout.strip().splitlines() or ["(no output)"])[-1])
    if p.returncode != 0:
        die("flash failed")
    return True


def wait_for_apps(timeout=180):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        try:
            return tiffinlib.device_apps(tiffinlib.Transport())
        except Exception:
            time.sleep(5)
    die("the device did not answer after flashing")


def apply(pkgs, opts, expect_present=None, expect_absent=None):
    if len(pkgs) > MAX_APPS:
        die(f"at most {MAX_APPS} apps fit in a bundle")
    uf2 = build_bundle(pkgs)
    if "--no-flash" in opts:
        save_state(pkgs)
        print(f"tiffin: bundle ready: {uf2} (not flashed; local state updated)")
        return
    if not flash(uf2):
        save_state(pkgs)
        return
    save_state(pkgs)
    apps = wait_for_apps()
    if expect_present:
        p = expect_present
        ok = [a for a in apps if a["app_id"] == p.app_id and a["identity"] == p.identity[:8].hex()
              and a["status"] == "verified"]
        if not ok:
            die(f"flashed, but the device does not list {p.app_id} as verified; see `tiffin list`")
        print(f"tiffin: {p.app_id} {p.version} is in the firmware and verified (PID {ok[0]['pid']})")
    if expect_absent and any(a["app_id"] == expect_absent for a in apps):
        die(f"flashed, but the device still lists {expect_absent}")
    elif expect_absent:
        print(f"tiffin: {expect_absent} removed")


def install_bundle(spec, opts):
    need_xous()
    r = resolve(spec)
    new, warnings = checked_package(r.path)
    print(f"Put {r.label} into the firmware bundle:")
    new.describe()
    for w in warnings:
        print(f"  note         {w}")
    if new.permissions & tiffinlib.SYSTEM_PERMS:
        print("  WARNING: this app asks for SYSTEM permissions. Only install it if you trust it like the OS.")
    trust_check(new, r.pin, "--force" in opts)
    pkgs = load_state()
    if not pkgs:
        die("the local bundle set is empty; start with `tiffin init NAME...` (it must include dabao-console)")
    old = next((p for p in pkgs if p.app_id == new.app_id), None)
    action = "install"
    if old is not None:
        if old.developer != new.developer and "--force" not in opts:
            die(f"{new.app_id} in the bundle is from developer {old.developer[:8].hex()}, this package from "
                f"{new.developer[:8].hex()}; pass --force to replace it")
        if new.app_version < old.app_version and "--allow-downgrade" not in opts:
            die(f"{new.app_version} is older than the bundle's {old.app_version}; pass --allow-downgrade")
        action = "update" if new.app_version > old.app_version else "replace"
    if any(p.name == new.name and p.app_id != new.app_id for p in pkgs):
        die(f"program name {new.name} is used by another app in the bundle")
    if not confirm(f"{action} {new.app_id} in the firmware?", "--yes" in opts):
        die("cancelled")
    pkgs = [new if p.app_id == new.app_id else p for p in pkgs] if old else pkgs + [new]
    apply(pkgs, opts, expect_present=new)
    remember(new, None if os.path.exists(spec) else spec, "firmware")


def remove_bundle(app_id, opts):
    need_xous()
    pkgs = load_state()
    target = next((p for p in pkgs if p.app_id == app_id), None)
    if target is None:
        die(f"{app_id} is not in the local bundle set")
    if target.app_id == CONSOLE and "--force" not in opts:
        die("dabao-console carries the USB console the bridge needs to reflash the board; pass --force")
    if not confirm(f"remove {target.app_id} from the firmware?", "--yes" in opts):
        die("cancelled")
    apply([p for p in pkgs if p is not target], opts, expect_absent=target.app_id)
    forget_installed(app_id)


def make_package(name, out):
    need_xous()
    elf = os.path.join(XOUS, REL, name)
    manifest = elf + ".tfnapp"
    if not os.path.exists(elf) or not os.path.exists(manifest):
        die(f"no {elf} and {manifest}: build the app with a tiffin.app and TIFFIN_DEV_KEY first")
    image = runtime_image(elf)
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("tiffin-package.json", json.dumps({"format": 1, "name": name}))
        z.write(elf, "app.elf")
        z.writestr("app.img", image)
        z.write(manifest, "manifest.bin")
    return load_package(out)


def cmd_package(args):
    out = None
    if "-o" in args:
        i = args.index("-o")
        out = args[i + 1] if i + 1 < len(args) else die("-o needs a path")
        args = args[:i] + args[i + 2:]
    if len(args) != 1:
        die("usage: tiffin package NAME [-o OUT]")
    p = make_package(args[0], out or f"{args[0]}.tfn")
    print(f"{p.path}:")
    p.describe()


def cmd_init(args):
    if not args:
        die("usage: tiffin init NAME...  (program names from the xous-core build, console first)")
    tmp = tempfile.mkdtemp()
    pkgs = [make_package(n, os.path.join(tmp, f"{n}.tfn")) for n in args]
    if pkgs[0].app_id != CONSOLE:
        print(f"note: {CONSOLE} is not first; the bridge needs it to reflash the board")
    save_state(pkgs)
    shutil.rmtree(tmp, ignore_errors=True)
    print(f"local bundle set: {', '.join(p.app_id for p in pkgs)} (not flashed; this records what the firmware has)")


# older names
def cmd_load(args):
    cmd_install([a for a in args if a != "--keep"] + ([] if "--keep" in args else ["--ram"]))


def cmd_keep(args):
    cmd_install(args)


def cmd_forget(args):
    cmd_remove(args)


COMMANDS = {"list": cmd_list, "search": cmd_search, "info": cmd_info, "install": cmd_install,
            "update": cmd_update, "remove": cmd_remove, "owner": cmd_owner, "index": cmd_index,
            "doctor": cmd_doctor, "send": cmd_send, "unload": cmd_unload, "package": cmd_package,
            "init": cmd_init, "load": cmd_load, "keep": cmd_keep, "forget": cmd_forget,
            "setup": cmd_setup, "reset": cmd_reset, "backup": cmd_backup, "restore": cmd_restore,
            "sync": cmd_sync, "run": cmd_run}


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if not argv or argv[0] in ("-h", "--help", "help"):
        print(__doc__.strip())
        return
    if argv[0] in ("-V", "--version"):
        print(f"tiffin {__version__}")
        return
    fn = COMMANDS.get(argv[0])
    if fn is None and app_by_command(argv[0])[1] is not None:
        fn, argv = cmd_run, ["run"] + argv
    if fn is None:
        die(f"unknown command {argv[0]!r} (tiffin --help; an app's commands appear once it is installed or synced)")
    try:
        fn(argv[1:])
    except KeyboardInterrupt:
        die("interrupted")
