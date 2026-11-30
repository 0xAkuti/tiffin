# SPDX-License-Identifier: Apache-2.0
"""tiffin: install and use apps on a Dabao running Tiffin (docs/tiffin-cli.md).

Apps
  list                      what the device runs and keeps, with each app's RAM
  search [WORDS]            apps in your app indexes
  info SOURCE               show and check a package without installing it
  install SOURCE            install an app on the device (it starts at every boot) and its
                            commands on this computer. --ram: only until the next reboot
  update [APP_ID...]        newer releases of the apps you installed from a source
  remove APP_ID             uninstall (its keys stay; installing it again brings them back)
  stop APP_ID|PID           stop an app until the next boot (frees its RAM)
  sync [PKG...]             set up this computer for the apps already on the device
  APP COMMAND ...           an app's own commands, e.g. `tiffin totp code` (`tiffin APP help`)

Device
  setup [status]            make the device's keys, once: new recovery words shown once
                            (--new), yours (--import), or none (--no-words)
  reset                     erase the device's keys and all app data (for a new setup)
  backup FILE               save all app data (passkeys, PIN, TOTP accounts), sealed to the device
  restore FILE              put a backup's app data back (replaces what is there)
  doctor                    find the device and check everything this computer needs
  owner [show|init|enroll]  the owner key that signs app store changes
  index [list|add|remove]   your app indexes
  tui                       all of this in a full-screen terminal interface

Developers
  dev send TARGET HEX       one raw frame to an app
  dev package NAME          a signed package of an app from the xous-core build (demo apps)

SOURCE is a .tfn file, an https URL, github:OWNER/REPO[@TAG][#APP], or an app name from an index.
Options: -y/--yes answers yes to every question; --json prints data for scripts (list, search,
info, doctor, setup status). `tiffin COMMAND --help` says more.

Environment: TIFFIN_TRANSPORT picks the device (hid:/dev/hidrawN, usb:PATH, board:/path/to/board;
unset: the Dabao plugged in); TIFFIN_HOME holds this computer's state (~/.local/share/tiffin);
XOUS_CORE is the xous-core checkout for `tiffin dev`; NO_COLOR turns colours off.
"""
import argparse
import getpass
import json
import os
import sys

import tiffinlib

from . import __version__
from .errors import Cancelled, TiffinError
from .ops import RESERVED, UDEV_RULE, STORE_PLACES, Tiffin, ram_text, semver
from .ui import UI


# --- terminal output ---

class Style:
    def __init__(self, stream):
        self.on = stream.isatty() and "NO_COLOR" not in os.environ and os.environ.get("TERM") != "dumb"

    def _c(self, code, s):
        return f"\033[{code}m{s}\033[0m" if self.on else s

    def bold(self, s): return self._c("1", s)
    def dim(self, s): return self._c("2", s)
    def red(self, s): return self._c("31", s)
    def green(self, s): return self._c("32", s)
    def yellow(self, s): return self._c("33", s)
    def cyan(self, s): return self._c("36", s)


OUT = Style(sys.stdout)
ERR = Style(sys.stderr)


def table(rows, headers, right=()):
    """Aligned columns; `right` are the indexes of right-aligned columns."""
    cells = [[str(c) for c in r] for r in rows]
    widths = [max([len(h)] + [len(r[i]) for r in cells]) for i, h in enumerate(headers)]

    def line(r, style=lambda s: s):
        parts = [(r[i].rjust(widths[i]) if i in right else r[i].ljust(widths[i])) for i in range(len(r))]
        return style("  ".join(parts).rstrip())
    out = [line(list(headers), OUT.bold)]
    out += [line(r) for r in cells]
    return "\n".join(out)


def tty():
    return sys.stdin.isatty()


class TermUI(UI):
    """Questions on the terminal; `yes` answers them all (scripts)."""

    def __init__(self, yes=False, quiet=False):
        self.yes = yes
        self.quiet = quiet

    def info(self, msg):
        if not self.quiet:
            print(msg)

    def warn(self, msg):
        print(f"{OUT.yellow('warning:')} {msg}")

    def ok(self, msg):
        print(f"{OUT.green('✓')} {msg}")

    def confirm(self, question, danger=False):
        if self.yes:
            return True
        if not tty():
            raise TiffinError("not a terminal", "pass --yes to confirm")
        q = OUT.red(question) if danger else OUT.bold(question)
        return input(f"{q} [y/N] ").strip().lower() in ("y", "yes")

    def type_to_confirm(self, question, word):
        if self.yes:
            return True
        if not tty():
            raise TiffinError("not a terminal", "pass --yes to confirm")
        return input(f"{OUT.red(question)}: ").strip() == word

    def ask(self, prompt, secret=False):
        if not tty():
            line = sys.stdin.readline()
            return line.rstrip("\n") if line else None
        return getpass.getpass(f"{prompt}: ") if secret else input(f"{prompt}: ")

    def choose(self, question, options):
        if not tty():
            return None
        print(question)
        for i, (_, label) in enumerate(options, 1):
            print(f"  {i}  {label}")
        pick = input(f"{', '.join(str(i) for i in range(1, len(options) + 1))}? ").strip()
        return options[int(pick) - 1][0] if pick.isdigit() and 1 <= int(pick) <= len(options) else None

    def touch(self, what):
        print(OUT.cyan(f"Touch PB1 on the Dabao (or press PROG) to {what} ..."), flush=True)

    def progress(self, done, total, what):
        if done == 0 and not self.quiet:
            print(OUT.dim(f"uploading {what} ({total // 1024} KiB) ..."), flush=True)

    def recovery_words(self, words):
        if not tty():
            raise TiffinError("not a terminal: the words can only be shown on one")
        rows = (len(words) + 2) // 3
        print()
        for r in range(rows):
            print("   " + "".join(OUT.bold(f"{i + 1:>3}. {words[i]:<12}") for i in (r, r + rows, r + 2 * rows)
                                  if i < len(words)))
        print()
        input("Write them down, then press Enter (the words are cleared from the screen) ")
        # the screen and, where the terminal supports it, the scrollback
        print("\033[2J\033[3J\033[H", end="", flush=True)
        print("Check your paper: type these words from it.")

    def check_words(self, positions):
        return [input(f"  word {i + 1}: ") for i in positions]


def fail(e):
    print(f"{ERR.red('tiffin:')} {e.msg}", file=sys.stderr)
    if e.hint:
        print(f"  {ERR.dim('hint:')} {e.hint}", file=sys.stderr)
    return 1


def dump(value):
    print(json.dumps(value, indent=1, default=lambda o: o.hex() if isinstance(o, bytes) else str(o)))


# --- commands ---

def cmd_list(tf, a):
    s = tf.snapshot()
    if a.json:
        return dump(s.to_json())
    rows = []
    for x in s.apps:
        perms = ",".join(tiffinlib.perm_names(x["permissions"])) or "-"
        status = "" if x["status"] == "verified" else f" ({x['status']})"
        rows.append([x["pid"], (x["app_id"] or "?") + status, x["shown_version"], x["place"], ram_text(x),
                     x["host"] or "-", perms])
    print(table(rows, ["PID", "APP", "VERSION", "WHERE", "RAM KiB", "HERE", "PERMISSIONS"], right=(0, 4)))
    for x in s.stopped:
        then = (f"starts again in {x['restart_in']} s" if x["restart_in"] is not None
                else "stopped" + ("; failed too often (replug, or install it again)"
                                  if x["why"] in ("crashed", "out-of-ram") and x["kept"] else ""))
        print(f"  -  {x['app_id']}  {x['shown_version']}  " + OUT.yellow(
            f"{tiffinlib.WHY.get(x['why'], x['why'])} holding {x['ram'] // 1024} KiB"
            + (f" (exit code {x['code']})" if x["why"] == "exited" else "")) + f"; {then}")
    for x in s.stored_idle:
        print(f"  -  {x['app_id']}  {x['shown_version']}  kept, not running (starts at boot)")
    print(OUT.dim(f"WHERE: firmware, kept (starts at every boot; {s.stored_count} of {STORE_PLACES} places used), "
                  "ram (until the next reboot). RAM KiB: held now (the most it held) / its limit. "
                  "HERE: how this computer uses it."))
    print(OUT.dim(f"keys: {s.origin_text}; owner: {s.owner[:16] or 'none yet'}"))


def cmd_search(tf, a):
    hits, problems = tf.search(a.words)
    if a.json:
        return dump([h for _, h in hits])
    for url, err, have in problems:
        print(OUT.dim(f"(index {url}: {err}{'; using the last copy' if have else ''})"))
    if not hits:
        print("no apps found" + ("" if tf.home.index_urls() else " (tiffin index add URL adds an index)"))
        return
    print(table([[h["name"], h["app_id"], h["developer"][:16], h.get("description", "")] for _, h in hits],
                ["NAME", "APP", "DEVELOPER", "ABOUT"]))


def cmd_info(tf, a):
    try:
        r, p, warnings = tf.info(a.source)
    except TiffinError as e:
        if a.json:
            dump({"ok": False, "error": str(e)})
            return 1
        raise
    if a.json:
        return dump({"ok": True, "app_id": p.app_id, "version": p.version, "app_version": p.app_version,
                     "developer": p.developer.hex(), "identity": p.identity.hex(), "permissions":
                     tiffinlib.perm_names(p.permissions), "ram": p.ram, "cli": p.cli, "adapter": p.adapter,
                     "warnings": warnings, "index_developer": r.pin})
    print(f"{OUT.bold(r.label)}:")
    p.describe()
    for w in warnings:
        print(f"  note         {w}")
    print(f"  checks       {OUT.green('ok')}: signed by the developer above, and the code is what they signed")
    if r.pin:
        print(f"  index        says the developer is {r.pin[:16]}"
              + (" (matches)" if r.pin == p.developer.hex() else OUT.red(" (DOES NOT MATCH)")))


def installed_line(res):
    print(f"{OUT.green('✓')} {res['app_id']} {res['version']} is running (PID {res['pid']}, {res['seconds']} s)"
          + ("; it starts at every boot" if res["place"] == "kept" else "; until the next reboot"))
    for n in res["notes"]:
        print(f"  on this computer: {n}")


def cmd_install(tf, a):
    res = tf.install(a.source, keep=not a.ram, force=a.force)
    if res:
        installed_line(res)


def cmd_update(tf, a):
    todo = a.app_ids or list(tf.updatable())
    if not todo:
        print("nothing to update (only apps installed from a URL, github: or an index can be updated)")
    failed = 0
    for app_id in todo:
        try:
            res = tf.update(app_id, force=a.force)
            if res:
                installed_line(res)
        except Cancelled:
            raise
        except TiffinError as e:
            failed += fail(e)
    return 1 if failed else 0


def cmd_remove(tf, a):
    tf.remove(a.app_id)
    tf.ui.ok(f"{a.app_id} removed")


def cmd_stop(tf, a):
    for x in tf.stop(a.app):
        tf.ui.ok(f"stopped {x['app_id']} (PID {x['pid']}); a kept app starts again at the next boot")


def cmd_sync(tf, a):
    marks = {"ok": OUT.green("✓"), "set up": OUT.green("+"), "missing": OUT.yellow("!"), "skipped": OUT.red("x")}
    result = tf.sync(a.packages)
    for app_id, state, detail in result:
        print(f"{marks[state]} {app_id}: {detail}")
    if not result:
        print("no installed apps on the device")


def cmd_run(tf, a):
    tf.run_app(a.app, a.args, out=print)


def cmd_setup(tf, a):
    if a.status:
        origin, text = tf.setup_status()
        return dump({"origin": origin, "text": text}) if a.json else print(f"device keys: {text}")
    mode = "new" if a.new else "import" if a.import_ else "no-words" if a.no_words else None
    if mode is None:
        tf._need_unset()
        if not tty():
            raise TiffinError("not a terminal", "pass --new, --import or --no-words")
        mode = tf.ui.choose("The device has no keys yet. Choose how it gets them:", [
            ("new", "new recovery words, made by the device and shown here once (recommended)"),
            ("import", "recovery words you already have (a BIP39 phrase)"),
            ("no-words", "no recovery words: keys that never leave the device, and no backup")])
        if mode is None:
            raise Cancelled()
    if mode == "new":
        tf.setup_new(16 if a.twelve else 32)
        tf.ui.ok("the device has its keys. Your paper is now the only copy of the recovery words.")
    elif mode == "import":
        tf._need_unset()
        print("Type your recovery words (12 to 24 BIP39 words, or their first four letters), separated by spaces.")
        print("They are not shown while you type. The device keeps only a key derived from them.")
        for attempt in range(3):
            phrase = tf.ui.ask("words", secret=True) or ""
            try:
                n = tf.setup_import(phrase)
                break
            except TiffinError as e:
                if not tty() or attempt == 2 or "nothing was changed" not in (e.hint or ""):
                    raise
                print(f"  {e.msg}")
        tf.ui.ok(f"the device has its keys from your {n} words")
    else:
        tf.setup_no_words()
        tf.ui.ok("the device has its keys (no recovery words)")


def cmd_reset(tf, a):
    tf.reset()
    tf.ui.ok("keys and app data erased. Unplug the device and plug it back in so the apps start fresh, "
             "then run `tiffin setup`.")


def cmd_backup(tf, a):
    n, origin = tf.backup(a.file, force=a.force)
    tf.ui.ok(f"app data saved to {a.file} ({n // 1024} KiB, sealed).")
    print("  It opens only on this device, or on one set up with the same recovery words." if origin in (2, 3)
          else "  It opens only on this device: it has no recovery words, so a lost device takes it along.")
    print("  Passkeys made after now are not in it; restoring it brings back today's PIN retry count.")


def cmd_restore(tf, a):
    tf.restore(a.file)
    tf.ui.ok("app data restored. Unplug the device and plug it back in so the apps read it again.")


def cmd_doctor(tf, a):
    if a.udev_rule:
        sys.stdout.write(UDEV_RULE)
        return
    checks = tf.doctor()
    if a.json:
        dump([c.__dict__ for c in checks])
    else:
        for c in checks:
            print(f"{OUT.green('✓') if c.ok else OUT.red('✗')} {c.name}: {c.detail}"
                  + (f"\n    {OUT.dim('fix:')} {c.fix}" if c.fix else ""))
        bad = [c for c in checks if not c.ok]
        print(OUT.green("everything looks fine") if not bad else OUT.yellow(f"{len(bad)} to fix, see above"))
    return 1 if any(not c.ok for c in checks) else 0


def cmd_owner(tf, a):
    if a.action == "init":
        k = tf.owner_init()
        tf.ui.ok(f"owner key {k[:16]} created in {tf.home.owner_key_path}; back it up")
    elif a.action == "enroll":
        k = tf.owner_enroll()
        tf.ui.ok(f"the device's app store now belongs to owner {k[:16]}")
    else:
        dev, mine = tf.owner()
        print(f"device owner: {dev[:16] or 'none yet (tiffin install sets one up)'}")
        if mine:
            print(f"this computer's owner key: {mine[:16]}" + (" (the device's owner)" if mine == dev else ""))


def cmd_index(tf, a):
    if a.action == "add":
        tf.index_add(a.url)
    elif a.action == "remove":
        tf.index_remove(a.url)
    else:
        for url, name, n, err in tf.index_list():
            print(f"{url}  {name}  {n} apps" + (f"  ({err})" if err else ""))
        return
    print("indexes: " + (", ".join(tf.home.index_urls()) or "none"))


def cmd_tui(tf, a):
    try:
        from .tui import run
    except ImportError as e:
        raise TiffinError(f"the TUI needs the Python package `textual` ({e})", "pip install 'textual>=8.2,<9'")
    return run(tf.home, tf._spec)


def cmd_dev(tf, a):
    if a.dev == "send":
        try:
            payload = bytes.fromhex(a.hex)
        except ValueError:
            raise TiffinError("the payload must be hex")
        print(tf.send(a.target, payload).hex())
    else:
        from .devpkg import package
        out = package(a.name, a.out or f"{a.name}.tfn", a.key)
        print(f"{out}:")
        tf.load_package(out).describe()


# --- arguments ---

def parser():
    p = argparse.ArgumentParser(prog="tiffin", add_help=False, usage="tiffin [-y] [--json] COMMAND ...")
    p.add_argument("-h", "--help", action="store_true")
    p.add_argument("-V", "--version", action="store_true")
    sub = p.add_subparsers(dest="cmd", metavar="COMMAND")
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("-y", "--yes", action="store_true", help="answer yes to every question")
    common.add_argument("--json", action="store_true", help="print data for scripts")

    def cmd(name, fn, help, **kw):
        s = sub.add_parser(name, parents=[common], help=help, description=help, **kw)
        s.set_defaults(fn=fn)
        return s

    cmd("list", cmd_list, "what the device runs and keeps, with each app's RAM")
    s = cmd("search", cmd_search, "apps in your app indexes")
    s.add_argument("words", nargs="*")
    s = cmd("info", cmd_info, "show and check a package without installing it")
    s.add_argument("source", help=".tfn file, https URL, github:OWNER/REPO[@TAG][#APP], or an app name")
    s = cmd("install", cmd_install, "install an app on the device and its commands on this computer")
    s.add_argument("source", help=".tfn file, https URL, github:OWNER/REPO[@TAG][#APP], or an app name")
    s.add_argument("--ram", action="store_true", help="only until the next reboot (no owner key needed)")
    s.add_argument("--force", action="store_true", help="accept a developer other than the one known")
    s = cmd("update", cmd_update, "newer releases of the apps you installed from a source")
    s.add_argument("app_ids", nargs="*", metavar="APP_ID")
    s.add_argument("--force", action="store_true")
    s = cmd("remove", cmd_remove, "uninstall an app (its keys stay on the device)")
    s.add_argument("app_id")
    s = cmd("stop", cmd_stop, "stop an installed app until the next boot")
    s.add_argument("app", metavar="APP_ID|PID")
    s = cmd("sync", cmd_sync, "set up this computer for the apps already on the device")
    s.add_argument("packages", nargs="*", metavar="PKG", help="package files to set up from")
    s = cmd("run", cmd_run, "an app's own commands (also: tiffin APP COMMAND ...)")
    s.add_argument("app", metavar="APP")
    s.add_argument("args", nargs=argparse.REMAINDER)
    s = cmd("setup", cmd_setup, "make the device's keys, once")
    s.add_argument("status", nargs="?", choices=["status"], help="say how the device's keys were made")
    m = s.add_mutually_exclusive_group()
    m.add_argument("--new", action="store_true", help="new recovery words, made by the device and shown once")
    m.add_argument("--import", dest="import_", action="store_true", help="recovery words you already have")
    m.add_argument("--no-words", action="store_true", help="keys that never leave the device, and no backup")
    s.add_argument("--12", dest="twelve", action="store_true", help="with --new: 12 words instead of 24")
    cmd("reset", cmd_reset, "erase the device's keys and all app data")
    s = cmd("backup", cmd_backup, "save all app data, sealed to the device")
    s.add_argument("file")
    s.add_argument("--force", action="store_true", help="replace the file if it exists")
    s = cmd("restore", cmd_restore, "put a backup's app data back (replaces what is there)")
    s.add_argument("file")
    s = cmd("doctor", cmd_doctor, "find the device and check everything this computer needs")
    s.add_argument("--udev-rule", action="store_true", help="print the udev rule that lets you use the device")
    s = cmd("owner", cmd_owner, "the owner key that signs app store changes")
    s.add_argument("action", nargs="?", choices=["show", "init", "enroll"], default="show")
    s = cmd("index", cmd_index, "your app indexes")
    s.add_argument("action", nargs="?", choices=["list", "add", "remove"], default="list")
    s.add_argument("url", nargs="?")
    cmd("tui", cmd_tui, "a full-screen terminal interface for all of this")
    s = cmd("dev", cmd_dev, "developer commands")
    dev = s.add_subparsers(dest="dev", metavar="DEV_COMMAND", required=True)
    d = dev.add_parser("send", help="one raw frame to an app")
    d.add_argument("target")
    d.add_argument("hex")
    d = dev.add_parser("package", help="a signed package of an app from the xous-core build")
    d.add_argument("name")
    d.add_argument("-o", "--out")
    d.add_argument("--key", help="the developer key file (default: TIFFIN_DEV_KEY, then .keys/tiffin-dev.key)")
    return p


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    p = parser()
    # `tiffin APP COMMAND ...`: an installed app's declared commands
    first = next((i for i, x in enumerate(argv) if not x.startswith("-")), None)
    if first is not None and argv[first] not in RESERVED:
        if Tiffin().app_by_command(argv[first])[1] is None:
            return fail(TiffinError(f"unknown command {argv[first]!r}",
                                    "tiffin --help; an app's commands appear once it is installed or synced"))
        argv = argv[:first] + ["run"] + argv[first:]
    try:
        a = p.parse_args(argv)
    except SystemExit as e:
        return e.code
    if a.version:
        print(f"tiffin {__version__}")
        return 0
    if a.help or not a.cmd:
        print(__doc__.strip())
        return 0
    if a.cmd == "index" and a.action in ("add", "remove") and not a.url:
        p.parse_args(["index", "--help"])
    tf = Tiffin(ui=TermUI(yes=getattr(a, "yes", False), quiet=getattr(a, "json", False)))
    try:
        return a.fn(tf, a) or 0
    except Cancelled as e:
        return fail(e)
    except TiffinError as e:
        return fail(e)
    except KeyboardInterrupt:
        print()
        return fail(Cancelled("interrupted"))


def entry():
    sys.exit(main())


if __name__ == "__main__":
    entry()
