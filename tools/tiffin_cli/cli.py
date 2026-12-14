# SPDX-License-Identifier: Apache-2.0
"""tiffin: apps for your Dabao (https://tiffin.akuti.xyz/docs/reference/cli/).

  tiffin tui                 everything below, in a full-screen app

Apps
  list                       your apps and what they're doing
  search [WORDS]             find apps
  info SOURCE                show an app before installing it
  install SOURCE             install an app (--ram: only until the Dabao restarts)
  update [APP...]            install newer versions
  remove APP                 remove an app and its data (--keep-data: leave the data)
  stop APP                   stop an app until the Dabao restarts
  APP COMMAND ...            use an app, e.g. `tiffin totp code` (`tiffin APP help`)

Your Dabao
  setup                      set up its keys, once (with a recovery phrase)
  pair                       let this computer install and remove apps (hold the touch pad)
  lock                       end touch windows and keyboard or mouse use
  computers [rename|unpair]  the computers paired with it
  usage                      what uses its memory and storage
  firmware [ACTION]          its firmware: version; update, start straight|wait, boot
  passkeys [remove SITE|pin] passkeys on it, and the security key's PIN
  backup FILE, restore FILE  save and restore app data (passkeys, accounts)
  reset                      erase its keys and app data
  doctor                     check that everything works

With other programs
  ssh-agent                  an ssh-agent with the Dabao's SSH key
  nostr [ACTION]             the Nostr key: key, sign, encrypt, decrypt; signer (for Nostr apps)
  ethpq [sign HASH]          the post-quantum Ethereum key
  leanpq [sign HASH|status]  the PQ Account key (lean-sphincs)

More: index (app indexes), sync (set this computer up), dev (developers).
SOURCE: a .tfn file, an https URL, github:OWNER/REPO, or an app name from an index.
-y answers yes to every question; --json prints data for scripts; COMMAND --help says more.
Environment: TIFFIN_TRANSPORT picks the Dabao, TIFFIN_HOME this computer's state, NO_COLOR.
"""
import argparse
import getpass
import json
import os
import sys
import threading
import time

import tiffinlib

from . import __version__
from .errors import Cancelled, TiffinError
from .ops import BENCH_TEXT, RECONNECT, RESERVED, UDEV_RULE, Tiffin, firmware_order, ram_text
from .ui import UI

# seconds `tiffin firmware` waits for the list of releases (it shows the Dabao's state first)
UPDATE_CHECK_S = 5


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
    return "\n".join([line(list(headers), OUT.bold)] + [line(r) for r in cells])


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
        print(OUT.yellow(msg), file=sys.stderr if self.quiet else sys.stdout)

    def ok(self, msg):
        print(f"{OUT.green('✓')} {msg}")

    def confirm(self, question, danger=False):
        if self.yes:
            return True
        if not tty():
            raise TiffinError("Not a terminal", "add --yes to go ahead")
        return input(f"{OUT.red(question) if danger else OUT.bold(question)} [y/N] ").strip().lower() in ("y", "yes")

    def type_to_confirm(self, question, word, always_ask=False):
        if self.yes and not always_ask:
            return True
        if not tty():
            raise TiffinError("Not a terminal", "run it in a terminal to type the answer" if always_ask else "add --yes to go ahead")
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

    def touch(self, what, hold=False):
        how = "Hold your finger on the Dabao's touch pad for 2 seconds" if hold else "Touch the Dabao's touch pad"
        print(OUT.cyan(f"{how} to {what} (touch PC1 to refuse) …"), flush=True)

    def progress(self, done, total, what):
        if done == 0 and not self.quiet:
            print(OUT.dim(f"Sending {what} to the Dabao …"), flush=True)

    def recovery_words(self, words):
        if not tty():
            raise TiffinError("Not a terminal: the recovery phrase can only be shown on one")
        print("Your recovery phrase. Write it on paper, in order, and keep it safe and offline: anyone with")
        print("it has every key this Dabao makes. It is shown only now.\n")
        rows = (len(words) + 2) // 3
        for r in range(rows):
            print("   " + "".join(OUT.bold(f"{i + 1:>3}. {words[i]:<12}") for i in (r, r + rows, r + 2 * rows)
                                  if i < len(words)))
        print()
        input("Press Enter when you have written it down (the screen is cleared) ")
        print("\033[2J\033[3J\033[H", end="", flush=True)  # the screen, and where possible the scrollback
        print("Check your paper: type these words from it.")

    def check_words(self, positions):
        return [input(f"  word {i + 1}: ") for i in positions]


def fail(e):
    print(f"{ERR.red('✗')} {e.msg}", file=sys.stderr)
    if e.hint:
        print(f"  {ERR.dim(e.hint)}", file=sys.stderr)
    return 1


def dump(value):
    print(json.dumps(value, indent=1, default=lambda o: o.hex() if isinstance(o, bytes) else str(o)))


# --- commands ---

def unlocked_text(x):
    """`Unlocked, 4 min` for an app with an open touch window (docs/touch.md), else ""."""
    left = x.get("touch_left")
    if not left:
        return ""
    return f"unlocked, {(left + 59) // 60} min" if left > 60 else f"unlocked, {left} s"


def status_text(x, status):
    u = unlocked_text(x)
    return f"{status} ({OUT.yellow(u)})" if u else status


def print_usb(s):
    """The Dabao's USB devices and the apps behind them, as `tiffin list` shows them."""
    rows, off = s.usb_devices()
    if not rows:
        return
    print()
    print(table([[r["title"], ", ".join(r["apps"]) or "Built in"] for r in rows], ["USB DEVICE", "APP"]))
    for o in off:
        print(OUT.yellow(f"{o['app']}: not connected, {o['why']}"))
    if s.usb["reconnect"]:
        print(OUT.yellow(RECONNECT))


def cmd_list(tf, a):
    s = tf.snapshot()
    if a.json:
        return dump(s.to_json())
    apps = [x for x in s.apps if x["runtime"] or a.verbose]
    if a.verbose:
        rows = [[x["pid"], x["title"], x["app_id"] or "?", x["shown_version"], status_text(x, x["status"]), ram_text(x),
                 x["host"] or "-", ",".join(tiffinlib.perm_names(x["permissions"])) or "-"] for x in apps]
        print(table(rows, ["PID", "APP", "ID", "VERSION", "STATUS", "MEMORY KiB", "HERE", "PERMISSIONS"], right=(0, 5)))
    else:
        rows = [[x["title"], x["shown_version"], status_text(x, "Running" if x["place"] == "kept" else x["status"]),
                 f"{x['ram'] // 1024} of {x['ram_limit'] // 1024} KiB" if x.get("ram") and x.get("ram_limit") else ""]
                for x in apps]
        rows += [[x["title"], x["shown_version"], OUT.yellow(x["status"]), ""] for x in s.stopped]
        rows += [[x["title"], x["shown_version"], x["status"], ""] for x in s.stored_idle]
        if rows:
            print(table(rows, ["APP", "VERSION", "STATUS", "MEMORY"]))
        else:
            print("No apps yet: tiffin search, then tiffin install NAME")
    if any(x.get("touch_left") for x in s.apps):
        print(OUT.dim("Unlocked apps answer without a touch until then. tiffin lock (or a touch of PC1) ends it now."))
    if s.ram_room is not None:
        print(OUT.dim(f"Room for more apps: {s.ram_room // 1024} KiB of RAM"))
    print_usb(s)
    if s.bench:
        print(OUT.yellow(BENCH_TEXT))
    if not s.origin:
        print(OUT.yellow("The Dabao isn't set up yet: tiffin setup"))
    elif not s.paired:
        print(OUT.dim("This computer isn't paired, so it can't install apps: tiffin pair"))


def cmd_lock(tf, a):
    n = tf.lock()
    if a.json:
        return dump({"closed": n})
    print(("Locked: 1 app needs a touch again" if n == 1 else f"Locked: {n} apps need a touch again") if n else "Nothing was unlocked")


def cmd_search(tf, a):
    hits, problems = tf.search(a.words)
    if a.json:
        return dump([h for _, h in hits])
    for url, err, have in problems:
        print(OUT.dim(f"(couldn't read {url}{': using the last copy' if have else ''})"))
    if not hits:
        print("No apps found" + ("" if tf.home.index_urls() else " (add an index: tiffin index add URL)"))
        return
    print(table([[h.get("title") or h["name"], h["name"], h.get("description", "")] for _, h in hits],
                ["APP", "INSTALL AS", "ABOUT"]))


def cmd_info(tf, a):
    try:
        r, p, _ = tf.info(a.source)
    except TiffinError as e:
        if a.json:
            dump({"ok": False, "error": str(e)})
            return 1
        raise
    same = r.pin == p.developer.hex()
    if a.json:
        return dump({"ok": True, "app_id": p.app_id, "title": p.title, "about": p.about, "version": p.version,
                     "developer": p.developer.hex(), "identity": p.identity.hex(),
                     "permissions": tiffinlib.perm_names(p.permissions),
                     "wallets": [tiffinlib.wallet_path_str(w) for w in p.wallets],
                     "usb": [{k: v for k, v in e.items() if k != "descriptor"} for e in p.usb],
                     "ram": p.ram, "cli": p.cli,
                     "screen": p.screen, "adapter": p.adapter, "index_developer": r.pin,
                     "developer_name": r.pin_name or p.host.get("developer"),
                     "developer_named_by": "index" if r.pin_name else ("package" if p.host.get("developer") else None),
                     "developer_url": r.pin_url, "website": (r.homepage if same else None) or p.website})
    p.describe(index_name=r.pin_name if same else None, index_url=r.pin_url if same else None,
               website=r.homepage if same else None)
    if r.source:
        print(f"  {'From':10} {r.label}")
    print(f"  {'Checked':10} {OUT.green('signed by its developer')}")
    if r.pin:
        print(f"  {'Index':10} " + ("names the same developer" if r.pin == p.developer.hex()
                                    else OUT.red(f"names another developer ({r.pin[:16]})")))


def installed_line(res):
    print(f"{OUT.green('✓')} {res['title']} {res['version']} is "
          + ("installed" if res["place"] == "kept" else "running until the Dabao restarts"))
    for n in res["notes"]:
        print(f"  {n}")


def cmd_install(tf, a):
    res = tf.install(a.source, keep=not a.ram, force=a.force)
    if res:
        installed_line(res)


def app_id_of(tf, name):
    """An app id from what people type: an id, an app's command name, its title, or the last part
    of its id (`age` for io.github.0xakuti.tiffin.age) when only one app has it."""
    found = tf.app_by_command(name)[0]
    if found:
        return found
    installed = tf.home.installed()
    for app_id, rec in installed.items():
        if (rec.get("host") or {}).get("title", "").lower() == name.lower():
            return app_id
    last = [app_id for app_id in installed if app_id.rsplit(".", 1)[-1].lower() == name.lower()]
    return last[0] if len(last) == 1 else name


def cmd_update(tf, a):
    todo = [app_id_of(tf, x) for x in a.apps] or list(tf.updatable())
    if not todo:
        print("Nothing to update (apps installed from files are updated by installing the new file)")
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
    # data a removed app left: `tiffin usage` lists it by identity
    hit = [o["identity"] for o in tf.usage()["orphans"] if o["identity"].startswith(a.app.lower())] \
        if all(c in "0123456789abcdef" for c in a.app.lower()) and len(a.app) >= 8 and tf.app_data() else []
    if len(hit) == 1:
        if not tf.ui.confirm(f"Delete the data of app {hit[0][:16]}? It can't come back.", danger=True):
            raise Cancelled()
        tf.wipe_data(hit[0])
        tf.ui.ok("Its data is deleted")
        return
    app_id = app_id_of(tf, a.app)
    title = tf.title_of(app_id)
    wiped = tf.remove(app_id, keep_data=a.keep_data)
    tf.ui.ok(f"{title} removed" + (" with its data" if wiped else ""))


def cmd_stop(tf, a):
    for x in tf.stop(app_id_of(tf, a.app)):
        tf.ui.ok(f"{tf.title_of(x['app_id'])} stopped until the Dabao restarts")


def cmd_start(tf, a):
    app_id = app_id_of(tf, a.app)
    tf.start(app_id)
    tf.ui.ok(f"{tf.title_of(app_id)} started")


def cmd_sync(tf, a):
    result = tf.sync(a.packages)
    for title, state, detail in result:
        print(f"{OUT.yellow('!') if state == 'missing' else OUT.green('✓')} {title}: {detail}")
    if not result:
        print("No apps on the Dabao yet")


def cmd_run(tf, a):
    tf.run_app(a.app, a.args, out=print)


def cmd_setup(tf, a):
    if a.action == "status":
        origin, text = tf.setup_status()
        return dump({"origin": origin, "text": text}) if a.json else print(text)
    if a.action == "verify":
        return cmd_setup_verify(tf, a)
    mode = "new" if a.new else "import" if a.import_ else None
    if mode is None:
        tf._need_unset()
        if not tty():
            raise TiffinError("Not a terminal", "choose: --new or --import")
        mode = tf.ui.choose("How should the Dabao get its keys?", [
            ("new", "A new recovery phrase, shown once (recommended)"),
            ("import", "A recovery phrase you already have")])
        if mode is None:
            raise Cancelled()
    if mode == "new":
        tf.setup_new(16 if a.twelve else 32)
        tf.ui.ok("Your Dabao is set up. The paper is the only copy of your recovery phrase.")
    elif mode == "import":
        tf._need_unset()
        print("Type your recovery phrase (12 to 24 words, or their first four letters). It isn't shown.")
        for attempt in range(3):
            phrase = tf.ui.ask("Recovery phrase", secret=True) or ""
            try:
                tf.setup_import(phrase)
                break
            except TiffinError as e:
                if not tty() or attempt == 2 or "nothing was changed" not in (e.hint or ""):
                    raise
                print(f"  {e.msg}")
        tf.ui.ok("Your Dabao is set up from your recovery phrase.")


def cmd_setup_verify(tf, a):
    print("Type your recovery phrase (or the first four letters of each word). It isn't shown.")
    phrase = tf.ui.ask("Recovery phrase", secret=True) or ""
    ok = tf.verify_phrase(phrase)
    del phrase
    if a.json:
        return dump({"matches": ok})
    if not ok:
        raise TiffinError("That isn't this Dabao's recovery phrase", "check the words and their order")
    tf.ui.ok("Your recovery phrase matches this Dabao")


def cmd_pair(tf, a):
    tf.pair(a.name)
    tf.ui.ok("This computer is paired: it can install and remove apps")


def cmd_computers(tf, a):
    if a.action in ("unpair", "rename"):
        if not a.key:
            raise TiffinError("Which one?", f"tiffin computers {a.action} NAME|KEY (or: this)")
        if a.action == "unpair":
            tf.unpair(a.key)
            tf.ui.ok("Unpaired")
        else:
            if not a.name:
                raise TiffinError("What should it be called?", "tiffin computers rename this \"Work laptop\"")
            tf.rename(a.key, " ".join(a.name))
            tf.ui.ok("Renamed")
        return
    comps = tf.computers()
    if a.json:
        return dump([{"key": k, "this": me, "name": n} for k, me, n in comps])
    rows = [[n or OUT.dim("(no name)"), k[:16], OUT.green("this computer") if me else ""] for k, me, n in comps]
    if rows:
        print(table(rows, ["NAME", "KEY", ""]))
    if not comps:
        print("No computer is paired yet: tiffin pair")
    elif not any(me for _, me, _ in comps):
        print(OUT.dim("This computer isn't one of them: tiffin pair"))


def cmd_firmware(tf, a):
    if a.action == "boot":
        tf.boot_from_bootloader()
        tf.ui.ok("Tiffin is starting")
        return
    if a.action == "start":
        if a.how not in ("straight", "wait"):
            raise TiffinError("How should it start?", "tiffin firmware start straight|wait")
        waits = tf.set_boot_wait(a.how == "wait")
        tf.ui.ok("The Dabao waits in its bootloader at every start" if waits else "Tiffin starts straight away")
        return
    if a.action == "update":
        what = tf.update_firmware(a.source, a.wait, a.force)
        if what:
            tf.ui.ok(f"{what} installed; the Dabao is starting" + (" (it waits in its bootloader: press PROG)" if a.wait else ""))
        else:
            print(OUT.dim("--force installs it again"))
        return
    # the update check runs while the Dabao answers, and gets UPDATE_CHECK_S in all
    found = {}

    def check():
        try:
            found["releases"] = tf.firmware_releases(a.source, timeout=UPDATE_CHECK_S)[0]
        except TiffinError:
            found["releases"] = []

    checker = threading.Thread(target=check, daemon=True)
    started = time.monotonic()
    checker.start()
    s = tf.snapshot()

    def newest():
        checker.join(max(0, started + UPDATE_CHECK_S - time.monotonic()))
        releases = found.get("releases") or []
        return releases[0] if releases else None

    if a.json:
        n = newest()
        return dump({"version": s.firmware[0] if s.firmware else None, "build": s.firmware[1] if s.firmware else None,
                     "bench": s.bench, "usb": s.usb, "boot_wait": s.boot_wait, "newest": n["version"] if n else None})
    if not s.firmware:
        print("Tiffin firmware from before 2026-12-03 (it doesn't say its version): tiffin firmware update")
        return
    print(f"Tiffin {s.firmware[0]}" + (" (wallet build)" if s.firmware[1] == "ledger" else ""))
    if s.usb and s.usb["reconnect"]:
        print(OUT.yellow(RECONNECT))
    if s.bench:
        print(OUT.yellow(BENCH_TEXT))
    if s.boot_wait is not None:
        print("Starts Tiffin straight away" if not s.boot_wait else
              "Waits in its bootloader at every start until PROG is pressed (tiffin firmware start straight)")
    n = newest()
    if n and firmware_order(n["version"]) > firmware_order(s.firmware[0]):
        print(OUT.yellow(f"{n['version']} is out: tiffin firmware update"))
    elif n:
        print(OUT.dim("Up to date"))
    else:
        print(OUT.dim("Couldn't check for updates"))


def kib(n):
    return f"{(n + 1023) // 1024} KiB" if n < 1024 * 1024 else f"{n / 1048576:.1f} MiB"


def cmd_usage(tf, a):
    u = tf.usage()
    if a.json:
        return dump(u)
    total = u.get("ram", (0, 0))[0]
    print(OUT.bold(f"Memory (RAM): {kib(total - u['room'])} of {kib(total)} used, {kib(u['room'])} free"))
    rows = [["Firmware and services", kib(u["system"]), ""]]
    if u["reserve"]:
        rows.append(["Kept free for the system", kib(u["reserve"]), ""])
    rows += [[r["title"], kib(r["ram"]), kib(r["ram_limit"]) if r["ram_limit"] else "-"] for r in u["apps"] if r["ram"]]
    print(table(rows, ["", "RAM", "UP TO"]))
    if u["kept"]:
        print(OUT.dim(f"{kib(u['kept'])} is kept for running apps to grow up to their limits"))
    st_total, st_used = u.get("store", (0, 0))
    slots, used, slot = u.get("data", (0, 0, 512))
    print()
    print(OUT.bold(f"Storage: apps {kib(st_used)} of {kib(st_total)}, app data {kib(used * slot)} of {kib(slots * slot)}"))
    rows = [["Firmware (fixed)", kib(u["rram"][1]) if "rram" in u else "-", "", ""]]
    rows += [[r["title"], kib(r["stored"]) if r["stored"] else "-", kib(r["data"]) if r["data"] else "-",
              {"firmware": "built in", "ram": "until restart"}.get(r["place"], "")] for r in u["apps"]]
    rows += [[OUT.yellow("Removed app " + o["identity"][:16]), "-", kib(o["data"]), "data left"] for o in u["orphans"]]
    print(table(rows, ["", "CODE", "DATA", ""]))
    if u["orphans"]:
        print(OUT.dim("Data of removed apps comes back if they are installed again. tiffin remove ID deletes it."))


def cmd_passkeys(tf, a):
    if a.action == "pin":
        done = tf.set_pin()
        tf.ui.ok(f"PIN {done}. Browsers ask for it when you sign in with a passkey.")
        return
    if a.action == "remove":
        if not a.site:
            raise TiffinError("Which one?", "tiffin passkeys remove SITE [USER]")
        p = tf.find_passkey(a.site, a.user)
        tf.remove_passkey(p)
        tf.ui.ok(f"Passkey for {p['user']} at {p['site']} removed")
        return
    keys, (stored, room) = tf.passkeys()
    if a.json:
        return dump({"passkeys": keys, "stored": stored, "room": room})
    if keys:
        print(table([(p["site"], p["user"], p["name"]) for p in keys], ("SITE", "USER", "NAME")))
    else:
        print("No passkeys yet. Websites make one when you choose to sign in with a passkey.")
    print(OUT.dim(f"{stored} stored, room for {room} more"))


def cmd_ssh_agent(tf, a):
    from . import ssh_agent
    dev = tf.call(ssh_agent.Device)
    if a.pq and dev.pq_public is None:
        raise TiffinError("No post-quantum key", "the SSH key app is older than 1.3: tiffin install ssh")
    if a.key:
        print(dev.authorized_key(pq=a.pq))
        return
    path = a.socket or ssh_agent.default_socket()
    # as ssh-agent prints it, for `eval $(tiffin ssh-agent &)` style use
    print(f"SSH_AUTH_SOCK={path}; export SSH_AUTH_SOCK;", flush=True)
    print(OUT.dim(f"Key: {dev.authorized_key()}"), file=sys.stderr)
    if dev.pq_public is not None:
        print(OUT.dim("Post-quantum key: tiffin ssh-agent --key --pq (OpenSSH 10.6 and later)"), file=sys.stderr)
    print(OUT.dim("Each signature needs a touch of the Dabao. Ctrl-C stops the agent."), file=sys.stderr)
    try:
        ssh_agent.serve(dev, path)
    except KeyboardInterrupt:
        pass


def cmd_nostr(tf, a):
    from . import nostr
    try:
        dev = tf.call(nostr.Device)
    except nostr.NostrError as e:
        raise TiffinError(str(e), "is the Nostr app installed and running? tiffin install nostr")
    pub = dev.public.hex()

    def touch(what):
        if not a.json:
            print(OUT.dim(f"Touch the Dabao to {what} (hold 2 s: no more touches for 5 minutes) …"), file=sys.stderr, flush=True)

    def text_arg():
        t = " ".join(a.args[1:]) if len(a.args) > 1 else sys.stdin.read()
        if not t:
            raise TiffinError("Nothing to work on", "give the text after the key, or on standard input")
        return t

    def peer():
        if not a.args:
            raise TiffinError("Whose key?", f"tiffin nostr {a.action} NPUB_OR_HEX TEXT")
        return nostr.parse_pubkey(a.args[0])

    try:
        if a.action == "key":
            if a.json:
                print(json.dumps({"pubkey": pub, "npub": nostr.npub(dev.public)}))
            else:
                print(nostr.npub(dev.public))
                print(OUT.dim(pub))
        elif a.action == "sign":
            src = a.args[0] if a.args else "-"
            raw = sys.stdin.read() if src == "-" else open(src).read()
            try:
                ev = json.loads(raw)
            except ValueError:
                raise TiffinError("Not an event", 'give JSON such as {"kind": 1, "content": "hello", "tags": []}')
            touch(f"sign this kind {ev.get('kind')} event")
            print(json.dumps(dev.sign_event(ev), ensure_ascii=False))
        elif a.action == "encrypt":
            p_, t = peer(), text_arg()
            touch("encrypt")
            print(dev.encrypt(p_, t.rstrip("\n")))
        elif a.action == "decrypt":
            p_, t = peer(), text_arg()
            touch("decrypt")
            print(dev.decrypt(p_, t.strip()))
        elif a.action == "signer":
            run_signer(tf, a, dev)
    except (nostr.NostrError, OSError) as e:
        raise TiffinError(str(e))


def cmd_ethpq(tf, a):
    from . import ethpq
    dev = tf.call(ethpq.Device)
    live = sys.stderr.isatty() and not a.json

    def progress(part):
        if live:
            print(f"\r{OUT.dim(f'Working … {part:4.0%}')}", end="", file=sys.stderr, flush=True)

    def clear():
        if live:
            print("\r\033[K", end="", file=sys.stderr, flush=True)

    try:
        if a.action == "key":
            key = dev.key(progress)
            clear()
            if a.json:
                return dump({"key": "0x" + key.hex()})
            print("0x" + key.hex())
            return
        try:
            digest = bytes.fromhex((a.hash or "").removeprefix("0x"))
        except ValueError:
            digest = b""
        if len(digest) != 32:
            raise TiffinError("Which hash?", "tiffin ethpq sign 0x… (32 bytes)")
        if not a.json:
            print(OUT.dim("Touch the Dabao to sign …"), file=sys.stderr, flush=True)
        sig = dev.sign(digest, progress)
        clear()
        if a.json:
            return dump({"signature": "0x" + sig.hex(), "ms": dev.ms})
        print("0x" + sig.hex())
    except ethpq.EthPqError as e:
        clear()
        raise TiffinError(str(e))


def cmd_leanpq(tf, a):
    from . import leanpq
    dev = tf.call(leanpq.Device)
    live = sys.stderr.isatty() and not a.json

    def progress(part):
        if live:
            print(f"\r{OUT.dim(f'Working … {part:4.0%}')}", end="", file=sys.stderr, flush=True)

    def clear():
        if live:
            print("\r\033[K", end="", file=sys.stderr, flush=True)

    try:
        if a.action in ("key", "status"):
            key = dev.key(progress)
            clear()
            s = dev.status()
            if a.json:
                return dump({"key": "0x" + key.hex(), "used": s["used"], "limit": s["limit"]})
            print("0x" + key.hex())
            if a.action == "status":
                print(f"Signatures: {s['used']:,} of {s['limit']:,}")
            return
        try:
            digest = bytes.fromhex((a.hash or "").removeprefix("0x"))
        except ValueError:
            digest = b""
        if len(digest) not in (32, leanpq.MESSAGE_LEN):
            raise TiffinError("Which hash?", "tiffin leanpq sign 0x… (32 bytes)")
        if not a.json:
            print(OUT.dim("Touch the Dabao to sign …"), file=sys.stderr, flush=True)
        sig = dev.sign(digest, progress)
        clear()
        if a.json:
            return dump({"signature": "0x" + sig.hex(), "ms": dev.ms})
        print("0x" + sig.hex())
    except leanpq.LeanPqError as e:
        clear()
        raise TiffinError(str(e))


def run_signer(tf, a, dev):
    """`tiffin nostr signer`: a NIP-46 remote signer for Nostr apps, until Ctrl-C."""
    from . import nostr
    home = tf.home.path
    state = nostr.load_state(home)
    if a.new:
        state = {}
    if a.relay:
        state["relays"] = a.relay
    say = lambda m: print(OUT.dim(m), file=sys.stderr, flush=True)
    s = nostr.Signer(dev, state, lambda st: nostr.save_state(home, st), log=say)
    print(f"Nostr public key: {nostr.npub(dev.public)}", flush=True)
    if a.connect:
        client = s.connect_to(a.connect)
        print(f"App {client.hex()[:8]}… connected", flush=True)
    else:
        print("In your Nostr app, choose bunker login and paste this address:")
        print(f"  {s.uri()}", flush=True)
        print(OUT.dim("Each address works for one app. Run this again for the next."), flush=True)
    known = len(state.get("clients", {}))
    if known:
        say(f"{known} app{'' if known == 1 else 's'} already connected")
    say("Touch PB1 to approve each request, or hold it for 2 seconds to approve everything for 5 minutes. Ctrl-C to stop.")
    try:
        s.run()
    except KeyboardInterrupt:
        pass


def cmd_reset(tf, a):
    tf.reset()
    tf.ui.ok("Erased. Unplug the Dabao and plug it back in, then: tiffin setup")


def cmd_backup(tf, a):
    n, origin = tf.backup(a.file, force=a.force)
    tf.ui.ok(f"App data saved to {a.file} ({n // 1024} KiB, encrypted)")
    print("  It opens only on this Dabao" + (", or one set up with the same recovery phrase." if origin in (2, 3) else "."))


def cmd_restore(tf, a):
    tf.restore(a.file)
    tf.ui.ok("Restored. Unplug the Dabao and plug it back in so its apps read the data again.")


def cmd_doctor(tf, a):
    if a.udev_rule:
        sys.stdout.write(UDEV_RULE)
        return
    if a.log:
        sys.stdout.write(tf.device_log())
        return
    checks = tf.doctor()
    if a.json:
        dump([c.__dict__ for c in checks])
    else:
        for c in checks:
            print(f"{OUT.green('✓') if c.ok else OUT.red('✗')} {c.name}: {c.detail}" + (f"\n    {OUT.dim(c.fix)}" if c.fix else ""))
        bad = [c for c in checks if not c.ok]
        print(OUT.green("Everything looks fine") if not bad else OUT.yellow(f"{len(bad)} to fix"))
    return 1 if any(not c.ok for c in checks) else 0


def cmd_index(tf, a):
    if a.action == "add":
        tf.index_add(a.url)
    elif a.action == "remove":
        tf.index_remove(a.url)
    else:
        for url, name, n, err in tf.index_list():
            print(f"{url}  {name}  {n} apps" + (f"  (couldn't read: {err})" if err else ""))
        return
    print("Indexes: " + (", ".join(tf.home.index_urls()) or "none"))


def cmd_tui(tf, a):
    try:
        from .tui import run
    except ImportError as e:
        raise TiffinError(f"The full-screen app needs the Python package textual ({e})", "pip install 'textual>=8.2,<9'")
    return run(tf.home, tf._spec)


def cmd_dev(tf, a):
    if a.dev == "send":
        try:
            payload = bytes.fromhex(a.hex)
        except ValueError:
            raise TiffinError("The payload must be hex")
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
    p.add_argument("-y", "--yes", action="store_true")
    p.add_argument("--json", action="store_true")
    sub = p.add_subparsers(dest="cmd", metavar="COMMAND")
    common = argparse.ArgumentParser(add_help=False)
    # also after the command; SUPPRESS keeps a flag given before it
    common.add_argument("-y", "--yes", action="store_true", default=argparse.SUPPRESS,
                        help="answer yes to every question")
    common.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="print data for scripts")

    def cmd(name, fn, help, **kw):
        s = sub.add_parser(name, parents=[common], help=help, description=help, **kw)
        s.set_defaults(fn=fn)
        return s

    s = cmd("list", cmd_list, "your apps, what they're doing, and the Dabao's USB devices")
    s.add_argument("-v", "--verbose", action="store_true", help="ids, memory and permissions too")
    s = cmd("search", cmd_search, "find apps in your app indexes")
    s.add_argument("words", nargs="*")
    s = cmd("info", cmd_info, "show an app before installing it")
    s.add_argument("source", help=".tfn file, https URL, github:OWNER/REPO[@TAG][#APP], or an app name")
    s = cmd("install", cmd_install, "install an app")
    s.add_argument("source", help=".tfn file, https URL, github:OWNER/REPO[@TAG][#APP], or an app name")
    s.add_argument("--ram", action="store_true", help="only until the Dabao restarts")
    s.add_argument("--force", action="store_true", help="accept a developer other than the one known")
    s = cmd("update", cmd_update, "install newer versions of your apps")
    s.add_argument("apps", nargs="*", metavar="APP")
    s.add_argument("--force", action="store_true")
    s = cmd("remove", cmd_remove, "remove an app and its data on the Dabao")
    s.add_argument("app", metavar="APP", help="an app, or the identity of a removed app whose data is left")
    s.add_argument("--keep-data", action="store_true", help="leave its data: installing it again brings it back")
    s = cmd("stop", cmd_stop, "stop an app until the Dabao restarts")
    s.add_argument("app", metavar="APP")
    s = cmd("start", cmd_start, "start an installed app that isn't running")
    s.add_argument("app", metavar="APP")
    s = cmd("sync", cmd_sync, "set this computer up for the apps on the Dabao")
    s.add_argument("packages", nargs="*", metavar="PKG", help="package files of apps loaded until restart")
    s = cmd("run", cmd_run, "an app's commands (also: tiffin APP COMMAND ...)")
    s.add_argument("app", metavar="APP")
    s.add_argument("args", nargs=argparse.REMAINDER)
    s = cmd("setup", cmd_setup, "set up the Dabao's keys, once")
    s.add_argument("action", nargs="?", choices=["status", "verify"],
                   help="status: how the keys were set up; verify: check your recovery phrase")
    m = s.add_mutually_exclusive_group()
    m.add_argument("--new", action="store_true", help="a new recovery phrase, shown once")
    m.add_argument("--import", dest="import_", action="store_true", help="a recovery phrase you already have")
    s.add_argument("--12", dest="twelve", action="store_true", help="with --new: 12 words instead of 24")
    s = cmd("pair", cmd_pair, "let this computer install and remove apps (hold the touch pad)")
    s.add_argument("--name", help="what the Dabao calls this computer (default: its host name)")
    cmd("lock", cmd_lock, "end every touch window and keyboard or mouse use: apps need a touch again")
    s = cmd("computers", cmd_computers, "the computers paired with the Dabao")
    s.add_argument("action", nargs="?", choices=["list", "rename", "unpair"], default="list")
    s.add_argument("key", nargs="?", help="a computer's name, the start of its key, or: this")
    s.add_argument("name", nargs="*", help="rename: its new name")
    cmd("usage", cmd_usage, "what uses the Dabao's memory and storage")
    s = cmd("firmware", cmd_firmware, "the Dabao's firmware: version, updates, how it starts")
    s.add_argument("action", nargs="?", choices=["status", "update", "start", "boot"], default="status")
    s.add_argument("how", nargs="?", help="start: straight (the default) or wait (in the bootloader, for developers)")
    s.add_argument("--from", dest="source", help="update: a firmware list (index.json, path or https URL) or a .uf2 file")
    s.add_argument("--wait", action="store_true", help="update: keep waiting in the bootloader at every start")
    s.add_argument("--force", action="store_true", help="update: install even if it isn't newer")
    s = cmd("passkeys", cmd_passkeys, "the passkeys on the Dabao, and the security key's PIN")
    s.add_argument("action", nargs="?", choices=["list", "remove", "pin"], default="list")
    s.add_argument("site", nargs="?", help="remove: the website, as listed")
    s.add_argument("user", nargs="?", help="remove: the user, if the site has several")
    s = cmd("ssh-agent", cmd_ssh_agent, "an ssh-agent with the Dabao's SSH key (each signature needs a touch)")
    s.add_argument("--key", action="store_true", help="print the public key for authorized_keys, and stop")
    s.add_argument("--pq", action="store_true", help="with --key: the post-quantum key (ssh-mldsa44-ed25519, OpenSSH 10.6+)")
    s.add_argument("--socket", help="where to listen (default: $XDG_RUNTIME_DIR/tiffin-ssh-agent.sock)")
    s = cmd("nostr", cmd_nostr, "the Dabao's Nostr key: sign, encrypt, and a remote signer for Nostr apps")
    s.add_argument("action", nargs="?", choices=["key", "sign", "encrypt", "decrypt", "signer"], default="key")
    s.add_argument("args", nargs="*", help="sign: an event file (or - for standard input); encrypt|decrypt: NPUB TEXT")
    s.add_argument("--relay", action="append", help="signer: a relay to listen on (repeat; default: relay.nsec.app, nos.lol)")
    s.add_argument("--connect", metavar="URI", help="signer: answer an app's nostrconnect:// address")
    s.add_argument("--new", action="store_true", help="signer: a new signer key (apps connected before must connect again)")
    s = cmd("ethpq", cmd_ethpq, "the Dabao's post-quantum Ethereum key (leanSPHINCS)")
    s.add_argument("action", nargs="?", choices=["key", "sign"], default="key")
    s.add_argument("hash", nargs="?", help="sign: the 32-byte hash, in hex")
    s = cmd("leanpq", cmd_leanpq, "the Dabao's PQ Account key (leanSPHINCS of ethereum/lean-sphincs)")
    s.add_argument("action", nargs="?", choices=["key", "status", "sign"], default="key")
    s.add_argument("hash", nargs="?", help="sign: the 32-byte hash (or 40-byte message), in hex")
    cmd("reset", cmd_reset, "erase the Dabao's keys and all app data")
    s = cmd("backup", cmd_backup, "save all app data, encrypted for this Dabao")
    s.add_argument("file")
    s.add_argument("--force", action="store_true", help="replace the file if it exists")
    s = cmd("restore", cmd_restore, "put a backup's app data back")
    s.add_argument("file")
    s = cmd("doctor", cmd_doctor, "check that everything works")
    s.add_argument("--udev-rule", action="store_true", help="print the udev rule that lets you use the Dabao")
    s.add_argument("--log", action="store_true", help="print the Dabao's recent log (paired computers)")
    s = cmd("index", cmd_index, "your app indexes")
    s.add_argument("action", nargs="?", choices=["list", "add", "remove"], default="list")
    s.add_argument("url", nargs="?")
    cmd("tui", cmd_tui, "the full-screen app")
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
    # `tiffin APP COMMAND ...`: an installed app's commands
    first = next((i for i, x in enumerate(argv) if not x.startswith("-")), None)
    if first is not None and argv[first] not in RESERVED:
        probe = Tiffin()
        if probe.app_by_command(argv[first])[1] is None:
            try:
                probe.learn_from_device()  # an app installed from another computer
            except TiffinError:
                pass
        if probe.app_by_command(argv[first])[1] is None:
            return fail(TiffinError(f"Unknown command {argv[first]!r}", "tiffin --help"))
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
    except TiffinError as e:
        return fail(e)
    except KeyboardInterrupt:
        print()
        return fail(Cancelled("Cancelled"))


def entry():
    sys.exit(main())


if __name__ == "__main__":
    entry()
