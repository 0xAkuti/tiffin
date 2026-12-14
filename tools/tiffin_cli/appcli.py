# SPDX-License-Identifier: Apache-2.0
"""Declared app commands (docs/app-commands.md).

A package can declare the commands its app answers (`cli` in tiffin-package.json, signed with
the package): how each command's arguments are read, how they are encoded into a frame for the
app, and how the reply is shown. `tiffin APP COMMAND ...` runs them, so most apps need no
program of their own on the computer, and no developer code runs here.
"""
import base64
import os
import re
import struct
import sys
import time

import tiffinlib

NAME_RE = re.compile(r"^[a-z][a-z0-9-]{0,31}$")
FIELD_RE = re.compile(r"^[a-z_][a-z0-9_]{0,31}$")
ARG_TYPES = ("text", "int", "base32", "hex", "choice")
# frame field encodings: (struct format or None, kind)
ENCODINGS = {"u8": "<B", "u16": "<H", "u32": "<I", "u64": "<Q", "i64": "<q",
             "str8": None, "bytes8": None, "bytes": None}
NUMBER_ENCODINGS = ("u8", "u16", "u32", "u64", "i64")
# reply fields also take `text` (the rest, as UTF-8); `bytes` and `text` (the rest) come last
REPLY_ENCODINGS = [e for e in ENCODINGS] + ["text"]
NOW = "@now"
TEMPLATE_RE = re.compile(r"\{([a-z_][a-z0-9_]*)(?::([<>]?)(0?)([0-9]{1,2}|[a-z_][a-z0-9_]*))?\}")
MAX_COMMANDS, MAX_ARGS, MAX_ITEMS, MAX_TEXT = 32, 16, 32, 300
MAX_PAYLOAD = 2048
TOUCH_TIMEOUT = 30.0


class SchemaError(ValueError):
    pass


class CommandError(RuntimeError):
    pass


def _text(v, what, limit=MAX_TEXT):
    if not isinstance(v, str) or len(v) > limit or any(ord(c) < 32 for c in v):
        raise SchemaError(f"{what}: want a line of text (up to {limit} characters)")
    return v


def _item(item, what, allowed):
    """(encoding, value, extras) of a one-encoding table such as {"u8": 4}."""
    if not isinstance(item, dict):
        raise SchemaError(f"{what}: want a table such as {{u8 = \"name\"}}")
    keys = [k for k in item if k in allowed]
    if len(keys) != 1:
        raise SchemaError(f"{what}: want exactly one of {', '.join(allowed)}")
    extras = {k: v for k, v in item.items() if k != keys[0]}
    return keys[0], item[keys[0]], extras


def _template(t, fields, what):
    _text(t, what)
    for m in TEMPLATE_RE.finditer(t):
        for name in (m.group(1), m.group(4)):
            if name and not name.isdigit() and name not in fields:
                raise SchemaError(f"{what}: {{{name}}} is not a field here")
    rest = TEMPLATE_RE.sub("", t)
    if "{" in rest or "}" in rest:
        raise SchemaError(f"{what}: fields look like {{name}}, {{name:24}} or {{name:0digits}}")


def validate(cli):
    """Checks a declared command set; raises SchemaError. Returns it."""
    if not isinstance(cli, dict):
        raise SchemaError("cli: want a table")
    if not isinstance(cli.get("name"), str) or not NAME_RE.match(cli["name"]):
        raise SchemaError("cli.name: want a short lowercase name, such as \"totp\"")
    _text(cli.get("about", ""), "cli.about")
    errors = cli.get("errors", {})
    if not isinstance(errors, dict) or not all(k.isdigit() and 1 <= int(k) <= 255 for k in errors):
        raise SchemaError("cli.errors: want status numbers 1-255 to messages")
    for k, v in errors.items():
        _text(v, f"cli.errors.{k}")
    cmds = cli.get("commands")
    if not isinstance(cmds, list) or not 1 <= len(cmds) <= MAX_COMMANDS:
        raise SchemaError(f"cli.commands: want 1-{MAX_COMMANDS} commands")
    seen = set()
    for c in cmds:
        if not isinstance(c, dict) or not isinstance(c.get("name"), str) or not NAME_RE.match(c["name"]):
            raise SchemaError("cli.commands: each needs a name such as \"add\"")
        what = f"command {c['name']}"
        if c["name"] in seen or c["name"] == "help":
            raise SchemaError(f"{what}: named twice (or \"help\")")
        seen.add(c["name"])
        _text(c.get("help", ""), f"{what}.help")
        _text(c.get("label", ""), f"{what}.label", 24)
        if not isinstance(c.get("touch", False), bool):
            raise SchemaError(f"{what}.touch: want true or false")
        args = c.get("args", [])
        if not isinstance(args, list) or len(args) > MAX_ARGS:
            raise SchemaError(f"{what}.args: want up to {MAX_ARGS}")
        names = set()
        for i, a in enumerate(args):
            if not isinstance(a, dict) or not isinstance(a.get("name"), str) or not FIELD_RE.match(a["name"]):
                raise SchemaError(f"{what}.args: each needs a name such as \"account\"")
            aw = f"{what}, argument {a['name']}"
            if a["name"] in names:
                raise SchemaError(f"{aw}: named twice")
            names.add(a["name"])
            if a.get("type") not in ARG_TYPES:
                raise SchemaError(f"{aw}: type is one of {', '.join(ARG_TYPES)}")
            _text(a.get("help", ""), f"{aw}.help")
            _text(a.get("label", ""), f"{aw}.label", 32)
            _text(a.get("placeholder", ""), f"{aw}.placeholder", 60)
            for k in ("min", "max"):
                if k in a and (not isinstance(a[k], int) or isinstance(a[k], bool) or a[k] < 0):
                    raise SchemaError(f"{aw}.{k}: want a number")
            for k in ("option", "many", "secret"):
                if not isinstance(a.get(k, False), bool):
                    raise SchemaError(f"{aw}.{k}: want true or false")
            if a["type"] == "choice":
                ch = a.get("choices")
                if not isinstance(ch, dict) or not ch or not all(
                        NAME_RE.match(k) and isinstance(v, int) and not isinstance(v, bool) and v >= 0
                        for k, v in ch.items()):
                    raise SchemaError(f"{aw}.choices: want names to numbers")
            if a.get("many"):
                if a.get("option") or i != len(args) - 1 or a["type"] != "text":
                    raise SchemaError(f"{aw}: only the last argument, a text one, can take many values")
            if "default" in a:
                try:
                    parse_arg(a, str(a["default"]))
                except CommandError as e:
                    raise SchemaError(f"{aw}.default: {e}")
            if "filter" in a and not a.get("many"):
                raise SchemaError(f"{aw}.filter: only an argument with many = true filters the reply")
        req = c.get("request")
        if not isinstance(req, list) or not 1 <= len(req) <= MAX_ITEMS:
            raise SchemaError(f"{what}.request: want 1-{MAX_ITEMS} fields")
        for j, item in enumerate(req):
            enc, val, _ = _item(item, f"{what}.request", ENCODINGS)
            if isinstance(val, bool) or not isinstance(val, (int, str)):
                raise SchemaError(f"{what}.request: a field is a number or an argument name")
            if isinstance(val, int) and enc not in NUMBER_ENCODINGS:
                raise SchemaError(f"{what}.request: a number goes in u8, u16, u32, u64 or i64")
            if isinstance(val, str) and val != NOW and val not in names:
                raise SchemaError(f"{what}.request: {val!r} is not an argument")
            if isinstance(val, str) and any(a["name"] == val and a.get("many") for a in args):
                raise SchemaError(f"{what}.request: {val!r} takes many values, which only filter the reply")
            if val == NOW and enc not in ("u64", "i64"):
                raise SchemaError(f"{what}.request: @now (the time) goes in u64 or i64")
            if enc == "bytes" and j != len(req) - 1:
                raise SchemaError(f"{what}.request: bytes (the rest) must be last")
        filters = {a["filter"] for a in args if "filter" in a}
        reply = c.get("reply")
        fields = set()
        if reply is not None:
            if not isinstance(reply, dict) or ("each" in reply) == ("one" in reply):
                raise SchemaError(f"{what}.reply: want each = [...] or one = [...]")
            items = reply.get("each", reply.get("one"))
            if not isinstance(items, list) or not 1 <= len(items) <= MAX_ITEMS:
                raise SchemaError(f"{what}.reply: want 1-{MAX_ITEMS} fields")
            for k, item in enumerate(items):
                enc, val, extras = _item(item, f"{what}.reply", REPLY_ENCODINGS)
                if enc in ("bytes", "text") and (k != len(items) - 1 or "each" in reply):
                    raise SchemaError(f"{what}.reply: bytes and text (the rest) come last, in one = [...]")
                if not isinstance(val, str) or not FIELD_RE.match(val) or val in fields:
                    raise SchemaError(f"{what}.reply: each field needs its own name")
                if set(extras) - {"names"}:
                    raise SchemaError(f"{what}.reply: unknown keys {sorted(set(extras) - {'names'})}")
                if "names" in extras and (enc not in NUMBER_ENCODINGS or not isinstance(extras["names"], dict)
                                          or not all(k.isdigit() for k in extras["names"])):
                    raise SchemaError(f"{what}.reply: names map numbers to words, on a number field")
                for v in extras.get("names", {}).values():
                    _text(v, f"{what}.reply.names", 32)
                fields.add(val)
            _template(reply.get("show", ""), fields, f"{what}.reply.show")
            _text(reply.get("empty", ""), f"{what}.reply.empty")
        for f in filters:
            if f not in fields or "each" not in (reply or {}):
                raise SchemaError(f"{what}: filter {f!r} is not a field of the reply")
        _template(c.get("done", ""), names, f"{what}.done")
    return cli


def _command(cli, name):
    return next((c for c in cli["commands"] if c["name"] == name), None)


def each_fields(c):
    """Field names of a command's `each` reply records, or None."""
    items = (c.get("reply") or {}).get("each")
    if not items:
        return None
    return [next(v for k, v in i.items() if k != "names") for i in items]


def required_args(c):
    return [a["name"] for a in c.get("args", []) if "default" not in a and not a.get("many")]


def validate_screen(screen, cli):
    """Checks an app screen against its commands (tiffin-sdk `cli.rs` `validate_screen`):
    `list` (rows), `key`, `columns`, optional `refresh` (merged into rows by key), `add`, and
    row `actions`. Raises SchemaError; returns it."""
    if not isinstance(screen, dict):
        raise SchemaError("screen: want a table")

    def cmd(k):
        v = screen.get(k)
        name = v.get("command") if isinstance(v, dict) else v
        c = _command(cli, name) if isinstance(name, str) else None
        if c is None:
            raise SchemaError(f"screen.{k}: no command {name!r}")
        return c
    lst = cmd("list")
    fields = each_fields(lst)
    if fields is None or required_args(lst):
        raise SchemaError("screen.list: its command must reply with each = [...] and need no arguments")
    key = screen.get("key")
    if key not in fields:
        raise SchemaError("screen.key: want a field of the list's records")
    fields = list(fields)
    if "refresh" in screen:
        r = cmd("refresh")
        rf = each_fields(r)
        if rf is None or key not in rf or required_args(r):
            raise SchemaError("screen.refresh: its records need the key field, and it can't need arguments")
        _text(screen["refresh"].get("label", "") if isinstance(screen["refresh"], dict) else "", "screen.refresh.label", 24)
        fields += rf
    cols = screen.get("columns")
    if not isinstance(cols, list) or not 1 <= len(cols) <= 8:
        raise SchemaError("screen.columns: want 1-8 columns")
    for c in cols:
        if not isinstance(c, dict) or c.get("field") not in fields:
            raise SchemaError(f"screen.columns: {c.get('field') if isinstance(c, dict) else c!r} is not a field of the rows")
        _text(c.get("label", ""), "screen.columns.label", 24)
        if not isinstance(c.get("countdown", False), bool) or c.get("pad", fields[0]) not in fields:
            raise SchemaError("screen.columns: countdown is true or false; pad names a field")
    if "add" in screen:
        cmd("add")
    for a in screen.get("actions", []):
        c = _command(cli, a.get("command")) if isinstance(a, dict) else None
        if c is None:
            raise SchemaError("screen.actions: each needs a command")
        arg = a.get("arg")
        if not any(x["name"] == arg for x in c.get("args", [])) or any(r != arg for r in required_args(c)):
            raise SchemaError(f"screen.actions: {c['name']} must take {arg} and need nothing else")
        _text(a.get("label", ""), "screen.actions.label", 24)
        _template(a.get("confirm", ""), fields, "screen.actions.confirm")
    _text(screen.get("empty", ""), "screen.empty")
    return screen


def execute(cli, target, name, values, transport, now=None, on_touch=None):
    """Runs command `name` with `values` {arg: text, or a list for a `many` argument}, as a form
    gives them. Returns the reply records (a list of dicts) for a command with a reply, else
    the `done` text. Raises CommandError."""
    c = _command(cli, name)
    if c is None:
        raise CommandError(f"no command {name!r}")
    got = {}
    for a in c.get("args", []):
        v = values.get(a["name"])
        if a.get("many"):
            got[a["name"]] = [parse_arg(a, x) for x in (v or [])]
        elif v not in (None, ""):
            got[a["name"]] = parse_arg(a, str(v))
        elif "default" in a:
            got[a["name"]] = parse_arg(a, str(a["default"]))
        else:
            raise CommandError(f"{a.get('label') or a['name']} is needed")
    r = call(transport, target, encode(c, got, now), c.get("touch", False), on_touch)
    if not r:
        raise CommandError("no answer from the app")
    if r[0] != 0:
        raise CommandError(cli.get("errors", {}).get(str(r[0]), f"the app said no (status {r[0]})"))
    reply, data = c.get("reply"), r[1:]
    if reply is None:
        shown = {k: (v if isinstance(v, list) else v[1]) for k, v in got.items()}
        return render(c.get("done", ""), shown) if c.get("done") else ""
    if "one" in reply:
        return [decode(reply["one"], data)[0]]
    recs = []
    while data:
        rec, data = decode(reply["each"], data)
        recs.append(rec)
    return recs


def parse_arg(a, raw):
    """The value of argument `a` from text `raw`: (value for the frame, value to show)."""
    t, lo, hi = a["type"], a.get("min"), a.get("max")
    name = a["name"]
    if t == "text":
        b = raw.encode()
        # empty only when the app says so (min = 0), e.g. an optional username
        if (lo is not None and len(b) < lo) or (hi is not None and len(b) > hi) or (not b and lo != 0):
            raise CommandError(f"{name}: {1 if lo is None else lo}-{hi if hi is not None else 255} bytes")
        return b, raw
    if t == "int":
        try:
            v = int(raw, 0)
        except ValueError:
            raise CommandError(f"{name}: want a number")
        if (lo is not None and v < lo) or (hi is not None and v > hi):
            raise CommandError(f"{name}: {lo}..{hi}")
        return v, raw
    if t == "choice":
        if raw not in a["choices"]:
            raise CommandError(f"{name}: one of {', '.join(a['choices'])}")
        return a["choices"][raw], raw
    if t == "base32":
        s = raw.strip().replace(" ", "").replace("-", "").upper()
        try:
            b = base64.b32decode(s + "=" * (-len(s) % 8))
        except ValueError:
            raise CommandError(f"{name}: not valid base32")
    else:
        try:
            b = bytes.fromhex(raw)
        except ValueError:
            raise CommandError(f"{name}: not valid hex")
    if (lo is not None and len(b) < lo) or (hi is not None and len(b) > hi):
        raise CommandError(f"{name}: {lo or 0}-{hi} bytes")
    return b, "(given)" if a.get("secret") else raw


def usage(cli, c):
    parts = []
    for a in c.get("args", []):
        n = a["name"].upper()
        if a.get("option"):
            parts.append(f"[--{a['name']} {n}]")
        elif a.get("many"):
            parts.append(f"[{n}...]")
        else:
            parts.append(n)
    return f"tiffin {cli['name']} {c['name']} {' '.join(parts)}".rstrip()


def help_text(cli):
    lines = [f"tiffin {cli['name']}: {cli.get('about', '')}".rstrip(": "), ""]
    for c in cli["commands"]:
        lines.append(f"    {usage(cli, c)}")
        if c.get("help"):
            lines.append(f"        {c['help']}")
        for a in c.get("args", []):
            extra = []
            if a["type"] == "choice":
                extra.append("one of " + ", ".join(a["choices"]))
            if "default" in a:
                extra.append(f"default {a['default']}")
            if a.get("help") and extra:
                lines.append(f"        {a['name']}: {a['help']} ({'; '.join(extra)})")
            elif a.get("help") or extra:
                lines.append(f"        {a['name']}: {a.get('help') or '; '.join(extra)}")
    return "\n".join(lines)


def parse_args(c, argv, ask=None):
    """{name: (frame value, shown value)} from the command line. `ask(prompt)` gets a missing
    secret argument (returns None if there is no one to ask)."""
    spec = c.get("args", [])
    opts = {a["name"]: a for a in spec if a.get("option")}
    pos = [a for a in spec if not a.get("option")]
    got, rest = {}, list(argv)
    positional = []
    while rest:
        x = rest.pop(0)
        if x.startswith("--") and x[2:] in opts:
            if not rest:
                raise CommandError(f"--{x[2:]} needs a value")
            got[x[2:]] = parse_arg(opts[x[2:]], rest.pop(0))
        elif x.startswith("--"):
            raise CommandError(f"unknown option {x}")
        else:
            positional.append(x)
    for a in pos:
        if a.get("many"):
            got[a["name"]] = [parse_arg(a, x) for x in positional]
            positional = []
        elif positional:
            got[a["name"]] = parse_arg(a, positional.pop(0))
        elif a.get("secret") and ask is not None and (v := ask(f"{a['name']} (not shown)")) is not None:
            got[a["name"]] = parse_arg(a, v)
        elif "default" in a:
            got[a["name"]] = parse_arg(a, str(a["default"]))
        else:
            raise CommandError(f"missing {a['name'].upper()}")
    if positional:
        raise CommandError(f"unexpected {' '.join(positional)}")
    for a in opts.values():
        if a["name"] not in got and "default" in a:
            got[a["name"]] = parse_arg(a, str(a["default"]))
    return got


def encode(c, got, now=None):
    out = b""
    for item in c["request"]:
        enc, val, _ = _item(item, "request", ENCODINGS)
        if isinstance(val, int):
            v = val
        elif val == NOW:
            v = int(time.time() if now is None else now)
        else:
            if val not in got:
                raise CommandError(f"{val}: not given")
            v = got[val][0]
        if enc in NUMBER_ENCODINGS:
            if not isinstance(v, int):
                raise CommandError(f"{val}: not a number")
            try:
                out += struct.pack(ENCODINGS[enc], v)
            except struct.error:
                raise CommandError(f"{val}: too large for {enc}")
        else:
            b = v if isinstance(v, bytes) else str(v).encode()
            if enc in ("str8", "bytes8"):
                if len(b) > 255:
                    raise CommandError(f"{val}: more than 255 bytes")
                b = bytes([len(b)]) + b
            out += b
    if len(out) > MAX_PAYLOAD:
        raise CommandError("the request is larger than a frame")
    return out


def decode(items, data):
    """(record, rest) for one record of `items`."""
    rec = {}
    for item in items:
        enc, name, extras = _item(item, "reply", REPLY_ENCODINGS)
        if enc in ("bytes", "text"):
            rec[name] = data.decode("utf-8", "replace") if enc == "text" else data.hex()
            data = b""
        elif enc in NUMBER_ENCODINGS:
            n = struct.calcsize(ENCODINGS[enc])
            if len(data) < n:
                raise CommandError("the app's reply is shorter than its commands say")
            v = struct.unpack(ENCODINGS[enc], data[:n])[0]
            data = data[n:]
            rec[name] = extras.get("names", {}).get(str(v), v)
        else:
            if not data or len(data) < 1 + data[0]:
                raise CommandError("the app's reply is shorter than its commands say")
            b, data = data[1:1 + data[0]], data[1 + data[0]:]
            rec[name] = b.decode("utf-8", "replace") if enc == "str8" else b.hex()
    return rec, data


def render(template, values):
    def one(m):
        name, align, zero, width = m.groups()
        v = values.get(name, "")
        if width is None:
            return str(v)
        w = int(width) if width.isdigit() else values.get(width, 0)
        w = w if isinstance(w, int) and 0 <= w <= 64 else 0
        s = str(v)
        if zero and isinstance(v, int):
            return s.zfill(w)
        if align == ">" or (not align and isinstance(v, int)):
            return s.rjust(w)
        return s.ljust(w)
    return TEMPLATE_RE.sub(one, template)


def run(cli, target, argv, transport=None, out=print, now=None, on_touch=None, ask=None):
    """Runs `tiffin NAME argv` against `target` (app id, pinned to an identity). `on_touch` is
    called before a command that waits for a touch (default: a line on stderr); `ask(prompt)`
    gets a missing secret argument."""
    if not argv or argv[0] in ("help", "-h", "--help"):
        out(help_text(cli))
        return
    c = next((c for c in cli["commands"] if c["name"] == argv[0]), None)
    if c is None:
        raise CommandError(f"no command {argv[0]!r} (tiffin {cli['name']} help)")
    try:
        got = parse_args(c, argv[1:], ask)
    except CommandError as e:
        raise CommandError(f"{e}\nusage: {usage(cli, c)}")
    payload = encode(c, got, now)
    t = transport or tiffinlib.Transport()
    r = call(t, target, payload, c.get("touch", False), on_touch)
    if not r:
        raise CommandError("empty reply from the app")
    if r[0] != 0:
        raise CommandError(cli.get("errors", {}).get(str(r[0]), f"the app answered status {r[0]}"))
    data = r[1:]
    reply = c.get("reply")
    shown = {k: (v if isinstance(v, list) else v[1]) for k, v in got.items()}
    if reply is None:
        if c.get("done"):
            out(render(c["done"], shown))
        return
    if "one" in reply:
        rec, _ = decode(reply["one"], data)
        out(render(reply.get("show", ""), rec) if reply.get("show") else " ".join(f"{k}={v}" for k, v in rec.items()))
        return
    recs = []
    while data:
        rec, data = decode(reply["each"], data)
        recs.append(rec)
    for a in c.get("args", []):
        if "filter" in a and got.get(a["name"]):
            want = [x[1] for x in got[a["name"]]]
            missing = sorted(set(want) - {r[a["filter"]] for r in recs})
            if missing:
                raise CommandError(f"not found: {', '.join(missing)}")
            recs = [r for r in recs if r[a["filter"]] in want]
    if not recs and reply.get("empty"):
        out(reply["empty"])
    for rec in recs:
        out(render(reply.get("show", ""), rec) if reply.get("show") else " ".join(f"{k}={v}" for k, v in rec.items()))


def call(t, target, payload, touch, on_touch=None):
    if touch:
        if on_touch:
            on_touch()
        else:
            print("touch PB1 on the Dabao (or press PROG) ...", file=sys.stderr, flush=True)
    try:
        return t.request(target, payload, TOUCH_TIMEOUT if touch else tiffinlib.TIMEOUT)
    except (RuntimeError, OSError) as e:
        if not touch or isinstance(e, tiffinlib.RouterError) or t.kind == "board":
            raise
    # a PROG press disconnects USB until it is released, and the reply is lost; the device
    # answers the repeat at once (one press, one repeat)
    auto = os.environ.get("TIFFIN_TRANSPORT") in (None, "", "auto")
    end = time.monotonic() + 10
    while True:
        time.sleep(0.5)
        try:
            if auto:
                t = tiffinlib.Transport()
            return t.request(target, payload, TOUCH_TIMEOUT)
        except tiffinlib.RouterError:
            raise
        except (RuntimeError, OSError):
            if time.monotonic() > end:
                raise
