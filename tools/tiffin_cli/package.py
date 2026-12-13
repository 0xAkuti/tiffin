# SPDX-License-Identifier: Apache-2.0
"""App packages (.tfn), tiffin-sdk docs/package-format.md (format 3): tiffin-package.json,
manifest.bin, app.img, app.elf, host.json and host.sig (the computer side, signed for this app
and version), and package.sig over all six (`cargo tiffin build`).
"""
import hashlib
import json
import re
import struct
import zipfile

import tiffinlib

from . import appcli

# built-in integrations an app can name instead of commands (docs/app-commands.md): what they
# need on the computer, and one line on how the app is used
ADAPTERS = {
    "age-plugin": {"needs": ["age", "age-plugin-tiffin"],
                   "use": "Decrypt files with age: age -d -i your-identity.txt (age-plugin-tiffin makes it)"},
    "browser": {"needs": [], "use": "Websites use it when you sign in with a security key or passkey."},
}

MAX_PACKAGE = 8 * 1024 * 1024
MAX_PAGE = 512 * 1024  # page.html, the app's page in the web app (docs/app-pages.md)
FORMAT = 3
PACKAGE_DOMAIN = b"tiffin.package.v3\0"
HOST_DOMAIN = b"tiffin.host.v1\0"
CODE_DOMAIN = b"tiffin.code.v1\0"
NAME_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


class PackageError(Exception):
    pass


def _ed25519_verify(pubkey, sig, msg):
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError:
        raise PackageError("checking signatures needs the Python package `cryptography`")
    try:
        Ed25519PublicKey.from_public_bytes(pubkey).verify(sig, msg)
        return True
    except (InvalidSignature, ValueError):
        return False


def image_span(image):
    """RAM an image's code and data take when loaded into RAM (tiffin-sdk `image_span`): its
    first section's page to its last section's end, and a page of start code. 0 if it has no
    sections."""
    if len(image) < 12 or not (n := struct.unpack_from("<I", image, 8)[0]) or len(image) < 12 + 8 * n:
        return 0
    first = struct.unpack_from("<I", image, 12)[0]
    last, sf = struct.unpack_from("<II", image, 12 + 8 * (n - 1))
    lo, hi = first & ~0xFFF, (last + (sf & 0xFFFFFF) + 0xFFF) & ~0xFFF
    return max(hi - lo, 0) + 4096


PAGE = 4096
SECTION_WRITE, SECTION_NOCOPY, SECTION_EXECUTE = 1 << 24, 1 << 25, 1 << 26


def _sections(image):
    n = struct.unpack_from("<I", image, 8)[0] if len(image) >= 12 else 0
    if not n or len(image) < 12 + 8 * n:
        return []
    return [struct.unpack_from("<II", image, 12 + 8 * i) for i in range(n)]


def _ram_from(sections, image_addr):
    """The first page that needs RAM when the image is stored at `image_addr`, as
    `tiffin_manifest::stored_pages`: pages below it are mapped from the store."""
    lo = sections[0][0] & ~(PAGE - 1)
    hi = (max(v + (sf & 0xFFFFFF) for v, sf in sections) + PAGE - 1) & ~(PAGE - 1)
    page = lo
    while page < hi:
        off, found = 12 + 8 * len(sections), None
        for virt, sf in sections:
            n, stored = sf & 0xFFFFFF, not sf & SECTION_NOCOPY
            at = image_addr + off
            if stored:
                off += n
            if n == 0 or virt >= page + PAGE or virt + n <= page:
                continue
            dist = at - virt
            if not stored or sf & SECTION_WRITE or dist % PAGE or (found is not None and found != dist):
                return page
            found = dist
        page += PAGE
    return page


def app_footprint(image, ram, host_len=0):
    """{kept_ram, ram_ram, stored}: the RAM limit the app manager gives the app when installed
    (its code runs from the store; data, bss and a start page take RAM) and when loaded until
    restart (the whole image in RAM), each with the declared `ram`; and the store bytes an
    installed copy takes (usb-bao1x `Layout`, keystore `pages_for`). None without sections."""
    sec = _sections(image)
    if not sec:
        return None
    lo = sec[0][0] & ~(PAGE - 1)
    last, sf = sec[-1]
    hi = (last + (sf & 0xFFFFFF) + PAGE - 1) & ~(PAGE - 1)
    pad = (sec[0][0] - (12 + 8 * len(sec))) % PAGE
    ram_from = min(max(_ram_from(sec, pad), lo), hi)
    return {"kept_ram": hi - ram_from + PAGE + ram, "ram_ram": hi - lo + PAGE + ram,
            "stored": (1 + -(-(pad + len(image) + host_len) // PAGE)) * PAGE}


def image_code_hash(image):
    return hashlib.sha512(CODE_DOMAIN + image[4:]).digest()


def host_message(identity, app_version, host_json):
    return HOST_DOMAIN + identity + app_version.to_bytes(4, "little") + hashlib.sha512(host_json).digest()


def open_host_part(blob, dev_pubkey, identity, app_version):
    """The computer side the device keeps with an app (`host.sig` || `host.json`), checked
    against the developer's key for this app and version. Raises PackageError."""
    if len(blob) < 66:
        raise PackageError("no host part")
    sig, host_json = blob[:64], blob[64:]
    if not _ed25519_verify(dev_pubkey, sig, host_message(identity, app_version, host_json)):
        raise PackageError("its host part isn't signed by its developer")
    try:
        host = json.loads(host_json)
    except ValueError:
        raise PackageError("its host part is not JSON")
    check_host(host)
    return host


def page_url_ok(u):
    """Whether `u` can be a page's link: https://… or ipfs://CID[/path], up to 300 characters."""
    if not isinstance(u, str) or len(u) > 300 or any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in u):
        return False
    for scheme in ("https://", "ipfs://"):
        if u.startswith(scheme):
            rest = u[len(scheme):]
            return bool(rest) and not rest.startswith("/")
    return False


def check_host(host):
    """Raises PackageError unless `host` is a well-formed host.json."""
    if not isinstance(host, dict) or not isinstance(host.get("title"), str) or not host["title"].strip():
        raise PackageError("host.json: no title")
    if len(host["title"]) > 32 or len(host.get("about", "")) > 160:
        raise PackageError("host.json: title or about too long")
    dev = host.get("developer")
    if dev is not None and not (isinstance(dev, str) and dev.strip() and len(dev) <= 48):
        raise PackageError("host.json: bad developer name")
    if host.get("adapter") not in (None, *ADAPTERS):
        raise PackageError(f"host.json: an adapter this CLI doesn't know ({host.get('adapter')!r})")
    page = host.get("page")
    if page is not None and not (
            isinstance(page, dict) and {"sha512", "bytes"} <= set(page) <= {"sha512", "bytes", "url"}
            and isinstance(page["sha512"], str) and re.fullmatch(r"[0-9a-f]{128}", page["sha512"])
            and type(page["bytes"]) is int and 1 <= page["bytes"] <= MAX_PAGE
            and ("url" not in page or page_url_ok(page["url"]))):
        raise PackageError("host.json: bad page")
    ht = host.get("host_tool")
    if ht is not None and not (isinstance(ht, dict) and isinstance(ht.get("name"), str)):
        raise PackageError("host.json: bad host_tool")
    try:
        if host.get("cli") is not None:
            appcli.validate(host["cli"])
        if host.get("screen") is not None:
            if host.get("cli") is None:
                raise appcli.SchemaError("a screen needs commands")
            appcli.validate_screen(host["screen"], host["cli"])
    except appcli.SchemaError as e:
        raise PackageError(f"its computer side is malformed ({e})")


def web_link(u):
    """`u` if it is a link worth showing: https, short, nothing but the address; else None."""
    return u if isinstance(u, str) and u.startswith("https://") and len(u) <= 200 \
        and not any(c.isspace() for c in u) else None


class Package:
    def __init__(self, path):
        self.path = path
        try:
            with zipfile.ZipFile(path) as z:
                if sum(i.file_size for i in z.infolist()) > MAX_PACKAGE:
                    raise PackageError("larger than a package can be")
                read = z.read
                self.meta_json, self.manifest_bytes = read("tiffin-package.json"), read("manifest.bin")
                self.image, self.elf = read("app.img"), read("app.elf")
                self.host_json, self.host_sig, self.signature = read("host.json"), read("host.sig"), read("package.sig")
                self.page = read("page.html") if "page.html" in z.namelist() else None
            self.meta = json.loads(self.meta_json)
            self.host = json.loads(self.host_json)
        except (OSError, KeyError, zipfile.BadZipFile, ValueError) as e:
            raise PackageError(f"not a Tiffin package ({e})")
        if not isinstance(self.meta, dict) or self.meta.get("format") != FORMAT:
            raise PackageError("an unsupported package format (a newer tiffin may read it)")
        if not isinstance(self.host, dict):
            raise PackageError("host.json is not a table")
        self.name = self.meta.get("name")
        try:
            self.m = tiffinlib.parse_manifest(self.manifest_bytes)
        except ValueError as e:
            raise PackageError(str(e))
        self.app_id = self.m["app_id"]
        self.app_version = self.m["version"]
        self.version = self.meta.get("version") or str(self.app_version)
        self.developer = self.m["dev_pubkey"]
        self.identity = self.m["identity"]
        self.permissions = self.m["permissions"]
        self.wallets = self.m["wallets"]
        self.usb = self.m["usb"]
        self.ram = self.m["ram"]
        self.title = self.host.get("title") or self.app_id
        self.about = self.host.get("about", "")
        self.cli = self.host.get("cli")
        self.screen = self.host.get("screen")
        self.adapter = self.host.get("adapter", "")
        self.host_tool = self.host.get("host_tool")

    def host_part(self):
        """What the device keeps with the installed app."""
        return self.host_sig + self.host_json

    def check(self):
        """Raises PackageError if the package must not be installed; returns warnings."""
        if not isinstance(self.name, str) or not NAME_RE.match(self.name):
            raise PackageError(f"bad program name {self.name!r}")
        if not _ed25519_verify(self.developer, self.m["signature"], self.m["message"]):
            raise PackageError("the developer signature on the manifest is invalid")
        if self.image[:4] != b"TFNI" or image_code_hash(self.image) != self.m["code_hash"]:
            raise PackageError("app.img is not the code the developer signed")
        msg = PACKAGE_DOMAIN + b"".join(hashlib.sha512(x).digest() for x in (
            self.meta_json, self.manifest_bytes, self.image, self.elf, self.host_json, self.host_sig))
        if len(self.signature) != 64 or not _ed25519_verify(self.developer, self.signature, msg):
            raise PackageError("the package signature is invalid (its contents changed after signing)")
        if not _ed25519_verify(self.developer, self.host_sig, host_message(self.identity, self.app_version, self.host_json)):
            raise PackageError("host.sig is not the developer's signature over host.json")
        if (self.meta.get("app_id") != self.app_id or self.meta.get("app_version") != self.app_version
                or self.meta.get("ram") != self.ram):
            raise PackageError("tiffin-package.json does not match the signed manifest")
        if self.permissions & tiffinlib.SYSTEM_PERMS:
            raise PackageError("asks for system permissions, which only the firmware's own apps have")
        if len(self.host_part()) > tiffinlib.MAX_HOST_PART:
            raise PackageError("its host part is too large")
        check_host(self.host)
        named = self.host.get("page")
        if (named is None) != (self.page is None):
            raise PackageError("host.json names a page, but there is no page.html" if named
                               else "page.html, but host.json names no page")
        if named and (len(self.page) != named["bytes"] or hashlib.sha512(self.page).hexdigest() != named["sha512"]):
            raise PackageError("page.html is not the page host.json names")
        return []

    @property
    def website(self):
        """The app's website or repository, as its developer gives it (https only)."""
        return web_link(self.meta.get("homepage")) or web_link(self.meta.get("repository"))

    def developer_line(self, index_name=None, index_url=None):
        """Who signed it: the index's name for the key (and its link), else the package's own,
        else the key."""
        key = self.developer[:8].hex()
        if index_name:
            return f"{index_name} ({key})" + (f"\n{index_url}" if index_url else "")
        own = self.host.get("developer")
        return f"{own} (their own name; {key})" if own else key

    def facts(self, index_name=None, index_url=None, website=None):
        """[(label, text)] for people deciding whether to install it; `index_name`: the name an
        index gives its developer key."""
        f = [("App", f"{self.title} {self.version}")]
        if self.about:
            f.append(("About", self.about))
        f.append(("Developer", self.developer_line(index_name, index_url)))
        if website or self.website:
            f.append(("Website", website or self.website))
        f.append(("It can", "\n".join(tiffinlib.access_lines(self.permissions, self.wallets, self.usb)) or "nothing special"))
        fp = app_footprint(self.image, self.ram, len(self.host_part()))
        if fp:
            f.append(("Memory", f"up to {fp['kept_ram'] // 1024} KiB of RAM ({fp['ram_ram'] // 1024} KiB with --ram)"))
            f.append(("Storage", f"{fp['stored'] // 1024} KiB on the Dabao"))
        else:
            f.append(("Memory", f"up to {self.ram // 1024} KiB besides its code and data"))
        if self.adapter in ADAPTERS:
            f.append(("Use", ADAPTERS[self.adapter]["use"]))
        elif self.cli:
            f.append(("Use", f"in the Tiffin app, or: tiffin {self.cli['name']} help"))
        if self.host_tool:
            f.append(("Needs", host_tool_line(self.host_tool)))
        f.append(("Id", self.app_id))
        return f

    def describe(self, out=print, index_name=None, index_url=None, website=None):
        for label, text in self.facts(index_name, index_url, website):
            first, *more = str(text).split("\n")
            out(f"  {label:10} {first}")
            for line in more:
                out(f"  {'':10} {line}")


def host_tool_line(h):
    s = h["name"]
    if h.get("install"):
        s += f" (get it: {h['install']})"
    if h.get("url"):
        s += f" {h['url']}"
    return s
