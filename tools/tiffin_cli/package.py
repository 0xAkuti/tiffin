# SPDX-License-Identifier: Apache-2.0
"""App packages (.tfn), tiffin-sdk docs/package-format.md: tiffin-package.json, manifest.bin,
app.img, app.elf and package.sig, the developer's signature over all four (`cargo tiffin build`).
"""
import hashlib
import json
import re
import zipfile

import tiffinlib

from . import appcli

# what the CLI sets up on the computer for an app that names an adapter (docs/app-commands.md):
# programs it needs, and how the app is used
ADAPTERS = {
    "age-plugin": {"needs": ["age", "age-plugin-tiffin"],
                   "use": "age files: age -d -i IDENTITY_FILE (age-plugin-tiffin --help)"},
    "browser": {"needs": [], "use": "websites use it as a security key; nothing to install"},
}

MAX_PACKAGE = 8 * 1024 * 1024
FORMAT = 2
PACKAGE_DOMAIN = b"tiffin.package.v2\0"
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
    except InvalidSignature:
        return False


def image_code_hash(image):
    return hashlib.sha512(CODE_DOMAIN + image[4:]).digest()


class Package:
    def __init__(self, path):
        self.path = path
        try:
            with zipfile.ZipFile(path) as z:
                if sum(i.file_size for i in z.infolist()) > MAX_PACKAGE:
                    raise PackageError("larger than a package can be")
                self.meta_json = z.read("tiffin-package.json")
                self.manifest_bytes = z.read("manifest.bin")
                self.image = z.read("app.img")
                self.elf = z.read("app.elf")
                self.signature = z.read("package.sig")
            self.meta = json.loads(self.meta_json)
        except (OSError, KeyError, zipfile.BadZipFile, ValueError) as e:
            raise PackageError(f"not a Tiffin package ({e})")
        if not isinstance(self.meta, dict) or self.meta.get("format") != FORMAT:
            raise PackageError("unsupported package format (a newer tiffin CLI may read it)")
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
        self.ram = self.m["ram"]
        self.description = self.meta.get("description", "")
        ht = self.meta.get("host_tool")
        self.host_tool = ht if isinstance(ht, dict) and isinstance(ht.get("name"), str) else None
        # the computer side: declared commands and a standard adapter (signed with the package)
        self.cli = self.meta.get("cli")
        self.adapter = self.meta.get("adapter", "")

    def check(self):
        """Raises PackageError if the package must not be installed; returns warnings."""
        warn = []
        if not isinstance(self.name, str) or not NAME_RE.match(self.name):
            raise PackageError(f"bad program name {self.name!r}")
        if not _ed25519_verify(self.developer, self.m["signature"], self.m["message"]):
            raise PackageError("the developer signature on the manifest is invalid")
        if self.image[:4] != b"TFNI" or image_code_hash(self.image) != self.m["code_hash"]:
            raise PackageError("app.img is not the code the developer signed")
        msg = PACKAGE_DOMAIN + b"".join(hashlib.sha512(x).digest()
                                        for x in (self.meta_json, self.manifest_bytes, self.image, self.elf))
        if len(self.signature) != 64 or not _ed25519_verify(self.developer, self.signature, msg):
            raise PackageError("the package signature is invalid (its contents changed after signing)")
        if (self.meta.get("app_id") != self.app_id or self.meta.get("app_version") != self.app_version
                or self.meta.get("ram") != self.ram):
            raise PackageError("tiffin-package.json does not match the signed manifest")
        if self.permissions & tiffinlib.SYSTEM_PERMS:
            raise PackageError("asks for system permissions, which only the firmware's own apps have")
        if self.cli is not None:
            try:
                appcli.validate(self.cli)
            except appcli.SchemaError as e:
                raise PackageError(f"its commands for the computer are malformed ({e})")
        if not isinstance(self.adapter, str):
            raise PackageError("bad adapter")
        if self.adapter and self.adapter not in ADAPTERS:
            warn.append(f"works through {self.adapter!r}, which this tiffin CLI doesn't know (a newer one may)")
        return warn

    def facts(self):
        """[(label, text)] describing the package, for people deciding whether to install it."""
        f = [("app", f"{self.app_id} {self.version}")]
        if self.description:
            f.append(("about", self.description))
        f += [("developer", f"{self.developer[:8].hex()}  (key {self.developer.hex()})"),
              ("identity", self.identity[:8].hex()),
              ("ram", f"at most {self.ram // 1024} KiB on the device")]
        names = tiffinlib.perm_names(self.permissions)
        f.append(("permissions", ", ".join(names) or "none"))
        f += [("", f"{n}: {tiffinlib.PERM_HELP.get(n, 'unknown permission')}") for n in names]
        if self.cli:
            f.append(("commands", f"tiffin {self.cli['name']} " + "|".join(c["name"] for c in self.cli["commands"])
                      + " (set up by install; nothing to download)"))
        if self.adapter in ADAPTERS:
            f.append(("works with", ADAPTERS[self.adapter]["use"]))
        if self.host_tool:
            f.append(("host tool", host_tool_line(self.host_tool)))
        return f

    def describe(self, out=print):
        for label, text in self.facts():
            out(f"  {label:12} {text}" if label else f"    {text}")


def host_tool_line(h):
    s = h["name"]
    if h.get("install"):
        s += f"  (get it: {h['install']})"
    if h.get("url"):
        s += f"  {h['url']}"
    return s
