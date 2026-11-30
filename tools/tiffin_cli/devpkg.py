# SPDX-License-Identifier: Apache-2.0
"""`tiffin dev package NAME`: a package from the xous-core build of an app that has a
`tiffin.app` description (signed at build time with TIFFIN_DEV_KEY), such as the probe and
evil demo apps. The package is signed with the same developer key, like `cargo tiffin build`.
"""
import hashlib
import json
import os
import shutil
import subprocess
import tempfile
import zipfile

import tiffinlib

from .errors import TiffinError
from .package import FORMAT, PACKAGE_DOMAIN, host_message

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.realpath(__file__))))
IMAGE = "tiffin-xous-build:1.98.1-2"
REL = "target/riscv32imac-unknown-xous-elf/release"


def xous_dir():
    return os.path.abspath(os.environ.get("XOUS_CORE", os.path.join(REPO, "..", "xous-core")))


def dev_key(path=None):
    path = path or os.environ.get("TIFFIN_DEV_KEY") or os.path.join(REPO, ".keys", "tiffin-dev.key")
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        with open(path) as fh:
            return Ed25519PrivateKey.from_private_bytes(bytes.fromhex(fh.read().strip()))
    except (OSError, ValueError) as e:
        raise TiffinError(f"no developer key at {path} ({e})", "set TIFFIN_DEV_KEY to the key the build signed with")


def runtime_image(xous, elf):
    """The runtime image of an ELF (tiffin-sign-app image, in the builder image)."""
    work = tempfile.mkdtemp(prefix="tiffin-img-", dir=os.path.join(xous, "target"))
    try:
        shutil.copy(elf, os.path.join(work, "app.elf"))
        cmd = ["docker", "run", "--rm", "--init", "-v", f"{xous}:/work", "-v", "tiffin-xous-cargo-home:/home/builder/.cargo",
               "-v", f"{work}:/out", IMAGE, "cargo", "run", "-q", "-p", "xous-tools", "--features", "bao1x",
               "--bin", "tiffin-sign-app", "--", "image", "/out/app.elf", "/out/app.img"]
        p = subprocess.run(cmd, capture_output=True, text=True)
        if p.returncode != 0:
            raise TiffinError("tiffin-sign-app failed:\n" + "\n".join((p.stdout + p.stderr).strip().splitlines()[-10:]))
        with open(os.path.join(work, "app.img"), "rb") as fh:
            return fh.read()
    finally:
        shutil.rmtree(work, ignore_errors=True)


def package(name, out, key_path=None):
    """Writes `out` and returns its path."""
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    xous = xous_dir()
    elf = os.path.join(xous, REL, name)
    if not os.path.exists(elf) or not os.path.exists(elf + ".tfnapp"):
        raise TiffinError(f"no {elf} and its .tfnapp manifest",
                          "build the app (it needs apps-dabao/NAME/tiffin.app and TIFFIN_DEV_KEY)")
    with open(elf, "rb") as fh:
        elf_bytes = fh.read()
    with open(elf + ".tfnapp", "rb") as fh:
        manifest = fh.read()
    m = tiffinlib.parse_manifest(manifest)
    key = dev_key(key_path)
    if key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw) != m["dev_pubkey"]:
        raise TiffinError("the developer key is not the one that signed the manifest")
    image = runtime_image(xous, elf)
    meta = json.dumps({"format": FORMAT, "name": name, "app_id": m["app_id"], "version": str(m["version"]),
                       "app_version": m["version"], "ram": m["ram"], "built_with": "tiffin dev package"},
                      indent=1).encode()
    title = name.replace("tiffin-", "").replace("-", " ").capitalize()
    host_json = json.dumps({"title": title, "about": "A Tiffin demo app (development only)."}).encode()
    host_sig = key.sign(host_message(m["identity"], m["version"], host_json))
    sig = key.sign(PACKAGE_DOMAIN + b"".join(hashlib.sha512(x).digest()
                                             for x in (meta, manifest, image, elf_bytes, host_json, host_sig)))
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for n, d in (("tiffin-package.json", meta), ("manifest.bin", manifest), ("app.img", image),
                     ("app.elf", elf_bytes), ("host.json", host_json), ("host.sig", host_sig), ("package.sig", sig)):
            z.writestr(n, d)
    return out
