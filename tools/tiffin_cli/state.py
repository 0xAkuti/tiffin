# SPDX-License-Identifier: Apache-2.0
"""This computer's tiffin state, in `TIFFIN_HOME` (default ~/.local/share/tiffin):

| File | What |
| --- | --- |
| `owner.key` | the owner key (mode 600) that signs app store changes |
| `trust.json` | app id -> developer key, from the first install |
| `installed.json` | app id -> source, version, where, and the app's computer side (`host`) |
| `config.json` | `indexes`: app index URLs |
| `cache/` | downloads and the last copy of each index |
"""
import json
import os

from . import sources
from .errors import TiffinError


def default_home():
    return os.environ.get("TIFFIN_HOME", os.path.join(os.path.expanduser("~"), ".local", "share", "tiffin"))


class Home:
    def __init__(self, path=None):
        self.path = path or default_home()

    # --- json files ---

    def _file(self, name):
        return os.path.join(self.path, name)

    def read(self, name, default):
        try:
            with open(self._file(name)) as fh:
                return json.load(fh)
        except (OSError, ValueError):
            return default

    def write(self, name, value):
        os.makedirs(self.path, exist_ok=True)
        tmp = self._file(name) + ".tmp"
        with open(tmp, "w") as fh:
            json.dump(value, fh, indent=1, sort_keys=True)
        os.replace(tmp, self._file(name))

    @property
    def cache_dir(self):
        return os.path.join(self.path, "cache")

    # --- apps installed from this computer ---

    def installed(self):
        return self.read("installed.json", {})

    def record(self, app_id, rec):
        inst = self.installed()
        inst[app_id] = rec
        self.write("installed.json", inst)

    def forget(self, app_id):
        inst = self.installed()
        if inst.pop(app_id, None) is not None:
            self.write("installed.json", inst)

    def trusted(self, app_id):
        return self.read("trust.json", {}).get(app_id)

    def trust(self, app_id, developer_hex):
        t = self.read("trust.json", {})
        t[app_id] = developer_hex
        self.write("trust.json", t)

    # --- app indexes ---

    def index_urls(self):
        return self.read("config.json", {}).get("indexes", list(sources.DEFAULT_INDEXES))

    def set_index_urls(self, urls):
        cfg = self.read("config.json", {})
        cfg["indexes"] = urls
        self.write("config.json", cfg)

    def indexes(self, offline=False):
        return sources.load_indexes(self.index_urls(), self.cache_dir, offline)

    def resolve(self, spec):
        try:
            return sources.resolve(spec, self.cache_dir, self.indexes)
        except sources.SourceError as e:
            raise TiffinError(str(e))

    # --- the owner key (docs/app-store.md) ---

    @property
    def owner_key_path(self):
        return self._file("owner.key")

    def owner_key(self, required=True):
        """The owner's ed25519 private key, or None if there is none (and not `required`)."""
        try:
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        except ImportError:
            raise TiffinError("the owner key needs the Python package `cryptography`", "pip install cryptography")
        try:
            with open(self.owner_key_path, "rb") as fh:
                seed = fh.read()
        except FileNotFoundError:
            if required:
                raise TiffinError(f"no owner key ({self.owner_key_path})", "tiffin owner init")
            return None
        if len(seed) != 32:
            raise TiffinError(f"{self.owner_key_path} is not an owner key")
        return Ed25519PrivateKey.from_private_bytes(seed)

    def create_owner_key(self):
        os.makedirs(self.path, exist_ok=True)
        try:
            fd = os.open(self.owner_key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            raise TiffinError(f"{self.owner_key_path} exists; not replacing it")
        with os.fdopen(fd, "wb") as fh:
            fh.write(os.urandom(32))
        return self.owner_key()


def public_key(k):
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    return k.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
