# SPDX-License-Identifier: Apache-2.0
"""Where packages come from: a file, an https URL, a GitHub release, or a name in an app index.

    ./hello-0.1.0.tfn
    https://example.com/hello-0.1.0.tfn
    github:OWNER/REPO                 the latest release's .tfn asset
    github:OWNER/REPO@v1.2.0          that release
    github:OWNER/REPO#hello           the asset of app `hello` when a release has several
    totp                              an app name (or app id) from an index (tiffin search)

Downloads are only transport: what makes a package trustworthy is its developer signature,
checked after download, and the developer pinned for its app id (index, or first install).
"""
import hashlib
import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request

from . import __version__

DEFAULT_INDEXES = ["https://raw.githubusercontent.com/0xAkuti/tiffin-apps/main/index.json"]
MAX_DOWNLOAD = 8 * 1024 * 1024
GITHUB_RE = re.compile(r"^github:([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)(?:@([^#]+))?(?:#([A-Za-z0-9_-]+))?$")


class SourceError(Exception):
    pass


class Resolved:
    """A package file and where it came from. `source` is what `tiffin update` asks again
    (None for a local file); `pin` is the developer key (hex) an index vouches for."""

    def __init__(self, path, source=None, pin=None, label=None):
        self.path, self.source, self.pin, self.label = path, source, pin, label or path
        self.pin_name = None  # the developer's name, as the index gives it
        self.pin_url = None  # where that name links to (https), as the index gives it
        self.homepage = None  # the app's website, as the index gives it


def _allowed_url(url):
    u = urllib.parse.urlparse(url)
    return u.scheme == "https" or (u.scheme == "http" and u.hostname in ("localhost", "127.0.0.1", "::1"))


def fetch(url, limit=MAX_DOWNLOAD, accept=None, timeout=30):
    if not _allowed_url(url):
        raise SourceError(f"{url}: only https downloads")
    headers = {"User-Agent": f"tiffin/{__version__}"}
    if accept:
        headers["Accept"] = accept
    token = os.environ.get("GITHUB_TOKEN")
    if token and urllib.parse.urlparse(url).hostname == "api.github.com":
        headers["Authorization"] = f"Bearer {token}"
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=timeout) as r:
            if not _allowed_url(r.geturl()):
                raise SourceError(f"{url} redirected to {r.geturl()}")
            data = r.read(limit + 1)
    except urllib.error.HTTPError as e:
        raise SourceError(f"{url}: HTTP {e.code}")
    except (urllib.error.URLError, OSError) as e:
        raise SourceError(f"{url}: {getattr(e, 'reason', e)}")
    if len(data) > limit:
        raise SourceError(f"{url}: larger than {limit} bytes")
    return data


def download(url, cache_dir):
    data = fetch(url)
    os.makedirs(cache_dir, exist_ok=True)
    path = os.path.join(cache_dir, hashlib.sha256(data).hexdigest()[:32] + ".tfn")
    with open(path, "wb") as fh:
        fh.write(data)
    return path


def github_asset(owner, repo, tag=None, pick=None):
    """(download URL, asset name, release tag) of the .tfn in a release."""
    api = os.environ.get("TIFFIN_GITHUB_API", "https://api.github.com").rstrip("/")
    path = f"releases/tags/{urllib.parse.quote(tag, safe='')}" if tag else "releases/latest"
    try:
        rel = json.loads(fetch(f"{api}/repos/{owner}/{repo}/{path}", 1 << 20, "application/vnd.github+json"))
    except ValueError:
        raise SourceError(f"github:{owner}/{repo}: unexpected answer from GitHub")
    assets = [a for a in rel.get("assets", []) if str(a.get("name", "")).endswith(".tfn")]
    if pick:
        assets = [a for a in assets if re.match(rf"^{re.escape(pick)}-\d", a["name"])]
    if not assets:
        what = f" for {pick}" if pick else ""
        raise SourceError(f"github:{owner}/{repo} release {rel.get('tag_name', '?')} has no .tfn{what}")
    if len(assets) > 1:
        names = ", ".join(a["name"] for a in assets)
        raise SourceError(f"github:{owner}/{repo} release {rel.get('tag_name')} has several apps ({names}); "
                          f"name one: github:{owner}/{repo}#NAME")
    return assets[0]["browser_download_url"], assets[0]["name"], rel.get("tag_name")


# --- indexes ---

def load_indexes(urls, cache_dir, offline=False):
    """[(url, index or None, error)], fetched now; the last good copy if a fetch fails."""
    out = []
    os.makedirs(cache_dir, exist_ok=True)
    for url in urls:
        cache = os.path.join(cache_dir, "index-" + hashlib.sha256(url.encode()).hexdigest()[:16] + ".json")
        err = None
        try:
            if offline:
                raise SourceError("offline")
            data = fetch(url, 1 << 20)
            idx = parse_index(data)
            with open(cache, "wb") as fh:
                fh.write(data)
        except (SourceError, ValueError) as e:
            err = str(e)
            try:
                with open(cache, "rb") as fh:
                    idx = parse_index(fh.read())
            except (OSError, ValueError):
                idx = None
        out.append((url, idx, err))
    return out


def parse_index(data):
    idx = json.loads(data)
    if not isinstance(idx, dict) or idx.get("format") != 1 or not isinstance(idx.get("apps"), list):
        raise ValueError("not a Tiffin app index")
    apps = []
    for a in idx["apps"]:
        if (isinstance(a, dict) and all(isinstance(a.get(k), str) for k in ("name", "app_id", "developer", "source"))
                and re.fullmatch(r"[0-9a-f]{64}", a["developer"])):
            apps.append(a)
    idx["apps"] = apps
    return idx


def search(indexes, words):
    words = [w.lower() for w in words]
    hits = []
    for url, idx, _ in indexes:
        for a in (idx or {}).get("apps", []):
            text = " ".join([a["name"], a["app_id"], a.get("description", "")]).lower()
            if all(w in text for w in words):
                hits.append((url, a))
    return hits


def lookup(indexes, name):
    hits = [(u, a) for u, idx, _ in indexes for a in (idx or {}).get("apps", []) if name in (a["name"], a["app_id"])]
    if not hits:
        return None
    if len({(a["app_id"], a["developer"]) for _, a in hits}) > 1:
        who = "; ".join(f"{a['app_id']} by {a['developer'][:16]} ({u})" for u, a in hits)
        raise SourceError(f"{name!r} names different apps in your indexes: {who}. Install by source instead.")
    return hits[0][1]


def resolve(spec, cache_dir, indexes_fn):
    """Resolved for a source spec. `indexes_fn()` loads the indexes (only if needed)."""
    if os.path.exists(spec):
        return Resolved(spec)
    if spec.startswith(("https://", "http://")):
        return Resolved(download(spec, cache_dir), spec, label=spec)
    m = GITHUB_RE.match(spec)
    if m:
        owner, repo, tag, pick = m.groups()
        url, name, rel = github_asset(owner, repo, tag, pick)
        base = f"github:{owner}/{repo}" + (f"#{pick}" if pick else "")
        return Resolved(download(url, cache_dir), base, label=f"{base} release {rel} ({name})")
    if spec.startswith("github:"):
        raise SourceError(f"{spec}: want github:OWNER/REPO[@TAG][#APP]")
    if "/" in spec or spec.endswith(".tfn"):
        raise SourceError(f"{spec}: no such file")
    entry = lookup(indexes_fn(), spec)
    if entry is None:
        raise SourceError(f"{spec}: not a file, URL or github: source, and no index lists an app by that name "
                          "(tiffin search)")
    src = entry["source"]
    if src.startswith("github:") and "#" not in src and entry.get("package"):
        src += f"#{entry['package']}"
    r = resolve(src, cache_dir, indexes_fn)
    r.pin = entry["developer"]
    name = entry.get("developer_name")
    r.pin_name = name.strip() if isinstance(name, str) and name.strip() and len(name) <= 48 else None
    home = entry.get("homepage")
    r.homepage = home if isinstance(home, str) and home.startswith("https://") and len(home) <= 200 \
        and not any(c.isspace() for c in home) else None
    url = entry.get("developer_url")
    r.pin_url = url if r.pin_name and isinstance(url, str) and url.startswith("https://") and len(url) <= 200 \
        and not any(c.isspace() for c in url) else None
    r.label = f"{spec} from the index: {r.label}"
    return r
