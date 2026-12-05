"""The browser files of serve-markdown's page, which simple-ca embeds."""

import hashlib
import re
import shutil
import sys
import urllib.error
import urllib.request

from .context import SRC, fail, run, scratch_dir, step, written

MARKDOWN_ASSETS = SRC / "assets" / "markdown"
VERSION_FILE = MARKDOWN_ASSETS / ".version"
CHECKSUM_FILE = SRC / "assets" / "markdown.sha256"


def _required_tag():
    """The version of serve-markdown go.mod requires, empty without one."""
    go_mod = (SRC / "go.mod").read_text(encoding="utf-8")
    match = re.search(r"^\s*github\.com/skoszewski/serve-markdown/v3 (v\S+)", go_mod, re.M)
    return match[1] if match else ""


def _fetch_markdown_assets():
    """Download, check and unpack the serve-markdown assets of go.mod into assets/markdown."""
    tag = _required_tag()
    if not tag:
        raise RuntimeError("go.mod requires no github.com/skoszewski/serve-markdown/v3")
    url = (f"https://github.com/skoszewski/serve-markdown/releases/download/{tag}/"
           f"serve-markdown-assets-{tag[1:]}.tar.gz")
    step(f"Downloading the serve-markdown assets {tag} from GitHub...")
    try:
        with urllib.request.urlopen(url, timeout=300) as response:
            data = response.read()
    except urllib.error.HTTPError as error:
        raise RuntimeError(f"{url}: {error.code} {error.reason}") from error
    except OSError as error:
        raise RuntimeError(f"{url}: {error}") from error
    pins = (line.split() for line in CHECKSUM_FILE.read_text(encoding="utf-8").splitlines())
    pinned = next((pin[1] for pin in pins if len(pin) > 1 and pin[0] == tag), None)
    actual = hashlib.sha256(data).hexdigest()
    if pinned != actual:
        raise RuntimeError(f"{url}: SHA-256 {actual} is not the one assets/markdown.sha256 has for {tag}, "
                           f"{pinned or 'none'}")
    scratch = scratch_dir("assets")
    try:
        archive = scratch / "assets.tar.gz"
        archive.write_bytes(data)
        for path in MARKDOWN_ASSETS.iterdir():
            if path.name == ".gitkeep":
                continue
            if path.is_dir():
                shutil.rmtree(path)
            else:
                path.unlink()
        run("tar", "-xzf", archive, "-C", MARKDOWN_ASSETS)
        VERSION_FILE.write_text(f"{tag}\n", encoding="utf-8")
    finally:
        shutil.rmtree(scratch, ignore_errors=True)
    written(f"assets/markdown: serve-markdown {tag}")


def ensure_markdown_assets(action):
    """Fetch the serve-markdown assets before an action that builds simple-ca, when go.mod requires
    another version than the one held."""
    if action not in ("build", "test", "check", "deb", "dist"):
        return
    held = VERSION_FILE.read_text(encoding="utf-8").strip() if VERSION_FILE.exists() else ""
    if _required_tag() == held:
        return
    try:
        _fetch_markdown_assets()
    except (RuntimeError, OSError) as error:
        if action in ("deb", "dist"):
            fail(str(error))
        print(f"warning: {error}; simple-ca is built without the /help/ and /docs/ pages", file=sys.stderr)


def assets(args):
    """Download the serve-markdown assets."""
    try:
        _fetch_markdown_assets()
    except (RuntimeError, OSError) as error:
        fail(str(error))
