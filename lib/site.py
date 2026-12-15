"""The web pages of simple-ca, written by tools/site: the guides of docs/, and with --binaries the files
of the release in dist/ with their sum files and the apt repository of apt/, in site/ or another directory."""

import os
import pathlib
import re
import shutil

from .context import ENV, ROOT, SRC, UPSTREAM_VERSION, fail, run, scratch_dir, step, written
from .sums import write_sums

#: The Go program writing the pages, a module of its own.
TOOL = ROOT / "tools/site"

#: The entries of a site, the only ones a directory site replaces may hold.
SITE_ENTRIES = {"index.html", "assets", "docs", "downloads", "apt"}

#: The scripts of src/assets/ the pages load, which a site of its own carries below assets/.
ASSETS = ("tailwindcss-browser-4.3.3.js", "webui/theme.js", "webui/time.js", "webui/copy.js", "webui/outline.js")


def _write_pages(serve, site_dir):
    """Write the pages of the site to site_dir with tools/site, for serve --site with serve."""
    run("go", "run", ".", *(["--serve"] if serve else []), UPSTREAM_VERSION, ROOT / "docs", site_dir,
        SRC / "templates/theme.html", env={**ENV, "GOWORK": "off"}, cwd=TOOL)


def check_guides():
    """Run the tests of tools/site and write the guides to a scratch directory, which fails on a broken link
    of a guide or a guide the menu of README.md lacks."""
    step("Checking the guides with tools/site...")
    run("go", "test", ".", env={**ENV, "GOWORK": "off"}, cwd=TOOL)
    stage = scratch_dir("guides")
    try:
        _write_pages(True, stage)
    finally:
        shutil.rmtree(stage, ignore_errors=True)


def site(args):
    """Write the site to DEST, site/ by default, replacing it: the pages of the guides, and with --binaries
    every file of the release of the version in dist/ with its sum file in downloads/ and the repository of
    apt/ in apt/ with their pages; with --serve the pages of serve --site, else those of a web server of its
    own, with the scripts they load."""
    dest = pathlib.Path(args.dest or ROOT / "site").resolve()
    if dest.exists() and (not dest.is_dir() or set(os.listdir(dest)) - SITE_ENTRIES):
        fail(f"site: {dest} holds files of no site; give a new or an empty directory")
    dist_dir, repo_dir = ROOT / "dist", ROOT / "apt"
    archives = []
    if args.binaries:
        pattern = re.compile(rf"[^.].*[-_]{re.escape(UPSTREAM_VERSION)}[-~].*(?<!\.sha256)")
        archives = sorted(name for name in os.listdir(dist_dir)
                          if pattern.fullmatch(name) and (dist_dir / name).is_file()) if dist_dir.is_dir() else []
        if not archives:
            fail(f"site: dist/ holds no release files of {UPSTREAM_VERSION}; see ./build.py dist --all or "
                 f"./build.py dist --download")
        missing = [name for name in ("Packages", "Release", "InRelease", "key.asc") if not (repo_dir / name).exists()]
        if missing:
            fail(f"site: apt/ has no {', '.join(missing)}; see ./build.py apt")

    step(f"Writing the site to {dest}...")
    shutil.rmtree(dest, ignore_errors=True)
    dest.mkdir(parents=True)
    if args.binaries:
        (dest / "downloads").mkdir()
        for name in archives:
            shutil.copy(dist_dir / name, dest / "downloads" / name)
        write_sums(dest / "downloads", "*")
        shutil.copytree(repo_dir, dest / "apt")
    if not args.serve:
        for name in ASSETS:
            target = dest / "assets" / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(SRC / "assets" / name, target)
    _write_pages(args.serve, dest)
    written(dest)
