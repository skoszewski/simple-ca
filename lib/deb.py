"""The Debian packages, built in Docker."""

import datetime
import email.utils
import re
import shutil

from .context import (CHANGELOG_ENTRY, CHANGELOG_SUMMARY, CHANGELOG_VERSION, DEB_REVISION, ROOT, SRC, UPSTREAM_VERSION,
                      fail, run, scratch_dir, step, tagged, written)
from .docs import docs

#: The Debian package directories of src/ and source package names.
DEB_PACKAGES = (("debian-package", "simple-ca"), ("debian-package-lite", "simple-ca-lite"))


def build_deb(directory, source, internal=False):
    """Build the Debian package of directory, the source package source, to dist/ with docker, for the
    architecture of the Docker engine, with the guides."""
    if not CHANGELOG_VERSION:
        fail('CHANGELOG.md has no "## x.y.z" entry')
    docs(None)
    # debian/changelog from the newest CHANGELOG.md entry.
    items = [f"  * {line[2:]}" if line.startswith("- ") else f"    {line.strip()}"
             for line in CHANGELOG_ENTRY[1:] if re.match(r"- |  \S", line)]
    prerelease = not internal and not tagged(UPSTREAM_VERSION)
    deb_version = f"{UPSTREAM_VERSION}~rc-{DEB_REVISION}" if prerelease else f"{UPSTREAM_VERSION}-{DEB_REVISION}"
    date = email.utils.format_datetime(datetime.datetime.now(datetime.timezone.utc))
    changelog = "\n".join(items)
    (SRC / directory / "debian" / "changelog").write_text(
        f"{source} ({deb_version}) unstable; urgency=medium\n\n  {CHANGELOG_SUMMARY}\n\n{changelog}\n\n"
        f" -- Slawomir Koszewski <slawek@koszewscy.waw.pl>  {date}\n", encoding="utf-8")
    step(f"Building the Debian package {source} {deb_version} with docker...")
    out = scratch_dir(f"deb-{source}")
    try:
        run("docker", "buildx", "build", "-f", SRC / directory / "Dockerfile", "--build-context",
            f"guides={ROOT / 'docs'}", "--build-arg", f"VERSION=v{UPSTREAM_VERSION}{'-rc' if prerelease else ''}",
            "--output", f"type=local,dest={out}", SRC)
        (ROOT / "dist").mkdir(parents=True, exist_ok=True)
        for file in sorted(out.rglob("*.deb")):
            shutil.copyfile(file, ROOT / "dist" / file.name)
            written(f"dist/{file.name}")
    finally:
        shutil.rmtree(out, ignore_errors=True)


def deb(args):
    """Build the Debian packages."""
    for directory, source in DEB_PACKAGES:
        build_deb(directory, source)
