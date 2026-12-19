"""The Debian packages, built in Docker or with Apple container."""

import datetime
import email.utils
import re
import shutil

from .context import (CHANGELOG_ENTRY, CHANGELOG_SUMMARY, CHANGELOG_VERSION, DEB_REVISION, HOST_ARCH, ROOT, SRC,
                      UPSTREAM_VERSION, fail, run, scratch_dir, step, tagged, written)
from .go import PACKAGE_PROGRAMS, build_programs

#: The Debian package directories of src/, the source package names and their guides in docs/.
DEB_PACKAGES = (("debian-package", "simple-ca", "systemd.md"),
                ("debian-package-lite", "simple-ca-lite", "simple-ca-lite.md"))


def build_deb(directory, source, guide, internal=False, apple=False):
    """Build the Debian package of directory, the source package source with the guide, to dist/: with
    docker, for the architecture of the Docker engine, or with apple with Apple container, of programs
    compiled here, for that of the Mac."""
    if not CHANGELOG_VERSION:
        fail('CHANGELOG.md has no "## x.y.z" entry')
    # debian/changelog from the newest CHANGELOG.md entry.
    items = [f"  * {line[2:]}" if line.startswith("- ") else f"    {line.strip()}"
             for line in CHANGELOG_ENTRY[1:] if re.match(r"- |  \S", line)]
    prerelease = not internal and not tagged(UPSTREAM_VERSION)
    deb_version = f"{UPSTREAM_VERSION}~rc-{DEB_REVISION}" if prerelease else f"{UPSTREAM_VERSION}-{DEB_REVISION}"
    version = f"v{UPSTREAM_VERSION}{'-rc' if prerelease else ''}"
    date = email.utils.format_datetime(datetime.datetime.now(datetime.timezone.utc))
    changelog = "\n".join(items)
    engine = "Apple container" if apple else "docker"
    step(f"Building the Debian package {source} {deb_version} with {engine}...")
    # A directory of each engine, so that a build with each can run at the same time.
    scratch = f"deb-{source}-{'apple' if apple else 'docker'}"
    context = scratch_dir(scratch)
    out = scratch_dir(f"{scratch}-out")
    try:
        # The whole build context is one directory, as Apple container takes no other.
        shutil.copytree(SRC, context, dirs_exist_ok=True)
        (context / "guides").mkdir()
        shutil.copyfile(ROOT / "docs" / guide, context / "guides" / guide)
        (context / directory / "debian" / "changelog").write_text(
            f"{source} ({deb_version}) unstable; urgency=medium\n\n  {CHANGELOG_SUMMARY}\n\n{changelog}\n\n"
            f" -- Slawomir Koszewski <slawek@koszewscy.waw.pl>  {date}\n", encoding="utf-8")
        command = ("docker", "buildx", "build")
        if apple:
            build_programs(PACKAGE_PROGRAMS[source], context / "prebuilt", "linux", HOST_ARCH, version)
            command = ("container", "build", "--platform", f"linux/{HOST_ARCH}",
                       "--build-arg", "BASE=debian:stable-slim", "--build-arg", "PREBUILT=1")
        run(*command, "--file", context / directory / "Dockerfile", "--build-arg", f"VERSION={version}",
            "--output", f"type=local,dest={out}", context)
        (ROOT / "dist").mkdir(parents=True, exist_ok=True)
        files = sorted(out.rglob("*.deb"))
        if not files:
            fail(f"deb: {engine} wrote no .deb of {source}")
        for file in files:
            shutil.copyfile(file, ROOT / "dist" / file.name)
            written(f"dist/{file.name}")
    finally:
        shutil.rmtree(context, ignore_errors=True)
        shutil.rmtree(out, ignore_errors=True)


def deb(args):
    """Build the Debian packages."""
    for directory, source, guide in DEB_PACKAGES:
        build_deb(directory, source, guide, apple=args.apple)
