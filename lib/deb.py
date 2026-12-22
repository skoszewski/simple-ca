"""The Debian packages, packed in Apple container or Docker."""

import datetime
import email.utils
import re
import shutil

from .builder import package_arches, package_image
from .context import (CHANGELOG_ENTRY, CHANGELOG_SUMMARY, CHANGELOG_VERSION, DEB_REVISION, ROOT, SRC,
                      UPSTREAM_VERSION, apple_engine, fail, run, scratch_dir, step, tagged, written)
from .go import PACKAGE_PROGRAMS, build_programs

#: The Debian package directories of src/, the source package names and their guides in docs/.
DEB_PACKAGES = (("debian-package", "simple-ca", "systemd.md"),
                ("debian-package-lite", "simple-ca-lite", "simple-ca-lite.md"))


def build_deb(directory, source, guide, arch, builder, internal=False, apple=False):
    """Build the Debian package of directory, the source package source with the guide, for the
    architecture arch, to dist/: the programs are compiled here and packed in the image builder with
    docker, or with apple with Apple container."""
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
    step(f"Building the Debian package {source} {deb_version} for {arch} with {engine}...")
    # A directory of each engine and architecture, so that such builds can run at the same time.
    scratch = f"deb-{source}-{'apple' if apple else 'docker'}-{arch}"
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
        build_programs(PACKAGE_PROGRAMS[source], context / "prebuilt", "linux", arch, version)
        run(*(("container", "build") if apple else ("docker", "buildx", "build")), "--platform", f"linux/{arch}",
            "--build-arg", f"BUILDER={builder}", "--file", context / directory / "Dockerfile", "--output", f"type=local,dest={out}", context)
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
    apple = apple_engine(args.context)
    arches = package_arches(args, apple)
    builder = package_image("deb-builder", arches, args.builder_registries, apple)
    for arch in arches:
        for directory, source, guide in DEB_PACKAGES:
            build_deb(directory, source, guide, arch, builder, apple=apple)
