"""The RPM packages, built in Docker or with Apple container."""

import datetime
import re
import shutil

from .context import (CHANGELOG_ENTRY, CHANGELOG_VERSION, DEB_REVISION, HOST_ARCH, ROOT, SRC, UPSTREAM_VERSION,
                      fail, run, scratch_dir, step, tagged, written)
from .go import PACKAGE_PROGRAMS, build_programs

#: The RPM package directories of src/, the package names and their guides in docs/.
RPM_PACKAGES = (("rpm-package", "simple-ca", "systemd.md"),
                ("rpm-package-lite", "simple-ca-lite", "simple-ca-lite.md"))


def build_rpm(directory, name, guide, internal=False, apple=False):
    """Build the RPM package of directory, the package name with the guide, to dist/: with docker, for the
    architecture of the Docker engine, or with apple with Apple container, of programs compiled here,
    for that of the Mac."""
    if not CHANGELOG_VERSION:
        fail('CHANGELOG.md has no "## x.y.z" entry')
    prerelease = not internal and not tagged(UPSTREAM_VERSION)
    rpm_version = f"{UPSTREAM_VERSION}~rc" if prerelease else UPSTREAM_VERSION
    engine = "Apple container" if apple else "docker"
    step(f"Building the RPM package {name} {rpm_version}-{DEB_REVISION} with {engine}...")
    # A directory of each engine, so that a build with each can run at the same time.
    scratch = f"rpm-{name}-{'apple' if apple else 'docker'}"
    context = scratch_dir(scratch)
    out = scratch_dir(f"{scratch}-out")
    try:
        # The whole build context is one directory, as Apple container takes no other.
        shutil.copytree(SRC, context, dirs_exist_ok=True)
        (context / "guides").mkdir()
        shutil.copyfile(ROOT / "docs" / guide, context / "guides" / guide)
        shutil.copyfile(ROOT / "LICENSE", context / "LICENSE")
        # %changelog from the newest CHANGELOG.md entry, a % doubled so that rpm expands no macro.
        date = datetime.datetime.now(datetime.timezone.utc).strftime("%a %b %d %Y")
        items = [line.replace("%", "%%") for line in CHANGELOG_ENTRY[1:] if re.match(r"- |  \S", line)]
        (context / "changelog").write_text("\n".join(
            ["%changelog", f"* {date} Slawomir Koszewski <slawek@koszewscy.waw.pl> - {rpm_version}-{DEB_REVISION}",
             *items]) + "\n", encoding="utf-8")
        version = f"v{UPSTREAM_VERSION}{'-rc' if prerelease else ''}"
        command = ("docker", "buildx", "build")
        if apple:
            build_programs(PACKAGE_PROGRAMS[name], context / "prebuilt", "linux", HOST_ARCH, version)
            command = ("container", "build", "--platform", f"linux/{HOST_ARCH}",
                       "--build-arg", "PROGRAMS=prebuilt")
        run(*command,
            "--file", context / directory / "Dockerfile",
            "--build-arg", f"VERSION={version}",
            "--build-arg", f"RPM_VERSION={rpm_version}", "--build-arg", f"RPM_RELEASE={DEB_REVISION}",
            "--output", f"type=local,dest={out}", context)
        (ROOT / "dist").mkdir(parents=True, exist_ok=True)
        files = sorted(out.rglob("*.rpm"))
        if not files:
            fail(f"rpm: {engine} wrote no .rpm of {name}")
        for file in files:
            shutil.copyfile(file, ROOT / "dist" / file.name)
            written(f"dist/{file.name}")
    finally:
        shutil.rmtree(context, ignore_errors=True)
        shutil.rmtree(out, ignore_errors=True)


def rpm(args):
    """Build the RPM packages."""
    for directory, name, guide in RPM_PACKAGES:
        build_rpm(directory, name, guide, apple=args.apple)
