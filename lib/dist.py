"""The release archives of dist/."""

import os
import posixpath
import re
import shutil
import sys
import urllib.error
import urllib.request

from .context import (CHANGELOG_SUMMARY, CHANGELOG_VERSION, ENV, HOST, HOST_ARCH, ROOT, SRC, fail, run, scratch_dir,
                      step, tagged, works, written)
from .deb import DEB_PACKAGES, build_deb
from .go import PROGRAMS
from .trust import build_trust

GOOS = ("linux", "darwin", "windows")
GOARCH = ("amd64", "arm64")

#: The archives and their programs: simple-ca-lite is in an archive of its own.
ARCHIVES = (("simple-ca", [program for program in PROGRAMS if program[0] != "simple-ca-lite"]),
            ("simple-ca-lite", [program for program in PROGRAMS if program[0] == "simple-ca-lite"]))


def _archive_file(name, goos, goarch):
    """The file name of an archive of a platform."""
    return f"{name}-{CHANGELOG_VERSION}-{goos}-{goarch}{'.zip' if goos == 'windows' else '.tar.gz'}"


def _download(version, names, dist_dir):
    """Download the files of the release of version from GitHub to dist_dir."""
    # The repository of the module src/.
    module = re.search(r"^module (\S+)", (SRC / "go.mod").read_text(encoding="utf-8"), re.M)[1]
    repository = posixpath.dirname(module)
    if names:
        step(f"Downloading {len(names)} release files of {version} from GitHub...")
    for name in names:
        url = f"https://{repository}/releases/download/{version}/{name}"
        try:
            with urllib.request.urlopen(url, timeout=300) as response:
                data = response.read()
        except urllib.error.HTTPError as error:
            fail(f"dist: {url}: {error.code} {error.reason}")
        except OSError as error:
            fail(f"dist: {url}: {error}")
        (dist_dir / name).write_bytes(data)
        written(f"dist/{name}")


def dist(args):
    """Write the release archives, and with --dpkg the Debian packages, to dist/."""
    if not CHANGELOG_VERSION:
        fail('CHANGELOG.md has no "## x.y.z" entry')
    # The newest entry must be committed, with a clean tree.
    if run("git", "status", "--porcelain", capture=True).strip():
        fail("dist: commit the changes first, with ./release.py --no-tag")
    if not CHANGELOG_SUMMARY or CHANGELOG_SUMMARY not in run("git", "log", "--format=%s", capture=True).split("\n"):
        fail(f"dist: {CHANGELOG_VERSION} is not released; release it first with ./release.py --no-tag")
    version = f"v{CHANGELOG_VERSION}"
    dist_dir = ROOT / "dist"
    dist_dir.mkdir(parents=True, exist_ok=True)
    # The platform of the host, or with --all every platform of the release workflow.
    targets = [(goos, goarch) for goos in GOOS for goarch in GOARCH] if args.all_platforms else [(HOST, HOST_ARCH)]
    if not args.all_platforms and (HOST not in GOOS or HOST_ARCH not in GOARCH):
        fail(f"dist: the release workflow builds no archive for {HOST}/{HOST_ARCH}")

    # A tagged entry is released on GitHub: --all and --dpkg download its files instead of building.
    released = tagged(CHANGELOG_VERSION)
    if released:
        names = []
        if args.all_platforms:
            names += [_archive_file(name, goos, goarch) for goos, goarch in targets for name, _ in ARCHIVES]
        if args.dpkg:
            names += [f"{source}_{CHANGELOG_VERSION}-1_{arch}.deb" for arch in GOARCH for _, source in DEB_PACKAGES]
        _download(version, names, dist_dir)
        if args.all_platforms:
            return

    # A simple-ca-trust the host cannot build is skipped on a partial build; that of the host, and on
    # macOS every one of --all, must be built.
    dotnet = works("dotnet", "--version")
    for goos in dict.fromkeys(goos for goos, _ in targets if goos == HOST or HOST == "darwin"):
        toolchain = {"darwin": "swift", "windows": "dotnet"}.get(goos)
        if toolchain and not works(toolchain, "--version"):
            fail(f"dist: simple-ca-trust for {goos} needs {toolchain}")
    for goos, goarch in targets:
        for archive_name, programs in ARCHIVES:
            exe = ".exe" if goos == "windows" else ""
            file_name = _archive_file(archive_name, goos, goarch)
            step(f"Building dist/{file_name}...")
            pack = scratch_dir(f"pack-{archive_name}")
            try:
                for name, package in programs:
                    run("go", "build", "-trimpath", "-ldflags", f"-X main.buildVersion={version}", "-o",
                        pack / f"{name}{exe}", package, env={**ENV, "GOOS": goos, "GOARCH": goarch})
                if archive_name == "simple-ca":
                    if (goos == "darwin" and HOST != "darwin") or (goos == "windows" and not dotnet):
                        how = "on macOS only" if goos == "darwin" else "with dotnet"
                        print(f"note: simple-ca-trust for {goos} is built {how}; {file_name} is packed without it",
                              file=sys.stderr, flush=True)
                    else:
                        build_trust(goos, goarch, pack / f"simple-ca-trust{exe}", version)
                archive = dist_dir / file_name
                archive.unlink(missing_ok=True)
                flags = ["-a", "-cf"] if goos == "windows" else ["-czf"]
                run("tar", *flags, archive, *sorted(os.listdir(pack)), cwd=pack)
                written(f"dist/{file_name}")
            finally:
                shutil.rmtree(pack, ignore_errors=True)
    if args.dpkg and not released:
        for directory, source in DEB_PACKAGES:
            build_deb(directory, source, internal=True)
