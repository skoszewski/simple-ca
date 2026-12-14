"""The release archives of dist/."""

import os
import posixpath
import re
import shutil
import sys
import urllib.error
import urllib.request

from .context import (CHANGELOG_SUMMARY, CHANGELOG_VERSION, DEB_REVISION, ENV, HOST, HOST_ARCH, ROOT, SRC,
                      UPSTREAM_VERSION, fail, run, scratch_dir, step, works, written)
from .deb import DEB_PACKAGES, build_deb
from .go import PROGRAMS
from .trust import build_trust

#: The platforms of the release workflow, and the architectures of the Debian packages.
PLATFORMS = (("linux", "amd64"), ("linux", "arm64"), ("darwin", "arm64"), ("windows", "amd64"), ("windows", "arm64"))
GOARCH = ("amd64", "arm64")

#: The archives and their programs: simple-ca-lite is in an archive of its own.
ARCHIVES = (("simple-ca", [program for program in PROGRAMS if program[0] != "simple-ca-lite"]),
            ("simple-ca-lite", [program for program in PROGRAMS if program[0] == "simple-ca-lite"]))


def _archive_file(name, goos, goarch):
    """The file name of an archive of a platform, of the version of the programs."""
    return f"{name}-{UPSTREAM_VERSION}-{goos}-{goarch}{'.zip' if goos == 'windows' else '.tar.gz'}"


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
    """Write the release archives, and with --dpkg the Debian packages, to dist/: built, or with --download
    downloaded from the GitHub release."""
    if not CHANGELOG_VERSION:
        fail('CHANGELOG.md has no "## x.y.z" entry')
    # The newest entry must be committed, with a clean tree.
    if run("git", "status", "--porcelain", capture=True).strip():
        fail("dist: commit the changes first, with ./release.py --no-tag")
    if not CHANGELOG_SUMMARY or CHANGELOG_SUMMARY not in run("git", "log", "--format=%s", capture=True).split("\n"):
        fail(f"dist: {CHANGELOG_VERSION} is not released; release it first with ./release.py --no-tag")
    version = f"v{UPSTREAM_VERSION}"
    dist_dir = ROOT / "dist"
    dist_dir.mkdir(parents=True, exist_ok=True)

    # With --download, every archive and Debian package of the GitHub release of the programs, vX.Y.Z for an
    # entry X.Y.Z-N, and nothing is built.
    if args.download:
        names = [_archive_file(name, goos, goarch) for goos, goarch in PLATFORMS for name, _ in ARCHIVES]
        names += [f"{source}_{UPSTREAM_VERSION}-{DEB_REVISION}_{arch}.deb" for arch in GOARCH
                  for _, source in DEB_PACKAGES]
        _download(version, names, dist_dir)
        return

    # The platform of the host, or with --all every platform of the release workflow.
    targets = list(PLATFORMS) if args.all_platforms else [(HOST, HOST_ARCH)]
    if not args.all_platforms and (HOST, HOST_ARCH) not in PLATFORMS:
        fail(f"dist: the release workflow builds no archive for {HOST}/{HOST_ARCH}")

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
                if archive_name == "simple-ca" and goos == "darwin":
                    for script in sorted((ROOT / "macos").iterdir()):
                        shutil.copy(script, pack)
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
    if args.dpkg:
        for directory, source in DEB_PACKAGES:
            build_deb(directory, source, internal=True)
