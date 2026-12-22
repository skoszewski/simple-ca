"""The release archives of dist/."""

import json
import os
import posixpath
import re
import shutil
import sys
import urllib.error
import urllib.request

from .builder import package_arches, package_image
from .context import (CHANGELOG_SUMMARY, CHANGELOG_VERSION, HOST, HOST_ARCH, ROOT, SRC,
                      UPSTREAM_VERSION, apple_engine, fail, run, scratch_dir, step, works, written)
from .deb import DEB_PACKAGES, build_deb
from .go import ARCHIVES, build_programs
from .rpm import RPM_PACKAGES, build_rpm
from .trust import build_trust

#: The platforms of the release workflow.
PLATFORMS = (("linux", "amd64"), ("linux", "arm64"), ("darwin", "arm64"), ("windows", "amd64"), ("windows", "arm64"))


def _archive_file(name, goos, goarch):
    """The file name of an archive of a platform, of the version of the programs."""
    return f"{name}-{UPSTREAM_VERSION}-{goos}-{goarch}{'.zip' if goos == 'windows' else '.tar.gz'}"


def _download(selector, dist_dir):
    """Download every file attached to a release from GitHub to dist_dir: the release selector names, latest
    for the newest release of GitHub, current for the release of the newest tag of the repository reachable
    from HEAD, else a version."""
    # The repository of the module src/.
    module = re.search(r"^module (\S+)", (SRC / "go.mod").read_text(encoding="utf-8"), re.M)
    if not module:
        fail("dist: src/go.mod names no module")
    repository = posixpath.dirname(module[1])
    owner_repo = repository.removeprefix("github.com/")
    if selector == "latest":
        url = f"https://api.github.com/repos/{owner_repo}/releases/latest"
    else:
        if selector == "current":
            tag = run("git", "describe", "--tags", "--abbrev=0", "--match", "v[0-9]*", capture=True).strip()
            # A tag vX.Y.Z-N belongs to the release vX.Y.Z.
            selector = re.sub(r"^(v\d+\.\d+\.\d+)-\d+$", r"\1", tag)
        version = selector if selector.startswith("v") else f"v{selector}"
        url = f"https://api.github.com/repos/{owner_repo}/releases/tags/{version}"
    try:
        request = urllib.request.Request(url, headers={"Accept": "application/vnd.github+json"})
        with urllib.request.urlopen(request, timeout=60) as response:
            release = json.load(response)
    except urllib.error.HTTPError as error:
        fail(f"dist: {url}: {error.code} {error.reason}")
    except OSError as error:
        fail(f"dist: {url}: {error}")
    assets = release["assets"]
    if not assets:
        fail(f"dist: the release {release['tag_name']} has no files")
    step(f"Downloading {len(assets)} release files of {release['tag_name']} from GitHub...")
    for asset in assets:
        name = asset["name"]
        try:
            with urllib.request.urlopen(asset["browser_download_url"], timeout=300) as response:
                data = response.read()
        except urllib.error.HTTPError as error:
            fail(f"dist: {asset['browser_download_url']}: {error.code} {error.reason}")
        except OSError as error:
            fail(f"dist: {asset['browser_download_url']}: {error}")
        (dist_dir / name).write_bytes(data)
        written(f"dist/{name}")


def dist(args):
    """Write the release archives, with --dpkg the Debian packages and with --rpm the RPM packages, to dist/:
    built, or with --download downloaded from a GitHub release."""
    dist_dir = ROOT / "dist"
    dist_dir.mkdir(parents=True, exist_ok=True)

    # With --download, every file attached to the release it names, and nothing is built.
    if args.download:
        _download(args.download, dist_dir)
        return

    if not CHANGELOG_VERSION:
        fail('CHANGELOG.md has no "## x.y.z" entry')
    # The newest entry must be committed, with a clean tree.
    if run("git", "status", "--porcelain", capture=True).strip():
        fail("dist: commit the changes first, with ./release.py --no-tag")
    if not CHANGELOG_SUMMARY or CHANGELOG_SUMMARY not in run("git", "log", "--format=%s", capture=True).split("\n"):
        fail(f"dist: {CHANGELOG_VERSION} is not released; release it first with ./release.py --no-tag")
    version = f"v{UPSTREAM_VERSION}"
    # The engine of the packages, checked before anything is built.
    apple = (args.dpkg or args.rpm) and apple_engine(args.context)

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
                build_programs(programs, pack, goos, goarch, version)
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
        arches = package_arches(args, apple)
        builder = package_image("deb-builder", arches, args.builder_registries, apple)
        for arch in arches:
            for directory, source, guide in DEB_PACKAGES:
                build_deb(directory, source, guide, arch, builder, internal=True, apple=apple)
    if args.rpm:
        arches = package_arches(args, apple)
        builder = package_image("rpm-builder", arches, args.builder_registries, apple)
        for arch in arches:
            for directory, name, guide in RPM_PACKAGES:
                build_rpm(directory, name, guide, arch, builder, internal=True, apple=apple)
