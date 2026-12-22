"""The paths of the repository, the version of CHANGELOG.md, and the running of commands."""

import json
import os
import pathlib
import platform
import re
import shutil
import subprocess
import sys
from typing import NoReturn

#: The root of the repository.
ROOT = pathlib.Path(__file__).resolve().parent.parent

#: The Go module, the build context of the tests; the packages are built from a copy of it.
SRC = ROOT / "src"

BIN_DIR = ROOT / "bin"
BUILD_DIR = ROOT / ".build"

#: The migrations, a directory with main.go for each version, and their versions.
MIGRATIONS_DIR = ROOT / "migrations"
MIGRATIONS = tuple(sorted(source.parent.name for source in MIGRATIONS_DIR.glob("*/main.go")))

#: The environment of the Go builds and tests, without any variable of simple-ca, so that the
#: variables of the shell never reach the tests; the command line may set GOOS and GOARCH.
ENV = {**{name: value for name, value in os.environ.items() if not name.startswith("SIMPLE_CA_")},
       "CGO_ENABLED": "0"}

#: The platform of the host, as Go names it.
HOST = {"darwin": "darwin", "linux": "linux", "win32": "windows"}.get(sys.platform, sys.platform)
HOST_ARCH = {"x86_64": "amd64", "AMD64": "amd64", "arm64": "arm64", "aarch64": "arm64",
             "ARM64": "arm64"}.get(platform.machine(), platform.machine())

#: The architectures of the Debian and RPM packages and of the image simple-ca, as Go names them.
PACKAGE_ARCHES = ("amd64", "arm64")


def fail(message, status=1) -> NoReturn:
    """Print the message on standard error and end the build with the exit status."""
    print(message, file=sys.stderr)
    sys.exit(status)


def run(*command, env=None, capture=False, cwd=SRC):
    """Run a command, in src/ by default, and return its stdout when captured; a failure ends the build."""
    try:
        result = subprocess.run(command, check=False, cwd=cwd, env=env,
                                stdout=subprocess.PIPE if capture else None, encoding="utf-8")
    except OSError as error:
        fail(f"{command[0]}: {error.strerror}")
    if result.returncode != 0:
        status = result.returncode
        reason = f"the exit status {status}" if status > 0 else f"the signal {-status}"
        fail(f"build.py: {' '.join(map(str, command[:2]))} failed with {reason}", status if status > 0 else 1)
    return result.stdout or ""


def works(*command):
    """Whether a command runs."""
    try:
        return subprocess.run(command, check=False, cwd=ROOT, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL).returncode == 0
    except OSError:
        return False


def apple_engine(args):
    """Whether the packages are built with Apple container: with --apple, and without it on a Mac that has
    it, as its local engine, unless a Docker context is named; the build ends when its builder is not
    running."""
    if not args.apple and (args.context is not None or HOST != "darwin" or not shutil.which("container")):
        return False
    check_apple_builder()
    return True


def check_apple_builder():
    """End the build when the builder of Apple container is not running."""
    status = run("container", "builder", "status", "--format", "json", capture=True)
    try:
        running = any(builder["status"]["state"] == "running" for builder in json.loads(status))
    except ValueError:
        running = False
    if not running:
        fail("build.py: the builder of Apple container is not running; start it with: container builder start")


def build_image(apple, title, *options):
    """Build an image with the options into the image store of docker, or with apple of Apple container. Its
    labels name the title and the version of CHANGELOG.md, in place of those of the base image."""
    run(*(("container", "build") if apple else ("docker", "buildx", "build")),
        "--label", f"org.opencontainers.image.title={title}",
        "--label", f"org.opencontainers.image.version={CHANGELOG_VERSION}", *options)


def step(message):
    """Print what the build does next, on stderr."""
    print(message, file=sys.stderr, flush=True)


def written(name):
    """Print the name of a file the build wrote, in order with the output of the commands."""
    print(name, flush=True)


def tagged(version):
    """Whether the version is tagged, as vVERSION."""
    result = subprocess.run(["git", "tag", "--list", f"v{version}"], check=False, cwd=ROOT, capture_output=True,
                            encoding="utf-8")
    return result.returncode == 0 and result.stdout.strip() != ""


def scratch_dir(name):
    """Return an empty directory name in .build/."""
    directory = BUILD_DIR / name
    shutil.rmtree(directory, ignore_errors=True)
    directory.mkdir(parents=True)
    return directory


def _newest_entry():
    """The lines of the newest CHANGELOG.md entry, its version first."""
    sections = re.split(r"^## ", (ROOT / "CHANGELOG.md").read_text(encoding="utf-8"), flags=re.M)
    return sections[1].split("\n") if len(sections) > 1 else []


#: The lines of the newest CHANGELOG.md entry, and its version.
CHANGELOG_ENTRY = _newest_entry()
CHANGELOG_VERSION = CHANGELOG_ENTRY[0].split()[0] if CHANGELOG_ENTRY else ""
#: The version of the programs of the newest entry, x.y.z of an entry x.y.z-N, and its Debian revision,
#: N, or 1 for an entry without one.
_VERSION_PARTS = re.fullmatch(r"(.*?)(?:-([0-9]+))?", CHANGELOG_VERSION)
assert _VERSION_PARTS
UPSTREAM_VERSION, DEB_REVISION = _VERSION_PARTS.groups("1")


def _summary(lines):
    """The summary of an entry, as release.py reads it: the paragraph after its heading and a blank line,
    neither a "-" item nor holding a heading, its lines joined with single spaces; empty without one."""
    end = next((index for index in range(2, len(lines)) if not lines[index].strip()), None)
    paragraph = [] if end is None else lines[2:end]
    if (not paragraph or lines[1].strip() or paragraph[0].startswith("-")
            or any(line.startswith("#") for line in paragraph)):
        return ""
    return " ".join(line.strip() for line in paragraph)


CHANGELOG_SUMMARY = _summary(CHANGELOG_ENTRY)

def _dev_version():
    """The version of a development build: the release candidate vVERSION-rc of an untagged entry, else
    what git describe names from the newest v tag, empty without git or a tag."""
    try:
        if CHANGELOG_VERSION and not tagged(CHANGELOG_VERSION):
            return f"v{CHANGELOG_VERSION}-rc"
        result = subprocess.run(["git", "describe", "--tags", "--match", "v[0-9]*", "--dirty"], check=False,
                                cwd=ROOT, capture_output=True, encoding="utf-8")
    except OSError:
        return ""
    return result.stdout.strip() if result.returncode == 0 else ""


#: The version the development builds of the Go programs are given.
DEV_VERSION = _dev_version()
