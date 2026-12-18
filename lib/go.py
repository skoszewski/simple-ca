"""The Go builds, tests and checks, and the cleaning of the build files."""

import shutil

from .context import (BIN_DIR, BUILD_DIR, DEV_VERSION, ENV, HOST, MIGRATIONS, MIGRATIONS_DIR, ROOT, SRC, fail, run,
                      step)
from .site import check_guides

#: The programs of build and their packages in src/.
PROGRAMS = (("simple-ca", "."), ("request-cert", "./cmd/request-cert"), ("token-setup", "./cmd/token-setup"),
            ("request-token", "./cmd/request-token"), ("simple-ca-wif", "./cmd/simple-ca-wif"),
            ("simple-ca-lite", "./cmd/simple-ca-lite"))


def _go_build(output, package):
    """Build the package to bin/output."""
    BIN_DIR.mkdir(parents=True, exist_ok=True)
    step(f"Building bin/{output}...")
    flags = ["-ldflags", f"-X main.buildVersion={DEV_VERSION}"] if DEV_VERSION else []
    run("go", "build", *flags, "-o", BIN_DIR / output, package, env=ENV)


def build(args):
    """Build the programs, for the host or the platform of the command line."""
    # The suffix of the executables: -<goos>-<goarch> for a platform named, and .exe on Windows.
    if args.platform:
        suffix = f"-{ENV['GOOS']}-{ENV['GOARCH']}{'.exe' if ENV['GOOS'] == 'windows' else ''}"
    else:
        suffix = run("go", "env", "GOEXE", env=ENV, capture=True).strip()
    for name, package in PROGRAMS:
        _go_build(f"{name}{suffix}", package)
    goos = ENV["GOOS"] if args.platform else HOST
    if goos == "linux":
        _go_build(f"simple-ca-trust{suffix}", "./cmd/simple-ca-trust")


def migrations(args):
    """Build the migration programs, of every version or the one of the command line, to migrations/bin/."""
    versions = MIGRATIONS if args.version == "all" else (args.version,)
    suffix = run("go", "env", "GOEXE", env=ENV, capture=True).strip()
    for version in versions:
        name = f"simple-ca-migration-{version}{suffix}"
        step(f"Building migrations/bin/{name}...")
        # A migration is main.go of the module of migrations/, outside the module and the workspace of src/.
        run("go", "build", "-trimpath", "-ldflags", "-s -w", "-o", MIGRATIONS_DIR / "bin" / name, ".", env={**ENV, "GOWORK": "off"},
            cwd=MIGRATIONS_DIR / version)


def test(args):
    """Run the tests, with --docker in the image of src/Dockerfile.test."""
    if args.docker:
        step("Running go test in Docker...")
        run("docker", "buildx", "build", "-f", SRC / "Dockerfile.test", "--progress", "plain", "--output",
            "type=cacheonly", SRC)
        return
    step("Running go test...")
    run("go", "test", "./...", env=ENV)


def check(args):
    """Check the formatting, vet and run the tests, with --docker in Docker, and check the guides."""
    check_guides()
    step("Checking gofmt...")
    unformatted = run("gofmt", "-l", ".", capture=True).strip()
    if unformatted:
        fail(f"these files are not gofmt clean:\n{unformatted}")
    step("Running go vet...")
    run("go", "vet", "./...", env=ENV)
    test(args)


#: The scopes of clean, each with its description, the directories it empties and the files it removes.
CLEAN_SCOPES = {
    "bin": ("the content of bin/", (BIN_DIR,), ()),
    "build": ("the content of .build/", (BUILD_DIR,), ()),
    "dist": ("the content of dist/", (ROOT / "dist",), ()),
    "apt": ("the content of apt/", (ROOT / "apt",), ()),
    "site": ("the content of site/", (ROOT / "site",), ()),
    "trust": ("the simple-ca-trust build files",
              (ROOT / "trust/macos/.build", ROOT / "trust/windows/bin", ROOT / "trust/windows/obj"),
              (ROOT / "trust/windows/simple-ca-trust.csproj",)),
}


def clean(args):
    """Remove the files of the builds of the scopes of the command line, all for every scope: the
    content of the directories of a scope, which stay, and its files."""
    scopes = list(CLEAN_SCOPES) if "all" in args.scope else list(dict.fromkeys(args.scope))
    for scope in scopes:
        description, directories, files = CLEAN_SCOPES[scope]
        step(f"Removing {description}...")
        for directory in directories:
            for entry in directory.iterdir() if directory.is_dir() else ():
                if entry.is_dir() and not entry.is_symlink():
                    shutil.rmtree(entry, ignore_errors=True)
                else:
                    entry.unlink(missing_ok=True)
        for file in files:
            file.unlink(missing_ok=True)
