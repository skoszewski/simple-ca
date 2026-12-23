"""The Go builds, tests and checks, and the cleaning of the build files."""

import shutil

from .context import (BIN_DIR, BUILD_DIR, DEV_VERSION, ENV, HOST, HOST_ARCH, MIGRATIONS, MIGRATIONS_DIR, ROOT, SRC,
                      UPSTREAM_VERSION, check_apple_builder, fail, run, scratch_dir, step)
from .site import check_guides

#: The programs of build and their packages in src/.
PROGRAMS = (("simple-ca", "."), ("request-cert", "./cmd/request-cert"), ("token-setup", "./cmd/token-setup"),
            ("request-token", "./cmd/request-token"), ("simple-ca-wif", "./cmd/simple-ca-wif"),
            ("simple-ca-lite", "./cmd/simple-ca-lite"))

#: The release archives and their programs: simple-ca-lite is in an archive of its own.
ARCHIVES = (("simple-ca", [program for program in PROGRAMS if program[0] != "simple-ca-lite"]),
            ("simple-ca-lite", [program for program in PROGRAMS if program[0] == "simple-ca-lite"]))

#: The Debian and RPM packages and their programs: simple-ca also holds simple-ca-trust.
PACKAGE_PROGRAMS = {name: programs + ([("simple-ca-trust", "./cmd/simple-ca-trust")] if name == "simple-ca" else [])
                    for name, programs in ARCHIVES}


def _compile(name, package, out, flags, env):
    """Compile the package of the program name to out. A Windows program gets the version of CHANGELOG.md as its
    file version, from a resource file in its package that go build links."""
    if env.get("GOOS", HOST) != "windows":
        run("go", "build", *flags, "-o", out, package, env=env)
        return
    goarch = env.get("GOARCH", HOST_ARCH)
    resource = SRC / package / f"resource_windows_{goarch}.syso"
    # goversioninfo runs on the host.
    host_env = {key: value for key, value in env.items() if key not in ("GOOS", "GOARCH")}
    try:
        run("go", "run", "github.com/josephspurrier/goversioninfo/cmd/goversioninfo@v1.7.0",
            "-64", f"-arm={'true' if goarch == 'arm64' else 'false'}", "-propagate-ver-strings",
            "-file-version", UPSTREAM_VERSION, "-product-version", UPSTREAM_VERSION, "-description", name,
            "-internal-name", name, "-original-name", f"{name}.exe", "-o", resource,
            ROOT / "packaging/windows/versioninfo.json", env=host_env)
        run("go", "build", *flags, "-o", out, package, env=env)
    finally:
        resource.unlink(missing_ok=True)


def build_programs(programs, out, goos, goarch, version):
    """Compile the programs of a release for a platform to the directory out, with the modules of go.mod
    alone, without go.work."""
    env = {**ENV, "GOOS": goos, "GOARCH": goarch, "GOWORK": "off"}
    for name, package in programs:
        _compile(name, package, out / f"{name}{'.exe' if goos == 'windows' else ''}",
                 ["-trimpath", "-ldflags", f"-X main.buildVersion={version}"], env)


def _go_build(name, package, suffix):
    """Build the package of the program name to bin/, with the suffix in the file name."""
    output = f"{name}{suffix}"
    BIN_DIR.mkdir(parents=True, exist_ok=True)
    step(f"Building bin/{output}...")
    flags = ["-ldflags", f"-X main.buildVersion={DEV_VERSION}"] if DEV_VERSION else []
    _compile(name, package, BIN_DIR / output, flags, ENV)


def _executable_suffix(args):
    """The suffix of the executables: -<goos>-<goarch> for a platform named, and .exe on Windows."""
    if args.platform:
        return f"-{ENV['GOOS']}-{ENV['GOARCH']}{'.exe' if ENV['GOOS'] == 'windows' else ''}"
    return run("go", "env", "GOEXE", env=ENV, capture=True).strip()


def build(args):
    """Build the programs, for the host or the platform of the command line."""
    suffix = _executable_suffix(args)
    for name, package in PROGRAMS:
        _go_build(name, package, suffix)
    goos = ENV["GOOS"] if args.platform else HOST
    if goos == "linux":
        _go_build("simple-ca-trust", "./cmd/simple-ca-trust", suffix)


def migrations(args):
    """Build the migration programs, of every version or the one of the command line, for the host or the
    platform of the command line, to migrations/bin/."""
    versions = MIGRATIONS if args.version == "all" else (args.version,)
    suffix = _executable_suffix(args)
    for version in versions:
        name = f"simple-ca-migration-{version}{suffix}"
        step(f"Building migrations/bin/{name}...")
        # A migration is main.go of the module of migrations/, outside the module and the workspace of src/.
        run("go", "build", "-trimpath", "-ldflags", "-s -w", "-o", MIGRATIONS_DIR / "bin" / name, ".", env={**ENV, "GOWORK": "off"},
            cwd=MIGRATIONS_DIR / version)


def test(args):
    """Run the tests, with --docker or --apple in the image of src/Dockerfile.test."""
    if args.apple:
        check_apple_builder()
        step("Running go test in Apple container...")
        # Apple container writes the result of every build, here a directory.
        out = scratch_dir("test")
        try:
            run("container", "build", "-f", SRC / "Dockerfile.test", "--progress", "plain", "--output",
                f"type=local,dest={out}", SRC)
        finally:
            shutil.rmtree(out, ignore_errors=True)
        return
    if args.docker:
        step("Running go test in Docker...")
        run("docker", "buildx", "build", "-f", SRC / "Dockerfile.test", "--progress", "plain", "--output",
            "type=cacheonly", SRC)
        return
    step("Running go test...")
    run("go", "test", "./...", env=ENV)


def check(args):
    """Check the formatting, vet and run the tests, with --docker in Docker and with --apple in Apple container, and
    check the guides."""
    check_guides()
    # src/ and migrations/, a module of its own outside the workspace.
    modules = ((SRC, ENV), (MIGRATIONS_DIR, {**ENV, "GOWORK": "off"}))
    step("Checking gofmt...")
    unformatted = [f"{directory.name}/{file}" for directory, _ in modules
                   for file in run("gofmt", "-l", ".", capture=True, cwd=directory).split()]
    if unformatted:
        fail("these files are not gofmt clean:\n" + "\n".join(unformatted))
    step("Running go vet...")
    for directory, env in modules:
        run("go", "vet", "./...", env=env, cwd=directory)
    test(args)


#: The scopes of clean, each with its description, the directories it empties and the files it removes.
CLEAN_SCOPES = {
    "bin": ("the content of bin/ and migrations/bin/", (BIN_DIR, MIGRATIONS_DIR / "bin"), ()),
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
