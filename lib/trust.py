"""simple-ca-trust: the Go program on Linux, the Swift one on macOS, the .NET one on Windows."""

import os
import pathlib
import shutil
import sys

from .context import BIN_DIR, CANDIDATE, ENV, HOST, HOST_ARCH, ROOT, run, scratch_dir, step

#: The project file of the Windows version, written for each build.
CSPROJ = """<Project Sdk="Microsoft.NET.Sdk">

  <PropertyGroup>
    <OutputType>Exe</OutputType>
    <TargetFramework>net10.0</TargetFramework>
    <AssemblyName>simple-ca-trust</AssemblyName>
    <RootNamespace>SimpleCaTrust</RootNamespace>
    <Nullable>enable</Nullable>
    <ImplicitUsings>enable</ImplicitUsings>
    <PublishSingleFile>true</PublishSingleFile>
    <SelfContained>{self_contained}</SelfContained>
    <InvariantGlobalization>true</InvariantGlobalization>
    <InformationalVersion Condition="'$(InformationalVersion)' == ''">dev</InformationalVersion>
    <IncludeSourceRevisionInInformationalVersion>false</IncludeSourceRevisionInInformationalVersion>
  </PropertyGroup>

</Project>
"""


def build_trust(goos, goarch, out, version="", self_contained=False):
    """Build simple-ca-trust for goos/goarch to out, and return whether it could."""
    out = pathlib.Path(out)
    out.parent.mkdir(parents=True, exist_ok=True)
    if goos == "linux":
        if version:
            flags = ["-trimpath", "-ldflags", f"-X main.buildVersion={version}"]
        else:
            flags = ["-ldflags", f"-X main.buildVersion={CANDIDATE}"] if CANDIDATE else []
        run("go", "build", *flags, "-o", out, "./cmd/simple-ca-trust", env={**ENV, "GOOS": goos, "GOARCH": goarch})
        return True
    if goos == "darwin" and HOST == "darwin":
        macos = ROOT / "trust" / "macos"
        arch = ["--arch", {"amd64": "x86_64", "arm64": "arm64"}.get(goarch, goarch)]
        # Version.swift holds the version during the build.
        swift_version = macos / "Sources" / "simple-ca-trust" / "Version.swift"
        original = swift_version.read_bytes()
        if version:
            swift_version.write_text("/// The version simple-ca-trust prints; a release build replaces this file.\n"
                                     f'let version = "{version}"\n', encoding="utf-8")
        try:
            command = ["swift", "build", "-c", "release", "--package-path", macos, *arch]
            run(*command)
            built = run(*command, "--show-bin-path", capture=True).strip()
            shutil.copy(pathlib.Path(built) / "simple-ca-trust", out)
        finally:
            swift_version.write_bytes(original)
        return True
    if goos == "windows":
        project = ROOT / "trust" / "windows" / "simple-ca-trust.csproj"
        project.write_text(CSPROJ.format(self_contained="true" if self_contained else "false"), encoding="utf-8")
        publish = scratch_dir(f"trust-windows-{goarch}")
        try:
            runtime = {"amd64": "x64", "arm64": "arm64"}.get(goarch, goarch)
            run("dotnet", "publish", project, "-c", "Release", "-r", f"win-{runtime}", "-o", publish,
                env={**os.environ, "InformationalVersion": version} if version else None)
            shutil.copy(publish / "simple-ca-trust.exe", out)
        finally:
            shutil.rmtree(publish, ignore_errors=True)
        return True
    return False


def trust(args):
    """Build simple-ca-trust to bin/, for the host or the platform of the command line."""
    goos = ENV.get("GOOS", HOST)
    goarch = ENV.get("GOARCH", HOST_ARCH)
    name = f"simple-ca-trust-{goos}-{goarch}" if args.platform else "simple-ca-trust"
    if goos == "windows":
        name += ".exe"
    step(f"Building bin/{name}...")
    if not build_trust(goos, goarch, BIN_DIR / name, self_contained=args.self_contained):
        note = ("note: simple-ca-trust for darwin is built on darwin only; skipped" if goos == "darwin"
                else f"note: simple-ca-trust has no version for {goos}; skipped")
        print(note, file=sys.stderr)
