"""The Windows installer of dist/, built from the Windows archive with WiX."""

import shutil

from .context import HOST, ROOT, UPSTREAM_VERSION, fail, run, scratch_dir, step, works, written

#: The WiX extensions of the installer, of the version of the WiX tool. The builder accepts the EULA of WiX.
WIX_EXTENSIONS = ("WixToolset.Util.wixext/7.0.1", "WixToolset.UI.wixext/7.0.1")
WIX_ARCH = {"amd64": "x64", "arm64": "arm64"}


def msi(args):
    """Write dist/simple-ca-VERSION-windows-ARCH.msi from the Windows archive of dist/, on a Windows host with
    the WiX tool 7.0.1, whose EULA the user has accepted; an older installer of the platform is removed."""
    if HOST != "windows":
        fail("msi: Windows Installer validates the installer, so it is built on Windows")
    if not works("wix", "--version"):
        fail("msi: wix is not installed: dotnet tool install --global wix --version 7.0.1; WiX 7 has an EULA with a "
             "maintenance fee, see docs/development.md before accepting it with: wix eula accept wix7")
    arch = args.arch
    dist_dir = ROOT / "dist"
    archive = dist_dir / f"simple-ca-{UPSTREAM_VERSION}-windows-{arch}.zip"
    if not archive.exists():
        fail(f"msi: {archive.name} is not in dist/; build it with ./build.py dist")
    name = f"simple-ca-{UPSTREAM_VERSION}-windows-{arch}.msi"
    programs = scratch_dir(f"msi-{arch}")
    try:
        run("tar", "-xf", archive, "-C", programs)
        step(f"Building dist/{name}...")
        # The license dialog shows LICENSE as an RTF file.
        text = (ROOT / "LICENSE").read_text(encoding="utf-8").strip()
        body = "\\par\n".join(line.replace("\\", "\\\\").replace("{", "\\{").replace("}", "\\}")
                              for line in text.split("\n"))
        (programs.parent / f"license-{arch}.rtf").write_text(
            "{\\rtf1\\ansi\\deff0{\\fonttbl{\\f0 Tahoma;}}\\fs18\n" + body + "\\par\n}", encoding="ascii")
        for extension in WIX_EXTENSIONS:
            run("wix", "extension", "add", "--global", extension)
        for old in dist_dir.glob(f"simple-ca-[0-9]*-windows-{arch}.msi"):
            old.unlink()
        run("wix", "build", ROOT / "packaging/windows/simple-ca.wxs", "-arch", WIX_ARCH[arch],
            *[flag for extension in WIX_EXTENSIONS for flag in ("-ext", extension.split("/")[0])],
            "-d", f"Version={UPSTREAM_VERSION}", "-d", f"Programs={programs}", "-bindvariable",
            f"WixUILicenseRtf={programs.parent / f'license-{arch}.rtf'}", "-o", dist_dir / name)
        written(f"dist/{name}")
    finally:
        shutil.rmtree(programs, ignore_errors=True)
