"""The macOS installer of dist/, built from the macOS archive with pkgbuild and productbuild."""

import shutil

from .context import HOST, ROOT, UPSTREAM_VERSION, fail, run, scratch_dir, step, written


def pkg(_args):
    """Write dist/simple-ca-VERSION-darwin-arm64.pkg, unsigned, from the macOS archive of dist/, on a macOS
    host; an older installer is removed."""
    if HOST != "darwin":
        fail("pkg: pkgbuild and productbuild run on macOS only")
    dist_dir = ROOT / "dist"
    archive = dist_dir / f"simple-ca-{UPSTREAM_VERSION}-darwin-arm64.tar.gz"
    if not archive.exists():
        fail(f"pkg: {archive.name} is not in dist/; build it with ./build.py dist")
    name = f"simple-ca-{UPSTREAM_VERSION}-darwin-arm64.pkg"
    work = scratch_dir("pkg")
    payload, scripts, packages, resources = (work / part for part in ("payload", "scripts", "packages", "resources"))
    try:
        for directory in (payload, scripts, packages, resources):
            directory.mkdir()
            directory.chmod(0o755)
        run("tar", "-xf", archive, "-C", payload)
        if not (payload / "simple-ca-trust").exists():
            fail(f"pkg: {archive.name} has no simple-ca-trust; build it on macOS")
        step(f"Building dist/{name}...")
        source = ROOT / "packaging/macos"
        for script, directory in (("simple-ca-uninstall", payload), ("postinstall", scripts)):
            shutil.copyfile(source / script, directory / script)
            (directory / script).chmod(0o755)
        shutil.copyfile(ROOT / "LICENSE", resources / "LICENSE.txt")
        distribution = (source / "distribution.xml").read_text(encoding="utf-8")
        (work / "distribution.xml").write_text(distribution.replace("@VERSION@", UPSTREAM_VERSION), encoding="utf-8")
        run("pkgbuild", "--root", payload, "--identifier", "pl.waw.koszewscy.simple-ca", "--version", UPSTREAM_VERSION,
            "--install-location", "/usr/local/bin", "--ownership", "recommended", "--scripts", scripts,
            packages / "simple-ca.pkg")
        for old in dist_dir.glob("simple-ca-[0-9]*-darwin-arm64.pkg"):
            old.unlink()
        run("productbuild", "--distribution", work / "distribution.xml", "--package-path", packages,
            "--resources", resources, dist_dir / name)
        written(f"dist/{name}")
    finally:
        shutil.rmtree(work, ignore_errors=True)
