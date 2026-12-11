"""The apt repository and the image simple-ca-builder that builds it."""

import os
import pathlib
import re
import shutil
import subprocess

from .context import CHANGELOG_VERSION, ROOT, fail, run, scratch_dir, step, works, written

#: The image of setup that apt runs, built from its directory.
BUILDER_IMAGE = "simple-ca-builder"


def apt(args):
    """Build the apt repository DEST, apt/ by default, of the packages of SOURCE, dist/ by default."""
    build_repository(args, pathlib.Path(args.source or ROOT / "dist").resolve(),
                     pathlib.Path(args.dest or ROOT / "apt").resolve())


def build_repository(args, deb_dir, apt_dir):
    """Build the signed apt repository apt_dir of the Debian packages of the newest entry in deb_dir."""
    # The destination is empty or holds a repository, and is not the source directory.
    if apt_dir == deb_dir or (apt_dir.exists() and os.listdir(apt_dir) and not (apt_dir / "Release").exists()):
        fail(f"apt: {apt_dir} is not empty and holds no repository, or is the source directory")
    key_file = pathlib.Path(args.key).resolve()
    passphrase_file = None if args.passphrase_file is None else pathlib.Path(args.passphrase_file).resolve()
    # The packages of the newest entry: X.Y.Z-N, or X.Y.Z~rc-N before the tag, as build_deb names them.
    upstream, revision = re.fullmatch(r"(.*?)(?:-([0-9]+))?", CHANGELOG_VERSION).groups("1")
    pattern = re.compile(rf"simple-ca(-lite)?_{re.escape(upstream)}(~rc)?-{revision}_[a-z0-9]+\.deb")
    debs = sorted(name for name in os.listdir(deb_dir) if pattern.fullmatch(name)) if deb_dir.exists() else []
    if not debs:
        fail(f"apt: {deb_dir} holds no Debian packages of {CHANGELOG_VERSION}; see ./build.py deb")
    for file in (key_file, passphrase_file):
        if file is not None and not file.exists():
            fail(f"apt: {file} does not exist")
    if not works("docker", "image", "inspect", BUILDER_IMAGE):
        fail(f"apt: docker has no image {BUILDER_IMAGE}; see ./build.py setup")
    scratch = scratch_dir("apt")
    repo = scratch / "repo"
    secrets = scratch / "secrets"
    out = scratch / "out"
    # The copy of the key and the container are removed on every exit, also when a failed docker command
    # ends the build.
    container = ""
    try:
        repo.mkdir()
        for name in debs:
            shutil.copy(deb_dir / name, repo / name)
        secrets.mkdir(mode=0o700)
        for file, name in ((key_file, "gpg_key"), (passphrase_file, "gpg_passphrase")):
            if file is not None:
                shutil.copyfile(file, secrets / name)
                (secrets / name).chmod(0o600)
        # The files are copied into a container and out of it.
        step(f"Signing the apt repository of {len(debs)} packages with docker...")
        container = run("docker", "create", "--tmpfs", "/tmp", BUILDER_IMAGE,
                        "sh", "-c", "cd /repo && exec sh /usr/local/bin/build-repo.sh", capture=True).strip()
        run("docker", "cp", repo, f"{container}:/repo")
        run("docker", "cp", secrets, f"{container}:/run/secrets")
        run("docker", "start", "-a", container)
        run("docker", "cp", f"{container}:/repo", out)
        shutil.rmtree(apt_dir, ignore_errors=True)
        shutil.copytree(out, apt_dir)
        written(apt_dir)
    finally:
        if container:
            subprocess.run(["docker", "rm", "-f", container], check=False, stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL)
        shutil.rmtree(scratch, ignore_errors=True)


def setup(args):
    """Build the image simple-ca-builder."""
    directory = ROOT / BUILDER_IMAGE
    step(f"Building the image {BUILDER_IMAGE} with docker...")
    run("docker", "buildx", "build", "--load", "-t", BUILDER_IMAGE, "-f", directory / "Dockerfile", directory)
