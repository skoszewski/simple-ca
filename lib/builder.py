"""The apt repository, and the images of setup: that of the repository and those of the packages."""

import json
import os
import pathlib
import re
import shutil
import subprocess

from .context import (CHANGELOG_VERSION, DEB_REVISION, HOST_ARCH, ROOT, UPSTREAM_VERSION, apple_engine, build_image,
                      check_apple_builder, fail, run, scratch_dir, step, works, written)

#: The image of setup that apt runs, built from its directory.
BUILDER_IMAGE = "simple-ca-builder"

#: The directories of the images that the packages are built in, which simple-ca- names, and the versions
#: of their base images, which tag them.
PACKAGE_BUILDERS = {"deb-builder": "26.04", "rpm-builder": "45"}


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
    pattern = re.compile(rf"simple-ca(-lite)?_{re.escape(UPSTREAM_VERSION)}(~rc)?-{DEB_REVISION}_[a-z0-9]+\.deb")
    debs = sorted(name for name in os.listdir(deb_dir) if pattern.fullmatch(name)) if deb_dir.exists() else []
    if not debs:
        fail(f"apt: {deb_dir} holds no Debian packages of {CHANGELOG_VERSION}; see ./build.py deb")
    for file in (key_file, passphrase_file):
        if file is not None and not file.exists():
            fail(f"apt: {file} does not exist")
    if not works("container" if args.apple else "docker", "image", "inspect", BUILDER_IMAGE):
        _build_apt_image(args.apple)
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
        command = ("sh", "-c", "cd /repo && exec sh /usr/local/bin/build-repo.sh")
        step(f"Signing the apt repository of {len(debs)} packages with "
             f"{'Apple container' if args.apple else 'docker'}...")
        if args.apple:
            # Apple container is local and copies into running containers only, so the directories are mounted.
            run("container", "run", "--rm", "--tmpfs", "/tmp", "--volume", f"{repo}:/repo",
                "--mount", f"type=bind,source={secrets},target=/run/secrets,readonly", BUILDER_IMAGE, *command)
            out = repo
        else:
            # The files are copied into a container and out of it.
            container = run("docker", "create", "--tmpfs", "/tmp", BUILDER_IMAGE, *command, capture=True).strip()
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


def _build_apt_image(apple):
    """Build the image simple-ca-builder with docker, or with apple with Apple container."""
    if apple:
        check_apple_builder()
    directory = ROOT / BUILDER_IMAGE
    step(f"Building the image {BUILDER_IMAGE} with {'Apple container' if apple else 'docker'}...")
    build_image(apple, BUILDER_IMAGE, "-t", BUILDER_IMAGE, "-f", directory / "Dockerfile", directory)


def _engine_arch(apple):
    """The architecture of the engine of the packages, as Go names it."""
    return HOST_ARCH if apple else run("docker", "version", "--format", "{{.Server.Arch}}", capture=True).strip()


def _has_platforms(image, arches, apple):
    """Whether the image store holds the image for every one of the architectures."""
    if not apple:
        return all(works("docker", "image", "inspect", "--platform", f"linux/{arch}", image) for arch in arches)
    if not works("container", "image", "inspect", image):
        return False
    variants = json.loads(run("container", "image", "inspect", image, capture=True))[0]["variants"]
    return set(arches) <= {variant["platform"]["architecture"] for variant in variants}


def _build_package_image(name, arches, apple):
    """Build the image of the packages of the directory name, one image for the architectures, and return
    it."""
    version = PACKAGE_BUILDERS[name]
    image = f"simple-ca-{name}:{version}"
    platforms = ",".join(f"linux/{arch}" for arch in arches)
    step(f"Building the image {image} for {platforms} with {'Apple container' if apple else 'docker'}...")
    build_image(apple, f"simple-ca-{name}", "--build-arg", f"IMAGE_VERSION={version}", "--platform", platforms,
                "-t", image, "-f", ROOT / name / "Dockerfile", ROOT / name)
    return image


def package_arches(args, apple):
    """The architectures of the packages: those of the command line, or with SIMPLE_CA_BUILD_NATIVE_ONLY that of the engine
    alone."""
    if not args.native_only:
        return args.arches
    native = _engine_arch(apple)
    if native not in args.arches:
        fail(f"build.py: SIMPLE_CA_BUILD_NATIVE_ONLY builds for {native} alone, not for {', '.join(args.arches)}")
    return (native,)


def package_image(name, arches, registries, apple):
    """Return the image of the packages of the directory name for the architectures and that of the engine:
    the one of the image store, else the one the first registry caches, else one built now."""
    image = f"simple-ca-{name}:{PACKAGE_BUILDERS[name]}"
    needed = sorted({*arches, _engine_arch(apple)})
    if _has_platforms(image, needed, apple):
        return image
    if registries:
        cached = f"{registries[0]}/{image}"
        step(f"Pulling the image {cached}...")
        # Apple container pulls every platform of an image at once, Docker one at a time.
        pulls = [("container", "image", "pull", cached)] if apple else [
            ("docker", "image", "pull", "--platform", f"linux/{arch}", cached) for arch in needed]
        if all(works(*pull) for pull in pulls):
            run("container" if apple else "docker", "image", "tag", cached, image)
            if _has_platforms(image, needed, apple):
                return image
        step(f"{cached} cannot be pulled")
    return _build_package_image(name, needed, apple)


def setup(args):
    """Build the image simple-ca-builder with docker, or with --apple with Apple container, and the images of
    the packages with the engine of the packages, with --push also pushing those to the registry."""
    apple = apple_engine(args)
    _build_apt_image(args.apple)
    images = ("container" if apple else "docker", "image")
    needed = sorted({*package_arches(args, apple), _engine_arch(apple)})
    for name in PACKAGE_BUILDERS:
        image = _build_package_image(name, needed, apple)
        if args.push:
            cached = f"{args.builder_registries[0]}/{image}"
            step(f"Pushing the image {cached}...")
            run(*images, "tag", image, cached)
            run(*images, "push", cached)
