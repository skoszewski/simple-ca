"""The container image simple-ca."""

import json
import os

from .builder import engine_arch
from .context import (BUILD_DIR, CHANGELOG_VERSION, PACKAGE_ARCHES, SRC, UPSTREAM_VERSION, build_image,
                      check_apple_builder, fail, run, scratch_dir, step, works)
from .go import ARCHIVES, build_programs

#: The programs of the image, those of the release archive simple-ca.
IMAGE_PROGRAMS = dict(ARCHIVES)["simple-ca"]


def docker(args):
    """Run the subcommand of docker: build, prune, or push, which takes the images build names without
    --registry, below SIMPLE_CA_REGISTRY when it is set."""
    if args.subcommand == "build":
        build_images(args)
    elif args.subcommand == "prune":
        prune_images(args)
    else:
        push_images(args, (os.environ.get("SIMPLE_CA_REGISTRY") or "").split()[:1])


def _prefix_of(registry):
    """The prefix of the image names below registry, empty without one."""
    return f"{registry.rstrip('/')}/" if registry else ""


def _tags_of(prefix, name, version):
    """The tags of the image name of version below prefix."""
    return [f"{prefix}{name}:{version}", f"{prefix}{name}:latest"]


def _image_version():
    """The version of the images, that of CHANGELOG.md."""
    if not CHANGELOG_VERSION:
        fail('CHANGELOG.md has no "## x.y.z" entry')
    return CHANGELOG_VERSION


def push_images(args, source):
    """Push the local image of the version, the one below the first of the registries source, to each of the
    registries of args."""
    images = ("container" if args.apple else "docker", "image")
    version = _image_version()
    local = f"{_prefix_of(source[0] if source else None)}simple-ca:{version}"
    if not works(*images, "inspect", local):
        fail(f"build.py: no local image {local}; see ./build.py docker build")
    for registry in args.registries:
        for tag in _tags_of(_prefix_of(registry), "simple-ca", version):
            if tag != local:
                run(*images, "tag", local, tag)
            step(f"Pushing the image {tag}...")
            run(*images, "push", tag)


def build_images(args, programs=IMAGE_PROGRAMS):
    """Compile the programs for each platform with the Go of the host, to .build/linux-ARCH/, and pack the image
    from them with docker buildx, or with --apple with Apple container, as the options of the command line
    say."""
    if args.apple:
        check_apple_builder()
    version = _image_version()
    tags = [tag for registry in args.registries or [None] for tag in _tags_of(_prefix_of(registry), "simple-ca", version)]
    platforms = args.platforms or [f"linux/{arch}" for arch in PACKAGE_ARCHES]
    if args.native_only:
        native = f"linux/{engine_arch(args.apple)}"
        if args.platforms and args.platforms != [native]:
            fail(f"build.py: SIMPLE_CA_BUILD_NATIVE_ONLY builds for {native} alone, not for {', '.join(platforms)}")
        platforms = [native]
    for arch in dict.fromkeys(platform.split("/")[1] for platform in platforms):
        step(f"Building the programs of .build/linux-{arch}/...")
        build_programs(programs, scratch_dir(f"linux-{arch}"), "linux", arch, f"v{UPSTREAM_VERSION}")
    step(f"Building the image {', '.join(tags[::2])} with {'Apple container' if args.apple else 'docker'}...")
    names = [word for tag in tags for word in ("-t", tag)]
    build_image(args.apple, "simple-ca", "--platform", ",".join(platforms), "-f", SRC / "Dockerfile", *names,
                BUILD_DIR)


def prune_images(args):
    """Remove the tags of the image below each of the registries whose image is not the one tagged latest from
    the image store of the Docker engine, or with --apple of Apple container; the registries keep them."""
    # The tags of the images of the engine as [repository, tag, id].
    if args.apple:
        # Apple container lists the names of Docker Hub in full.
        listing = json.loads(run("container", "image", "list", "--format", "json", capture=True))
        images = [[*image["configuration"]["name"].removeprefix("docker.io/").removeprefix("library/").rsplit(":", 1),
                   image["id"]] for image in listing]
    else:
        listing = run("docker", "image", "ls", "--format", "{{.Repository}} {{.Tag}} {{.ID}}", capture=True)
        images = [line.split(" ") for line in listing.splitlines()]
    for registry in args.registries or [None]:
        repo = f"{_prefix_of(registry)}{args.image}"
        own = [image for image in images if image[0] == repo]
        latest = next((image for image in own if image[1] == "latest"), None)
        if not latest:
            step(f"Pruning {repo}: no {repo}:latest, nothing removed")
            continue
        old = [f"{repo}:{tag}" for _, tag, image in own if image != latest[2] and tag != "<none>"]
        step(f"Pruning {repo}: {'removing ' + ', '.join(old) if old else 'no older versions'}")
        if old and not args.dry_run:
            run("container" if args.apple else "docker", "image", "rm", *old)
