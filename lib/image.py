"""The container image simple-ca."""

import os

from .context import CHANGELOG_VERSION, SRC, UPSTREAM_VERSION, fail, run, step, works


def docker(args):
    """Run the subcommand of docker: build, or push, which takes the images build names without
    --registry, below SIMPLE_CA_REGISTRY when it is set."""
    if args.subcommand == "build":
        build_images(args)
    else:
        push_images(args, os.environ.get("SIMPLE_CA_REGISTRY"))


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
    """Push the local image of the version, the one below the registry source, to the registry of
    --registry."""
    version = _image_version()
    local = f"{_prefix_of(source)}simple-ca:{version}"
    if not works("docker", "image", "inspect", local):
        fail(f"build.py: no local image {local}; see ./build.py docker build")
    for tag in _tags_of(_prefix_of(args.registry), "simple-ca", version):
        if tag != local:
            run("docker", "image", "tag", local, tag)
        step(f"Pushing the image {tag}...")
        run("docker", "image", "push", tag)


def build_images(args):
    """Build the image with docker buildx, as the options of the command line say."""
    version = _image_version()
    prefix = _prefix_of(args.registry)
    tags = _tags_of(prefix, "simple-ca", version)
    step(f"Building the image {tags[0]} with docker...")
    platforms = ["--platform", args.platform] if args.platform else []
    names = [word for tag in tags for word in ("-t", tag)]
    run("docker", "buildx", "build", "--load", *platforms, "-f", SRC / "Dockerfile", "--build-arg",
        f"VERSION=v{UPSTREAM_VERSION}", *names, SRC)

    # With --prune, the older versions of the image are removed from the local image store.
    if args.prune:
        # The tags of the local images as [repository, tag, id].
        listing = run("docker", "image", "ls", "--format", "{{.Repository}} {{.Tag}} {{.ID}}", capture=True)
        images = [line.split(" ") for line in listing.splitlines() if line]
        repo = f"{prefix}simple-ca"
        own = [image for image in images if image[0] == repo]
        latest = next((image for image in own if image[1] == "latest"), None)
        if not latest:
            step(f"Pruning {repo}: no {repo}:latest, nothing removed")
            return
        old = [f"{repo}:{tag}" for _, tag, image in own if image != latest[2] and tag != "<none>"]
        step(f"Pruning {repo}: {'removing ' + ', '.join(old) if old else 'no older versions'}")
        if old:
            run("docker", "image", "rm", *old)
