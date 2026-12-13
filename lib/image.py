"""The container images: simple-ca and simple-ca-full."""

import os
import re
import shutil

from .context import CHANGELOG_VERSION, ROOT, SRC, UPSTREAM_VERSION, fail, run, scratch_dir, step, works
from .docs import docs
from .sums import write_sums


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
    """Push the local images of the version, those below the registry source, to the registry of
    --registry, with simple-ca-full when --full is given."""
    version = _image_version()
    local = _prefix_of(source)
    target = _prefix_of(args.registry)
    names = ["simple-ca"] if args.full_dirs is None else ["simple-ca", "simple-ca-full"]

    # Every image is checked before the first push.
    missing = [tag for tag in (f"{local}{name}:{version}" for name in names)
               if not works("docker", "image", "inspect", tag)]
    if missing:
        fail(f"build.py: no local image {', '.join(missing)}; see ./build.py docker build")
    for name in names:
        for tag in _tags_of(target, name, version):
            if tag != f"{local}{name}:{version}":
                run("docker", "image", "tag", f"{local}{name}:{version}", tag)
            step(f"Pushing the image {tag}...")
            run("docker", "image", "push", tag)


def build_images(args):
    """Build the images with docker buildx, as the options of the command line say, with the guides."""
    version = _image_version()
    prefix = _prefix_of(args.registry)
    full = args.full_dirs is not None

    # For simple-ca-full, the release archives and the apt repository are checked before any build.
    dirs = args.full_dirs or []
    downloads_dir = dirs[0] if dirs else ROOT / "dist"
    repo_dir = dirs[1] if len(dirs) > 1 else ROOT / "apt"
    archives = []
    if full and downloads_dir.exists():
        pattern = re.compile(rf"simple-ca(-lite)?-{re.escape(UPSTREAM_VERSION)}-.*\.(tar\.gz|zip)")
        archives = sorted(name for name in os.listdir(downloads_dir) if pattern.fullmatch(name))
    if full and not archives:
        fail(f"simple-ca-full: {downloads_dir} holds no release archives of {UPSTREAM_VERSION}; see ./build.py dist")
    missing = [name for name in ("Release", "InRelease", "key.asc") if full and not (repo_dir / name).exists()]
    if missing:
        fail(f"simple-ca-full: {repo_dir} has no {', '.join(missing)}; see ./build.py apt")

    def build_image(dockerfile, context, tags, build_arg):
        """Build the image of dockerfile in context with tags into the local image store."""
        step(f"Building the image {tags[0]} with docker...")
        platforms = ["--platform", args.platform] if args.platform else []
        names = [word for tag in tags for word in ("-t", tag)]
        run("docker", "buildx", "build", "--load", *platforms, "-f", dockerfile, "--build-arg", build_arg, *names,
            context)

    tags = _tags_of(prefix, "simple-ca", version)
    docs(args)
    build_image(SRC / "Dockerfile", SRC, tags, f"VERSION=v{UPSTREAM_VERSION}")

    # simple-ca-full: the image above with the archives, their sum files and the repository.
    if full:
        stage = scratch_dir("image-full")
        try:
            (stage / "downloads").mkdir()
            for name in archives:
                shutil.copy(downloads_dir / name, stage / "downloads" / name)
            write_sums(stage / "downloads", "*")
            shutil.copytree(repo_dir, stage / "apt")
            shutil.copy(ROOT / "Dockerfile.full", stage / "Dockerfile.full")
            build_image(stage / "Dockerfile.full", stage, _tags_of(prefix, "simple-ca-full", version),
                        f"BASE={tags[0]}")
        finally:
            shutil.rmtree(stage, ignore_errors=True)

    # With --prune, the older versions of both images are removed from the local image store.
    if args.prune:
        # The tags of the local images as [repository, tag, id].
        listing = run("docker", "image", "ls", "--format", "{{.Repository}} {{.Tag}} {{.ID}}", capture=True)
        images = [line.split(" ") for line in listing.splitlines() if line]
        for repo in (f"{prefix}simple-ca", f"{prefix}simple-ca-full"):
            own = [image for image in images if image[0] == repo]
            latest = next((image for image in own if image[1] == "latest"), None)
            if not latest:
                step(f"Pruning {repo}: no {repo}:latest, nothing removed")
                continue
            old = [f"{repo}:{tag}" for _, tag, image in own if image != latest[2] and tag != "<none>"]
            step(f"Pruning {repo}: {'removing ' + ', '.join(old) if old else 'no older versions'}")
            if old:
                run("docker", "image", "rm", *old)
