"""The whole publication: the site, with --binaries the archives and the apt repository, and the image."""

from .builder import build_repository
from .context import ROOT
from .dist import dist
from .image import build_images, push_images
from .site import site


def publish(args):
    """Run site and docker build in turn with the options of the command line, with --binaries dist and apt
    before them, and with --push docker push: dist builds the files of every platform, or with --download
    downloads them, apt signs the packages of dist/ into apt/, and site writes site/, with --serve for serve
    --site and with --binaries the archives and the repository."""
    if args.binaries:
        dist(args)
        build_repository(args, ROOT / "dist", ROOT / "apt")
    site(args)
    build_images(args)
    if args.push:
        push_images(args, args.registries)
