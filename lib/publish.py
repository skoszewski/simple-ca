"""The whole publication: the archives, the apt repository, the sum files and the images."""

from .builder import build_repository
from .context import ROOT
from .dist import dist
from .image import build_images, push_images
from .sums import write_directory_sums


def publish(args):
    """Run dist, apt, sums and docker build in turn with the options of the command line, and with --push
    docker push: dist builds the files, or with --download downloads them, apt signs the packages of dist/
    into APT of --full or --download, apt/ by default, and sums writes the sum files of their DL, dist/ by
    default, with --glob."""
    dirs = args.full_dirs or []
    downloads_dir = dirs[0] if dirs else ROOT / "dist"
    repo_dir = dirs[1] if len(dirs) > 1 else ROOT / "apt"
    dist(args)
    build_repository(args, ROOT / "dist", repo_dir)
    write_directory_sums(downloads_dir, args.glob or "*")
    build_images(args)
    if args.push:
        push_images(args, args.registry)
