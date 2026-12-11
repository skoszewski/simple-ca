"""The command line of build.py."""

import argparse
import os
import pathlib
import re
import sys

from .context import ENV


def _parser():
    """The parser of the command line, with a subcommand for every action."""

    def options(*flags, **settings):
        """A parent parser holding one option, shared by the actions that take it."""
        parent = argparse.ArgumentParser(add_help=False)
        parent.add_argument(*flags, **settings)
        return parent

    context = options("--context", help="the Docker context of every docker and buildx command")
    registry = options("--registry", help="the registry of the image names (default: SIMPLE_CA_REGISTRY)")
    prune = options("--prune", action="store_true", help="remove the older local versions of the images")
    full_help = ("also simple-ca-full, of the release archives and the apt repository, in up to two directories "
                 "(default: dist/ and apt/)")
    full = options("--full", nargs="*", metavar="DIR", help=full_help)
    key = options("--key", metavar="FILE", help="the signing key (default: SIMPLE_CA_GPG_KEY_FILE)")
    passphrase = options("--passphrase-file", metavar="FILE",
                         help="the passphrase of the key (default: SIMPLE_CA_GPG_PASSPHRASE_FILE)")
    dpkg = options("--dpkg", action="store_true", help="also the Debian packages")
    every = options("--all", action="store_true", dest="all_platforms", help="every platform of the release workflow")
    target = options("platform", nargs="?", metavar="GOOS/GOARCH", help="the platform (default: the host)")
    platforms = options("platform", nargs="?", metavar="OS/ARCH[,...]", help="the platforms of the images")

    parser = argparse.ArgumentParser(prog="build.py", allow_abbrev=False,
                                     description="Build, test, check and package simple-ca. Without an action: build.")
    actions = parser.add_subparsers(dest="action", metavar="ACTION", required=True)

    def action(subparsers, name, description, *parents):
        """The subparser of one action."""
        return subparsers.add_parser(name, help=description, description=description, parents=parents,
                                     allow_abbrev=False)

    action(actions, "build", "build the programs to bin/", target)
    trust = action(actions, "trust", "build simple-ca-trust", target)
    trust.add_argument("--self-contained", action="store_true", help="the Windows version carries the .NET runtime")
    action(actions, "test", "run the tests", target)
    action(actions, "check", "check the formatting, vet and run the tests", target)
    action(actions, "clean", "remove the build files", target)
    action(actions, "assets", "download the browser files of the /help/ and /docs/ pages", target)

    docker = action(actions, "docker", "build or push the container images")
    subcommands = docker.add_subparsers(dest="subcommand", metavar="build|push", required=True)
    action(subcommands, "build", "build the images", context, registry, prune, full, platforms)
    action(subcommands, "push", "push the built images", context, registry, full)

    action(actions, "deb", "build the Debian packages with docker", context)
    dist = action(actions, "dist", "write the release archives to dist/", every, dpkg, context)
    dist.add_argument("--download", action="store_true",
                      help="download the archives of every platform and the Debian packages of the release from "
                           "GitHub instead of building")
    install = action(actions, "install", "unpack the newest archives of dist/ over bin/ or another directory")
    install.add_argument("directory", nargs="?", metavar="DIR", help="the directory of the programs (default: bin/)")
    apt = action(actions, "apt", "build the signed apt repository with docker", context, key, passphrase)
    apt.add_argument("source", nargs="?", metavar="SOURCE", help="the directory of the packages (default: dist/)")
    apt.add_argument("dest", nargs="?", metavar="DEST", help="the directory of the repository (default: apt/)")
    action(actions, "setup", "build the image simple-ca-builder of apt", context)
    sums = action(actions, "sums", "write the .sha256 files of a directory")
    sums.add_argument("directory", nargs="?", metavar="DIR", help="the directory (default: dist/)")
    sums.add_argument("pattern", nargs="?", metavar="GLOB", help='the files, such as "*.deb" (default: "*")')
    publish = action(actions, "publish", "run dist, apt, sums and docker build in turn",
                     every, key, passphrase, context, registry, prune, platforms)
    source = publish.add_mutually_exclusive_group()
    source.add_argument("--full", nargs="*", metavar="DIR",
                        help=f"{full_help}; dist builds the archives of every platform")
    source.add_argument("--download", nargs="*", metavar="DIR", dest="download_dirs",
                        help="as --full, with the archives and the Debian packages dist downloads from GitHub")
    publish.add_argument("--glob", help="the files sums writes the sum files of")
    publish.add_argument("--push", action="store_true", help="also push the images")
    return parser


def parse_arguments(argv=None):
    """Parse the command line, or print the usage and exit. --context and a platform of the Go builds are
    applied to the environment."""
    argv = sys.argv[1:] if argv is None else argv
    parser = _parser()
    args = parser.parse_args(argv or ["build"])
    # Every attribute an action reads, for the actions that do not take its option.
    for name, default in (("subcommand", ""), ("platform", None), ("self_contained", False), ("push", False),
                          ("prune", False), ("dpkg", False), ("all_platforms", False), ("registry", None),
                          ("context", None), ("key", None), ("passphrase_file", None), ("glob", None),
                          ("full", None), ("download", False), ("download_dirs", None), ("source", None),
                          ("dest", None), ("directory", None), ("pattern", None)):
        if not hasattr(args, name):
            setattr(args, name, default)
    action = args.action

    # --download of publish has dist download the files, --full has it build them for every platform.
    if args.download_dirs is not None:
        args.download = True
    if action == "publish" and args.full is not None:
        args.all_platforms = True

    # --full and --download take up to two directories right after them; the rest are the platforms.
    args.full_dirs = None
    given = args.full if args.full is not None else args.download_dirs
    if given is not None:
        dirs = 0
        while dirs < min(2, len(given)) and os.path.isdir(given[dirs]):
            dirs += 1
        args.full_dirs = [pathlib.Path(name).resolve() for name in given[:dirs]]
        rest = given[dirs:]
        if len(rest) > 1 or (rest and (args.platform is not None or args.subcommand == "push")):
            parser.error(f"unrecognized arguments: {' '.join(rest)}")
        if rest:
            args.platform = rest[0]

    # publish runs dist, apt, sums and docker build, and takes their options.
    image_build = action == "publish" or args.subcommand == "build"
    apt_build = action in ("apt", "publish")
    image_push = args.subcommand == "push"
    if args.registry is None and (image_build or image_push):
        args.registry = os.environ.get("SIMPLE_CA_REGISTRY") or None
    if args.key is None and apt_build:
        args.key = os.environ.get("SIMPLE_CA_GPG_KEY_FILE") or None
    if args.passphrase_file is None and apt_build:
        args.passphrase_file = os.environ.get("SIMPLE_CA_GPG_PASSPHRASE_FILE") or None

    # publish builds the Debian packages that its apt step signs.
    if action == "publish":
        args.dpkg = True

    for value, message in ((args.key, "--key needs a file"),
                           (args.passphrase_file, "--passphrase-file needs a file"),
                           (args.glob, "--glob needs a glob"),
                           (args.registry, "--registry needs a registry"),
                           (args.context, "--context needs a Docker context")):
        if value == "":
            parser.error(message)
    if apt_build and args.key is None:
        parser.error(f"{action} needs the signing key: give --key FILE or export SIMPLE_CA_GPG_KEY_FILE")
    if image_push and args.full_dirs:
        parser.error("--full of docker push takes no directory")
    if image_push and args.registry is None:
        parser.error("docker push needs the registry: give --registry or export SIMPLE_CA_REGISTRY")

    # --context forces the Docker context of every docker and buildx command.
    if args.context is not None:
        os.environ["DOCKER_CONTEXT"] = args.context

    # The image builds take a comma-separated list of platforms, the Go builds one platform.
    args.platforms = args.platform.split(",") if args.platform else []
    if image_build and any(not re.fullmatch(r"[a-z0-9]+/[a-z0-9]+(/[a-z0-9]+)?", item) for item in args.platforms):
        parser.error("platforms must be given as <os>/<arch>[,<os>/<arch>...], e.g. linux/amd64,linux/arm64")
    if args.platform and not image_build:
        parts = args.platform.split("/")
        if len(parts) != 2 or not all(parts):
            parser.error("platform must be given as <goos>/<goarch>, e.g. linux/amd64")
        if args.platform == "darwin/amd64":
            parser.error("darwin/amd64 is not built; macOS is built for darwin/arm64")
        ENV["GOOS"], ENV["GOARCH"] = parts
    return args
