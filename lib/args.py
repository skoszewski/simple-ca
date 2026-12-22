"""The command line of build.py."""

import argparse
import os
import re
import sys

from .context import ENV, MIGRATIONS, PACKAGE_ARCHES


def _parser():
    """The parser of the command line, with a subcommand for every action."""

    def options(*flags, **settings):
        """A parent parser holding one option, shared by the actions that take it."""
        parent = argparse.ArgumentParser(add_help=False)
        parent.add_argument(*flags, **settings)
        return parent

    context = options("--context", help="the Docker context of every docker and buildx command")
    apple = options("--apple", action="store_true", help="use Apple container in place of Docker")
    apple_tests = options("--apple", action="store_true",
                          help="run the tests in the image of src/Dockerfile.test, as --docker, with Apple container")
    docker_tests = options("--docker", action="store_true",
                           help="run the tests in the image of src/Dockerfile.test, on Linux, as the user 1000")
    registry = options("--registry", action="append", metavar="REGISTRY",
                       help="a registry of the image names, repeatable (default: the white-space separated SIMPLE_CA_REGISTRY)")
    builder_registry = options("--registry", action="append", metavar="REGISTRY",
                               help="the registry of the builder images of the packages (default: REGISTRY)")
    image = options("--image", default="simple-ca", help="the name of the image (default: %(default)s)")
    serve = options("--serve", action="store_true",
                    help="the pages simple-ca serve --site serves: absolute links and no landing page")
    binaries = options("--binaries", action="store_true",
                       help="also the release archives of dist/ and the apt repository of apt/")
    key = options("--key", metavar="FILE", help="the signing key (default: SIMPLE_CA_GPG_KEY_FILE)")
    passphrase = options("--passphrase-file", metavar="FILE",
                         help="the passphrase of the key (default: SIMPLE_CA_GPG_PASSPHRASE_FILE)")
    dpkg = options("--dpkg", action="store_true", help="also the Debian packages")
    rpm = options("--rpm", action="store_true", help="also the RPM packages")
    package_context = options("--context", help="build with Docker in this context, also on a Mac with Apple container")
    package_platform = options("package_platform", nargs="?", metavar="linux/ARCH",
                               choices=tuple(f"linux/{arch}" for arch in PACKAGE_ARCHES),
                               help=f"one architecture, {' or '.join(PACKAGE_ARCHES)} (default: both)")
    every = options("--all", action="store_true", dest="all_platforms", help="every platform of the release workflow")
    target = options("platform", nargs="?", metavar="GOOS/GOARCH", help="the platform (default: the host)")
    platforms = options("platform", nargs="?", metavar="OS/ARCH[,...]", help="the platforms of the image (default: linux/amd64,linux/arm64)")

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
    migrations = action(actions, "migrations", "build the migration programs to migrations/bin/")
    migrations.add_argument("version", choices=("all", *MIGRATIONS), metavar="all|VERSION",
                            help=f"all, or one of {', '.join(MIGRATIONS)}")
    migrations.add_argument("platform", nargs="?", metavar="GOOS/GOARCH", help="the platform (default: the host)")
    action(actions, "quick", "build the programs for Linux on amd64 and arm64 to .build/, and the container image from them",
           context, apple, registry)
    action(actions, "test", "run the tests", target, docker_tests, apple_tests, context)
    action(actions, "check", "check the formatting, vet and run the tests", target, docker_tests, apple_tests, context)
    clean = action(actions, "clean", "remove the build files of the scopes")
    clean.add_argument("scope", nargs="+", choices=("bin", "build", "dist", "apt", "site", "trust", "all"),
                       metavar="SCOPE", help="bin: bin/ and migrations/bin/, build: .build/, dist: dist/, apt: apt/, site: site/, "
                                             "trust: the build files of trust/macos and trust/windows, all: every one")

    docker = action(actions, "docker", "build, push or prune the container image")
    subcommands = docker.add_subparsers(dest="subcommand", metavar="build|push|prune", required=True)
    action(subcommands, "build", "build the image", context, apple, registry, platforms)
    prune = action(subcommands, "prune", "remove the older versions of the image", context, apple, registry, image)
    prune.add_argument("--dry-run", action="store_true", help="only list the tags to remove")
    action(subcommands, "push", "push the built image", context, apple, registry)

    action(actions, "deb", "build the Debian packages", package_platform, package_context, apple, builder_registry)
    action(actions, "rpm", "build the RPM packages", package_platform, package_context, apple, builder_registry)
    dist = action(actions, "dist", "write the release archives to dist/", every, dpkg, rpm, context, apple,
                  builder_registry)
    dist.add_argument("--download", metavar="RELEASE",
                      help="download every file of a release from GitHub instead of building: latest, the newest "
                           "release of GitHub, current, the release of the newest tag of the repository, or a "
                           "version such as 1.41.0")
    msi = action(actions, "msi", "write the Windows installer of the archive of dist/ to dist/, on Windows with WiX")
    msi.add_argument("arch", nargs="?", choices=("amd64", "arm64"), default="amd64", metavar="ARCH",
                     help="amd64 or arm64 (default: amd64)")
    action(actions, "pkg", "write the macOS installer of the archive of dist/ to dist/, on macOS")
    install = action(actions, "install", "unpack the newest archives of dist/ over bin/ or another directory")
    install.add_argument("directory", nargs="?", metavar="DIR", help="the directory of the programs (default: bin/)")
    apt = action(actions, "apt", "build the signed apt repository in a container", context, apple, key, passphrase)
    apt.add_argument("source", nargs="?", metavar="SOURCE", help="the directory of the packages (default: dist/)")
    apt.add_argument("dest", nargs="?", metavar="DEST", help="the directory of the repository (default: apt/)")
    setup = action(actions, "setup", "build the images of apt and of the packages", package_platform, package_context,
                   apple, builder_registry)
    setup.add_argument("--push", action="store_true", help="also push the images of the packages")
    site = action(actions, "site", "write the guides, and with --binaries the release archives and the apt "
                                   "repository, as a web site", serve, binaries)
    site.add_argument("dest", nargs="?", metavar="DEST", help="the directory of the site (default: site/)")
    publish = action(actions, "publish", "run site and docker build in turn, with --binaries dist and apt first",
                     key, passphrase, context, apple, registry, serve, binaries, platforms)
    publish.add_argument("--download", metavar="RELEASE",
                         help="with --binaries, dist downloads every file of the release from GitHub "
                              "instead of building them for every platform: latest, current or a version")
    publish.add_argument("--push", action="store_true", help="also push the image")
    return parser


def parse_arguments(argv=None):
    """Parse the command line, or print the usage and exit. --context and a platform of the Go builds are
    applied to the environment."""
    argv = sys.argv[1:] if argv is None else argv
    parser = _parser()
    args = parser.parse_args(argv or ["build"])
    # Every attribute an action reads, for the actions that do not take its option.
    for name, default in (("subcommand", ""), ("platform", None), ("self_contained", False), ("push", False),
                          ("image", "simple-ca"), ("dry_run", False), ("dpkg", False), ("rpm", False), ("package_platform", None),("all_platforms", False), ("registry", None),
                          ("context", None), ("docker", False), ("apple", False), ("key", None), ("passphrase_file", None), ("serve", False), ("binaries", False),
                          ("download", None), ("source", None), ("dest", None), ("directory", None)):
        if not hasattr(args, name):
            setattr(args, name, default)
    action = args.action
    # The architectures of the packages: the one of the command line, else every one.
    args.arches = (args.package_platform.split("/")[1],) if args.package_platform else PACKAGE_ARCHES

    if action == "clean" and "all" in args.scope and len(set(args.scope)) > 1:
        parser.error("clean takes all alone")

    # publish has dist build the files of every platform, unless it downloads them.
    if action == "publish":
        args.all_platforms = True

    # publish runs site and docker build, with --binaries dist and apt first, and takes their options.
    if args.download and not re.fullmatch(r"latest|current|v?\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?", args.download):
        parser.error("--download takes latest, current or a version such as 1.41.0")
    if action == "publish" and args.download and not args.binaries:
        parser.error("--download needs --binaries")
    image_build = action in ("publish", "quick") or args.subcommand == "build"
    apt_build = action == "apt" or (action == "publish" and args.binaries)
    image_push = args.subcommand == "push"
    image_prune = args.subcommand == "prune"
    packages = action in ("deb", "rpm", "dist", "setup")
    # SIMPLE_CA_REGISTRY is of the release image, REGISTRY of the builder images of the packages.
    if args.registry is None and (image_build or image_push or image_prune):
        args.registry = os.environ.get("SIMPLE_CA_REGISTRY", "").split() or None
    args.builder_registries = (packages and args.registry) or os.environ.get("REGISTRY", "").split()
    # SIMPLE_CA_BUILD_NATIVE_ONLY limits the image, the packages and their builder images to the architecture of the engine.
    args.native_only = bool(os.environ.get("SIMPLE_CA_BUILD_NATIVE_ONLY"))
    if args.key is None and apt_build:
        args.key = os.environ.get("SIMPLE_CA_GPG_KEY_FILE") or None
    if args.passphrase_file is None and apt_build:
        args.passphrase_file = os.environ.get("SIMPLE_CA_GPG_PASSPHRASE_FILE") or None

    # publish builds the Debian packages that its apt step signs, and the RPM packages of the downloads.
    if action == "publish":
        args.dpkg = True
        args.rpm = True

    for value, message in ((args.key, "--key needs a file"),
                           (args.passphrase_file, "--passphrase-file needs a file"),
                           ("" if "" in (args.registry or []) else None, "--registry needs a registry"),
                           (args.image, "--image needs an image name"),
                           (args.context, "--context needs a Docker context")):
        if value == "":
            parser.error(message)
    if apt_build and args.key is None:
        parser.error(f"{action} needs the signing key: give --key FILE or export SIMPLE_CA_GPG_KEY_FILE")
    if (image_push or (action == "publish" and args.push)) and args.registry is None:
        name = "docker push" if image_push else "publish --push"
        parser.error(f"{name} needs the registry: give --registry or export SIMPLE_CA_REGISTRY")
    if action == "setup" and args.push and not args.builder_registries:
        parser.error("setup --push needs the registry: give --registry or export REGISTRY")
    # The registries of the image names, none for the bare name.
    args.registries = args.registry or []

    if args.apple and args.context is not None:
        parser.error("--apple uses Apple container and takes no Docker context")
    # --context forces the Docker context of every docker and buildx command.
    if args.context is not None:
        os.environ["DOCKER_CONTEXT"] = args.context

    # The image builds take a comma-separated list of platforms, the Go builds one platform.
    args.platforms = args.platform.split(",") if args.platform else []
    if image_build and any(not re.fullmatch(r"[a-z0-9]+/[a-z0-9]+(/[a-z0-9]+)?", item) for item in args.platforms):
        parser.error("platforms must be given as <os>/<arch>[,<os>/<arch>...], e.g. linux/amd64,linux/arm64")
    if action in ("test", "check") and (args.docker or args.apple) and args.platform:
        parser.error("--docker and --apple run the tests on Linux and take no platform")
    if args.platform and not image_build:
        parts = args.platform.split("/")
        if len(parts) != 2 or not all(parts):
            parser.error("platform must be given as <goos>/<goarch>, e.g. linux/amd64")
        if args.platform == "darwin/amd64":
            parser.error("darwin/amd64 is not built; macOS is built for darwin/arm64")
        ENV["GOOS"], ENV["GOARCH"] = parts
    return args
