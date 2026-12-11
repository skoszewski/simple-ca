#!/usr/bin/env python3
"""Build, test, check and package simple-ca; the actions are the modules of lib/."""

import sys

sys.dont_write_bytecode = True

from lib.args import parse_arguments
from lib.assets import assets, ensure_markdown_assets
from lib.builder import apt, setup
from lib.deb import deb
from lib.dist import dist
from lib.go import build, check, clean, test
from lib.image import docker
from lib.install import install
from lib.publish import publish
from lib.sums import sums
from lib.trust import trust

ACTIONS = {
    "assets": assets, "build": build, "trust": trust, "docker": docker, "deb": deb, "dist": dist, "install": install,
    "apt": apt, "setup": setup, "sums": sums, "publish": publish, "test": test, "check": check, "clean": clean,
}


def main():
    """Run the action of the command line."""
    args = parse_arguments()
    ensure_markdown_assets(args.action)
    ACTIONS[args.action](args)


if __name__ == "__main__":
    main()
