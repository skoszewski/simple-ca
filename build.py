#!/usr/bin/env python3
"""Build, test, check and package simple-ca; the actions are the modules of lib/."""

import sys

sys.dont_write_bytecode = True

from lib.args import parse_arguments
from lib.builder import apt, setup
from lib.deb import deb
from lib.dist import dist
from lib.go import build, check, clean, migrations, test
from lib.image import docker
from lib.install import install
from lib.msi import msi
from lib.pkg import pkg
from lib.publish import publish
from lib.quick import quick
from lib.rpm import rpm
from lib.site import site
from lib.trust import trust

ACTIONS = {
    "build": build, "trust": trust, "docker": docker, "deb": deb, "rpm": rpm, "dist": dist, "msi": msi, "pkg": pkg, "install": install, "apt": apt,
    "setup": setup, "site": site, "publish": publish, "test": test, "check": check, "clean": clean,
    "migrations": migrations, "quick": quick,
}


def main():
    """Run the action of the command line."""
    args = parse_arguments()
    ACTIONS[args.action](args)


if __name__ == "__main__":
    main()
