#!/usr/bin/env python3
"""Load or unload the launch agents of simple-ca serve and of the daily CRLs written by install.py."""

import sys

sys.dont_write_bytecode = True

import argparse
import os
import pathlib
import subprocess

AGENTS = {"serve": "pl.waw.koszewscy.simple-ca", "crl": "pl.waw.koszewscy.simple-ca-crl"}

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("action", choices=("load", "unload"),
                    help="load (an agent loaded already is loaded again) or unload")
parser.add_argument("agent", nargs="*", metavar="AGENT", help="serve or crl (default: both)")
parser.add_argument("--dest", default="$HOME/Library/LaunchAgents",
                    help="the directory of the agents (default: %(default)s)")
args = parser.parse_args()
for agent in args.agent:
    if agent not in AGENTS:
        parser.error(f"{agent}: not serve or crl")

dest = pathlib.Path(os.path.expandvars(args.dest)).resolve()
domain = f"gui/{os.getuid()}"
for agent in dict.fromkeys(args.agent or AGENTS):
    label = AGENTS[agent]
    target = f"{domain}/{label}"
    path = dest / f"{label}.plist"
    if args.action == "load" and not path.is_file():
        sys.exit(f"{path}: no such file; run install.py first")
    if subprocess.run(["launchctl", "print", target], capture_output=True, check=False).returncode == 0:
        result = subprocess.run(["launchctl", "bootout", target], check=False)
        if result.returncode != 0:
            sys.exit(f"launchctl bootout {target}: exit status {result.returncode}")
        print(f"unloaded {target}")
    if args.action == "load":
        result = subprocess.run(["launchctl", "bootstrap", domain, str(path)], check=False)
        if result.returncode != 0:
            sys.exit(f"launchctl bootstrap {domain} {path}: exit status {result.returncode}")
        print(f"loaded {target}")
