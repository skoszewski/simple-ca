"""The installation of the archives of dist/ to bin/ or another directory."""

import os
import pathlib
import re

from .context import BIN_DIR, HOST, HOST_ARCH, ROOT, fail, run, written


def install(args):
    """Unpack the newest archive of each program set of dist/ for the host over the files of bin/, or of
    args.directory when given."""
    dist_dir = ROOT / "dist"
    pattern = re.compile(rf"(simple-ca|simple-ca-lite)-([0-9]+\.[0-9]+\.[0-9]+(?:-[0-9]+)?)-{HOST}-{HOST_ARCH}"
                         r"\.(?:tar\.gz|zip)")
    newest = {}
    for file in os.listdir(dist_dir) if dist_dir.exists() else []:
        match = pattern.fullmatch(file)
        if not match:
            continue
        # The versions compare by their numbers.
        version = [int(part) for part in re.split(r"[.-]", match[2])]
        if match[1] not in newest or version > newest[match[1]][0]:
            newest[match[1]] = (version, file)
    if not newest:
        fail(f"install: dist/ has no archive for {HOST}/{HOST_ARCH}; build one with ./build.py dist")
    target = pathlib.Path(args.directory).expanduser().resolve() if args.directory else BIN_DIR
    target.mkdir(parents=True, exist_ok=True)
    for _, file in newest.values():
        run("tar", "-xf", dist_dir / file, "-C", target)
        written(f"{args.directory or 'bin/'} <- dist/{file}")
