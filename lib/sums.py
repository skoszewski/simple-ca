"""The .sha256 files of a directory."""

import fnmatch
import hashlib
import os

from .context import written


def write_sums(directory, pattern):
    """Write NAME.sha256, the line of sha256sum, for each file of directory matching pattern, skipping dot
    files, sum files and those whose sum file already holds the line, and print the names written."""
    for name in sorted(os.listdir(directory)):
        path = directory / name
        if (path.is_symlink() or not path.is_file() or name.startswith(".") or name.endswith(".sha256")
                or not fnmatch.fnmatchcase(name, pattern)):
            continue
        line = f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {name}\n".encode()
        sum_file = directory / f"{name}.sha256"
        if not sum_file.exists() or sum_file.read_bytes() != line:
            sum_file.write_bytes(line)
            written(f"{name}.sha256")

