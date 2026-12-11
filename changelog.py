#!/usr/bin/env python3
# Created by Claude Agent using changelog skill.
#
# (C) 2026 Sławomir Koszewski
#
# License: MIT (https://opensource.org/license/mit)
"""Write the entries of CHANGELOG.md: add an entry above the newest one, or replace the newest one."""

import datetime
import importlib.util
import pathlib
import re
import sys

sys.dont_write_bytecode = True

from lib import changelog
from lib.changelog import (
    CHANGELOG,
    VERSION,
    apply,
    entry,
    fail,
    higher,
    read,
    read_lines,
    released,
    tag_name,
    wrap,
)

#: The modules of the package that are present, each adding a companion changelog written with CHANGELOG.md.
MODULES = []
if importlib.util.find_spec("lib.changelog.debian"):
    from lib.changelog import debian

    MODULES.append(debian.Debian())


def main():
    """Write an entry as the options ask."""
    args = changelog.arguments(MODULES)
    adding = args.add_entry is not None

    top = read("rev-parse", "--show-toplevel")
    if not top:
        fail("not in a Git repository")
    root = changelog.ROOT = pathlib.Path(top)

    # The changelogs written with CHANGELOG.md.
    companions = [module.companion(args) for module in MODULES]
    companions = [companion for companion in companions if companion]

    summary = " ".join(args.summary.split())
    items = [" ".join(item.split()) for item in args.item]
    if not summary or summary.startswith(("-", "#")):
        fail('the summary is empty or starts with "-" or "#"')
    if not all(items):
        fail("an item is empty")

    # Without CHANGELOG.md, the first companion changelog holds the entries.
    lines = None
    if not companions or (root / CHANGELOG).exists():
        lines = read_lines(CHANGELOG)
    newest = companions[0].entry(0) if lines is None else entry(lines, 0)

    if adding:
        version, previous, replaces = args.add_entry, newest, None
        if newest and not released(*newest):
            fail(f"{newest[0]} is not released; change it with --modify-entry")
    else:
        if newest is None:
            fail("there is no entry; add one with --add-entry")
        if released(*newest):
            fail(f"{newest[0]} is released; add a new entry with --add-entry")
        replaces = newest[0]
        version = replaces if args.version is None else args.version
        previous = None
        if version != replaces:
            previous = companions[0].entry(1) if lines is None else entry(lines, 1)
    if not re.fullmatch(VERSION, version):
        fail(f'"{version}" is not a version such as 0.8.0, 0.8.0-2 or 0.8.0-rc.1')
    if previous and not higher(version, previous[0]):
        fail(f"version {version} is not higher than {previous[0]}")
    if read("rev-parse", "-q", "--verify", f"refs/tags/{tag_name(version)}"):
        fail(f"tag {tag_name(version)} exists; choose another version")

    changes = []
    if lines is not None:
        block = [f"## {version}", "", *wrap(summary, 100, "", ""), ""]
        block += [line for item in items for line in wrap(item, 100, "- ", "  ")]
        # The new lines end as the lines of the file do.
        ending = "\r" if any(line.endswith("\r") for line in lines) else ""
        ended = [line + ending for line in block]
        starts = [number for number, line in enumerate(lines) if line.startswith("## ")]
        if not starts:
            head = "\n".join(lines).rstrip()
            head = (
                [line.removesuffix("\r") + ending for line in head.split("\n")]
                + [ending]
                if head
                else []
            )
            result = [*head, *ended, ""]
        elif adding:
            result = [*lines[: starts[0]], *ended, ending, *lines[starts[0] :]]
        else:
            rest = [ending, *lines[starts[1] :]] if len(starts) > 1 else [""]
            result = [*lines[: starts[0]], *ended, *rest]
        changes.append((CHANGELOG, "\n".join([f"# {CHANGELOG}:", *block]), result))
    moment = datetime.datetime.now().astimezone()
    changes += [
        companion.change(version, summary, items, replaces, moment)
        for companion in companions
    ]
    apply(changes)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except changelog.Failure as error:
        fail(str(error))
