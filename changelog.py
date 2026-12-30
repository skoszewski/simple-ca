#!/usr/bin/env python3
# (C) 2026 Sławomir Koszewski
#
# License: MIT (https://opensource.org/license/mit)
"""Write the entries of CHANGELOG.md: add an entry above the newest one, or replace the newest one.

An entry of CHANGELOG.md is a "## x.y.z", "## x.y.z-n" or "## x.y.z-PRE" heading, a blank line, a
summary paragraph, another blank line and "- " items. The version is x.y.z for a release of the
code, x.y.z-n, n from 2, for a later release of the same code with changes that are not code
changes, and x.y.z-PRE, such as x.y.z-rc.1, for a pre-release. An entry is released when its
heading has a date, vVERSION is tagged, or a commit has its summary as the message.

A TEXT starting with "-" is given as --item=TEXT.
"""

import argparse
import os
import pathlib
import re
import subprocess
import sys

CHANGELOG = pathlib.Path("CHANGELOG.md")

#: A version: "x.y.z", "x.y.z-n" with n from 2, or "x.y.z-PRE" with a pre-release such as "rc.1".
VERSION = (r"(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}"
           r"(?:-(?:[2-9]|[1-9][0-9]+|[0-9]*[a-zA-Z-][0-9a-zA-Z-]*(?:\.(?:0|[1-9][0-9]*|[0-9]*[a-zA-Z-][0-9a-zA-Z-]*))*))?")

#: A heading: its version, and its date once the entry is released.
HEADING = re.compile(rf"## ({VERSION})( - [0-9]{{4}}-[0-9]{{2}}-[0-9]{{2}} [0-9]{{2}}:[0-9]{{2}}:[0-9]{{2}} [+-][0-9]{{4}})?")

#: A word that Markdown reads as a list, a heading or a quote at the start of a line.
MARKER = re.compile(r"[-*+#>]|[0-9]+\.\Z")

parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter,
                                 allow_abbrev=False)
parser.add_argument("-n", "--dry-run", action="store_true", help="print the entry instead of writing it")
action = parser.add_mutually_exclusive_group(required=True)
action.add_argument("--add-entry", metavar="VERSION",
                    help="add an entry for VERSION above the newest entry, which has to be released")
action.add_argument("--modify-entry", action="store_true",
                    help="replace the newest entry, which must not be released")
parser.add_argument("--version", help="with --modify-entry, the new version of the entry")
parser.add_argument("--summary", metavar="TEXT", required=True,
                    help="the summary of the entry, the commit message of its release")
parser.add_argument("--item", metavar="TEXT", action="append", required=True,
                    help="one change of the entry; repeat the option for further changes")


def fail(message):
    """Print the message on standard error and stop with the exit status 1."""
    sys.exit(f"changelog: {message}")


def read(*args):
    """The stripped output of git; the empty string when git fails."""
    result = subprocess.run(["git", *args], capture_output=True, encoding="utf-8", errors="replace")
    return result.stdout.strip() if result.returncode == 0 else ""


def tagged(version):
    """Whether the tag of the version exists."""
    return read("rev-parse", "-q", "--verify", f"refs/tags/v{version}") != ""


def parse_heading(line):
    """The version and the date of a heading, the date None when it has none."""
    heading = HEADING.fullmatch(line)
    if not heading:
        fail(f'{CHANGELOG}: "{line}" is not a heading such as "## 0.8.0", "## 0.8.0-rc.1" or '
             '"## 0.8.0-2 - 2026-03-02 10:00:00 +0100"')
    return heading[1], heading[2]


def released(lines, start):
    """Whether the entry with its heading at start has a date, its version is tagged, or a commit has its summary
    as the message."""
    version, date = parse_heading(lines[start])
    summary = []
    for line in lines[start + 2:]:
        if not line.strip():
            break
        summary.append(line.strip())
    return bool(date) or tagged(version) or " ".join(summary) in read("log", "--format=%s").split("\n")


def order(version):
    """The parts a version compares by: x.y.z-PRE is below x.y.z, which counts as x.y.z-1, below x.y.z-n, and in
    a pre-release a number is below a word."""
    core, _, suffix = version.partition("-")
    numbers = [int(number) for number in core.split(".")]
    if not suffix or suffix.isdigit():
        return [*numbers, 1, int(suffix or 1)]
    return [*numbers, 0, *[(0, int(part)) if part.isdigit() else (1, part) for part in suffix.split(".")]]


def wrap(text, first, rest):
    """The text as lines of at most 100 columns where its words allow it, the first line indented by first and the
    others by rest. A word matching MARKER stays on the line of the word before it."""
    words = []
    for word in text.split():
        if words and MARKER.match(word):
            words[-1] += f" {word}"
        else:
            words.append(word)
    lines = [first + words[0]]
    for word in words[1:]:
        if len(f"{lines[-1]} {word}") <= 100:
            lines[-1] += f" {word}"
        else:
            lines.append(rest + word)
    return lines


def main():
    """Write an entry as the options ask."""
    args = parser.parse_args()
    if args.add_entry and args.version:
        parser.error("--version goes with --modify-entry")
    if not args.summary.strip() or args.summary.strip().startswith(("-", "#")):
        fail('the summary is empty or starts with "-" or "#"')
    if not all(item.strip() for item in args.item):
        fail("an item is empty")

    top = read("rev-parse", "--show-toplevel")
    if not top:
        fail("not in a Git repository")
    os.chdir(top)

    lines = CHANGELOG.read_text(encoding="utf-8").rstrip().split("\n")
    starts = [number for number, line in enumerate(lines) if line.startswith("## ")]
    newest = parse_heading(lines[starts[0]])[0] if starts else None

    # The entry goes between the lines before the newest entry and the older entries, which start at older.
    if args.modify_entry:
        if not starts:
            fail("there is no entry; add one with --add-entry")
        if released(lines, starts[0]):
            fail(f"{newest} is released; add a new entry with --add-entry")
        version = args.version or newest
        older = starts[1] if len(starts) > 1 else len(lines)
    else:
        if starts and not released(lines, starts[0]):
            fail(f"{newest} is not released; change it with --modify-entry")
        version = args.add_entry
        older = starts[0] if starts else len(lines)

    if not re.fullmatch(VERSION, version):
        fail(f'"{version}" is not a version such as 0.8.0, 0.8.0-2 or 0.8.0-rc.1')
    if older < len(lines):
        previous = parse_heading(lines[older])[0]
        if order(version) <= order(previous):
            fail(f"version {version} is not higher than {previous}")
    if tagged(version):
        fail(f"tag v{version} exists; choose another version")

    entry = [f"## {version}", "", *wrap(args.summary, "", ""), ""]
    for item in args.item:
        entry += wrap(item, "- ", "  ")
    if args.dry_run:
        print("\n".join([f"# {CHANGELOG}:", *entry]))
        return
    before = lines[:starts[0]] if starts else [*lines, ""]
    after = ["", *lines[older:]] if older < len(lines) else []
    CHANGELOG.write_text("\n".join([*before, *entry, *after]) + "\n", encoding="utf-8")


if __name__ == "__main__":
    try:
        main()
    except (OSError, UnicodeDecodeError) as error:
        fail(error)
