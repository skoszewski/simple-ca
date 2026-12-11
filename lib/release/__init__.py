# Created by Claude Agent using release skill.
#
# (C) 2026 Sławomir Koszewski
#
# License: MIT (https://opensource.org/license/mit)
"""The options and functions of release.py, and the interface of its modules.

A module of this package adds a companion changelog, kept in step with CHANGELOG.md, to a release. It
defines a subclass of Module, which gives the options of the module and makes its companion, a
subclass of Companion. release.py imports each module by name and passes the instances to arguments().
"""

import abc
import argparse
import pathlib
import re
import shlex
import subprocess
import sys
from typing import NoReturn

#: The top directory of the Git repository of the current directory; set by release.py.
ROOT = None

#: Print the changes and the git commands instead of making them; set by release.py from -n/--dry-run.
DRY_RUN = False

#: The name of the changelog in the repository.
CHANGELOG = 'CHANGELOG.md'

#: The format of the date in a heading.
DATE_FORMAT = '%Y-%m-%d %H:%M:%S %z'

#: A version: "x.y.z", "x.y.z-n" with n from 2, or "x.y.z-PRE" with a pre-release such as "rc.1".
VERSION = (r'(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}'
           r'(?:-(?:[2-9]|[1-9][0-9]+|[0-9]*[a-zA-Z-][0-9a-zA-Z-]*(?:\.(?:0|[1-9][0-9]*|[0-9]*[a-zA-Z-][0-9a-zA-Z-]*))*))?')

#: A heading: its version, and its date once the entry is released.
HEADING = re.compile(rf'## ({VERSION})( - [0-9]{{4}}-[0-9]{{2}}-[0-9]{{2}} [0-9]{{2}}:[0-9]{{2}}:[0-9]{{2}} [+-][0-9]{{4}})?')

#: The name the script is run as.
PROGRAM = pathlib.Path(sys.argv[0]).name

SYNOPSIS = f'{PROGRAM} [-h|--help] [-n|--dry-run] [--no-tag] [--push]'

USAGE = f"""Usage: {PROGRAM} [-n] [--no-tag] [--push]

Works on the Git repository of the current directory.

  -h, --help         print this help
  -n, --dry-run      print the changes and the git commands instead of making them
  --no-tag           make an internal release: with --push, push main alone, without a tag
  --push             also tag the release and push main and the tag

The entries of CHANGELOG.md are written by the changelog script. An entry is a "## x.y.z",
"## x.y.z-n" or "## x.y.z-PRE" heading, a blank line, a summary paragraph, another blank line and
"- " items. An entry is released when its heading has a date, its version is tagged, or a commit has
its summary as the message. The tag is the version, or vVERSION in a repository that has a go.mod,
as Go modules need.

A release works on the newest entry. Without --push, the local time is added to a heading without a
date, as in "## 0.5.1 - 2026-11-24 10:00:00 +0100", and everything is committed with the summary,
its lines joined with single spaces, as the message. With --push, the entry is committed when it is
not yet, tagged with the version of the heading, and main and the tag are pushed in one atomic
push. With --no-tag, the entry is an internal release: it is committed as without --push, and
--push pushes main without a tag."""


class Failure(Exception):
    """An error of a module, printed by release.py, which then stops with the exit status 1."""


class Companion(abc.ABC):
    """A changelog kept in step with CHANGELOG.md by a release."""

    @abc.abstractmethod
    def check(self, version, summary):
        """Raise Failure unless the newest entry has the version and the summary of the newest entry of
        CHANGELOG.md."""

    @abc.abstractmethod
    def stamp(self, moment):
        """The change that dates the newest entry with the moment of the release: a tuple of the file name
        relative to ROOT, the preview printed on a dry run, and the new lines of the file."""


class Module(abc.ABC):
    """A module of this package: its options and its companion changelog."""

    #: Text appended to the synopsis of release.py.
    SYNOPSIS = ''

    #: Text appended to the usage of release.py.
    USAGE = ''

    @abc.abstractmethod
    def add_arguments(self, parser):
        """Add the options of the module to the argparse parser."""

    def check_arguments(self, parser, args):
        """Stop with parser.error() when the options of the module do not fit together; nothing by default."""

    @abc.abstractmethod
    def companion(self, args):
        """The Companion the options ask for, or None when the repository does not use the module; ROOT is set."""


def arguments(modules):
    """The options of release.py and of the modules, parsed and checked; prints the usage and exits on -h."""
    global DRY_RUN
    synopsis = SYNOPSIS + ''.join(module.SYNOPSIS for module in modules)
    parser = argparse.ArgumentParser(prog=PROGRAM, usage=synopsis, add_help=False, allow_abbrev=False)
    parser.add_argument('-h', '--help', action='store_true')
    parser.add_argument('-n', '--dry-run', action='store_true')
    parser.add_argument('--push', action='store_true')
    parser.add_argument('--no-tag', action='store_true')
    for module in modules:
        module.add_arguments(parser)
    args = parser.parse_args()
    if args.help:
        print(USAGE + ''.join(module.USAGE for module in modules))
        sys.exit(0)
    for module in modules:
        module.check_arguments(parser, args)
    DRY_RUN = args.dry_run
    return args


def fail(message) -> NoReturn:
    """Print the message on standard error and stop with the exit status 1."""
    sys.exit(f'release: {message}')


def git(*args):
    """Run git in the repository, or print the command on a dry run; stop with git's exit status when it fails."""
    command = ['git', *args]
    if DRY_RUN:
        print(shlex.join(command))
        return
    try:
        status = subprocess.run(command, check=False, cwd=ROOT).returncode
    except OSError:
        fail('cannot run git')
    if status != 0:
        sys.exit(status if status > 0 else 1)


def read(*args):
    """The stripped output of git, run also on a dry run; the empty string when git fails."""
    try:
        result = subprocess.run(['git', *args], check=False, cwd=ROOT, capture_output=True, encoding='utf-8',
                                errors='replace')
    except OSError:
        fail('cannot run git')
    return result.stdout.strip() if result.returncode == 0 else ''


def tag_name(version):
    """The tag of a version: vX.Y.Z when the repository has a go.mod, as Go modules need, else X.Y.Z."""
    return f'v{version}' if read('ls-files', '--', ':(glob)**/go.mod') else version


def read_lines(name):
    """The lines of the file of the repository, split at newlines, so that joining them gives the file again."""
    try:
        with open(ROOT / name, encoding='utf-8', newline='') as file:
            return file.read().split('\n')
    except (OSError, UnicodeDecodeError):
        fail(f'cannot read {ROOT / name}')


def apply(changes):
    """Write the lines of each change, a tuple of file name, preview and lines, or print the preview on a dry run."""
    for name, preview, lines in changes:
        if DRY_RUN:
            print(preview)
            continue
        try:
            with open(ROOT / name, 'w', encoding='utf-8', newline='') as file:
                file.write('\n'.join(lines))
        except OSError:
            fail(f'cannot write {ROOT / name}')


def entry(lines, index):
    """The entry number index of the CHANGELOG.md lines, 0 the newest: its version, date and summary, the date and
    the summary None when missing; None when there is no such entry."""
    starts = [number for number, line in enumerate(lines) if line.startswith('## ')]
    if index >= len(starts):
        return None
    start = starts[index]
    heading = lines[start].removesuffix('\r')
    match = HEADING.fullmatch(heading)
    if not match:
        fail(f'{ROOT / CHANGELOG}: "{heading}" is not a heading such as "## 0.8.0", "## 0.8.0-rc.1" or '
             '"## 0.8.0-2 - 2026-03-02 10:00:00 +0100"')

    # The summary is the paragraph between blank lines right after the heading, and not a list or a heading.
    end = next((number for number in range(start + 2, len(lines)) if not lines[number].strip()), None)
    paragraph = [] if end is None else lines[start + 2:end]
    if (not paragraph or lines[start + 1].strip() or paragraph[0].startswith('-')
            or any(line.startswith('#') for line in paragraph)):
        return match[1], match[2], None
    return match[1], match[2], ' '.join(line.strip() for line in paragraph)
