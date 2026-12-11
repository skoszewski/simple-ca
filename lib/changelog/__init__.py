# Created by Claude Agent using changelog skill.
#
# (C) 2026 Sławomir Koszewski
#
# License: MIT (https://opensource.org/license/mit)
"""The options and functions of changelog.py, and the interface of its modules.

A module of this package adds a companion changelog, written with each entry of CHANGELOG.md. It
defines a subclass of Module, which gives the options of the module and makes its companion, a
subclass of Companion. changelog.py imports each module by name and passes the instances to arguments().
"""

import abc
import argparse
import pathlib
import re
import subprocess
import sys
from typing import NoReturn

#: The top directory of the Git repository of the current directory; set by changelog.py.
ROOT = None

#: Print the entry instead of writing it; set by changelog.py from -n/--dry-run.
DRY_RUN = False

#: The name of the changelog in the repository.
CHANGELOG = 'CHANGELOG.md'

#: A version: "x.y.z", "x.y.z-n" with n from 2, or "x.y.z-PRE" with a pre-release such as "rc.1".
VERSION = (r'(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}'
           r'(?:-(?:[2-9]|[1-9][0-9]+|[0-9]*[a-zA-Z-][0-9a-zA-Z-]*(?:\.(?:0|[1-9][0-9]*|[0-9]*[a-zA-Z-][0-9a-zA-Z-]*))*))?')

#: A heading: its version, and its date once the entry is released.
HEADING = re.compile(rf'## ({VERSION})( - [0-9]{{4}}-[0-9]{{2}}-[0-9]{{2}} [0-9]{{2}}:[0-9]{{2}}:[0-9]{{2}} [+-][0-9]{{4}})?')

#: A word that Markdown reads as a list, a heading or a quote at the start of a line.
MARKER = re.compile(r'[-*+#>]|[0-9]+\.\Z')

#: The name the script is run as.
PROGRAM = pathlib.Path(sys.argv[0]).name

SYNOPSIS = (f'{PROGRAM} [-h|--help] [-n|--dry-run] '
            '(--add-entry VERSION | --modify-entry [--version VERSION]) --summary TEXT --item TEXT')

USAGE = f"""Usage: {PROGRAM} [-n] --add-entry VERSION --summary TEXT --item TEXT [--item TEXT ...]
       {PROGRAM} [-n] --modify-entry [--version VERSION] --summary TEXT --item TEXT [--item TEXT ...]

Works on the Git repository of the current directory.

  -h, --help         print this help
  -n, --dry-run      print the entry instead of writing it
  --add-entry        add an entry for VERSION above the newest entry, which has to be released
  --modify-entry     replace the newest entry, which must not be released
  --version VERSION  with --modify-entry, the new version of the entry
  --summary TEXT     the summary of the entry, the commit message of its release
  --item TEXT        one change of the entry; repeat the option for further changes

An entry of CHANGELOG.md is a "## x.y.z", "## x.y.z-n" or "## x.y.z-PRE" heading, a blank line, a
summary paragraph, another blank line and "- " items. The version is x.y.z for a release of the
code, x.y.z-n, n from 2, for a later release of the same code with changes that are not code
changes, and x.y.z-PRE, such as x.y.z-rc.1, for a pre-release. An entry is released when its
heading has a date, its version is tagged, or a commit has its summary as the message. The tag is
the version, or vVERSION in a repository that has a go.mod, as Go modules need. A TEXT starting
with "-" is given as --item=TEXT."""

#: The options whose value is the next argument.
VALUE_OPTIONS = ('--add-entry', '--version', '--summary', '--item')


class Failure(Exception):
    """An error of a module, printed by changelog.py, which then stops with the exit status 1."""


class Companion(abc.ABC):
    """A changelog written with each entry of CHANGELOG.md."""

    @abc.abstractmethod
    def entry(self, index):
        """The entry number index, 0 the newest: a tuple of its version as CHANGELOG.md writes it, its date or
        None, and its summary or None; None when there is no such entry. Raise Failure on a malformed entry."""

    @abc.abstractmethod
    def change(self, version, summary, items, replaces, moment):
        """The change that adds the entry above the newest one, or with replaces, the version of the newest one,
        replaces that one: a tuple of the file name relative to ROOT, the preview printed on a dry run, and the
        new lines of the file. Raise Failure when the entry cannot be written."""


class Module(abc.ABC):
    """A module of this package: its options and its companion changelog."""

    #: Text appended to the synopsis of changelog.py.
    SYNOPSIS = ''

    #: Text appended to the usage of changelog.py.
    USAGE = ''

    @abc.abstractmethod
    def add_arguments(self, parser):
        """Add the options of the module to the argparse parser."""

    def check_arguments(self, parser, args):
        """Stop with parser.error() when the options of the module do not fit together; nothing by default."""

    @abc.abstractmethod
    def companion(self, args):
        """The Companion the options ask for, or None when the repository does not use the module; ROOT is set.
        Without CHANGELOG.md, the first companion holds the entries."""


def arguments(modules):
    """The options of changelog.py and of the modules, parsed and checked; prints the usage and exits on -h."""
    global DRY_RUN
    synopsis = SYNOPSIS + ''.join(module.SYNOPSIS for module in modules)
    parser = argparse.ArgumentParser(prog=PROGRAM, usage=synopsis, add_help=False, allow_abbrev=False)
    parser.add_argument('-h', '--help', action='store_true')
    parser.add_argument('-n', '--dry-run', action='store_true')
    parser.add_argument('--add-entry', metavar='VERSION')
    parser.add_argument('--modify-entry', action='store_true')
    parser.add_argument('--version')
    parser.add_argument('--summary')
    parser.add_argument('--item', action='append')
    for module in modules:
        module.add_arguments(parser)
    for option, value in zip(sys.argv[1:], sys.argv[2:]):
        if option in VALUE_OPTIONS and len(value) > 1 and value.startswith('-'):
            parser.error(f'give a value starting with "-" as {option}=VALUE')
    args = parser.parse_args()
    if args.help:
        print(USAGE + ''.join(module.USAGE for module in modules))
        sys.exit(0)

    adding = args.add_entry is not None
    if adding == args.modify_entry:
        parser.error('give --add-entry or --modify-entry')
    if adding and args.version is not None:
        parser.error('--version goes with --modify-entry')
    if args.summary is None or not args.item:
        parser.error('an entry needs --summary and at least one --item')
    for module in modules:
        module.check_arguments(parser, args)
    DRY_RUN = args.dry_run
    return args


def fail(message) -> NoReturn:
    """Print the message on standard error and stop with the exit status 1."""
    sys.exit(f'changelog: {message}')


def read(*args):
    """The stripped output of git; the empty string when git fails."""
    try:
        result = subprocess.run(['git', *args], check=False, cwd=ROOT, capture_output=True, encoding='utf-8',
                                errors='replace')
    except OSError:
        fail('cannot run git')
    return result.stdout.strip() if result.returncode == 0 else ''


def tag_name(version):
    """The tag of a version: vX.Y.Z when the repository has a go.mod, as Go modules need, else X.Y.Z."""
    return f'v{version}' if read('ls-files', '--', ':(glob)**/go.mod') else version


def order(version):
    """The parts a version compares by: its numbers, then a pre-release is below x.y.z, which counts as
    x.y.z-1, below x.y.z-n."""
    core, _, suffix = version.partition('-')
    release = suffix == '' or suffix.isdigit()
    parts = [int(suffix or 1)] if release else [int(part) if part.isdigit() else part for part in suffix.split('.')]
    return [*map(int, core.split('.')), int(release), *parts]


def higher(version, previous):
    """Whether version is higher than previous: the first differing part decides, and a missing part and then a
    number rank below a word."""
    new, old = order(version), order(previous)
    for next_part, last_part in zip(new, old):
        if next_part != last_part:
            if type(next_part) is type(last_part):
                return next_part > last_part
            return isinstance(next_part, str)
    return len(new) > len(old)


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


def wrap(text, width, first, rest):
    """The text as lines of at most width columns where its words allow it, the first line indented by first and the
    others by rest. A word matching MARKER stays on the line of the word before it."""
    words = []
    for word in text.split():
        if words and MARKER.match(word):
            words[-1] += f' {word}'
        else:
            words.append(word)
    lines = []
    for word in words:
        if lines and len(f'{lines[-1]} {word}') <= width:
            lines[-1] += f' {word}'
        else:
            lines.append((rest if lines else first) + word)
    return lines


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


def released(version, date, summary):
    """Whether the entry has a date, its version is tagged, or a commit has its summary as the message."""
    return bool(date or read('rev-parse', '-q', '--verify', f'refs/tags/{tag_name(version)}')
                or summary in read('log', '--format=%s').split('\n'))
