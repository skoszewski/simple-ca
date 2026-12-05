#!/usr/bin/env python3
# Created by Claude Agent using changelog-release skill.
#
# (C) 2026 Sławomir Koszewski
#
# License: MIT (https://opensource.org/license/mit)
"""Write the entries of CHANGELOG.md and release the newest one: commit and tag it locally and, with --push,
publish it."""

import argparse
import pathlib
import re
import shlex
import subprocess
import sys
import tempfile

#: The branch a release is made from, and the one a published release moves to it.
BRANCH = "dev"
PUBLISHED = "main"

#: The git remote --push publishes on.
REMOTE = "origin"

#: A version: "x.y.z", with an optional "-" and pre-release such as "rc.1" or "2".
NUMBER = r"(?:0|[1-9][0-9]*)"
IDENTIFIER = r"(?:0|[1-9][0-9]*|[0-9]*[a-zA-Z-][0-9a-zA-Z-]*)"
VERSION = rf"{NUMBER}(?:\.{NUMBER}){{2}}(?:-{IDENTIFIER}(?:\.{IDENTIFIER})*)?"

#: A version x.y.z-N, N a number, which is released without a tag.
UNTAGGED = re.compile(r"[0-9]+(?:\.[0-9]+){2}-[0-9]+")

#: A heading: its version.
HEADING = re.compile(rf"## ({VERSION})")

#: A word that Markdown reads as a list, a heading or a quote at the start of a line.
MARKER = re.compile(r"[-*+#>]|[0-9]+\.\Z")

USAGE = """Usage: release.py [-n] [--no-tag] [--push]
       release.py [-n] --add-entry VERSION --summary TEXT --item TEXT [--item TEXT ...]
       release.py [-n] --modify-entry [--version VERSION] --summary TEXT --item TEXT [--item TEXT ...]

Works on the Git repository of the current directory.

  -h, --help         print this help
  -n, --dry-run      print the changes and the git commands instead of making them
  --no-tag           make an internal release without a tag: with --push, push dev alone
  --push             also publish the release on the git remote origin
  --add-entry        add an entry for VERSION above the newest entry, which has to be released
  --modify-entry     replace the newest entry, which must not be released
  --version VERSION  with --modify-entry, the new version of the entry
  --summary TEXT     the summary of the entry, the commit message of its release
  --item TEXT        one change of the entry; repeat the option for further changes

An entry of CHANGELOG.md is a "## x.y.z" heading, a blank line, a summary paragraph, another blank
line and "- " items. The version is x.y.z for a release of the code, x.y.z-N for a later release of
the same code with changes that are not code changes, and x.y.z-PRE, such as x.y.z-rc.1, for a
pre-release. An entry is released when vVERSION is tagged, or a commit of dev has its summary as the
message. A TEXT starting with "-" is given as --item=TEXT.

A release works on the newest entry, on the branch dev. Without --push, everything is committed with
the summary, its lines joined with single spaces, as the message, and the lightweight tag vVERSION of
a local release is made. With --push, the entry is committed when it is not yet, and the annotated tag
vVERSION of a public release is made, in place of a lightweight one, whose message is the entry and
the entries since the last annotated tag; main is moved to dev, and dev, main and the tag are pushed
to origin in one atomic push. An entry x.y.z-N is not tagged: dev and main are pushed. With --no-tag,
the entry is an internal release without a tag: --push pushes dev alone."""


class Parser(argparse.ArgumentParser):
    """A parser whose errors are followed by the usage of the script."""

    def error(self, message):
        print(f"release: {message}\n\n{USAGE}", file=sys.stderr)
        sys.exit(2)


class Repository:
    """The Git repository of the current directory and its CHANGELOG.md."""

    def __init__(self, dry_run):
        self.dry_run = dry_run
        self.root = pathlib.Path.cwd()
        top = self.read("rev-parse", "--show-toplevel")
        if not top:
            fail("not in a Git repository")
        self.root = pathlib.Path(top)
        self.changelog = self.root / "CHANGELOG.md"
        try:
            with open(self.changelog, encoding="utf-8", newline="") as file:
                self.lines = file.read().split("\n")
        except (OSError, UnicodeDecodeError):
            fail(f"cannot read {self.changelog}")
        # The indexes of the "## " headings, newest first.
        self.headings = [index for index, line in enumerate(self.lines) if line.startswith("## ")]

    def read(self, *args, required=False):
        """The stripped output of git, run also on a dry run; when git fails, the empty string, or with
        required a stop with git's message."""
        try:
            result = subprocess.run(["git", *args], cwd=self.root, capture_output=True, encoding="utf-8",
                                    errors="replace")
        except OSError:
            fail("cannot run git")
        if result.returncode != 0 and required:
            fail(f"git {' '.join(args)}: {result.stderr.strip()}")
        return result.stdout.strip() if result.returncode == 0 else ""

    def git(self, *args):
        """Run git in the repository, or print the command on a dry run; stop with git's exit status when
        it fails."""
        command = ["git", *args]
        if self.dry_run:
            print(shlex.join(command))
            return
        try:
            status = subprocess.run(command, cwd=self.root).returncode
        except OSError:
            fail("cannot run git")
        if status != 0:
            sys.exit(status if status > 0 else 1)

    def entry(self, index):
        """The version and summary of the entry number index, 0 the newest, the summary None when missing;
        None when there is no such entry."""
        if index >= len(self.headings):
            return None
        start = self.headings[index]
        heading = self.lines[start].removesuffix("\r")
        match = HEADING.fullmatch(heading)
        if not match:
            fail(f'{self.changelog}: "{heading}" is not a heading such as "## 0.8.0" or "## 0.8.0-2"')

        # The summary is the paragraph between blank lines right after the heading, and not a list or a heading.
        end = next((number for number in range(start + 2, len(self.lines)) if not self.lines[number].strip()), None)
        paragraph = [] if end is None else self.lines[start + 2:end]
        if (not paragraph or self.lines[start + 1].strip() or paragraph[0].startswith("-")
                or any(line.startswith("#") for line in paragraph)):
            return match[1], None
        return match[1], " ".join(line.strip() for line in paragraph)

    def released(self, version, summary):
        """Whether the version is tagged, or a commit of the branch has the summary as the message."""
        return bool(self.read("rev-parse", "-q", "--verify", f"refs/tags/v{version}")
                    or summary in self.read("log", "--format=%s", BRANCH).split("\n"))


def fail(message):
    """Print the message on standard error and stop with the exit status 1."""
    sys.exit(f"release: {message}")


def order(version):
    """The parts a version compares by: its numbers, then a pre-release is below x.y.z, which counts as
    x.y.z-1, below x.y.z-n."""
    core, _, suffix = version.partition("-")
    release = suffix == "" or suffix.isdigit()
    parts = [int(suffix or 1)] if release else [int(part) if part.isdigit() else part for part in suffix.split(".")]
    return [*map(int, core.split(".")), int(release), *parts]


def higher(version, previous):
    """Whether version is higher than previous: the first differing part decides, and a missing part and
    then a number rank below a word."""
    new, old = order(version), order(previous)
    for next_part, last_part in zip(new, old):
        if next_part != last_part:
            if type(next_part) is type(last_part):
                return next_part > last_part
            return isinstance(next_part, str)
    return len(new) > len(old)


def wrap(text, first, rest):
    """The text as lines of at most 100 columns where its words allow it; a word matching MARKER stays on
    the line of the word before it."""
    words = []
    for word in text.split(" "):
        if words and MARKER.match(word):
            words[-1] += f" {word}"
        else:
            words.append(word)
    lines = []
    for word in words:
        if lines and len(lines[-1]) + 1 + len(word) <= 100:
            lines[-1] += f" {word}"
        else:
            lines.append((rest if lines else first) + word)
    return lines


def write_entry(repository, args):
    """Add the entry of --add-entry above the newest one, or replace the newest one with --modify-entry."""
    summary = " ".join(args.summary.split())
    items = [" ".join(item.split()) for item in args.item]
    if not summary or summary.startswith(("-", "#")):
        fail('the summary is empty or starts with "-" or "#"')
    if not all(items):
        fail("an item is empty")

    adding = args.add_entry is not None
    newest = repository.entry(0)
    if adding:
        version, previous = args.add_entry, newest
        if newest and not repository.released(*newest):
            fail(f"{newest[0]} is not released; change it with --modify-entry")
    else:
        if not newest:
            fail("there is no entry; add one with --add-entry")
        if repository.released(*newest):
            fail(f"{newest[0]} is released; add a new entry with --add-entry")
        version = newest[0] if args.version is None else args.version
        previous = None if version == newest[0] else repository.entry(1)
    if not re.fullmatch(VERSION, version):
        fail(f'"{version}" is not a version such as 0.8.0 or 0.8.0-2')
    if previous and not higher(version, previous[0]):
        fail(f"version {version} is not higher than {previous[0]}")
    if repository.read("rev-parse", "-q", "--verify", f"refs/tags/v{version}"):
        fail(f"tag v{version} exists; choose another version")

    block = [f"## {version}", "", *wrap(summary, "", ""), "",
             *[line for item in items for line in wrap(item, "- ", "  ")]]
    # The new lines end as the lines of the file do.
    lines, headings = repository.lines, repository.headings
    ending = "\r" if any(line.endswith("\r") for line in lines) else ""
    ended = [line + ending for line in block]
    if not headings:
        head = "\n".join(lines).rstrip()
        before = [line.removesuffix("\r") + ending for line in head.split("\n")] + [ending] if head else []
        result = [*before, *ended, ""]
    elif adding:
        result = [*lines[:headings[0]], *ended, ending, *lines[headings[0]:]]
    else:
        rest = [ending, *lines[headings[1]:]] if len(headings) > 1 else [""]
        result = [*lines[:headings[0]], *ended, *rest]
    if repository.dry_run:
        print("\n".join(["# CHANGELOG.md:", *block]))
        return
    try:
        with open(repository.changelog, "w", encoding="utf-8", newline="") as file:
            file.write("\n".join(result))
    except OSError:
        fail(f"cannot write {repository.changelog}")


def tag_notes(repository, tags):
    """The notes of a release, the message of its tag: the body of the newest entry followed by the entries
    released since the last public one, each under its own heading. tags are the names of the annotated tags,
    those of the public releases."""
    lines, headings = repository.lines, repository.headings
    ends = [*headings[1:], None]
    entries = [(lines[start][3:].split()[0], "\n".join(lines[start + 1:end]).strip())
               for start, end in zip(headings, ends)]
    last = next((index for index, (version, _) in enumerate(entries) if index > 0 and f"v{version}" in tags), None)
    older = [f"## {version}\n\n{body}" for version, body in entries[1:last]]
    return "\n\n".join([entries[0][1], *older]) + "\n"


def release(repository, args):
    """Check the newest entry and commit it, with a lightweight tag, or with --push an annotated tag that is
    pushed."""
    newest = repository.entry(0)
    if not newest:
        fail(f'{repository.changelog} has no "## x.y.z" entry')
    version, summary = newest
    tag = f"v{version}"
    if not summary:
        fail(f"put a summary paragraph between blank lines right after the newest heading of {repository.changelog}")

    if repository.read("branch", "--show-current") != BRANCH:
        fail(f"a release is made from {BRANCH}")

    # The local tags and their object types: "tag" for the annotated tag of a public release, "commit" for
    # the lightweight tag of a local one.
    refs = repository.read("for-each-ref", "refs/tags", "--format=%(objecttype) %(refname:short)").split("\n")
    tags = {name: kind for kind, name in (ref.split(" ", 1) for ref in refs if ref)}

    # The entry is published once the remote has its tag.
    if args.push:
        refs = repository.read("ls-remote", "--tags", REMOTE, required=True).split("\n")
        if any(ref.endswith(f"refs/tags/{tag}") for ref in refs):
            fail(f"{tag} is published on {REMOTE}; add a new CHANGELOG.md entry first")

    # The release commit of an entry is a commit of the branch whose message is the entry's joined summary.
    committed = summary in repository.read("log", "--format=%s", BRANCH).split("\n")
    dirty = repository.read("status", "--porcelain") != ""
    if committed and dirty:
        fail(f"{version} is released; add a new CHANGELOG.md entry for the changes")
    if committed and not args.push:
        fail(f"{version} is released; add a new CHANGELOG.md entry, or publish it with --push")
    if not committed and not dirty:
        fail(f"nothing to commit for {version}")

    if not committed:
        repository.git("add", "-A")
        repository.git("commit", "-m", summary)

    tagging = not args.no_tag and not UNTAGGED.fullmatch(version)
    if not args.push:
        if tagging and tag not in tags:
            repository.git("tag", tag)
        return
    if args.no_tag:
        repository.git("push", REMOTE, BRANCH)
        return
    if not tagging:
        repository.git("fetch", ".", f"{BRANCH}:{PUBLISHED}")
        repository.git("push", "--atomic", REMOTE, BRANCH, PUBLISHED)
        return

    # The annotated tag replaces the lightweight tag of a local release; one left by a --push that failed is
    # pushed as it is.
    if tags.get(tag) != "tag":
        with tempfile.TemporaryDirectory(prefix="release-") as directory:
            notes = pathlib.Path(directory) / "notes.md"
            public = {name for name, kind in tags.items() if kind == "tag"}
            notes.write_text(tag_notes(repository, public), encoding="utf-8")
            # --cleanup=whitespace keeps the Markdown headings of the notes.
            repository.git("tag", "-a", "-f", tag, "--cleanup=whitespace", "-F", str(notes))
    repository.git("fetch", ".", f"{BRANCH}:{PUBLISHED}")
    repository.git("push", "--atomic", REMOTE, BRANCH, PUBLISHED, tag)


def main():
    """Write an entry, or release the newest one, as the options ask."""
    parser = Parser(add_help=False, allow_abbrev=False)
    parser.add_argument("-h", "--help", action="store_true")
    parser.add_argument("-n", "--dry-run", action="store_true")
    parser.add_argument("--push", action="store_true")
    parser.add_argument("--no-tag", action="store_true")
    parser.add_argument("--add-entry", metavar="VERSION")
    parser.add_argument("--modify-entry", action="store_true")
    parser.add_argument("--version")
    parser.add_argument("--summary")
    parser.add_argument("--item", action="append")
    for option, value in zip(sys.argv[1:], sys.argv[2:]):
        if option in ("--add-entry", "--version", "--summary", "--item") and len(value) > 1 and value.startswith("-"):
            parser.error(f'give a value starting with "-" as {option}=VALUE')
    args = parser.parse_args()
    if args.help:
        print(USAGE)
        return

    adding = args.add_entry is not None
    writing = adding or args.modify_entry
    if adding and args.modify_entry:
        parser.error("--add-entry and --modify-entry exclude each other")
    if writing and (args.push or args.no_tag):
        parser.error("--push and --no-tag do not go with an entry")
    if not writing and (args.summary is not None or args.item or args.version is not None):
        parser.error("--summary, --item and --version need --add-entry or --modify-entry")
    if adding and args.version is not None:
        parser.error("--version goes with --modify-entry")
    if writing and (args.summary is None or not args.item):
        parser.error("an entry needs --summary and at least one --item")

    repository = Repository(args.dry_run)
    if writing:
        write_entry(repository, args)
    else:
        release(repository, args)


if __name__ == "__main__":
    main()
