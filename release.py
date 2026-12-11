#!/usr/bin/env python3
# Created by Claude Agent using release skill.
#
# (C) 2026 Sławomir Koszewski
#
# License: MIT (https://opensource.org/license/mit)
"""Release the newest entry of CHANGELOG.md from dev: commit and tag it locally and, with --push, publish it."""

import pathlib
import re
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True

from lib import release
from lib.release import CHANGELOG, entry, fail, git, read, read_lines, tag_name

#: The branch a release is made from, and the one a published release moves to it.
BRANCH = "dev"
PUBLISHED = "main"

#: The git remote --push publishes on.
REMOTE = "origin"

#: The manifest of the Claude Code plugin, and the version field of it that a release sets.
PLUGIN = "claude/.claude-plugin/plugin.json"
PLUGIN_VERSION = re.compile(r'("version"\s*:\s*")[^"]*(")')

#: A version x.y.z-N, N a number, which is released without a tag.
UNTAGGED = re.compile(r"[0-9]+(?:\.[0-9]+){2}-[0-9]+")

release.USAGE = f"""Usage: {release.PROGRAM} [-n] [--no-tag] [--push]

Works on the Git repository of the current directory.

  -h, --help         print this help
  -n, --dry-run      print the changes and the git commands instead of making them
  --no-tag           make an internal release without a tag: with --push, push dev alone
  --push             also publish the release on the git remote origin

The entries of CHANGELOG.md are written by changelog.py. An entry is a "## x.y.z" heading, a blank
line, a summary paragraph, another blank line and "- " items. The version is x.y.z for a release of
the code, x.y.z-N for a later release of the same code with changes that are not code changes, and
x.y.z-PRE, such as x.y.z-rc.1, for a pre-release. An entry is released when vVERSION is tagged, or a
commit of dev has its summary as the message. A release writes no date into the heading.

A release that commits the entry also sets the version of the Claude Code plugin in
claude/.claude-plugin/plugin.json to the version of the entry.

A release works on the newest entry, on the branch dev. Without --push, everything is committed with
the summary, its lines joined with single spaces, as the message, and the lightweight tag vVERSION of
a local release is made. With --push, the entry is committed when it is not yet, and the annotated tag
vVERSION of a public release is made, in place of a lightweight one, whose message is the entry and
the entries since the last annotated tag; main is moved to dev, and dev, main and the tag are pushed
to origin in one atomic push. An entry x.y.z-N is not tagged: dev and main are pushed. With --no-tag,
the entry is an internal release without a tag: --push pushes dev alone."""


def tag_notes(lines, tags):
    """The notes of a release, the message of its tag: the body of the newest entry of the CHANGELOG.md lines
    followed by the entries released since the last public one, each under its own heading. tags are the names
    of the annotated tags, those of the public releases."""
    headings = [index for index, line in enumerate(lines) if line.startswith("## ")]
    ends = [*headings[1:], None]
    entries = [(lines[start][3:].split()[0], "\n".join(lines[start + 1:end]).strip())
               for start, end in zip(headings, ends)]
    last = next((index for index, (version, _) in enumerate(entries)
                 if index > 0 and tag_name(version) in tags), None)
    older = [f"## {version}\n\n{body}" for version, body in entries[1:last]]
    return "\n\n".join([entries[0][1], *older]) + "\n"


def main():
    """Check the newest entry, then commit, tag and push it as the options ask."""
    args = release.arguments([])

    top = read("rev-parse", "--show-toplevel")
    if not top:
        fail("not in a Git repository")
    root = release.ROOT = pathlib.Path(top)

    lines = read_lines(CHANGELOG)
    newest = entry(lines, 0)
    if newest is None:
        fail(f'{root / CHANGELOG} has no "## x.y.z" entry')
    version, _, summary = newest
    tag = tag_name(version)
    if summary is None:
        fail(f"put a summary paragraph between blank lines right after the newest heading of {root / CHANGELOG}")

    if read("branch", "--show-current") != BRANCH:
        fail(f"a release is made from {BRANCH}")

    # The local tags and their object types: "tag" for the annotated tag of a public release, "commit" for
    # the lightweight tag of a local one.
    refs = read("for-each-ref", "refs/tags", "--format=%(objecttype) %(refname:short)").split("\n")
    tags = {name: kind for kind, name in (ref.split(" ", 1) for ref in refs if ref)}

    # The entry is published once the remote has its tag; ls-remote --exit-code exits with 2 when it has not.
    if args.push:
        try:
            remote = subprocess.run(["git", "ls-remote", "--exit-code", "--tags", REMOTE, f"refs/tags/{tag}"],
                                    check=False, cwd=root, capture_output=True, encoding="utf-8", errors="replace")
        except OSError:
            fail("cannot run git")
        if remote.returncode == 0:
            fail(f"{tag} is published on {REMOTE}; add a new CHANGELOG.md entry first")
        if remote.returncode != 2:
            fail(f"git ls-remote {REMOTE}: {remote.stderr.strip()}")

    # The release commit of an entry is a commit of the branch whose message is the entry's joined summary.
    committed = summary in read("log", "--format=%s", BRANCH).split("\n")
    dirty = read("status", "--porcelain") != ""
    if committed and dirty:
        fail(f"{version} is released; add a new CHANGELOG.md entry for the changes")
    if committed and not args.push:
        fail(f"{version} is released; add a new CHANGELOG.md entry, or publish it with --push")
    if not committed and not dirty:
        fail(f"nothing to commit for {version}")

    if not committed:
        manifest = root / PLUGIN
        try:
            text = manifest.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            fail(f"cannot read {manifest}")
        text, count = PLUGIN_VERSION.subn(lambda match: f"{match[1]}{version}{match[2]}", text, count=1)
        if not count:
            fail(f"{manifest} has no version field")
        if release.DRY_RUN:
            print(f"# {PLUGIN}: version {version}")
        else:
            try:
                with open(manifest, "w", encoding="utf-8", newline="") as file:
                    file.write(text)
            except OSError:
                fail(f"cannot write {manifest}")
        git("add", "-A")
        git("commit", "-m", summary)

    tagging = not args.no_tag and not UNTAGGED.fullmatch(version)
    if not args.push:
        if tagging and tag not in tags:
            git("tag", tag)
        return 0
    if args.no_tag:
        git("push", REMOTE, BRANCH)
        return 0
    if not tagging:
        git("fetch", ".", f"{BRANCH}:{PUBLISHED}")
        git("push", "--atomic", REMOTE, BRANCH, PUBLISHED)
        return 0

    # The annotated tag replaces the lightweight tag of a local release; one left by a --push that failed is
    # pushed as it is.
    if tags.get(tag) != "tag":
        with tempfile.TemporaryDirectory(prefix="release-") as directory:
            notes = pathlib.Path(directory) / "notes.md"
            public = {name for name, kind in tags.items() if kind == "tag"}
            notes.write_text(tag_notes(lines, public), encoding="utf-8")
            # --cleanup=whitespace keeps the Markdown headings of the notes.
            git("tag", "-a", "-f", tag, "--cleanup=whitespace", "-F", str(notes))
    git("fetch", ".", f"{BRANCH}:{PUBLISHED}")
    git("push", "--atomic", REMOTE, BRANCH, PUBLISHED, tag)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except release.Failure as error:
        fail(str(error))
