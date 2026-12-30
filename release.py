#!/usr/bin/env python3
# (C) 2026 Sławomir Koszewski
#
# License: MIT (https://opensource.org/license/mit)
"""Release the newest entry of CHANGELOG.md from dev: commit and tag it locally and, with --push, publish it.

The entries of CHANGELOG.md are written by changelog.py. An entry is a "## x.y.z" heading, a blank
line, a summary paragraph, another blank line and "- " items. The version is x.y.z for a release of
the code, x.y.z-N for a later release of the same code with changes that are not code changes, and
x.y.z-PRE, such as x.y.z-rc.1, for a pre-release. An entry is released when vVERSION is tagged, or a
commit of dev has its summary as the message. A release writes no date into the heading.

A release that commits the entry also sets the version in claude/.claude-plugin/plugin.json to the
version of the entry.

A release works on the newest entry, on the branch dev. Without --push, everything is committed with
the summary, its lines joined with single spaces, as the message, and the lightweight tag vVERSION of
a local release is made. With --push, the entry is committed when it is not yet, and the annotated tag
vVERSION of a public release is made, in place of a lightweight one, whose message is the entry and
the entries since the last annotated tag; main is moved to dev, and dev, main and the tag are pushed
to origin in one atomic push. With --no-tag, the entry is an internal release without a tag: --push
pushes dev alone.
"""

import argparse
import os
import pathlib
import re
import shlex
import subprocess
import sys

CHANGELOG = pathlib.Path("CHANGELOG.md")
PLUGIN = pathlib.Path("claude/.claude-plugin/plugin.json")

#: A heading: its version, "x.y.z", "x.y.z-n" with n from 2, or "x.y.z-PRE" such as "x.y.z-rc.1", and a date.
HEADING = re.compile(
    r"## ((?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}"
    r"(?:-(?:[2-9]|[1-9][0-9]+|[0-9]*[a-zA-Z-][0-9a-zA-Z-]*(?:\.(?:0|[1-9][0-9]*|[0-9]*[a-zA-Z-][0-9a-zA-Z-]*))*))?)"
    r"(?: - [0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2} [+-][0-9]{4})?")

parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter,
                                 allow_abbrev=False)
parser.add_argument("-n", "--dry-run", action="store_true",
                    help="print the changes and the git commands instead of making them")
parser.add_argument("--no-tag", action="store_true",
                    help="make an internal release without a tag: with --push, push dev alone")
parser.add_argument("--push", action="store_true", help="also publish the release on the git remote origin")


def fail(message):
    """Print the message on standard error and stop with the exit status 1."""
    sys.exit(f"release: {message}")


def read(*args):
    """The stripped output of a git command that changes nothing; the empty string when it fails."""
    result = subprocess.run(["git", *args], capture_output=True, encoding="utf-8", errors="replace")
    return result.stdout.strip() if result.returncode == 0 else ""


def newest_entry(lines):
    """The version and the summary, its lines joined with single spaces, of the newest entry of CHANGELOG.md."""
    start = next((number for number, line in enumerate(lines) if line.startswith("## ")), None)
    if start is None:
        fail(f'{CHANGELOG} has no "## x.y.z" entry')
    heading = HEADING.fullmatch(lines[start])
    if not heading:
        fail(f'{CHANGELOG}: "{lines[start]}" is not a heading such as "## 0.8.0" or "## 0.8.0-rc.1"')

    # The summary is the paragraph between blank lines right after the heading, and not a list or a heading.
    end = next((number for number in range(start + 2, len(lines)) if not lines[number].strip()), start)
    summary = lines[start + 2:end]
    if (not summary or lines[start + 1].strip() or summary[0].startswith("-")
            or any(line.startswith("#") for line in summary)):
        fail(f"put a summary paragraph between blank lines right after the newest heading of {CHANGELOG}")
    return heading[1], " ".join(line.strip() for line in summary)


def tag_notes(lines, public):
    """The message of the tag of a public release: the body of the newest entry, followed by the entries since
    the last public release, each under its heading. public are the names of the annotated tags."""
    headings = [number for number, line in enumerate(lines) if line.startswith("## ")]
    notes = []
    for start, end in zip(headings, [*headings[1:], None]):
        version = lines[start][3:].split()[0]
        body = "\n".join(lines[start + 1:end]).strip()
        if not notes:
            notes.append(body)
        elif f"v{version}" in public:
            break
        else:
            notes.append(f"## {version}\n\n{body}")
    return "\n\n".join(notes) + "\n"


def main():
    """Check the newest entry, then commit, tag and push it as the options ask."""
    args = parser.parse_args()

    def git(*command, **options):
        """Run a git command, or print it on a dry run; stop with its exit status when it fails."""
        if args.dry_run:
            print(shlex.join(["git", *command]))
            return
        status = subprocess.run(["git", *command], **options).returncode
        if status != 0:
            sys.exit(status if status > 0 else 1)

    top = read("rev-parse", "--show-toplevel")
    if not top:
        fail("not in a Git repository")
    os.chdir(top)

    lines = CHANGELOG.read_text(encoding="utf-8").split("\n")
    version, summary = newest_entry(lines)
    tag = f"v{version}"

    if read("branch", "--show-current") != "dev":
        fail("a release is made from dev")

    # The entry is published once origin has its tag; ls-remote --exit-code exits with 2 when it has not.
    if args.push:
        remote = subprocess.run(["git", "ls-remote", "--exit-code", "--tags", "origin", f"refs/tags/{tag}"],
                                capture_output=True, encoding="utf-8", errors="replace")
        if remote.returncode == 0:
            fail(f"{tag} is published on origin; add a new CHANGELOG.md entry first")
        if remote.returncode != 2:
            fail(f"git ls-remote origin: {remote.stderr.strip()}")

    # The release commit of an entry is a commit of dev whose message is the summary of the entry.
    committed = summary in read("log", "--format=%s", "dev").split("\n")
    dirty = read("status", "--porcelain") != ""
    if committed and dirty:
        fail(f"{version} is released; add a new CHANGELOG.md entry for the changes")
    if committed and not args.push:
        fail(f"{version} is released; add a new CHANGELOG.md entry, or publish it with --push")
    if not committed and not dirty:
        fail(f"nothing to commit for {version}")

    if not committed:
        if args.dry_run:
            print(f"# {PLUGIN}: version {version}")
        else:
            manifest = PLUGIN.read_text(encoding="utf-8")
            manifest = re.sub(r'"version": "[^"]*"', f'"version": "{version}"', manifest)
            PLUGIN.write_text(manifest, encoding="utf-8")
        git("add", "-A")
        git("commit", "-m", summary)

    # A local release has a lightweight tag, a commit object, and a public one an annotated tag, a tag object.
    kind = read("for-each-ref", f"refs/tags/{tag}", "--format=%(objecttype)")
    if not args.push:
        if not args.no_tag and not kind:
            git("tag", tag)
        return
    if args.no_tag:
        git("push", "origin", "dev")
        return

    # An annotated tag left by a --push that failed is pushed as it is.
    if kind != "tag":
        public = read("for-each-ref", "refs/tags", "--format=%(if:equals=tag)%(objecttype)%(then)%(refname:short)%(end)")
        # --cleanup=whitespace keeps the Markdown headings of the notes.
        git("tag", "-a", "-f", tag, "--cleanup=whitespace", "-F", "-",
            input=tag_notes(lines, public.split("\n")), encoding="utf-8")
    git("fetch", ".", "dev:main")
    git("push", "--atomic", "origin", "dev", "main", tag)


if __name__ == "__main__":
    try:
        main()
    except (OSError, UnicodeDecodeError) as error:
        fail(error)
