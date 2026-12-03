#!/usr/bin/env node
// Created by Claude Agent using changelog-release skill.
//
// (C) 2026 Sławomir Koszewski
//
// License: MIT (https://opensource.org/license/mit)

// Writes the entries of CHANGELOG.md and releases the newest one: commits it and, with --push, publishes it.

import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { parseArgs } from 'node:util';

// The branch a release is made from, and the one a published release moves to it.
const BRANCH = 'dev';
const PUBLISHED = 'main';

// The git remote --push publishes on.
const REMOTE = 'origin';

// A version: "x.y.z", with an optional "-" and pre-release such as "rc.1" or "2".
const NUMBER = '(?:0|[1-9][0-9]*)';
const IDENTIFIER = '(?:0|[1-9][0-9]*|[0-9]*[a-zA-Z-][0-9a-zA-Z-]*)';
const VERSION = `${NUMBER}(?:\\.${NUMBER}){2}(?:-${IDENTIFIER}(?:\\.${IDENTIFIER})*)?`;

// A version x.y.z-N, N a number, which is released without a tag.
const UNTAGGED = /^[0-9]+(?:\.[0-9]+){2}-[0-9]+$/;

// A heading: its version, and its date once the entry is released.
const HEADING = new RegExp(`^## (${VERSION})( - [0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2} [+-][0-9]{4})?$`);

// A word that Markdown reads as a list, a heading or a quote at the start of a line.
const MARKER = /^(?:[-*+#>]|[0-9]+\.$)/;

const usage = `Usage: release.mjs [-n] [--no-tag] [--push]
       release.mjs [-n] --add-entry VERSION --summary TEXT --item TEXT [--item TEXT ...]
       release.mjs [-n] --modify-entry [--version VERSION] --summary TEXT --item TEXT [--item TEXT ...]

Works on the Git repository of the current directory.

  -h, --help         print this help
  -n, --dry-run      print the changes and the git commands instead of making them
  --no-tag           make an internal release: with --push, push dev alone, without a tag
  --push             also publish the release on the git remote origin
  --add-entry        add an entry for VERSION above the newest entry, which has to be released
  --modify-entry     replace the newest entry, which must not be released
  --version VERSION  with --modify-entry, the new version of the entry
  --summary TEXT     the summary of the entry, the commit message of its release
  --item TEXT        one change of the entry; repeat the option for further changes

An entry of CHANGELOG.md is a "## x.y.z" heading, a blank line, a summary paragraph, another blank
line and "- " items. The version is x.y.z for a release of the code, x.y.z-N for a later release of
the same code with changes that are not code changes, and x.y.z-PRE, such as x.y.z-rc.1, for a
pre-release. An entry is released when its heading has a date, vVERSION is tagged, or a commit of dev
has its summary as the message. A TEXT starting with "-" is given as --item=TEXT.

A release works on the newest entry, on the branch dev. Without --push, the local time is added to a
heading without a date, as in "## 0.5.1 - 2026-11-24 10:00:00 +0100", and everything is committed
with the summary, its lines joined with single spaces, as the message. With --push, the entry is
committed when it is not yet, and the annotated tag vVERSION is made, whose message is the entry and
the entries since the last tag; main is moved to dev, and dev, main and the tag are pushed to origin
in one atomic push. An entry x.y.z-N is not tagged: dev and main are pushed. With --no-tag, the entry
is an internal release: --push pushes dev alone.`;

function usageError(message) {
  console.error(`release: ${message}\n\n${usage}`);
  process.exit(2);
}

function fail(message) {
  console.error(`release: ${message}`);
  process.exit(1);
}

let values;
try {
  ({ values } = parseArgs({
    options: {
      help: { type: 'boolean', short: 'h', default: false },
      'dry-run': { type: 'boolean', short: 'n', default: false },
      push: { type: 'boolean', default: false },
      'no-tag': { type: 'boolean', default: false },
      'add-entry': { type: 'string' },
      'modify-entry': { type: 'boolean', default: false },
      version: { type: 'string' },
      summary: { type: 'string' },
      item: { type: 'string', multiple: true },
    },
  }));
} catch (error) {
  usageError(error.message);
}

if (values.help) {
  console.log(usage);
  process.exit(0);
}

const adding = values['add-entry'] !== undefined;
const writing = adding || values['modify-entry'];
if (adding && values['modify-entry']) usageError('--add-entry and --modify-entry exclude each other');
if (writing && (values.push || values['no-tag'])) usageError('--push and --no-tag do not go with an entry');
if (!writing && (values.summary !== undefined || values.item || values.version !== undefined)) {
  usageError('--summary, --item and --version need --add-entry or --modify-entry');
}
if (adding && values.version !== undefined) usageError('--version goes with --modify-entry');
if (writing && (values.summary === undefined || !values.item)) usageError('an entry needs --summary and at least one --item');

// The stripped output of git, run also on a dry run; when git fails, the empty string, or with required a stop
// with git's message.
function read(args, { required = false } = {}) {
  const result = spawnSync('git', args, { cwd: root, encoding: 'utf8' });
  if (result.error) fail('cannot run git');
  if (result.status !== 0 && required) fail(`git ${args.join(' ')}: ${result.stderr.trim()}`);
  return result.status === 0 ? result.stdout.trim() : '';
}

// Runs git in the repository, or prints the command on a dry run; stops with git's exit status when it fails.
function git(...args) {
  if (values['dry-run']) {
    console.log(['git', ...args].map((arg) => (/^[\w@%+=:,./-]+$/.test(arg) ? arg : `'${arg.replaceAll("'", "'\\''")}'`)).join(' '));
    return;
  }
  const { error, status } = spawnSync('git', args, { cwd: root, stdio: 'inherit' });
  if (error) fail('cannot run git');
  if (status !== 0) process.exit(status ?? 1);
}

let root = process.cwd();
root = read(['rev-parse', '--show-toplevel']);
if (!root) fail('not in a Git repository');
const changelog = join(root, 'CHANGELOG.md');

let lines;
try {
  lines = readFileSync(changelog, 'utf8').split('\n');
} catch {
  fail(`cannot read ${changelog}`);
}

// The indexes of the "## " headings, newest first.
const headings = lines.flatMap((line, index) => (line.startsWith('## ') ? [index] : []));

// Writes the lines of CHANGELOG.md, or prints the preview of the change on a dry run.
function save(preview, result) {
  if (values['dry-run']) {
    console.log(`# CHANGELOG.md:${preview}`);
    return;
  }
  try {
    writeFileSync(changelog, result.join('\n'));
  } catch {
    fail(`cannot write ${changelog}`);
  }
}

// The entry number index, 0 the newest: its version, date and summary, the date and the summary undefined when
// missing; undefined when there is no such entry.
function entry(index) {
  const start = headings[index];
  if (start === undefined) return undefined;
  const heading = lines[start].replace(/\r$/, '');
  const match = HEADING.exec(heading);
  if (!match) fail(`${changelog}: "${heading}" is not a heading such as "## 0.8.0" or "## 0.8.0-2 - 2026-03-02 10:00:00 +0100"`);

  // The summary is the paragraph between blank lines right after the heading, and not a list or a heading.
  const end = lines.findIndex((line, number) => number >= start + 2 && line.trim() === '');
  const paragraph = end === -1 ? [] : lines.slice(start + 2, end);
  const valid = paragraph.length > 0 && lines[start + 1].trim() === '' && !paragraph[0].startsWith('-') &&
    !paragraph.some((line) => line.startsWith('#'));
  return { version: match[1], date: match[2], summary: valid ? paragraph.map((line) => line.trim()).join(' ') : undefined };
}

// Whether the entry has a date, its version is tagged, or a commit of the branch has its summary as the message.
function released({ version, date, summary }) {
  return Boolean(date || read(['rev-parse', '-q', '--verify', `refs/tags/v${version}`]) ||
    read(['log', '--format=%s', BRANCH]).split('\n').includes(summary));
}

if (writing) {
  const oneLine = (text) => text.split(/\s+/).filter(Boolean).join(' ');
  const summary = oneLine(values.summary);
  const items = values.item.map(oneLine);
  if (!summary || summary.startsWith('-') || summary.startsWith('#')) fail('the summary is empty or starts with "-" or "#"');
  if (!items.every(Boolean)) fail('an item is empty');

  const newest = entry(0);
  let version;
  let previous;
  if (adding) {
    version = values['add-entry'];
    previous = newest;
    if (newest && !released(newest)) fail(`${newest.version} is not released; change it with --modify-entry`);
  } else {
    if (!newest) fail('there is no entry; add one with --add-entry');
    if (released(newest)) fail(`${newest.version} is released; add a new entry with --add-entry`);
    version = values.version ?? newest.version;
    previous = version === newest.version ? undefined : entry(1);
  }
  if (!new RegExp(`^${VERSION}$`).test(version)) fail(`"${version}" is not a version such as 0.8.0 or 0.8.0-2`);

  // Versions compare by their numbers, then a pre-release is below x.y.z, which counts as x.y.z-1, below x.y.z-n.
  if (previous) {
    const [next, last] = [version, previous.version].map((value) => {
      const [core, ...rest] = value.split('-');
      const suffix = rest.join('-');
      const release = suffix === '' || /^[0-9]+$/.test(suffix);
      const parts = release ? [Number(suffix || 1)] : suffix.split('.').map((part) => (/^[0-9]+$/.test(part) ? Number(part) : part));
      return [...core.split('.').map(Number), release ? 1 : 0, ...parts];
    });
    // The first differing part decides: a missing part and then a number rank below a word.
    const at = Array.from({ length: Math.max(next.length, last.length) }, (_, i) => i).find((i) => next[i] !== last[i]);
    const higher = at !== undefined && next[at] !== undefined &&
      (last[at] === undefined || (typeof next[at] === typeof last[at] ? next[at] > last[at] : typeof next[at] === 'string'));
    if (!higher) fail(`version ${version} is not higher than ${previous.version}`);
  }
  if (read(['rev-parse', '-q', '--verify', `refs/tags/v${version}`])) fail(`tag v${version} exists; choose another version`);

  // The text as lines of at most 100 columns where its words allow it; a word matching MARKER stays on the line of
  // the word before it.
  const wrap = (text, first, rest) => {
    const words = [];
    for (const word of text.split(' ')) {
      if (words.length > 0 && MARKER.test(word)) words[words.length - 1] += ` ${word}`;
      else words.push(word);
    }
    const wrapped = [];
    for (const word of words) {
      if (wrapped.length > 0 && wrapped.at(-1).length + 1 + word.length <= 100) wrapped[wrapped.length - 1] += ` ${word}`;
      else wrapped.push((wrapped.length > 0 ? rest : first) + word);
    }
    return wrapped;
  };
  const block = [`## ${version}`, '', ...wrap(summary, '', ''), '', ...items.flatMap((item) => wrap(item, '- ', '  '))];

  // The new lines end as the lines of the file do.
  const ending = lines.some((line) => line.endsWith('\r')) ? '\r' : '';
  const ended = block.map((line) => line + ending);
  let result;
  if (headings.length === 0) {
    const head = lines.join('\n').trimEnd();
    result = [...(head ? [...head.split('\n').map((line) => line.replace(/\r$/, '') + ending), ending] : []), ...ended, ''];
  } else if (adding) {
    result = [...lines.slice(0, headings[0]), ...ended, ending, ...lines.slice(headings[0])];
  } else {
    const rest = headings.length > 1 ? [ending, ...lines.slice(headings[1])] : [''];
    result = [...lines.slice(0, headings[0]), ...ended, ...rest];
  }
  save(`\n${block.join('\n')}`, result);
  process.exit(0);
}

const newest = entry(0);
if (!newest) fail(`${changelog} has no "## x.y.z" entry`);
const { version, date, summary } = newest;
const tag = `v${version}`;
if (!summary) fail(`put a summary paragraph between blank lines right after the newest heading of ${changelog}`);

if (read(['branch', '--show-current']) !== BRANCH) fail(`a release is made from ${BRANCH}`);

// The entry is published once the remote has its tag.
const localTags = new Set(read(['tag', '--list']).split('\n'));
const remoteTags = new Set(read(['ls-remote', '--tags', REMOTE], { required: true })
  .split('\n').map((ref) => ref.split('refs/tags/')[1]?.replace(/\^\{\}$/, '')).filter(Boolean));
if (remoteTags.has(tag)) fail(`${tag} is published on ${REMOTE}; add a new CHANGELOG.md entry first`);

// The release commit of an entry is a commit of the branch whose message is the entry's joined summary.
const committed = read(['log', '--format=%s', BRANCH]).split('\n').includes(summary);
const dirty = read(['status', '--porcelain']) !== '';
if (committed && dirty) fail(`${version} is released; add a new CHANGELOG.md entry for the changes`);
if (committed && !values.push) fail(`${version} is released; add a new CHANGELOG.md entry, or publish it with --push`);
if (!committed && !dirty) fail(`nothing to commit for ${version}`);

if (!committed) {
  // Date the heading of an entry that has no date.
  if (date === undefined) {
    const now = new Date();
    const pad = (number) => String(number).padStart(2, '0');
    const offset = -now.getTimezoneOffset();
    const day = `${now.getFullYear()}-${pad(now.getMonth() + 1)}-${pad(now.getDate())}`;
    const time = `${pad(now.getHours())}:${pad(now.getMinutes())}:${pad(now.getSeconds())}`;
    const zone = `${offset < 0 ? '-' : '+'}${pad(Math.floor(Math.abs(offset) / 60))}${pad(Math.abs(offset) % 60)}`;
    const heading = lines[headings[0]].replace(/\r$/, '');
    const dated = `${heading} - ${day} ${time} ${zone}`;
    save(` ${dated}`, lines.with(headings[0], dated + lines[headings[0]].slice(heading.length)));
  }
  git('add', '-A');
  git('commit', '-m', summary);
}
if (!values.push) process.exit(0);
if (values['no-tag']) {
  git('push', REMOTE, BRANCH);
  process.exit(0);
}
if (UNTAGGED.test(version)) {
  git('fetch', '.', `${BRANCH}:${PUBLISHED}`);
  git('push', '--atomic', REMOTE, BRANCH, PUBLISHED);
  process.exit(0);
}

// The tag is made once; a tag left by a --push that failed is pushed as it is.
if (!localTags.has(tag)) {
  // The notes, the tag's message kept with its Markdown headings, are the body of the newest entry
  // followed by the entries released since the last tagged one, each under its own heading.
  const entries = headings.map((heading, i) => ({
    version: lines[heading].slice(3).trim().split(/\s+/)[0],
    body: lines.slice(heading + 1, headings[i + 1]).join('\n').trim(),
  }));
  const isTagged = (version) => localTags.has(`v${version}`) || remoteTags.has(`v${version}`);
  const last = entries.findIndex((entry, i) => i > 0 && isTagged(entry.version));
  const notes = [entries[0].body, ...entries.slice(1, last === -1 ? undefined : last).map((entry) => `## ${entry.version}\n\n${entry.body}`)]
    .join('\n\n') + '\n';
  const notesDir = mkdtempSync(join(tmpdir(), 'release-'));
  const notesFile = join(notesDir, 'notes.md');
  writeFileSync(notesFile, notes);
  try {
    git('tag', '-a', tag, '--cleanup=whitespace', '-F', notesFile);
  } finally {
    rmSync(notesDir, { recursive: true, force: true });
  }
}
git('fetch', '.', `${BRANCH}:${PUBLISHED}`);
git('push', '--atomic', REMOTE, BRANCH, PUBLISHED, tag);
