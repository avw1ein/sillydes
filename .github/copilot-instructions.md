# Instructions for AI assistants working on SillyDES

## GitHub Copilot and Claude Code read the same files

These instructions and the skills in `.github/skills/` serve both tools. GitHub Copilot reads this file and
the skills where they are. Claude Code reads this file through `CLAUDE.md` at the root, which imports it,
and the skills through `.claude/skills/<name>`, which are links to the folders in `.github/skills/`. Edit
only the files in `.github/`; `CLAUDE.md` holds nothing but the import, and the links need no change. A
new skill goes in `.github/skills/<name>/SKILL.md` with a link `.claude/skills/<name>` to its folder. The
paths in a skill are relative to its folder in `.github/skills/`.

Where the tools differ, the instructions name each:

| | GitHub Copilot | Claude Code |
|---|---|---|
| The runner monitor | the `task` tool with `agent_type: general-purpose`, `model: claude-haiku-4.5` and `mode: background` | the `Agent` tool with `subagent_type: general-purpose` and `model: haiku`; it runs in the background and its notification arrives when it ends |
| The trailer of a commit | `Co-authored-by: Copilot <223556219+Copilot@users.noreply.github.com>` | the `Co-Authored-By: Claude …` trailer that Claude Code gives for its model |

## The documents say what is known now

Every document says what is known now: README.md, SECURITY.md, STRUCTURE.md, TESTING.md, the three analysis
documents (ANALYSIS.md, ANALYSIS-5.2.0.md, ANALYSIS-COMMON.md), the two picture documents, every section of
CHANGELOG.md, the chapters of the book in doc/book, and the comments in the code. Do not refer to, correct or argue with what
an earlier text said.

- Do not write "earlier revisions said", "was given as", "is now", "no longer", "corrected", "superseded",
  "withdrawn", "reassessed", "contrary to" or "than stated", and do not add a section or a list that says
  how the conclusions changed.
- When a figure or a finding changes, replace it in place in every document that names it, the sections of
  released versions in CHANGELOG.md included. The text must read as if it had always said so. Search all
  documents for the old figure before you finish.
- The changelog says what a release contains and what it changes in the program and its files. It does not
  say what a document claimed before.
- Where a measurement comes from (which release, which tool) is a fact, not history. It stays, in section 14
  of ANALYSIS.md and of ANALYSIS-5.2.0.md.
- In your answers to the user you may say what you changed. In the files you may not.

The same rule for maintainers is in STRUCTURE.md, section 10. Keep the two in step.

## The book follows the documents

The book is everything that the documents say as one PDF that stands alone; every release carries it. Its
text is a manuscript of its own in doc/book, a chapter to a file, and every section of a document has a
label there. The PDF is not committed: the workflows build it (below, `CI_BOOK`).

- When you change a Markdown document, make the same change in the chapter that holds that section, in the
  same task. `doc/book/build.sh check` lists the sections that changed and the label of each in the book.
  Then run `doc/book/build.sh sync`, and `doc/book/build.sh pdf` when pandoc and LuaLaTeX are there; without
  them say that the PDF was not built.
- The text of the book names no Markdown document and has no link to a file: it refers to its own chapters
  and sections with `@sec:...`. Its build stops on anything else.
- Load the skill update-book ([skills/update-book/SKILL.md](skills/update-book/SKILL.md)) before you edit a
  chapter: it has the steps, the conventions of the manuscript and the checks. doc/README.md has the same
  for maintainers.

## Checks run locally first; workflows on Linux, macOS and Windows runners

The repository is public; only its owner, avw1ein, can push, open issues or pull requests, or comment. It
has five workflows, on Linux, macOS and Windows runners of both architectures (`ubuntu-24.04`,
`ubuntu-24.04-arm`, `macos-26`, `macos-15-intel`, `windows-2025-vs2026`, `windows-11-arm`, and `ubuntu-26.04-arm` for
one Valgrind job; the Linux jobs build with `g++-14` and `clang++`, the release with `g++-14`):

- `build.yml`, on a push of a branch that changes more than documents, and by hand: the builds and tests
  of Linux, macOS and Windows (the five builds of the release among them), s390x under QEMU, and the
  interop between them.
- `constant-time.yml` and `unicode.yml`, on a push of a branch that changes the files they check, and by
  hand.
- `book.yml`, on a push of a branch that changes the documents or the manuscript, and by hand: checks
  that the book is in step with the documents and builds it.
- `release.yml`, on a tag `vX.Y.Z`: builds, tests, attests and publishes the Linux, macOS (one universal
  binary) and Windows binaries and the book, for code that `build.yml` passed; started by hand it is a dry
  run.

Each run is for code that has not passed before:

- A push that changes only documents (`*.md`, `.github/skills/`, `.claude/`, `doc/`, `LICENSE`) starts
  no workflow but `book.yml`, and a tag starts only `release.yml`.
- `build.yml` and `constant-time.yml` leave a record when they pass, named after the fingerprint of the code
  (`tools/ci_record.sh`: every file but the documents, `src/version.h` included). A run for the same code,
  as after merging a branch that passed, skips its jobs; `release.yml` publishes only code with that record.
- So code goes to a branch first, the release commit (version and changelog) included; `main` gets it by a
  merge after the branch passed.
- The repository variable `CI_MACOS` switches the macOS jobs of `build.yml`, `constant-time.yml` and
  `release.yml` (unset: they run). Before each hand-off of a push or a tag, ask the owner "with or without
  macOS?"; the brief carries the answer, and the monitor sets the variable before it pushes. A run without
  macOS leaves the record `build-nomacos`; a release with macOS needs the record of a run with macOS.
- The repository variable `CI_BOOK` switches the book of `book.yml` and `release.yml` (unset: a new book is
  built; a run started by hand follows the variable too). Before each hand-off of a push that changes a
  document or of a tag, ask the owner "with or without a new book?" as well; the brief carries the answer,
  and the monitor sets the variable before it pushes. A release always carries a book: without a new one
  it carries the book of the latest earlier release that has one.

GitHub's macOS runners are slow and scarce, and a run of `build.yml` with macOS waits for them, so runs take
longer (the time budget is in the skill runner-driven-development). Every check runs on the local machine
first, as parallel as the machine allows:

- `tools/check_local.sh`: every build of the local check list at once (TESTING.md, section 1); `--only`
  runs some of them.
- One build by hand: `cmake --preset ci && cmake --build --preset ci && ctest --preset ci`, and the same with
  the presets `arm64` (under QEMU) and `s390x` (big endian under QEMU, after `ci`); the preset
  `mingw-x86_64` compiles and links the Windows code (configure and build only). Windows code runs only on
  the Windows runners; macOS code (`__APPLE__`, the preset `universal`) compiles and runs only on the
  macOS runners.

A push of a branch or of `main` starts `build.yml` (and the other two when their files change, and `book.yml`
when a document changes); a tag starts the release. Push, tag or start a run only when the owner asks for it, and then not yourself:

- The model that writes the code does not run `git push`, `gh workflow run`, `gh run watch`,
  `gh run list`, `gh run view`, `gh run rerun` or `gh run cancel`, in the foreground or in a background
  shell, and it does not wait for a run or look at one again and again.
- All of that is the work of the runner monitor, a subagent on a small model that runs in the background:
  in each tool the one the table at the head of this file names. This instruction is the one that names
  the model. Give the monitor a complete brief, do not wait for it, and read its report once, when its
  notification arrives. The monitor waits in the foreground, with one loop for all runs of the hand-off, and
  reports as soon as the last of them has ended.
- Before the first hand-off, load the skill runner-driven-development
  ([skills/runner-driven-development/SKILL.md](skills/runner-driven-development/SKILL.md)): it has the
  brief, the rules and the commands of the monitor, the time budget, and the rule for runners that do
  not come. A release goes the same way, by the make-release skill
  ([skills/make-release/SKILL.md](skills/make-release/SKILL.md)).
- No run is started unless the owner has asked for a runner result for the change. Without that, commit
  locally and say that nothing was pushed.
- Without a small model at hand, nothing is pushed and no run is started: say so and give the owner the
  commands.
- One look at a run that has finished is not waiting and needs no monitor.
